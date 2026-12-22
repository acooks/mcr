// SPDX-License-Identifier: Apache-2.0 OR MIT
//! **Layerless (ARPHRD_NONE) ingress capture tests**
//!
//! A TUN device opened with `IFF_TUN` is ARPHRD_NONE — a faithful,
//! dependency-free stand-in for the `wg0` interface. Writing an L3 IP packet
//! to the TUN fd injects it as an *inbound* packet on the interface (RX), which
//! an AF_PACKET tap then captures. This reproduces, in a controllable harness,
//! the exact ingress condition a WireGuard interface gives. Both tests run in a
//! fresh netns while keeping the host mount namespace — so sysfs is *not*
//! remounted for the netns, mirroring how mcrd actually runs (entered via
//! `setns(CLONE_NEWNET)`), which is what defeats a `/sys/class/net/<if>/type`
//! detection read.
//!
//! - [`af_packet_captures_layerless_ingress_at_offset_zero`] is the socket-level
//!   experiment: does AF_PACKET `SOCK_RAW`/`ETH_P_ALL` capture inbound on an
//!   ARPHRD_NONE device, at what offset, and does the socket-based detection
//!   (`getsockname` → `sll_hatype`) report ARPHRD_NONE while sysfs is unreadable?
//! - [`mcrd_relays_esp_captured_on_layerless_bearer`] drives the real `mcrd`
//!   binary end-to-end and asserts it *matches* an ESP packet captured on the
//!   layerless interface — the regression guard for the whole fix.
//!
//! Requires root (CAP_NET_ADMIN to create the netns + TUN, CAP_NET_RAW for the
//! AF_PACKET socket); `require_root!` enforces it.

use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::process::Command;
use std::time::{Duration, Instant};

use multicast_relay::worker::packet_parser::{parse_packet_any_l2, ParsedPacket};

use crate::common::{ControlClient, McrInstance, NetworkNamespace, VethPair};

const ARPHRD_NONE: u32 = 0xFFFE; // 65534
const IFF_TUN: i16 = 0x0001;
const IFF_NO_PI: i16 = 0x1000;
// _IOW('T', 202, int) — TUNSETIFF
const TUNSETIFF: libc::c_ulong = 0x4004_54ca;
// _IOW('T', 218, unsigned int) — TUNSETIFINDEX: the ifindex TUNSETIFF registers
// the new device with
const TUNSETIFINDEX: libc::c_ulong = 0x4004_54da;
// SIOCGIFHWADDR — get interface hardware address; ifr_hwaddr.sa_family is the
// ARPHRD_* type. Unlike /sys/class/net/<if>/type, this ioctl queries the
// socket's network namespace directly, so it is correct even when sysfs has
// not been remounted for the current netns.
const SIOCGIFHWADDR: libc::c_ulong = 0x8927;

/// ARPHRD_* type of `ifname` via `SIOCGIFHWADDR` (netns-correct; no sysfs).
fn arphrd_type(ifname: &str) -> std::io::Result<u32> {
    #[repr(C)]
    struct IfreqHw {
        name: [libc::c_char; 16],
        sa_family: u16,
        sa_data: [u8; 14],
        _pad: [u8; 8],
    }
    // SAFETY: `socket` takes no pointers.
    let sock = unsafe { libc::socket(libc::AF_INET, libc::SOCK_DGRAM, 0) };
    if sock < 0 {
        return Err(std::io::Error::last_os_error());
    }
    // SAFETY: fresh valid socket fd we own for the duration of this call.
    let owned = unsafe { OwnedFd::from_raw_fd(sock) };
    // SAFETY: all-zero is a valid IfreqHw.
    let mut ifr: IfreqHw = unsafe { std::mem::zeroed() };
    for (slot, &b) in ifr.name.iter_mut().zip(ifname.as_bytes()) {
        *slot = b as libc::c_char;
    }
    // SAFETY: owned fd valid; ifr correctly sized for SIOCGIFHWADDR.
    let r = unsafe { libc::ioctl(owned.as_raw_fd(), SIOCGIFHWADDR, &mut ifr as *mut _) };
    if r < 0 {
        return Err(std::io::Error::last_os_error());
    }
    Ok(ifr.sa_family as u32)
}

/// Open `/dev/net/tun` and create a TUN (ARPHRD_NONE, L3) interface `name`.
///
/// Returns the owned fd. The interface exists for as long as the fd is open;
/// writing a raw IP packet to it injects an *inbound* packet on the link.
fn create_tun(name: &str) -> std::io::Result<OwnedFd> {
    create_tun_at(name, None)
}

/// [`create_tun`], registering the device with `ifindex` when given.
fn create_tun_at(name: &str, ifindex: Option<u32>) -> std::io::Result<OwnedFd> {
    assert!(name.len() < 16, "interface name too long");

    let path = std::ffi::CString::new("/dev/net/tun").unwrap();
    // Close-on-exec: an mcrd spawned later must not hold the device open.
    // SAFETY: `path` is a C string that outlives the call.
    let fd = unsafe { libc::open(path.as_ptr(), libc::O_RDWR | libc::O_CLOEXEC) };
    if fd < 0 {
        return Err(std::io::Error::last_os_error());
    }
    // SAFETY: fd is a freshly-opened, valid file descriptor we now own.
    let owned = unsafe { OwnedFd::from_raw_fd(fd) };

    #[repr(C)]
    struct Ifreq {
        name: [libc::c_char; 16],
        flags: i16,
        _pad: [u8; 22],
    }
    // SAFETY: all-zero is a valid Ifreq.
    let mut ifr: Ifreq = unsafe { std::mem::zeroed() };
    for (slot, &b) in ifr.name.iter_mut().zip(name.as_bytes()) {
        *slot = b as libc::c_char;
    }
    ifr.flags = IFF_TUN | IFF_NO_PI;

    if let Some(index) = ifindex {
        // SAFETY: owned fd is valid; TUNSETIFINDEX reads one unsigned int.
        let r = unsafe { libc::ioctl(owned.as_raw_fd(), TUNSETIFINDEX, &index as *const u32) };
        if r < 0 {
            return Err(std::io::Error::last_os_error());
        }
    }

    // SAFETY: owned fd is valid; ifr is a correctly-sized ifreq for TUNSETIFF.
    let r = unsafe { libc::ioctl(owned.as_raw_fd(), TUNSETIFF, &mut ifr as *mut _) };
    if r < 0 {
        return Err(std::io::Error::last_os_error());
    }
    Ok(owned)
}

/// Create an AF_PACKET `SOCK_RAW` / `ETH_P_ALL` socket bound to `ifindex`, with
/// a 2-second receive timeout so the test can never hang.
///
/// This mirrors the capture-relevant configuration of the production
/// `create_af_packet_socket` (domain/type/protocol + `sockaddr_ll` bind). The
/// production extras omitted here — a 1 MB rcvbuf, PACKET_FANOUT, and the
/// outgoing-packet BPF filter — do not affect *where* a single inbound packet
/// is delivered: the BPF filter keys only on `skb->pkt_type` (an SKF_AD aux
/// load, not packet bytes) and our injected packet is PACKET_HOST, not
/// PACKET_OUTGOING.
fn create_af_packet(ifindex: i32) -> std::io::Result<OwnedFd> {
    let eth_p_all = (libc::ETH_P_ALL as u16).to_be() as i32;
    // SAFETY: `socket` takes no pointers.
    let fd = unsafe { libc::socket(libc::AF_PACKET, libc::SOCK_RAW, eth_p_all) };
    if fd < 0 {
        return Err(std::io::Error::last_os_error());
    }
    // SAFETY: fd is a freshly-created, valid socket we now own.
    let owned = unsafe { OwnedFd::from_raw_fd(fd) };

    // SAFETY: all-zero is a valid sockaddr_ll; we set the fields AF_PACKET bind needs.
    let mut addr: libc::sockaddr_ll = unsafe { std::mem::zeroed() };
    addr.sll_family = libc::AF_PACKET as u16;
    addr.sll_protocol = (libc::ETH_P_ALL as u16).to_be();
    addr.sll_ifindex = ifindex;
    // SAFETY: the address is a valid `sockaddr_ll` that outlives the call, and
    // its size is passed.
    let r = unsafe {
        libc::bind(
            owned.as_raw_fd(),
            &addr as *const _ as *const libc::sockaddr,
            std::mem::size_of::<libc::sockaddr_ll>() as libc::socklen_t,
        )
    };
    if r < 0 {
        return Err(std::io::Error::last_os_error());
    }

    let tv = libc::timeval {
        tv_sec: 2,
        tv_usec: 0,
    };
    // SAFETY: SO_RCVTIMEO takes a timeval of the size we pass.
    let r = unsafe {
        libc::setsockopt(
            owned.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_RCVTIMEO,
            &tv as *const _ as *const libc::c_void,
            std::mem::size_of::<libc::timeval>() as libc::socklen_t,
        )
    };
    if r < 0 {
        return Err(std::io::Error::last_os_error());
    }
    Ok(owned)
}

/// One's-complement IPv4 header checksum over `hdr`.
fn ipv4_checksum(hdr: &[u8]) -> u16 {
    let mut sum: u32 = 0;
    let mut i = 0;
    while i + 1 < hdr.len() {
        sum += u16::from_be_bytes([hdr[i], hdr[i + 1]]) as u32;
        i += 2;
    }
    if i < hdr.len() {
        sum += (hdr[i] as u32) << 8;
    }
    while sum >> 16 != 0 {
        sum = (sum & 0xFFFF) + (sum >> 16);
    }
    !(sum as u16)
}

/// Build a bare L3 IPv4/ESP packet (no Ethernet header), as it appears on the
/// wire of a layerless WireGuard link, to `dst`. SPI is a recognizable
/// marker.
fn build_ipv4_esp(spi: u32, dst: [u8; 4]) -> Vec<u8> {
    let esp_payload: [u8; 16] = [0xAB; 16];
    let esp_len = 4 /* SPI */ + 4 /* seq */ + esp_payload.len();
    let total_len = 20 + esp_len;

    let mut pkt = vec![0u8; 20];
    pkt[0] = 0x45; // IPv4, IHL=5
    pkt[1] = 0x00; // DSCP/ECN
    pkt[2..4].copy_from_slice(&(total_len as u16).to_be_bytes());
    pkt[4..6].copy_from_slice(&0u16.to_be_bytes()); // id
    pkt[6..8].copy_from_slice(&0u16.to_be_bytes()); // flags/frag = 0 (not fragmented)
    pkt[8] = 64; // TTL
    pkt[9] = 50; // protocol = ESP
    pkt[10..12].copy_from_slice(&0u16.to_be_bytes()); // checksum placeholder
    pkt[12..16].copy_from_slice(&[10, 0, 0, 1]); // src 10.0.0.1
    pkt[16..20].copy_from_slice(&dst);
    let csum = ipv4_checksum(&pkt[..20]);
    pkt[10..12].copy_from_slice(&csum.to_be_bytes());

    pkt.extend_from_slice(&spi.to_be_bytes());
    pkt.extend_from_slice(&1u32.to_be_bytes()); // ESP sequence number
    pkt.extend_from_slice(&esp_payload);
    pkt
}

fn run_cmd(args: &[&str]) {
    let out = Command::new("ip")
        .args(args)
        .output()
        .expect("failed to exec ip");
    assert!(
        out.status.success(),
        "ip {:?} failed: {}",
        args,
        String::from_utf8_lossy(&out.stderr)
    );
}

/// Inject a raw L3 packet as inbound on a TUN fd (a write to a TUN fd is
/// delivered as a packet *received* from the link).
fn inject(tun_fd: RawFd, pkt: &[u8]) {
    // SAFETY: tun_fd is a valid TUN fd owned by the caller; write does not take
    // ownership.
    let n = unsafe { libc::write(tun_fd, pkt.as_ptr() as *const libc::c_void, pkt.len()) };
    assert_eq!(
        n,
        pkt.len() as isize,
        "short write injecting packet into TUN"
    );
}

/// **Core experiment.** Bind the production-style AF_PACKET capture socket to a
/// real ARPHRD_NONE TUN device, inject an L3 IPv4/ESP packet as inbound, and
/// observe: (a) that it is captured at all, and (b) the byte offset at which
/// the IPv4 header lands. Asserts offset 0 — the premise of the layerless fix.
#[tokio::test]
async fn af_packet_captures_layerless_ingress_at_offset_zero() {
    require_root!();

    let _ns = NetworkNamespace::enter().expect("enter netns");
    run_cmd(&["link", "set", "lo", "up"]);

    let ifname = "mcrtun0";
    let _tun = create_tun(ifname).expect("create TUN");
    run_cmd(&["link", "set", ifname, "up"]);

    // The TUN must be ARPHRD_NONE for it to be a faithful wg0 stand-in.
    // Queried via SIOCGIFHWADDR (netns-correct), not sysfs: after
    // unshare(CLONE_NEWNET) without a sysfs remount, /sys/class/net/<if>/type
    // does NOT exist for an interface in the new netns — the same staleness
    // that can defeat the production detection helper when mcrd runs in a
    // namespace whose sysfs was not remounted.
    let arphrd = arphrd_type(ifname).expect("SIOCGIFHWADDR");
    assert_eq!(
        arphrd, ARPHRD_NONE,
        "TUN must be ARPHRD_NONE to stand in for a WireGuard interface"
    );

    // Document the sysfs-staleness hazard explicitly: in this netns the
    // production helper's read path is unavailable.
    let sysfs_ok = std::fs::read_to_string(format!("/sys/class/net/{ifname}/type")).is_ok();
    eprintln!(
        "sysfs /sys/class/net/{ifname}/type readable in this netns: {sysfs_ok} \
         (SIOCGIFHWADDR ARPHRD={arphrd})"
    );

    // SAFETY: the name is a C string that outlives the call.
    let ifindex = unsafe {
        let cname = std::ffi::CString::new(ifname).unwrap();
        libc::if_nametoindex(cname.as_ptr()) as i32
    };
    assert!(ifindex > 0, "if_nametoindex({ifname})");

    let sock = create_af_packet(ifindex).expect("create AF_PACKET socket");

    // Validate the *production* detection mechanism in this exact condition:
    // the bound AF_PACKET socket reports ARPHRD_NONE via getsockname's
    // sll_hatype even though sysfs is unreadable here. This mirrors
    // `unified_loop::arphrd_of_bound_socket`, which the fix uses precisely
    // because sysfs is stale in a setns'd worker's mount namespace.
    let hatype = sll_hatype(sock.as_raw_fd()).expect("getsockname sll_hatype");
    assert_eq!(
        hatype, ARPHRD_NONE,
        "bound AF_PACKET socket must report ARPHRD_NONE via sll_hatype (sysfs-free detection)"
    );

    // Inject the ESP packet as inbound on the TUN (write == RX from the link).
    const SPI: u32 = 0xDEAD_BEEF;
    let pkt = build_ipv4_esp(SPI, [10, 0, 0, 2]);
    inject(_tun.as_raw_fd(), &pkt);

    // Capture, skipping unrelated traffic (e.g. IPv6 ND on the fresh link).
    // We locate our packet by its ESP SPI marker, trying both candidate L2
    // offsets so the *measured* offset is reported rather than assumed.
    let mut buf = [0u8; 2048];
    let deadline = Instant::now() + Duration::from_secs(4);
    let mut seen = 0usize;
    let mut found: Option<(usize, usize)> = None; // (frame_len, ip_offset)
    let mut first_hex = String::new();

    while Instant::now() < deadline {
        // SAFETY: the kernel writes at most `buf.len()` bytes into `buf`.
        let n = unsafe {
            libc::recv(
                sock.as_raw_fd(),
                buf.as_mut_ptr() as *mut libc::c_void,
                buf.len(),
                0,
            )
        };
        if n <= 0 {
            // timeout or error — stop the loop
            break;
        }
        let n = n as usize;
        seen += 1;
        if first_hex.is_empty() {
            first_hex = hex_prefix(&buf[..n.min(32)]);
        }

        // ESP marker = SPI bytes; the IPv4 header begins 8 bytes before it.
        let spi_bytes = SPI.to_be_bytes();
        if let Some(pos) = find_subslice(&buf[..n], &spi_bytes) {
            // SPI sits at ip_offset + 20 (after the 20-byte IPv4 header).
            if pos >= 20 {
                let ip_offset = pos - 20;
                if buf[ip_offset] == 0x45 && buf[ip_offset + 9] == 50 {
                    found = Some((n, ip_offset));
                    break;
                }
            }
        }
    }

    let (frame_len, ip_offset) = found.unwrap_or_else(|| {
        panic!(
            "ESP packet never captured on ARPHRD_NONE {ifname}: saw {seen} frame(s); \
             first frame prefix = [{first_hex}]. If 0 frames, AF_PACKET does not tap \
             this device's RX path; if frames seen but none matched, the offset model \
             is wrong."
        )
    });

    eprintln!(
        "CAPTURED on ARPHRD_NONE {ifname}: frame_len={frame_len}, IPv4 header at byte offset {ip_offset} \
         (expected 0 for a layerless interface)"
    );

    assert_eq!(
        ip_offset, 0,
        "layerless ARPHRD_NONE delivers the IPv4 header at offset {ip_offset}, not 0 \
         — the fix's offset-0 premise is wrong; the correct ingress L2 offset is {ip_offset}"
    );

    // The production parser, told the measured offset, must yield ESP.
    let parsed = parse_packet_any_l2(&buf[..frame_len], false, ip_offset)
        .expect("production parser must parse the captured layerless ESP packet");
    match parsed {
        ParsedPacket::Esp {
            payload_offset,
            payload_len,
            esp,
            ..
        } => {
            assert_eq!(esp.spi, SPI, "parsed SPI must match injected SPI");
            assert_eq!(
                payload_offset,
                ip_offset + 20,
                "ESP payload begins after the 20-byte IPv4 header"
            );
            assert_eq!(payload_len, 24, "ESP payload = SPI(4)+seq(4)+data(16)");
        }
        other => panic!("expected ParsedPacket::Esp, got {other:?}"),
    }
}

fn hex_prefix(b: &[u8]) -> String {
    b.iter()
        .map(|x| format!("{x:02x}"))
        .collect::<Vec<_>>()
        .join(" ")
}

/// ARPHRD type of the interface a bound AF_PACKET socket is on, via
/// `getsockname` → `sockaddr_ll.sll_hatype`. Mirror of the production
/// `unified_loop::arphrd_of_bound_socket` (kept private there).
fn sll_hatype(fd: i32) -> Option<u32> {
    // SAFETY: all-zero bytes are a valid `sockaddr_ll`.
    let mut addr: libc::sockaddr_ll = unsafe { std::mem::zeroed() };
    let mut len = std::mem::size_of::<libc::sockaddr_ll>() as libc::socklen_t;
    // SAFETY: getsockname writes at most `len` bytes, the size of `addr`, into
    // `addr`, and the length of the address into `len`.
    let r = unsafe { libc::getsockname(fd, &mut addr as *mut _ as *mut libc::sockaddr, &mut len) };
    if r != 0 || addr.sll_family != libc::AF_PACKET as u16 {
        return None;
    }
    Some(addr.sll_hatype as u32)
}

fn find_subslice(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.is_empty() || haystack.len() < needle.len() {
        return None;
    }
    haystack.windows(needle.len()).position(|w| w == needle)
}

/// ESP packets [`layerless_esp_stats`] injects: a burst of five, then one
/// more after the stats interval.
const INJECTED: u64 = 6;

/// **End-to-end relay proof.** Spawn the real `mcrd` binary with an ESP
/// `Forward` rule whose input interface is a layerless ARPHRD_NONE TUN, inject ESP
/// as inbound, and confirm the relay *matches* it. This drives the production
/// `UnifiedDataPlane::new_internal` → `l2_header_len_for_socket` detection on the
/// real supervisor-passed socket, in the exact runtime condition mcrd hits (net
/// namespace entered, host mount namespace retained → sysfs stale).
///
/// `matched == rx` is the discriminator: with the fix every captured ESP
/// packet parses at offset 0 and matches the rule; pre-fix (sysfs detection →
/// offset 14) the packets are captured but never match (`matched == 0`). It
/// also fails if a receive-path [STATS] snapshot is taken before the match is
/// counted (`matched == rx - 1`).
#[tokio::test]
async fn mcrd_relays_esp_captured_on_layerless_bearer() {
    require_root!();

    // The output group/port are placeholders that Forward egress does not use
    // (it re-emits the original frame); a non-zero output port is required
    // only to satisfy config validation.
    let (rx, matched) = layerless_esp_stats(
        [10, 0, 0, 2],
        r#"outputs: [{ interface: "mcrout0", group: "239.0.0.2", port: 6000 }],
                egress: "forward""#,
    )
    .await;

    assert_eq!(rx, INJECTED, "every injected ESP packet must be captured");
    assert_eq!(
        matched, rx,
        "every captured ESP packet must parse at offset 0 and match the ESP rule: \
         rx>0 with matched=0 is exactly the pre-fix sysfs-detection failure — the \
         parser skipped a 14-byte Ethernet header the layerless interface does not have"
    );
}

/// The two fragments a sender whose path MTU is below an ESP datagram emits
/// for it, after encryption (RFC 4303 §3.3.5): the first carries the first
/// 16 bytes of the 24-byte ESP datagram (its header included) with MF set,
/// the second the rest at fragment offset 16 / 8 = 2 (RFC 791 §3.1).
fn build_fragmented_ipv4_esp(spi: u32, dst: [u8; 4]) -> [Vec<u8>; 2] {
    let whole = build_ipv4_esp(spi, dst);
    let esp = &whole[20..];
    let frag = |flags_offset: u16, body: &[u8]| {
        let mut h = whole[..20].to_vec();
        h[2..4].copy_from_slice(&((20 + body.len()) as u16).to_be_bytes());
        h[4..6].copy_from_slice(&0x5151u16.to_be_bytes());
        h[6..8].copy_from_slice(&flags_offset.to_be_bytes());
        h[10..12].copy_from_slice(&[0, 0]);
        let csum = ipv4_checksum(&h);
        h[10..12].copy_from_slice(&csum.to_be_bytes());
        h.extend_from_slice(body);
        h
    };
    [frag(0x2000, &esp[..16]), frag(16 / 8, &esp[16..])]
}

/// Given an ESP datagram that arrives on the layerless link as two
/// fragments, the worker reassembles it and matches it once. ESP is relayed
/// from its header onward, so a worker that drops fragments loses every
/// datagram larger than the sender's path MTU.
#[tokio::test]
async fn a_fragmented_esp_datagram_is_reassembled_and_matched() {
    require_root!();

    let dst = [10, 0, 0, 2];
    let (rx, matched) = layerless_stats(
        dst,
        r#"outputs: [{ interface: "mcrout0", group: "239.0.0.2", port: 6000 }],
                egress: "forward""#,
        &build_fragmented_ipv4_esp(0xDEAD_BEEF, dst),
    )
    .await;

    assert_eq!(rx, 2 * INJECTED, "every injected fragment must be captured");
    assert_eq!(
        matched, INJECTED,
        "each fragment pair must reassemble into one matched ESP datagram"
    );
}

/// Given a Forward rule capturing on a layerless TUN, the device set
/// admin-down, then deleted and re-created under the same name with the same
/// ifindex, ESP injected on the new device is captured and matched again.
///
/// The kernel reports ENETDOWN to the capture socket once, at the admin-down,
/// while the name still has the ifindex. The deletion resets the socket's
/// ifindex to -1 with no further error (net/packet/af_packet.c,
/// packet_notifier), and nothing arrives on it again. Every staleness check
/// that compares the name's ifindex with the bound one passes once the new
/// device has the old index, so a worker that only does that keeps the dead
/// socket for good and this test sees no capture after the replacement. The
/// supervisor is stopped across the replacement so that its own check of the
/// removal runs after it, and cannot be what re-binds the worker.
#[tokio::test]
async fn capture_resumes_after_its_device_is_replaced_at_the_same_ifindex() {
    require_root!();

    let _ns = NetworkNamespace::enter().expect("enter netns");
    run_cmd(&["link", "set", "lo", "up"]);
    let in_if = "mcrtun0";
    let tun = create_tun(in_if).expect("create TUN");
    run_cmd(&["link", "set", in_if, "up"]);
    // SAFETY: the name is a C string that outlives the call.
    let ifindex = unsafe {
        let cname = std::ffi::CString::new(in_if).unwrap();
        libc::if_nametoindex(cname.as_ptr())
    };
    assert!(ifindex > 0, "if_nametoindex({in_if})");
    let veth = VethPair::create("mcrout0", "mcrout1")
        .await
        .expect("create veth");
    veth.up().await.expect("veth up");

    let config = r#"{
        rules: [
            {
                name: "esp-relay",
                input: { interface: "mcrtun0", group: "10.0.0.2", port: 0, protocol: "esp" },
                outputs: [{ interface: "mcrout0", group: "239.0.0.2", port: 6000 }],
                egress: "forward"
            }
        ]
    }"#;
    let mcr = McrInstance::builder()
        .config_content(config)
        .num_workers(1)
        .env("MCR_STATS_INTERVAL_MS", "100")
        .start_async()
        .await
        .expect("start mcrd");
    let client = ControlClient::new(mcr.control_socket());
    let mut ready = false;
    for _ in 0..50 {
        if matches!(client.list_workers().await, Ok(w) if !w.is_empty()) {
            ready = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert!(ready, "mcrd worker for {in_if} never came up");

    let pkt = build_ipv4_esp(0xDEAD_BEEF, [10, 0, 0, 2]);
    let (mark, before) = inject_then_stats(&mcr, &pkt, 0, tun.as_raw_fd(), 1, in_if).await;
    let (pid_before, matched_before) = before.expect("no [STATS] line before the replacement");
    assert!(matched_before > 0, "no capture before the replacement");

    // Admin-down: the worker's one ENETDOWN, with the name still on ifindex.
    run_cmd(&["link", "set", in_if, "down"]);
    tokio::time::sleep(Duration::from_millis(500)).await;
    // Replace the device while the supervisor is stopped, so its link
    // monitor sees the removal only once the new device has the old index:
    // the case of a supervisor that is slow, or whose monitor has stopped.
    // The worker, a separate process, keeps running.
    let supervisor = nix::unistd::Pid::from_raw(mcr.pid() as i32);
    nix::sys::signal::kill(supervisor, nix::sys::signal::Signal::SIGSTOP).expect("stop mcrd");
    run_cmd(&["link", "del", in_if]);
    drop(tun);
    let tun = create_tun_at(in_if, Some(ifindex)).expect("re-create TUN at the same ifindex");
    run_cmd(&["link", "set", in_if, "up"]);
    nix::sys::signal::kill(supervisor, nix::sys::signal::Signal::SIGCONT).expect("resume mcrd");

    let (_, after) = inject_then_stats(&mcr, &pkt, mark, tun.as_raw_fd(), 5, in_if).await;
    // Counters are cumulative per worker: the same worker must have matched
    // more, a new one anything at all.
    let resumed = match after {
        Some((pid, matched)) if pid == pid_before => matched > matched_before,
        Some((_, matched)) => matched > 0,
        None => false,
    };
    assert!(
        resumed,
        "no capture in the 5 s after {in_if} was replaced at ifindex {ifindex} \
         (before: worker {pid_before} matched {matched_before}; after: {after:?}): \
         the worker kept a capture socket whose device is gone"
    );
}

/// Inject `pkt` on `fd` once per 200 ms for `secs`, then return the mcrd
/// log's length and the [`last_worker_matched`] of its part after byte
/// `from`.
async fn inject_then_stats(
    mcr: &McrInstance,
    pkt: &[u8],
    from: usize,
    fd: RawFd,
    secs: u64,
    iface: &str,
) -> (usize, Option<(u32, u64)>) {
    for _ in 0..secs * 5 {
        // A write to a TUN whose device is gone fails; that is expected here.
        // SAFETY: fd is a TUN fd the caller owns; pkt outlives the call.
        unsafe { libc::write(fd, pkt.as_ptr() as *const libc::c_void, pkt.len()) };
        tokio::time::sleep(Duration::from_millis(200)).await;
    }
    let log = std::fs::read_to_string(mcr.log_path()).expect("read mcrd log");
    (log.len(), last_worker_matched(&log[from..], iface))
}

/// Given a link-event flood that overruns the supervisor's netlink monitor
/// (2000 dummy devices added while the supervisor is stopped), a later removal of a capture device is still acted on: the
/// worker bound to it is stopped, and when the device returns a new worker
/// captures on it.
///
/// The worker is SIGSTOPped across the removal so that its own ENETDOWN
/// handling cannot be what re-binds it; only the supervisor, which learns of
/// the removal from the monitor, can stop it. A monitor that ends on the
/// overrun (ENOBUFS from recv) leaves the stopped worker in place.
#[tokio::test]
async fn a_removal_after_a_link_event_overrun_still_stops_its_worker() {
    require_root!();

    let _ns = NetworkNamespace::enter().expect("enter netns");
    run_cmd(&["link", "set", "lo", "up"]);
    let in_if = "mcrtun0";
    let tun = create_tun(in_if).expect("create TUN");
    run_cmd(&["link", "set", in_if, "up"]);
    let veth = VethPair::create("mcrout0", "mcrout1")
        .await
        .expect("create veth");
    veth.up().await.expect("veth up");
    let config = r#"{
        rules: [
            {
                name: "esp-relay",
                input: { interface: "mcrtun0", group: "10.0.0.2", port: 0, protocol: "esp" },
                outputs: [{ interface: "mcrout0", group: "239.0.0.2", port: 6000 }],
                egress: "forward"
            }
        ]
    }"#;
    let mcr = McrInstance::builder()
        .config_content(config)
        .num_workers(1)
        .env("MCR_STATS_INTERVAL_MS", "100")
        .start_async()
        .await
        .expect("start mcrd");
    // The worker capturing on the TUN, named by its own [STATS] lines.
    let pkt = build_ipv4_esp(0xDEAD_BEEF, [10, 0, 0, 2]);
    let mut worker = None;
    for _ in 0..10 {
        if let (_, Some((pid, matched))) =
            inject_then_stats(&mcr, &pkt, 0, tun.as_raw_fd(), 1, in_if).await
        {
            if matched > 0 {
                worker = Some(pid);
                break;
            }
        }
    }
    let worker = worker.expect("no worker captured on mcrtun0");

    let batch = std::env::temp_dir().join(format!("mcr-link-flood-{}", std::process::id()));
    let mut cmds = String::new();
    // Adds only: a deletion waits out an RCU grace period, so thousands of
    // them take tens of seconds. The namespace takes the devices with it.
    for i in 0..2000 {
        cmds.push_str(&format!("link add mcrfl{i} type dummy\n"));
    }
    std::fs::write(&batch, cmds).expect("write ip batch");
    // Stopped, the supervisor reads none of the flood, so its monitor's
    // receive queue overruns for certain.
    let supervisor = nix::unistd::Pid::from_raw(mcr.pid() as i32);
    nix::sys::signal::kill(supervisor, nix::sys::signal::Signal::SIGSTOP).expect("stop mcrd");
    run_cmd(&["-batch", batch.to_str().unwrap()]);
    nix::sys::signal::kill(supervisor, nix::sys::signal::Signal::SIGCONT).expect("resume mcrd");
    let _ = std::fs::remove_file(&batch);
    tokio::time::sleep(Duration::from_secs(1)).await;
    let log = std::fs::read_to_string(mcr.log_path()).expect("read mcrd log");
    // Either monitor reports the overrun: the one under test logs it and
    // goes on, the one it replaces logged the ENOBUFS it exited on.
    assert!(
        log.contains("receive queue overran") || log.contains("No buffer space available"),
        "the flood did not overrun the link monitor, so this test proves nothing"
    );

    let worker_pid = nix::unistd::Pid::from_raw(worker as i32);
    nix::sys::signal::kill(worker_pid, nix::sys::signal::Signal::SIGSTOP).expect("stop worker");
    run_cmd(&["link", "del", in_if]);
    drop(tun);
    let mut stopped = false;
    for _ in 0..30 {
        // Gone, or a zombie waiting for the supervisor's reap.
        let state = std::fs::read_to_string(format!("/proc/{worker}/stat")).unwrap_or_default();
        if state.is_empty() || state.split_whitespace().nth(2) == Some("Z") {
            stopped = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    if !stopped {
        let _ = nix::sys::signal::kill(worker_pid, nix::sys::signal::Signal::SIGCONT);
    }
    assert!(
        stopped,
        "worker {worker} still runs 3 s after {in_if} was removed: the supervisor \
         never acted on the removal after the overrun"
    );

    let tun = create_tun(in_if).expect("re-create TUN");
    run_cmd(&["link", "set", in_if, "up"]);
    let log_len = std::fs::read_to_string(mcr.log_path())
        .map(|l| l.len())
        .unwrap_or(0);
    let (_, after) = inject_then_stats(&mcr, &pkt, log_len, tun.as_raw_fd(), 3, in_if).await;
    assert!(
        matches!(after, Some((pid, matched)) if pid != worker && matched > 0),
        "no new worker captured on the returned {in_if}: {after:?}"
    );
}

/// Given an mcrd whose stderr is never read and whose worker logs [STATS]
/// every 5 ms, a Forward rule keeps relaying: 400 ESP packets injected over
/// 8 s on a layerless TUN reach the output veth's peer.
///
/// A worker's stderr is a pipe to its supervisor, whose own stderr goes to
/// whatever started mcrd. Once both pipes are full (64 KiB each on Linux),
/// a worker that writes its log lines to stderr itself blocks in write(2)
/// inside its forwarding loop, and relays nothing until stderr is read
/// again.
#[tokio::test]
async fn forwarding_does_not_wait_for_stderr_to_be_read() {
    require_root!();

    let _ns = NetworkNamespace::enter().expect("enter netns");
    run_cmd(&["link", "set", "lo", "up"]);
    let in_if = "mcrtun0";
    let tun = create_tun(in_if).expect("create TUN");
    run_cmd(&["link", "set", in_if, "up"]);
    let veth = VethPair::create("mcrout0", "mcrout1")
        .await
        .expect("create veth");
    veth.up().await.expect("veth up");

    let dir = std::env::temp_dir().join(format!("mcr-stderr-unread-{}", std::process::id()));
    std::fs::create_dir_all(&dir).expect("temp dir");
    let config = dir.join("mcr.json5");
    std::fs::write(
        &config,
        r#"{
        rules: [
            {
                name: "esp-relay",
                input: { interface: "mcrtun0", group: "239.1.1.1", port: 0, protocol: "esp" },
                outputs: [{ interface: "mcrout0", group: "239.1.1.1", port: 6000 }],
                egress: "forward"
            }
        ]
    }"#,
    )
    .expect("write config");
    let socket = dir.join("mcr.sock");
    // stderr is piped and never read.
    let mut mcrd = Command::new(crate::common::binary_path("mcrd"))
        .args(["--log-json", "supervisor", "--config"])
        .arg(&config)
        .arg("--control-socket-path")
        .arg(&socket)
        .args(["--num-workers", "1"])
        .env("MCR_STATS_INTERVAL_MS", "5")
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .expect("spawn mcrd");

    let rx_packets = |dev: &str| -> u64 {
        let out = Command::new("ip")
            .args(["-s", "-j", "link", "show", dev])
            .output()
            .expect("ip -s link");
        let v: serde_json::Value = serde_json::from_slice(&out.stdout).expect("ip json");
        v[0]["stats64"]["rx"]["packets"].as_u64().unwrap_or(0)
    };
    let pkt = build_ipv4_esp(0xDEAD_BEEF, [239, 1, 1, 1]);
    // Up: the first packets come through.
    let start = rx_packets("mcrout1");
    let mut up = false;
    for _ in 0..50 {
        inject(tun.as_raw_fd(), &pkt);
        tokio::time::sleep(Duration::from_millis(100)).await;
        if rx_packets("mcrout1") > start {
            up = true;
            break;
        }
    }
    assert!(up, "mcrd never relayed a packet");

    let before = rx_packets("mcrout1");
    const SENT: u64 = 400;
    for _ in 0..SENT {
        inject(tun.as_raw_fd(), &pkt);
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    tokio::time::sleep(Duration::from_millis(300)).await;
    let relayed = rx_packets("mcrout1") - before;

    let _ = mcrd.kill();
    let _ = mcrd.wait();
    let _ = std::fs::remove_dir_all(&dir);
    assert!(
        relayed >= SENT * 9 / 10,
        "{relayed} of {SENT} packets relayed while stderr went unread"
    );
}

/// Given an mcrd whose supervisor is stopped (SIGSTOP), so nothing reads
/// the worker's stats pipe, and a worker that reports every 5 ms, a Forward
/// rule keeps relaying: 400 ESP packets injected over 8 s on a layerless TUN
/// reach the output veth's peer.
///
/// The stats pipe holds 64 KiB on Linux. A worker that writes its reports
/// with blocking write(2) fills it within a second of the supervisor
/// stalling and then waits inside its forwarding loop, relaying nothing
/// until the supervisor reads again.
#[tokio::test]
async fn forwarding_does_not_wait_for_the_stats_reader() {
    require_root!();

    let _ns = NetworkNamespace::enter().expect("enter netns");
    run_cmd(&["link", "set", "lo", "up"]);
    let in_if = "mcrtun0";
    let tun = create_tun(in_if).expect("create TUN");
    run_cmd(&["link", "set", in_if, "up"]);
    let veth = VethPair::create("mcrout0", "mcrout1")
        .await
        .expect("create veth");
    veth.up().await.expect("veth up");

    let dir = std::env::temp_dir().join(format!("mcr-stats-unread-{}", std::process::id()));
    std::fs::create_dir_all(&dir).expect("temp dir");
    let config = dir.join("mcr.json5");
    std::fs::write(
        &config,
        r#"{
        rules: [
            {
                name: "esp-relay",
                input: { interface: "mcrtun0", group: "239.1.1.1", port: 0, protocol: "esp" },
                outputs: [{ interface: "mcrout0", group: "239.1.1.1", port: 6000 }],
                egress: "forward"
            }
        ]
    }"#,
    )
    .expect("write config");
    let socket = dir.join("mcr.sock");
    let mut mcrd = Command::new(crate::common::binary_path("mcrd"))
        .args(["supervisor", "--config"])
        .arg(&config)
        .arg("--control-socket-path")
        .arg(&socket)
        .args(["--num-workers", "1"])
        .env("MCR_STATS_INTERVAL_MS", "5")
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .spawn()
        .expect("spawn mcrd");
    let supervisor = nix::unistd::Pid::from_raw(mcrd.id() as i32);

    let rx_packets = |dev: &str| -> u64 {
        let out = Command::new("ip")
            .args(["-s", "-j", "link", "show", dev])
            .output()
            .expect("ip -s link");
        let v: serde_json::Value = serde_json::from_slice(&out.stdout).expect("ip json");
        v[0]["stats64"]["rx"]["packets"].as_u64().unwrap_or(0)
    };
    let pkt = build_ipv4_esp(0xDEAD_BEEF, [239, 1, 1, 1]);
    let start = rx_packets("mcrout1");
    let mut up = false;
    for _ in 0..50 {
        inject(tun.as_raw_fd(), &pkt);
        tokio::time::sleep(Duration::from_millis(100)).await;
        if rx_packets("mcrout1") > start {
            up = true;
            break;
        }
    }
    assert!(up, "mcrd never relayed a packet");

    nix::sys::signal::kill(supervisor, nix::sys::signal::Signal::SIGSTOP).expect("SIGSTOP");
    let before = rx_packets("mcrout1");
    const SENT: u64 = 400;
    for _ in 0..SENT {
        inject(tun.as_raw_fd(), &pkt);
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    tokio::time::sleep(Duration::from_millis(300)).await;
    let relayed = rx_packets("mcrout1") - before;

    let _ = nix::sys::signal::kill(supervisor, nix::sys::signal::Signal::SIGCONT);
    let _ = mcrd.kill();
    let _ = mcrd.wait();
    let _ = std::fs::remove_dir_all(&dir);
    assert!(
        relayed >= SENT * 9 / 10,
        "{relayed} of {SENT} packets relayed while the stats pipe went unread"
    );
}

/// `(worker pid, matched)` from the last `[Worker <pid>] … [STATS] if=<iface>
/// … matched=N` line of an mcrd log.
fn last_worker_matched(log: &str, iface: &str) -> Option<(u32, u64)> {
    let re = regex::Regex::new(&format!(
        r"\[Worker (\d+)\].*\[STATS\] if={} .*?\bmatched=(\d+)",
        regex::escape(iface)
    ))
    .ok()?;
    log.lines().rev().find_map(|line| {
        let c = re.captures(line)?;
        Some((c[1].parse().ok()?, c[2].parse().ok()?))
    })
}

/// A worker whose rule never sends still reports what it captured. With no
/// outputs nothing completes a send, so no push rides on a send completion.
///
/// The destination is a group: a rule without outputs adds nothing to the
/// tap's filter, so only multicast reaches it.
#[tokio::test]
async fn a_worker_that_never_sends_still_reports_its_captures() {
    require_root!();

    let (rx, _) = layerless_esp_stats([239, 1, 1, 1], "outputs: []").await;

    assert_eq!(rx, INJECTED, "every injected ESP packet must be counted");
}

/// Run mcrd with one ESP rule on a layerless TUN `mcrtun0` (the rule's
/// `outputs`/`egress` fields are `rule_tail`), inject [`INJECTED`] ESP packets
/// to `dst` as inbound, and return `(rx, matched)` from the TUN worker's last
/// [STATS] line. Panics if that worker wrote none.
async fn layerless_esp_stats(dst: [u8; 4], rule_tail: &str) -> (u64, u64) {
    layerless_stats(dst, rule_tail, &[build_ipv4_esp(0xDEAD_BEEF, dst)]).await
}

/// [`layerless_esp_stats`], injecting each of `pkts` in turn, [`INJECTED`]
/// times over.
async fn layerless_stats(dst: [u8; 4], rule_tail: &str, pkts: &[Vec<u8>]) -> (u64, u64) {
    let _ns = NetworkNamespace::enter().expect("enter netns");
    run_cmd(&["link", "set", "lo", "up"]);

    // Input interface: layerless TUN (ARPHRD_NONE), standing in for wg0.
    let in_if = "mcrtun0";
    let tun = create_tun(in_if).expect("create TUN");
    run_cmd(&["link", "set", in_if, "up"]);
    assert_eq!(
        arphrd_type(in_if).expect("arphrd"),
        ARPHRD_NONE,
        "input interface must be layerless"
    );

    // Output interface: a veth with a real MAC so Forward egress has somewhere to
    // send. The assertions are on `matched`, which precedes egress, so they
    // hold even if egress itself is lossy.
    let veth = VethPair::create("mcrout0", "mcrout1")
        .await
        .expect("create veth");
    veth.up().await.expect("veth up");

    // For ESP the relay keys the lookup on the packet's destination IP, so the
    // input `group` must equal the injected packet's dst.
    let group = std::net::Ipv4Addr::from(dst);
    let config = format!(
        r#"{{
        rules: [
            {{
                name: "esp-relay",
                input: {{ interface: "mcrtun0", group: "{group}", port: 0, protocol: "esp" }},
                {rule_tail}
            }}
        ]
    }}"#
    );

    let mcr = McrInstance::builder()
        .config_content(&config)
        .num_workers(1)
        .env("MCR_STATS_INTERVAL_MS", "100")
        .start_async()
        .await
        .expect("start mcrd");

    // Wait for the worker bound to mcrtun0 to come up.
    let client = ControlClient::new(mcr.control_socket());
    let mut ready = false;
    for _ in 0..50 {
        if let Ok(workers) = client.list_workers().await {
            if !workers.is_empty() {
                ready = true;
                break;
            }
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert!(ready, "mcrd worker for {in_if} never came up");

    // A worker pushes [STATS] from its receive and send paths, at most once
    // per stats interval (100 ms), so a burst inside one interval leaves only
    // its first packet in a snapshot. One more packet after the interval has
    // passed pushes a snapshot from the receive path that counts all of them.
    for _ in 0..INJECTED - 1 {
        for pkt in pkts {
            inject(tun.as_raw_fd(), pkt);
        }
    }
    tokio::time::sleep(Duration::from_millis(300)).await;
    for pkt in pkts {
        inject(tun.as_raw_fd(), pkt);
    }
    tokio::time::sleep(Duration::from_millis(300)).await;

    let log = std::fs::read_to_string(mcr.log_path()).expect("read mcrd log");
    let (rx, matched) = last_worker_stats(&log, in_if).unwrap_or_else(|| {
        panic!(
            "no `[STATS] if={in_if} ... rx=N ... matched=N` line in mcrd log; tail:\n{}",
            log.lines().rev().take(15).collect::<Vec<_>>().join("\n")
        )
    });
    eprintln!("mcrd worker stats: rx={rx} matched={matched}");
    (rx, matched)
}

/// Extract `(rx, matched)` from the last `[STATS] if=<iface> … rx=N …
/// matched=N` line the worker on `iface` wrote to an mcrd log. Every worker
/// writes [STATS], an output-only one too. `\bmatched` does not match the
/// `matched` inside `not_matched` (the underscore is a word char, so there is
/// no boundary), so the capture is the standalone cumulative `matched` counter.
fn last_worker_stats(log: &str, iface: &str) -> Option<(u64, u64)> {
    let re = regex::Regex::new(&format!(
        r"\[STATS\] if={} .*?\brx=(\d+).*?\bmatched=(\d+)",
        regex::escape(iface)
    ))
    .ok()?;
    log.lines().rev().find_map(|line| {
        let c = re.captures(line)?;
        Some((c[1].parse().ok()?, c[2].parse().ok()?))
    })
}
