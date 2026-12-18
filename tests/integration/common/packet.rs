// SPDX-License-Identifier: Apache-2.0 OR MIT
//! Raw packet injection and capture for tests that play the part of a host
//! or a neighbouring router on a veth.
//!
//! Frames are injected and captured through AF_PACKET sockets, so no IP stack
//! in the test namespace originates, answers or filters them.

use anyhow::Result;
use std::net::Ipv4Addr;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::time::{Duration, Instant};

/// Ethernet multicast MAC for an IPv4 group (RFC 1112 §6.4).
pub fn multicast_mac(group: Ipv4Addr) -> [u8; 6] {
    let o = group.octets();
    [0x01, 0x00, 0x5e, o[1] & 0x7f, o[2], o[3]]
}

/// Internet checksum (RFC 1071) over `data`.
pub fn internet_checksum(data: &[u8]) -> u16 {
    let mut sum: u32 = 0;
    for chunk in data.chunks(2) {
        let word = if chunk.len() == 2 {
            u16::from_be_bytes([chunk[0], chunk[1]])
        } else {
            u16::from_be_bytes([chunk[0], 0])
        };
        sum += word as u32;
    }
    while sum >> 16 != 0 {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    !(sum as u16)
}

/// An IPv4 datagram carrying `payload`. With `router_alert` the header
/// carries the Router Alert option (RFC 2113), as IGMP messages must
/// (RFC 3376 §4).
pub fn ipv4_datagram(
    src: Ipv4Addr,
    dst: Ipv4Addr,
    protocol: u8,
    ttl: u8,
    router_alert: bool,
    payload: &[u8],
) -> Vec<u8> {
    let header_len = if router_alert { 24 } else { 20 };
    let total_len = header_len + payload.len();
    let mut pkt = vec![0u8; header_len];
    pkt[0] = 0x40 | (header_len / 4) as u8;
    pkt[2..4].copy_from_slice(&(total_len as u16).to_be_bytes());
    pkt[8] = ttl;
    pkt[9] = protocol;
    pkt[12..16].copy_from_slice(&src.octets());
    pkt[16..20].copy_from_slice(&dst.octets());
    if router_alert {
        pkt[20..24].copy_from_slice(&[0x94, 0x04, 0x00, 0x00]);
    }
    let csum = internet_checksum(&pkt);
    pkt[10..12].copy_from_slice(&csum.to_be_bytes());
    pkt.extend_from_slice(payload);
    pkt
}

/// IGMPv3 group record types (RFC 3376 §4.2.12).
pub const CHANGE_TO_INCLUDE_MODE: u8 = 3;
pub const CHANGE_TO_EXCLUDE_MODE: u8 = 4;
pub const ALLOW_NEW_SOURCES: u8 = 5;

/// IGMPv3 all-routers group, the destination of a v3 report (RFC 3376 §4.2.14).
pub const ALL_IGMPV3_ROUTERS: Ipv4Addr = Ipv4Addr::new(224, 0, 0, 22);
/// All-systems group, the destination of a General Query (RFC 3376 §4.1.12).
pub const ALL_SYSTEMS: Ipv4Addr = Ipv4Addr::new(224, 0, 0, 1);

/// An IGMPv3 Membership Report from `host`, one group record per
/// `(record type, group, sources)`, laid out per RFC 3376 §4.2 and sent to
/// 224.0.0.22 with TTL 1 and Router Alert (RFC 3376 §4).
pub fn igmpv3_report(host: Ipv4Addr, records: &[(u8, Ipv4Addr, &[Ipv4Addr])]) -> Vec<u8> {
    let mut igmp = vec![0x22, 0, 0, 0, 0, 0];
    igmp.extend_from_slice(&(records.len() as u16).to_be_bytes());
    for (record_type, group, sources) in records {
        igmp.extend_from_slice(&[*record_type, 0]);
        igmp.extend_from_slice(&(sources.len() as u16).to_be_bytes());
        igmp.extend_from_slice(&group.octets());
        for s in *sources {
            igmp.extend_from_slice(&s.octets());
        }
    }
    let csum = internet_checksum(&igmp);
    igmp[2..4].copy_from_slice(&csum.to_be_bytes());
    ipv4_datagram(host, ALL_IGMPV3_ROUTERS, 2, 1, true, &igmp)
}

/// An IGMPv1 Host Membership Report from `host` for `group` (RFC 1112
/// Appendix I: 8 octets, version 1 and type 2 in the first octet, 0x12),
/// sent to the group with TTL 1.
pub fn igmpv1_report(host: Ipv4Addr, group: Ipv4Addr) -> Vec<u8> {
    let mut igmp = vec![0x12, 0, 0, 0];
    igmp.extend_from_slice(&group.octets());
    let csum = internet_checksum(&igmp);
    igmp[2..4].copy_from_slice(&csum.to_be_bytes());
    ipv4_datagram(host, group, 2, 1, false, &igmp)
}

/// An IGMPv3 General Query from `router` (RFC 3376 §4.1: 12 octets, group
/// 0.0.0.0, no sources), sent to 224.0.0.1 with TTL 1 and Router Alert.
/// Max Resp Code 100 (10 s), QRV 2, QQIC 125.
pub fn igmpv3_general_query(router: Ipv4Addr) -> Vec<u8> {
    let mut igmp = vec![0x11, 100, 0, 0, 0, 0, 0, 0, 0x02, 125, 0, 0];
    let csum = internet_checksum(&igmp);
    igmp[2..4].copy_from_slice(&csum.to_be_bytes());
    ipv4_datagram(router, ALL_SYSTEMS, 2, 1, true, &igmp)
}

/// A UDP datagram from `src` to `group:port` carrying `payload`, with a zero
/// (absent) UDP checksum, which RFC 768 allows over IPv4.
pub fn udp_datagram(src: Ipv4Addr, group: Ipv4Addr, port: u16, payload: &[u8]) -> Vec<u8> {
    let mut udp = Vec::with_capacity(8 + payload.len());
    udp.extend_from_slice(&40000u16.to_be_bytes());
    udp.extend_from_slice(&port.to_be_bytes());
    udp.extend_from_slice(&((8 + payload.len()) as u16).to_be_bytes());
    udp.extend_from_slice(&[0, 0]);
    udp.extend_from_slice(payload);
    ipv4_datagram(src, group, 17, 64, false, &udp)
}

fn af_packet_socket(sock_type: i32) -> Result<OwnedFd> {
    let proto = (libc::ETH_P_IP as u16).to_be() as i32;
    // SAFETY: plain socket(2) call; the result is checked before use.
    let fd = unsafe { libc::socket(libc::AF_PACKET, sock_type, proto) };
    if fd < 0 {
        return Err(std::io::Error::last_os_error().into());
    }
    // SAFETY: fd is a freshly created socket that we now own.
    Ok(unsafe { OwnedFd::from_raw_fd(fd) })
}

fn link_addr(interface: &str) -> Result<libc::sockaddr_ll> {
    let ifindex = nix::net::if_::if_nametoindex(interface)? as i32;
    // SAFETY: all-zero is a valid sockaddr_ll; the caller sets what it needs.
    let mut addr: libc::sockaddr_ll = unsafe { std::mem::zeroed() };
    addr.sll_family = libc::AF_PACKET as u16;
    addr.sll_protocol = (libc::ETH_P_IP as u16).to_be();
    addr.sll_ifindex = ifindex;
    Ok(addr)
}

/// Send `ip_datagram` as an Ethernet frame out of `interface` through an
/// AF_PACKET socket, so no IP stack on this host originates or answers it.
/// The frame arrives on the other end of the veth.
pub fn inject_ipv4_frame(interface: &str, dst_mac: [u8; 6], ip_datagram: &[u8]) -> Result<()> {
    let mut frame = dst_mac.to_vec();
    frame.extend_from_slice(&[0x02, 0, 0, 0, 0, 0x02]);
    frame.extend_from_slice(&(libc::ETH_P_IP as u16).to_be_bytes());
    frame.extend_from_slice(ip_datagram);

    let fd = af_packet_socket(libc::SOCK_RAW)?;
    let mut addr = link_addr(interface)?;
    addr.sll_halen = 6;
    addr.sll_addr[..6].copy_from_slice(&dst_mac);
    // SAFETY: frame and addr are valid for the lengths passed.
    let sent = unsafe {
        libc::sendto(
            fd.as_raw_fd(),
            frame.as_ptr() as *const libc::c_void,
            frame.len(),
            0,
            &addr as *const _ as *const libc::sockaddr,
            std::mem::size_of::<libc::sockaddr_ll>() as libc::socklen_t,
        )
    };
    if sent < 0 {
        return Err(std::io::Error::last_os_error().into());
    }
    Ok(())
}

/// Inject an IPv4 datagram whose destination is a multicast group, to that
/// group's Ethernet address.
pub fn inject_multicast(interface: &str, ip_datagram: &[u8]) -> Result<()> {
    let dst = Ipv4Addr::new(
        ip_datagram[16],
        ip_datagram[17],
        ip_datagram[18],
        ip_datagram[19],
    );
    inject_ipv4_frame(interface, multicast_mac(dst), ip_datagram)
}

/// Captures the IPv4 datagrams that arrive on one interface. Frames this
/// host sends out of it (PACKET_OUTGOING), such as injected ones, are
/// skipped.
pub struct Capture {
    fd: OwnedFd,
}

impl Capture {
    /// Start capturing on `interface`. Only datagrams that arrive after this
    /// call are seen.
    pub fn open(interface: &str) -> Result<Self> {
        Self::open_as(interface, libc::SOCK_DGRAM)
    }

    /// Like [`Capture::open`], but each captured item is the whole Ethernet
    /// frame, header included.
    pub fn open_frames(interface: &str) -> Result<Self> {
        Self::open_as(interface, libc::SOCK_RAW)
    }

    fn open_as(interface: &str, sock_type: i32) -> Result<Self> {
        let fd = af_packet_socket(sock_type)?;
        let addr = link_addr(interface)?;
        // SAFETY: addr is a valid sockaddr_ll of the length passed.
        let r = unsafe {
            libc::bind(
                fd.as_raw_fd(),
                &addr as *const _ as *const libc::sockaddr,
                std::mem::size_of::<libc::sockaddr_ll>() as libc::socklen_t,
            )
        };
        if r < 0 {
            return Err(std::io::Error::last_os_error().into());
        }
        let tv = libc::timeval {
            tv_sec: 0,
            tv_usec: 50_000,
        };
        // SAFETY: SO_RCVTIMEO takes a timeval of the size passed.
        let r = unsafe {
            libc::setsockopt(
                fd.as_raw_fd(),
                libc::SOL_SOCKET,
                libc::SO_RCVTIMEO,
                &tv as *const _ as *const libc::c_void,
                std::mem::size_of::<libc::timeval>() as libc::socklen_t,
            )
        };
        if r < 0 {
            return Err(std::io::Error::last_os_error().into());
        }
        Ok(Self { fd })
    }

    /// Every inbound IPv4 datagram that arrives within `window`.
    pub fn collect(&self, window: Duration) -> Vec<Vec<u8>> {
        self.collect_until(window, |_| false)
    }

    /// Inbound IPv4 datagrams until one satisfies `stop` (included) or
    /// `window` elapses.
    pub fn collect_until(&self, window: Duration, stop: impl Fn(&[u8]) -> bool) -> Vec<Vec<u8>> {
        let deadline = Instant::now() + window;
        let mut out = Vec::new();
        let mut buf = [0u8; 2048];
        while Instant::now() < deadline {
            // SAFETY: all-zero is a valid sockaddr_ll for recvfrom to fill.
            let mut from: libc::sockaddr_ll = unsafe { std::mem::zeroed() };
            let mut from_len = std::mem::size_of::<libc::sockaddr_ll>() as libc::socklen_t;
            // SAFETY: buf and from are valid for the lengths passed.
            let n = unsafe {
                libc::recvfrom(
                    self.fd.as_raw_fd(),
                    buf.as_mut_ptr() as *mut libc::c_void,
                    buf.len(),
                    0,
                    &mut from as *mut _ as *mut libc::sockaddr,
                    &mut from_len,
                )
            };
            if n <= 0 || from.sll_pkttype == libc::PACKET_OUTGOING {
                continue;
            }
            let dgram = buf[..n as usize].to_vec();
            let done = stop(&dgram);
            out.push(dgram);
            if done {
                break;
            }
        }
        out
    }
}

/// Source address of an IPv4 datagram.
pub fn ipv4_src(dgram: &[u8]) -> Ipv4Addr {
    Ipv4Addr::new(dgram[12], dgram[13], dgram[14], dgram[15])
}

/// Destination address of an IPv4 datagram.
pub fn ipv4_dst(dgram: &[u8]) -> Ipv4Addr {
    Ipv4Addr::new(dgram[16], dgram[17], dgram[18], dgram[19])
}

/// The IP payload of an IPv4 datagram (after the header and its options),
/// bounded by the header's total length.
pub fn ipv4_payload(dgram: &[u8]) -> &[u8] {
    let ihl = ((dgram[0] & 0x0f) as usize) * 4;
    let total = (u16::from_be_bytes([dgram[2], dgram[3]]) as usize).min(dgram.len());
    &dgram[ihl.min(total)..total]
}

/// True for an IGMP Membership Query (type 0x11, RFC 3376 §4.1) sent by
/// `router`.
pub fn is_query_from(dgram: &[u8], router: Ipv4Addr) -> bool {
    dgram.len() >= 20
        && dgram[9] == 2
        && ipv4_src(dgram) == router
        && ipv4_payload(dgram).first() == Some(&0x11)
}
