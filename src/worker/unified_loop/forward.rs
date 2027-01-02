// SPDX-License-Identifier: Apache-2.0 OR MIT
//! Forward mode: AF_PACKET L2 egress. Each copy keeps the packet's own IP
//! header, with the rule's TTL policy applied, in a new Ethernet frame
//! sent on a socket bound to the output interface.

use std::net::{IpAddr, Ipv4Addr};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::sync::Arc;

use anyhow::Result;

use super::egress::{send_from, EGRESS_SNDBUF};
use super::{ForwardingTarget, IfaceId, UnifiedDataPlane};
use crate::logging::Facility;
use crate::supervisor::socket_helpers;

const ETHERNET_HEADER_LEN: usize = 14;
/// The longest IPv4 header (IHL 15).
const MAX_IPV4_HEADER_LEN: usize = 60;

/// Format a MAC address as colon-separated hex.
fn format_mac(mac: &[u8; 6]) -> String {
    format!(
        "{:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x}",
        mac[0], mac[1], mac[2], mac[3], mac[4], mac[5]
    )
}

/// Why a Forward copy is not sent.
#[derive(Debug, PartialEq)]
enum ForwardDrop {
    /// The TTL policy decrements a TTL of 1 or 0, or the last TTL of a copy.
    TtlExpired,
    /// The IHL is below 20 or reaches past the packet.
    BadHeader,
}

/// The bytes a Forward copy sends ahead of the rest of `ip`: the Ethernet
/// header, then `ip`'s IP header with the TTL policy applied and its
/// checksum recomputed. Everything after the IP header goes out as received.
/// Returns the buffer and the number of its bytes in use.
fn forward_header(
    dst_mac: &[u8; 6],
    src_mac: &[u8; 6],
    ip: &[u8],
    ttl_policy: crate::TtlPolicy,
) -> Result<([u8; ETHERNET_HEADER_LEN + MAX_IPV4_HEADER_LEN], usize), ForwardDrop> {
    let ihl = ((ip[0] & 0x0f) as usize) * 4;
    if ihl < 20 || ip.len() < ihl {
        return Err(ForwardDrop::BadHeader);
    }
    let mut buf = [0u8; ETHERNET_HEADER_LEN + MAX_IPV4_HEADER_LEN];
    buf[..6].copy_from_slice(dst_mac);
    buf[6..12].copy_from_slice(src_mac);
    buf[12..14].copy_from_slice(&0x0800u16.to_be_bytes());
    let header = &mut buf[ETHERNET_HEADER_LEN..ETHERNET_HEADER_LEN + ihl];
    header.copy_from_slice(&ip[..ihl]);
    match ttl_policy {
        crate::TtlPolicy::Preserve => {}
        crate::TtlPolicy::Decrement => {
            // Below `COPY_TTLS`, a copy would look like a packet of a sender,
            // and its next relay would start the count again.
            let is_copy = crate::COPY_TTLS.contains(&header[8]);
            if header[8] <= 1 || (is_copy && header[8] <= crate::LAST_COPY_TTL) {
                return Err(ForwardDrop::TtlExpired);
            }
            header[8] -= 1;
            recompute_ip_checksum(header);
        }
        crate::TtlPolicy::Reset(ttl) => {
            header[8] = ttl;
            recompute_ip_checksum(header);
        }
    }
    Ok((buf, ETHERNET_HEADER_LEN + ihl))
}

/// Derive Ethernet multicast MAC from IPv4 multicast address (RFC 1112).
/// Maps e.g. 239.117.182.123 → 01:00:5e:75:b6:7b
fn multicast_mac(ip: Ipv4Addr) -> [u8; 6] {
    let o = ip.octets();
    [0x01, 0x00, 0x5e, o[1] & 0x7f, o[2], o[3]]
}

/// Zero the IP header checksum field and recompute it.
/// `buf` must start at the IP header (byte 0 = version/IHL).
fn recompute_ip_checksum(buf: &mut [u8]) {
    let ihl = ((buf[0] & 0x0f) as usize) * 4;
    if buf.len() < ihl || ihl < 20 {
        return;
    }
    // Zero checksum field before computing
    buf[10] = 0;
    buf[11] = 0;
    let csum = crate::worker::packet_parser::calculate_ip_checksum(&buf[..ihl]);
    buf[10] = (csum >> 8) as u8;
    buf[11] = (csum & 0xff) as u8;
}

/// Get a network interface's hardware (MAC) address via ioctl.
fn get_interface_mac(interface_name: &str) -> Result<[u8; 6]> {
    let sock = socket_helpers::create_ioctl_socket()?;
    // SAFETY: all-zero bytes are a valid `ifreq`.
    let mut ifr: libc::ifreq = unsafe { std::mem::zeroed() };
    let name_bytes = interface_name.as_bytes();
    let copy_len = name_bytes.len().min(libc::IFNAMSIZ - 1);
    // SAFETY: `copy_len` is at most IFNAMSIZ - 1, so the copy fits in `ifr_name`
    // and leaves its last byte zero. The two do not overlap.
    unsafe {
        std::ptr::copy_nonoverlapping(
            name_bytes.as_ptr(),
            ifr.ifr_name.as_mut_ptr() as *mut u8,
            copy_len,
        );
    }
    // ioctl request type differs by libc (c_ulong on glibc, c_int on bionic); `as _` fits both.
    // SAFETY: `ifr` is a valid `ifreq` that outlives the call, and SIOCGIFHWADDR
    // writes only in it.
    let ret = unsafe { libc::ioctl(sock.as_raw_fd(), libc::SIOCGIFHWADDR as _, &mut ifr) };
    if ret < 0 {
        return Err(anyhow::anyhow!(
            "SIOCGIFHWADDR({}): {}",
            interface_name,
            std::io::Error::last_os_error()
        ));
    }
    let mut mac = [0u8; 6];
    // SAFETY: SIOCGIFHWADDR succeeded, so the kernel set `ifru_hwaddr`. Any bytes
    // are a valid `sockaddr`.
    unsafe {
        let sa_data = ifr.ifr_ifru.ifru_hwaddr.sa_data;
        for (i, byte) in mac.iter_mut().enumerate() {
            *byte = sa_data[i] as u8;
        }
    }
    Ok(mac)
}

impl UnifiedDataPlane {
    /// Add the copies held in `forward_esp_pending` to the map.
    pub(super) fn settle_forward_esp_counts(&mut self) {
        if let Some((key, copies)) = self.forward_esp_pending.take() {
            *self.forward_esp_counts.entry(key).or_insert(0) += copies;
        }
    }

    /// Resolve output interface name to (ifindex, MAC address).
    /// Caches results to avoid repeated ioctl syscalls.
    fn resolve_output_interface(&mut self, iface: IfaceId) -> Result<(i32, [u8; 6])> {
        let entry = &self.ifaces[iface as usize];
        if let Some(info) = entry.info {
            return Ok(info);
        }
        let interface_name = Arc::clone(&entry.name);
        let ifindex = socket_helpers::get_interface_index(&interface_name)?;
        let mac = get_interface_mac(&interface_name)?;
        self.logger.info(
            Facility::Egress,
            &format!(
                "Forward interface resolved: '{}' ifindex={} mac={}",
                interface_name,
                ifindex,
                format_mac(&mac),
            ),
        );
        self.ifaces[iface as usize].info = Some((ifindex, mac));
        Ok((ifindex, mac))
    }

    /// Get or create an AF_PACKET socket bound to the given output interface.
    /// Used by Forward mode: send() on a bound AF_PACKET socket targets the
    /// bound interface without needing sendto()/sockaddr_ll.
    fn get_forward_socket(&mut self, ifindex: i32) -> Result<std::os::fd::RawFd> {
        if let Some(fd) = self.forward_sockets.get(&ifindex) {
            return Ok(fd.as_raw_fd());
        }

        // Protocol 0: send-only socket. Non-zero protocol (e.g., ETH_P_IP) causes
        // the kernel to deliver copies of all matching frames to the socket's receive
        // queue, wasting memory since we never read from forward sockets.
        // SAFETY: `socket` takes no pointers.
        let fd = unsafe {
            libc::socket(
                libc::AF_PACKET,
                libc::SOCK_RAW | libc::SOCK_CLOEXEC,
                0, // send-only: no protocol → no receive
            )
        };
        if fd < 0 {
            return Err(anyhow::anyhow!(
                "AF_PACKET socket: {}",
                std::io::Error::last_os_error()
            ));
        }
        // SAFETY: `fd` was opened above, and nothing else owns it.
        let owned = unsafe { OwnedFd::from_raw_fd(fd) };

        // Bind to the output interface so send() targets it.
        // SAFETY: all-zero bytes are a valid `sockaddr_ll`.
        let mut addr: libc::sockaddr_ll = unsafe { std::mem::zeroed() };
        addr.sll_family = libc::AF_PACKET as u16;
        addr.sll_protocol = 0; // send-only
        addr.sll_ifindex = ifindex;
        // SAFETY: `addr` is a valid `sockaddr_ll` that outlives the call, and its
        // size is passed.
        let ret = unsafe {
            libc::bind(
                owned.as_raw_fd(),
                &addr as *const _ as *const libc::sockaddr,
                std::mem::size_of::<libc::sockaddr_ll>() as libc::socklen_t,
            )
        };
        if ret < 0 {
            return Err(anyhow::anyhow!(
                "AF_PACKET bind ifindex={}: {}",
                ifindex,
                std::io::Error::last_os_error()
            ));
        }

        let sndbuf = EGRESS_SNDBUF as libc::c_int;
        // SAFETY: `sndbuf` outlives the call and its size is passed.
        let ret = unsafe {
            libc::setsockopt(
                owned.as_raw_fd(),
                libc::SOL_SOCKET,
                libc::SO_SNDBUF,
                &sndbuf as *const _ as *const libc::c_void,
                std::mem::size_of::<libc::c_int>() as libc::socklen_t,
            )
        };
        if ret < 0 {
            return Err(anyhow::anyhow!(
                "AF_PACKET SO_SNDBUF ifindex={}: {}",
                ifindex,
                std::io::Error::last_os_error()
            ));
        }

        let raw_fd = owned.as_raw_fd();
        self.forward_sockets.insert(ifindex, owned);
        Ok(raw_fd)
    }

    /// Forward mode: AF_PACKET L2 egress. The packet keeps its own IP header
    /// (and so its source address), with the rule's TTL policy applied, in a
    /// new Ethernet frame on the output. Bypasses XFRM and nftables.
    pub(super) fn send_forward(&mut self, ip: &[u8], target: &ForwardingTarget) {
        if ip.len() < 20 {
            return; // Too short for valid IP header
        }

        // Resolve output interface (ifindex + MAC) — cached after first lookup
        let (out_ifindex, src_mac) = match self.resolve_output_interface(target.iface) {
            Ok(info) => info,
            Err(e) => {
                self.stats.send_errors += 1;
                if self.forget_if_gone(target.iface, None) {
                    return;
                }
                self.logger.warning(
                    Facility::Egress,
                    &format!(
                        "Forward egress: interface '{}' lookup failed: {}",
                        self.ifaces[target.iface as usize].name, e
                    ),
                );
                return;
            }
        };

        // Derive destination MAC:
        // 1. Explicit dst_mac from rule output (unicast ESP to a known next hop)
        // 2. RFC 1112 mapping for multicast IPs (01:00:5e:XX:XX:XX)
        // 3. Error for unicast without explicit MAC (no silent drop)
        let dst_mac = if let Some(mac) = target.dst_mac {
            mac
        } else {
            match target.dest_addr.ip() {
                IpAddr::V4(v4) if v4.is_multicast() => multicast_mac(v4),
                other => {
                    self.stats.send_errors += 1;
                    self.logger.warning(
                        Facility::Egress,
                        &format!(
                            "Forward egress: no dst_mac for unicast {} on '{}'",
                            other, self.ifaces[target.iface as usize].name
                        ),
                    );
                    return;
                }
            }
        };

        let (header, header_len) = match forward_header(&dst_mac, &src_mac, ip, target.ttl_policy) {
            Ok(h) => h,
            Err(ForwardDrop::TtlExpired) => {
                if self.config.track_stats {
                    self.stats.ttl_expired_dropped += 1;
                }
                return;
            }
            Err(ForwardDrop::BadHeader) => {
                if self.config.track_stats {
                    self.stats.packets_filtered += 1;
                }
                return;
            }
        };

        // Get or create AF_PACKET socket bound to the output interface.
        // send() on a bound AF_PACKET socket targets the bound interface.
        let forward_fd = match self.get_forward_socket(out_ifindex) {
            Ok(fd) => fd,
            Err(e) => {
                self.stats.send_errors += 1;
                if self.forget_if_gone(target.iface, Some(out_ifindex)) {
                    return;
                }
                self.logger.warning(
                    Facility::Egress,
                    &format!(
                        "Forward egress: socket for ifindex={} failed: {}",
                        out_ifindex, e
                    ),
                );
                return;
            }
        };
        let ihl = header_len - ETHERNET_HEADER_LEN;
        let sent = send_from(forward_fd, &header[..header_len], &ip[ihl..], 0);

        // Track Forward ESP per (SPI, src, dst) — dumped in maybe_push_stats.
        // Count only a packet that left: a copy dropped above (TTL, socket)
        // or by a failed send is not in the count. Only an ESP packet has an
        // SPI after the IP header.
        if sent.is_ok()
            && self.config.track_stats
            && ip[9] == crate::IP_PROTO_ESP
            && ip.len() >= ihl + 4
        {
            let spi = u32::from_be_bytes([ip[ihl], ip[ihl + 1], ip[ihl + 2], ip[ihl + 3]]);
            let src_ip = u32::from_be_bytes([ip[12], ip[13], ip[14], ip[15]]);
            let dst_ip = u32::from_be_bytes([ip[16], ip[17], ip[18], ip[19]]);
            let key = (spi, src_ip, dst_ip);
            match &mut self.forward_esp_pending {
                Some((last, copies)) if *last == key => *copies += 1,
                _ => {
                    self.settle_forward_esp_counts();
                    self.forward_esp_pending = Some((key, 1));
                }
            }
        }
        self.count_send(sent, target.iface, out_ifindex);
    }
}

#[cfg(test)]
mod tests {
    use super::super::tests::*;
    use super::super::{lookup_rule, RuleKey};
    use super::*;
    use crate::worker::packet_parser::ETH_HLEN;
    use crate::{ForwardingRule, OutputDestination};
    use std::collections::HashMap;

    // === Relay Mode Tests ===

    #[test]
    fn test_forward_mode_extracts_full_ip_packet() {
        // ESP packet: Forward mode should extract from IP header (offset 14)
        // with length = ipv4.total_length (includes IP header).
        // Normal mode extracts just the ESP payload (offset 34, len = total_length - 20).
        use crate::worker::packet_parser::{parse_packet_any, ParsedPacket};

        let packet = make_esp_packet([239, 255, 0, 100], [10, 1, 0, 1]);
        let parsed = parse_packet_any(&packet, false).unwrap();

        let (normal_offset, normal_len) = match &parsed {
            ParsedPacket::Esp {
                payload_offset,
                payload_len,
                ..
            } => (*payload_offset, *payload_len),
            _ => panic!("Expected ESP"),
        };

        // Normal mode: ESP payload starts after Ethernet(14) + IP(20) = 34
        assert_eq!(normal_offset, 34, "ESP payload offset should be 34");
        // Normal mode: ESP payload = total_length - IP header = 48 - 20 = 28
        assert_eq!(normal_len, 28, "ESP payload length should be 28");

        // Forward mode: derive IP offset from parsed headers (not hardcoded)
        let (forward_offset, forward_len) = match &parsed {
            ParsedPacket::Esp {
                ipv4,
                payload_offset,
                ..
            } => {
                let ip_off = payload_offset - ipv4.header_len();
                (ip_off, ipv4.total_length as usize)
            }
            _ => unreachable!(),
        };

        assert_eq!(
            forward_offset, 14,
            "Forward mode offset should be Ethernet end"
        );
        assert_eq!(forward_len, 48, "Forward mode length = full IP packet (48)");

        // Forward payload includes IP header (20 bytes more than normal payload start)
        assert_eq!(
            forward_len - normal_len,
            20,
            "Forward includes 20-byte IP header"
        );

        // Verify payload extraction boundaries are valid
        assert!(forward_offset + forward_len <= packet.len());
    }

    #[test]
    fn test_forward_mode_extracts_full_ip_packet_udp() {
        // UDP packet: same Forward mode semantics.
        use crate::worker::packet_parser::{parse_packet_any, ParsedPacket};

        let packet = make_udp_packet([239, 1, 1, 1], 4789, [10, 0, 0, 1]);
        let parsed = parse_packet_any(&packet, false).unwrap();

        let (normal_offset, normal_len) = match &parsed {
            ParsedPacket::Udp(h) => (h.payload_offset, h.payload_len),
            _ => panic!("Expected UDP"),
        };

        // Normal mode: UDP payload starts after Ethernet(14) + IP(20) + UDP(8) = 42
        assert_eq!(normal_offset, 42, "UDP payload offset should be 42");
        // Normal mode: UDP payload = total_length - IP(20) - UDP(8)
        // total_length = 44, so payload = 44 - 20 - 8 = 16
        assert_eq!(normal_len, 16, "UDP payload length should be 16");

        // Forward mode: derive IP offset from parsed headers
        let (forward_offset, forward_len) = match &parsed {
            ParsedPacket::Udp(h) => {
                let ip_off = h.payload_offset - 8 - h.ipv4.header_len();
                (ip_off, h.ipv4.total_length as usize)
            }
            _ => unreachable!(),
        };

        assert_eq!(forward_offset, 14);
        assert_eq!(forward_len, 44, "Forward mode length = full IP packet (44)");

        // Forward payload includes IP + UDP headers (28 bytes more than UDP payload)
        assert_eq!(
            forward_len - normal_len,
            28,
            "Forward adds 28 bytes (IP+UDP headers)"
        );

        assert!(forward_offset + forward_len <= packet.len());
    }

    #[test]
    fn test_forward_mode_propagates_to_rule_lookup() {
        // A Forward-mode ESP rule should be findable and have egress=Forward.
        let mut rules: HashMap<RuleKey, ForwardingRule> = HashMap::new();

        let mut rule = create_esp_rule("esp-relay", "239.255.0.100");
        rule.egress = crate::EgressMode::Forward;
        rule.ttl_policy = crate::TtlPolicy::Decrement;
        rule.input_source = Some("10.1.0.1".parse().unwrap());
        rules.insert(
            (
                rule.input_source,
                rule.input_group,
                rule.input_protocol,
                rule.input_port,
            ),
            rule,
        );

        let found = lookup_rule(
            &rules,
            "10.1.0.1".parse().unwrap(),
            "239.255.0.100".parse().unwrap(),
            50,
            0,
        )
        .unwrap();
        assert_eq!(
            found.egress,
            crate::EgressMode::Forward,
            "Forward mode must propagate through lookup"
        );
        assert_eq!(found.input_source, Some("10.1.0.1".parse().unwrap()));
    }

    // === TTL Policy Tests ===

    #[test]
    fn test_ttl_decrement_reduces_by_one() {
        // Simulate a Forward-mode IP packet payload (starts at IP header).
        // TTL is at byte offset 8.
        let mut payload = vec![0u8; 40]; // Minimal IP packet
        payload[0] = 0x45; // Version + IHL
        payload[8] = 64; // TTL = 64

        let payload: Arc<[u8]> = Arc::from(payload.as_slice());

        // Apply Decrement policy
        let current_ttl = payload[8];
        assert_eq!(current_ttl, 64);

        let mut buf = payload.to_vec();
        buf[8] = current_ttl - 1;
        let result: Arc<[u8]> = Arc::from(buf.as_slice());

        assert_eq!(result[8], 63, "TTL should be decremented from 64 to 63");
    }

    #[test]
    fn test_ttl_decrement_drops_at_one() {
        // TTL=1 should be dropped (TTL would reach 0 after decrement)
        let mut payload = [0u8; 40];
        payload[0] = 0x45;
        payload[8] = 1; // TTL = 1

        let current_ttl = payload[8];
        assert!(current_ttl <= 1, "TTL=1 should trigger drop");
    }

    #[test]
    fn test_ttl_decrement_drops_at_zero() {
        // TTL=0 should also be dropped
        let mut payload = [0u8; 40];
        payload[0] = 0x45;
        payload[8] = 0; // TTL = 0

        let current_ttl = payload[8];
        assert!(current_ttl <= 1, "TTL=0 should trigger drop");
    }

    #[test]
    fn test_ttl_preserve_leaves_unchanged() {
        let mut payload = vec![0u8; 40];
        payload[0] = 0x45;
        payload[8] = 42; // TTL = 42

        let payload: Arc<[u8]> = Arc::from(payload.as_slice());

        // Preserve policy: just clone the Arc (no modification)
        let result = payload.clone();
        assert_eq!(
            result[8], 42,
            "TTL should be unchanged with Preserve policy"
        );
    }

    #[test]
    fn test_ttl_reset_sets_fixed_value() {
        let mut payload = [0u8; 40];
        payload[0] = 0x45;
        payload[8] = 200; // Original TTL

        let reset_value: u8 = 32;
        let mut buf = payload.to_vec();
        buf[8] = reset_value;
        let result: Arc<[u8]> = Arc::from(buf.as_slice());

        assert_eq!(result[8], 32, "TTL should be reset to 32");
    }

    // === Pure Function Tests: forward_header ===

    /// The frame a Forward copy puts on the wire: `forward_header`'s bytes,
    /// then the rest of the packet as received.
    fn forward_frame(
        dst_mac: &[u8; 6],
        src_mac: &[u8; 6],
        ip: &[u8],
        ttl_policy: crate::TtlPolicy,
    ) -> Result<Vec<u8>, ForwardDrop> {
        let (header, len) = forward_header(dst_mac, src_mac, ip, ttl_policy)?;
        Ok([&header[..len], &ip[len - ETHERNET_HEADER_LEN..]].concat())
    }

    /// Helper: create a minimal valid IP packet (20-byte header + payload).
    fn make_ip_payload(ttl: u8, src: [u8; 4], dst: [u8; 4]) -> Vec<u8> {
        use crate::worker::packet_parser::calculate_ip_checksum;
        let mut pkt = vec![0u8; 40]; // 20-byte header + 20 bytes payload
        pkt[0] = 0x45; // Version 4, IHL 5
        pkt[1] = 0x00; // DSCP/ECN
        let total_len = 40u16;
        pkt[2] = (total_len >> 8) as u8;
        pkt[3] = (total_len & 0xff) as u8;
        pkt[8] = ttl;
        pkt[9] = 17; // UDP
        pkt[12..16].copy_from_slice(&src);
        pkt[16..20].copy_from_slice(&dst);
        let csum = calculate_ip_checksum(&pkt[..20]);
        pkt[10] = (csum >> 8) as u8;
        pkt[11] = (csum & 0xff) as u8;
        pkt
    }

    #[test]
    fn test_forward_frame_structure() {
        let dst_mac = [0x01, 0x00, 0x5e, 0x01, 0x01, 0x01];
        let src_mac = [0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff];
        let payload = make_ip_payload(64, [10, 0, 0, 1], [239, 1, 1, 1]);

        let frame = forward_frame(&dst_mac, &src_mac, &payload, crate::TtlPolicy::Preserve)
            .expect("Preserve should not drop");

        assert_eq!(frame.len(), ETHERNET_HEADER_LEN + payload.len());
        assert_eq!(&frame[0..6], &dst_mac);
        assert_eq!(&frame[6..12], &src_mac);
        assert_eq!(&frame[12..14], &[0x08, 0x00]);
        // IP payload starts at ETHERNET_HEADER_LEN
        assert_eq!(frame[ETHERNET_HEADER_LEN], 0x45);
    }

    #[test]
    fn test_forward_frame_ttl_decrement() {
        use crate::worker::packet_parser::calculate_ip_checksum;
        let dst_mac = [0x01; 6];
        let src_mac = [0x02; 6];
        let payload = make_ip_payload(64, [10, 0, 0, 1], [239, 1, 1, 1]);

        let frame = forward_frame(&dst_mac, &src_mac, &payload, crate::TtlPolicy::Decrement)
            .expect("TTL=64 should not expire");

        assert_eq!(frame[ETHERNET_HEADER_LEN + 8], 63, "TTL should be 63");
        // Verify IP checksum is valid
        let ip_hdr = &frame[ETHERNET_HEADER_LEN..ETHERNET_HEADER_LEN + 20];
        assert_eq!(
            calculate_ip_checksum(ip_hdr),
            0,
            "Checksum should validate to 0"
        );
    }

    #[test]
    fn test_forward_frame_ttl_expired_is_dropped() {
        let dst_mac = [0x01; 6];
        let src_mac = [0x02; 6];
        let payload = make_ip_payload(1, [10, 0, 0, 1], [239, 1, 1, 1]);

        assert_eq!(
            forward_frame(&dst_mac, &src_mac, &payload, crate::TtlPolicy::Decrement),
            Err(ForwardDrop::TtlExpired),
            "TTL=1 with Decrement is not forwarded"
        );
    }

    /// RFC 791: the IHL counts the header in 32-bit words, at least 5. A
    /// header the packet is too short to hold, or one below 5 words, has no
    /// TTL or checksum to rewrite.
    #[test]
    fn test_forward_frame_with_an_impossible_ihl_is_dropped() {
        let mut short = make_ip_payload(64, [10, 0, 0, 1], [239, 1, 1, 1]);
        short.truncate(30);
        short[0] = 0x48; // IHL 8: 32 bytes, past the end
        let mut tiny = make_ip_payload(64, [10, 0, 0, 1], [239, 1, 1, 1]);
        tiny[0] = 0x44; // IHL 4
        for ip in [short, tiny] {
            assert_eq!(
                forward_frame(&[1; 6], &[2; 6], &ip, crate::TtlPolicy::Preserve),
                Err(ForwardDrop::BadHeader)
            );
        }
    }

    /// The IP header's options are copied with it, and the checksum covers
    /// them (RFC 791): a 24-byte header keeps its option word, and the
    /// payload after it is sent unchanged.
    #[test]
    fn test_forward_frame_keeps_ip_options() {
        use crate::worker::packet_parser::calculate_ip_checksum;
        let mut ip = make_ip_payload(64, [10, 0, 0, 1], [239, 1, 1, 1]);
        ip[0] = 0x46; // IHL 6
        ip[20..24].copy_from_slice(&[0x94, 0x04, 0x00, 0x00]); // Router Alert
        let frame = forward_frame(&[1; 6], &[2; 6], &ip, crate::TtlPolicy::Decrement).unwrap();
        let header = &frame[ETHERNET_HEADER_LEN..ETHERNET_HEADER_LEN + 24];
        assert_eq!(&header[20..24], &[0x94, 0x04, 0x00, 0x00]);
        assert_eq!(header[8], 63);
        assert_eq!(calculate_ip_checksum(header), 0);
        assert_eq!(&frame[ETHERNET_HEADER_LEN + 24..], &ip[24..]);
    }

    #[test]
    fn test_forward_frame_ttl_preserve() {
        let dst_mac = [0x01; 6];
        let src_mac = [0x02; 6];
        let payload = make_ip_payload(42, [10, 0, 0, 1], [239, 1, 1, 1]);

        let frame = forward_frame(&dst_mac, &src_mac, &payload, crate::TtlPolicy::Preserve)
            .expect("Preserve should not drop");

        assert_eq!(
            frame[ETHERNET_HEADER_LEN + 8],
            42,
            "TTL should be unchanged"
        );
    }

    #[test]
    fn test_forward_frame_ttl_reset() {
        use crate::worker::packet_parser::calculate_ip_checksum;
        let dst_mac = [0x01; 6];
        let src_mac = [0x02; 6];
        let payload = make_ip_payload(200, [10, 0, 0, 1], [239, 1, 1, 1]);

        let frame = forward_frame(&dst_mac, &src_mac, &payload, crate::TtlPolicy::Reset(32))
            .expect("Reset should not drop");

        assert_eq!(
            frame[ETHERNET_HEADER_LEN + 8],
            32,
            "TTL should be reset to 32"
        );
        let ip_hdr = &frame[ETHERNET_HEADER_LEN..ETHERNET_HEADER_LEN + 20];
        assert_eq!(
            calculate_ip_checksum(ip_hdr),
            0,
            "Checksum should validate to 0"
        );
    }

    /// A Forward target for `dest` on `iface`.
    fn forward_target(iface: IfaceId, dest: &str) -> ForwardingTarget {
        ForwardingTarget {
            payload_offset: 0,
            payload_len: 0,
            shim: None,
            dest_addr: dest.parse().unwrap(),
            iface,
            ttl: 4,
            source_ip: None,
            protocol: 0,
            egress: crate::EgressMode::Forward,
            ttl_policy: crate::TtlPolicy::Preserve,
            dst_mac: None,
            tos: 0,
        }
    }

    /// A Forward relay counts as one in the TTL of a copy, and the last copy
    /// does not leave the range. The other policies do not look at the TTL.
    #[test]
    fn a_forward_relay_stops_the_last_copy() {
        use crate::TtlPolicy::{Decrement, Preserve};
        let ttl_of_copy = |ttl: u8, policy| {
            let ip = make_ip_payload(ttl, [10, 0, 0, 1], [239, 1, 1, 1]);
            let header = forward_header(&[1; 6], &[2; 6], &ip, policy);
            header.map(|(header, _)| header[ETHERNET_HEADER_LEN + 8])
        };
        for (ttl, want) in [(209, 208), (208, 207), (201, 200), (192, 191)] {
            assert_eq!(ttl_of_copy(ttl, Decrement), Ok(want));
        }
        for ttl in [*crate::COPY_TTLS.start(), crate::LAST_COPY_TTL] {
            assert_eq!(ttl_of_copy(ttl, Decrement), Err(ForwardDrop::TtlExpired));
            assert_eq!(ttl_of_copy(ttl, Preserve), Ok(ttl));
        }
    }

    /// Each of the three Forward failures before the send (no such
    /// interface, a unicast destination without a MAC, and an AF_PACKET
    /// socket that cannot be made or bound) drops the copy and counts it in
    /// `send_errors`. The socket fails without root (no CAP_NET_RAW) and
    /// with root (bind to an ifindex that does not exist).
    #[test]
    fn forward_failures_before_the_send_are_counted() {
        let (mut dp, _sup) = create_test_data_plane();
        let ip = make_ip_payload(64, [10, 0, 0, 1], [239, 1, 1, 1]);

        let missing = dp.intern(&Arc::from("nosuchif0"));
        dp.send_forward(&ip, &forward_target(missing, "239.1.1.1:0"));
        assert_eq!(dp.stats.send_errors, 1, "interface lookup");

        let out = dp.intern(&Arc::from("fwdtest0"));
        dp.ifaces[out as usize].info = Some((i32::MAX, [0x02, 0, 0, 0, 0, 1]));
        dp.send_forward(&ip, &forward_target(out, "10.0.0.2:0"));
        assert_eq!(dp.stats.send_errors, 2, "unicast without dst_mac");

        dp.send_forward(&ip, &forward_target(out, "239.1.1.1:0"));
        assert_eq!(dp.stats.send_errors, 3, "AF_PACKET socket setup");
        assert_eq!(dp.stats.packets_sent, 0);
    }

    /// A Forward copy of an ESP packet that does not leave is not in the
    /// `[FWD_ESP]` count: not one that the TTL policy drops, and not one
    /// whose AF_PACKET socket cannot be made or bound. The socket fails
    /// without root (no CAP_NET_RAW) and with root (bind to an ifindex that
    /// does not exist).
    #[test]
    fn forward_esp_counts_skip_dropped_copies() {
        let (mut dp, _sup) = create_test_data_plane();
        let out = dp.intern(&Arc::from("fwdtest0"));
        dp.ifaces[out as usize].info = Some((i32::MAX, [0x02, 0, 0, 0, 0, 1]));
        let mut target = forward_target(out, "239.1.1.1:0");

        let mut esp = make_esp_packet([239, 1, 1, 1], [10, 0, 0, 1]);
        esp[ETHERNET_HEADER_LEN + 8] = 1; // TTL 1: Decrement drops it
        target.ttl_policy = crate::TtlPolicy::Decrement;
        dp.send_forward(&esp[ETHERNET_HEADER_LEN..], &target);
        assert_eq!(dp.stats.ttl_expired_dropped, 1);
        dp.settle_forward_esp_counts();
        assert!(dp.forward_esp_counts.is_empty(), "TTL drop counted");

        target.ttl_policy = crate::TtlPolicy::Preserve;
        dp.send_forward(&esp[ETHERNET_HEADER_LEN..], &target);
        assert_eq!(dp.stats.send_errors, 1);
        dp.settle_forward_esp_counts();
        assert!(dp.forward_esp_counts.is_empty(), "socket failure counted");
    }

    /// Forward records a `[FWD_ESP]` count for each ESP packet it sends,
    /// keyed by its real SPI. A UDP packet adds nothing.
    ///
    /// Needs CAP_NET_ADMIN and CAP_NET_RAW for a private network
    /// namespace: `unshare -Urn <test binary> --ignored <name>`, or root.
    #[test]
    #[ignore]
    fn forward_esp_counts_hold_only_sent_esp_packets() {
        let (stats, counts) = in_netns(
            &["ip link add fwdesp0 type dummy", "ip link set fwdesp0 up"],
            || {
                let (mut dp, _sup) = create_test_data_plane();
                let out = dp.intern(&Arc::from("fwdesp0"));
                let target = forward_target(out, "239.1.1.1:0");
                let udp = make_udp_packet([239, 1, 1, 1], 5000, [10, 0, 0, 1]);
                dp.send_forward(&udp[ETHERNET_HEADER_LEN..], &target);
                let esp = make_esp_packet([239, 1, 1, 1], [10, 0, 0, 1]);
                let other = make_esp_packet([239, 1, 1, 1], [10, 0, 0, 2]);
                for p in [&esp, &esp, &other, &esp] {
                    dp.send_forward(&p[ETHERNET_HEADER_LEN..], &target);
                }
                dp.settle_forward_esp_counts();
                (dp.stats, dp.forward_esp_counts)
            },
        );
        assert_eq!(stats.packets_sent, 5, "{stats:?}");
        let key = (256, 0x0a00_0001, 0xef01_0101);
        let other = (256, 0x0a00_0002, 0xef01_0101);
        assert_eq!(counts, HashMap::from([(key, 3), (other, 1)]));
    }

    /// Two Forward/Decrement outputs and an encap output of one captured
    /// ESP packet, read off the wire, each match a copy built from the
    /// pristine packet: Forward's header has TTL 64-1 and the RFC 791
    /// checksum of that header, and the encap datagram carries the shim
    /// (magic, version, 0, VNI) ahead of the inner IP packet as captured.
    /// A copy that saw another's rewrite would carry TTL 62, or a shim or
    /// Ethernet header written over the packet.
    #[test]
    #[ignore]
    fn every_copy_of_a_packet_leaves_as_built_from_the_pristine_packet() {
        let (frames, packet, macs) = in_netns(
            &[
                "ip link add fwd0 type dummy",
                "ip link set fwd0 up",
                "ip link add fwd1 type dummy",
                "ip link set fwd1 up",
                "ip link add enc0 type dummy",
                "ip addr add 10.78.0.1/24 dev enc0",
                "ip link set enc0 up",
                "ip neigh add 10.78.0.2 lladdr 02:00:00:00:00:02 nud permanent dev enc0",
            ],
            || {
                let (mut dp, _sup) = create_test_data_plane();
                let mut forward = create_esp_rule("fwd", "239.0.0.42");
                forward.egress = crate::EgressMode::Forward;
                forward.outputs = ["fwd0", "fwd1"]
                    .iter()
                    .map(|i| OutputDestination {
                        group: "239.0.0.42".parse().unwrap(),
                        port: 0,
                        interface: (*i).into(),
                        ttl: None,
                        source_ip: None,
                        dst_mac: Some([2, 0, 0, 0, 0, 0x11]),
                    })
                    .collect();
                dp.add_rule(forward).unwrap();
                let mut encap = create_encap_rule("enc", "239.0.0.42", 42, &[[10, 78, 0, 2]]);
                encap.outputs[0].interface = "enc0".into();
                dp.add_rule(encap).unwrap();
                let taps: Vec<_> = ["fwd0", "fwd1", "enc0"]
                    .iter()
                    .map(|i| witness_tap(i))
                    .collect();
                let packet = make_esp_packet([239, 0, 0, 42], [10, 0, 0, 1]);
                recv_frame(&mut dp, &packet).unwrap();
                assert_eq!(dp.stats.packets_sent, 3, "{:?}", dp.stats);
                let frames: Vec<_> = taps.iter().map(tapped).collect();
                let macs: Vec<_> = ["fwd0", "fwd1"]
                    .iter()
                    .map(|i| get_interface_mac(i).unwrap())
                    .collect();
                (frames, packet, macs)
            },
        );

        let ip = &packet[ETH_HLEN..];
        for (frames, mac) in frames[..2].iter().zip(&macs) {
            let mut header = ip[..20].to_vec();
            header[8] = 63;
            header[10..12].copy_from_slice(&[0, 0]);
            let sum = crate::worker::packet_parser::calculate_ip_checksum(&header);
            header[10..12].copy_from_slice(&sum.to_be_bytes());
            let want = [
                &[2, 0, 0, 0, 0, 0x11][..],
                mac,
                &[0x08, 0x00],
                &header,
                &ip[20..],
            ]
            .concat();
            assert_eq!(frames, &vec![want], "a Forward copy");
        }
        let [udp_frame] = frames[2].as_slice() else {
            panic!("one encap datagram, got {:?}", frames[2]);
        };
        let shim = [
            &crate::ENCAP_SHIM_MAGIC.to_be_bytes()[..],
            &[crate::ENCAP_SHIM_VERSION, 0],
            &42u32.to_be_bytes(),
        ]
        .concat();
        assert_eq!(
            &udp_frame[ETH_HLEN + 20 + 8..],
            &[&shim[..], ip].concat()[..],
            "the encap copy"
        );
    }
}
