// SPDX-License-Identifier: Apache-2.0 OR MIT
//! Encap and decap. Encap rules are kept apart from the other rules, and
//! the MTU of an encap output is read once. The decap listener, a UDP
//! socket on the shim port, receives the wrappers addressed to this host;
//! each is unwrapped and its inner packet runs through the worker's rules
//! again.

use std::net::{Ipv4Addr, SocketAddr};
use std::os::fd::AsRawFd;

use anyhow::Result;
use socket2::Socket;

use super::{ForwardingTarget, Iface, RuleKey, UnifiedDataPlane, RECV_BATCH};
use crate::logging::Facility;
use crate::ForwardingRule;

/// Cached interface-MTU lookup for the encap oversize guard.
/// A free function over the cache field (not `&mut self`) so it can run
/// while a rule borrow from another field is live. Unreadable MTUs cache
/// as None — no limit enforced (matches unnumbered/test interfaces).
pub(super) fn interface_mtu(iface: &mut Iface) -> Option<u16> {
    *iface
        .mtu
        .get_or_insert_with(|| get_interface_mtu(&iface.name).ok())
}

/// Query an interface's MTU via SIOCGIFMTU (mirrors `get_interface_mac`).
fn get_interface_mtu(interface_name: &str) -> Result<u16> {
    use std::os::fd::AsRawFd;
    let sock = socket2::Socket::new(
        socket2::Domain::IPV4,
        socket2::Type::DGRAM,
        Some(socket2::Protocol::UDP),
    )?;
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
    // SAFETY: `ifr` is a valid `ifreq` that outlives the call, and SIOCGIFMTU
    // writes only in it.
    let ret = unsafe { libc::ioctl(sock.as_raw_fd(), libc::SIOCGIFMTU as _, &mut ifr) };
    if ret < 0 {
        return Err(anyhow::anyhow!(
            "SIOCGIFMTU({}): {}",
            interface_name,
            std::io::Error::last_os_error()
        ));
    }
    // SAFETY: SIOCGIFMTU succeeded, so the kernel set `ifru_mtu`. Any bytes are
    // a valid `c_int`.
    let mtu = unsafe { ifr.ifr_ifru.ifru_mtu };
    Ok(mtu.clamp(0, u16::MAX as libc::c_int) as u16)
}

impl UnifiedDataPlane {
    /// Use the decap UDP listener on `port`, the one path that unwraps: it
    /// receives the wrappers addressed to this host, including those the
    /// kernel delivers after decrypting an IPsec packet, which a capture
    /// socket never sees. The supervisor binds the listener and sends it
    /// before the rule; a listener it sent again replaces the one in use.
    /// Without one, the failure is logged, not fatal (D26), and the rule
    /// unwraps nothing until a later rule change brings one.
    pub(super) fn ensure_decap_socket(&mut self, port: u16) {
        if let Some(i) = self.decap_received.iter().position(|(p, _)| *p == port) {
            let (_, fd) = self.decap_received.swap_remove(i);
            self.logger.info(
                Facility::DataPlane,
                &format!(
                    "decap listener in use: if={} port={}",
                    self.interface_name, port
                ),
            );
            self.retire_decap_poll();
            // A listener of another port is kept for when a rule needs it
            // again; `reconcile_decap_socket` closes it once none does.
            if let Some((old, sock)) = self.decap_socket.replace((port, Socket::from(fd))) {
                if old != port {
                    self.decap_received.push((old, sock.into()));
                }
            }
            return;
        }
        if self.decap_socket.as_ref().is_some_and(|(p, _)| *p == port) {
            return;
        }
        self.logger.error(
            Facility::DataPlane,
            &format!(
                "decap listener: if={} port={}: the supervisor sent none; nothing unwraps",
                self.interface_name, port
            ),
        );
    }

    /// Keep the decap listener for `port` that came with the command just
    /// read; the next rule that names the port uses it.
    pub(super) fn receive_decap_listener(&mut self, port: u16) {
        match self.cmd_fds.pop_front() {
            Some(fd) => {
                self.decap_received.retain(|(p, _)| *p != port);
                self.decap_received.push((port, fd));
            }
            None => self.logger.error(
                Facility::DataPlane,
                &format!(
                    "decap listener: if={} port={}: no socket came with the command",
                    self.interface_name, port
                ),
            ),
        }
    }

    /// Use the decap listener of the port that a Decap rule names, and
    /// close the one no rule names. The supervisor holds its own copy until
    /// no rule names the port.
    pub(super) fn reconcile_decap_socket(&mut self) {
        let named = |dp: &Self, port: u16| {
            dp.rules.values().any(|r| {
                matches!(r.rule.egress, crate::EgressMode::Decap) && r.rule.input_port == port
            })
        };
        let current = self.decap_socket.as_ref().map(|(p, _)| *p);
        let port = current.filter(|&p| named(self, p)).or_else(|| {
            self.rules
                .values()
                .find(|r| matches!(r.rule.egress, crate::EgressMode::Decap))
                .map(|r| r.rule.input_port)
        });
        let received = std::mem::take(&mut self.decap_received);
        self.decap_received = received
            .into_iter()
            .filter(|(p, _)| named(self, *p))
            .collect();
        match port {
            Some(p) => self.ensure_decap_socket(p),
            None => {
                if let Some(p) = current {
                    self.retire_decap_poll();
                    self.decap_socket = None;
                    self.logger.info(
                        Facility::DataPlane,
                        &format!(
                            "decap listener closed: if={} port={}",
                            self.interface_name, p
                        ),
                    );
                }
            }
        }
    }

    /// Add an encap rule beside any others with the same key; one with the
    /// same id is replaced.
    pub(super) fn insert_encap_rule(&mut self, key: RuleKey, rule: ForwardingRule) {
        let installed = self.install(rule);
        let rules = self.encap_rules.entry(key).or_default();
        match rules
            .iter_mut()
            .find(|r| r.rule.rule_id == installed.rule.rule_id)
        {
            Some(existing) => *existing = installed,
            None => rules.push(installed),
        }
    }

    /// Read one batch from the decap listener and relay it.
    pub(super) fn drain_decap(&mut self) -> Result<()> {
        let Some(fd) = self.decap_socket.as_ref().map(|(_, s)| s.as_raw_fd()) else {
            self.decap_readable = false;
            return Ok(());
        };
        let mut batch = std::mem::take(&mut self.recv_batch);
        let mut handled = Ok(());
        match batch.recv(fd) {
            Ok(n) => {
                self.decap_readable = n == RECV_BATCH;
                for (buf, len, truncated) in batch.datagrams(n) {
                    if truncated {
                        self.count_oversize();
                    } else {
                        handled = self.handle_decap_datagram(&buf[..len]);
                        if handled.is_err() {
                            break;
                        }
                    }
                }
            }
            Err(_) => {
                self.decap_readable = false;
                if self.config.track_stats {
                    self.stats.recv_errors += 1;
                }
            }
        }
        self.recv_batch = batch;
        handled
    }

    /// A datagram from the decap UDP listener: the shim header, then the
    /// inner IP frame. Shim validation failures are dropped and counted
    /// (D27).
    ///
    /// Re-fork: after unwrap, the inner frame runs through this
    /// worker's OWN rule set — as if the group ESP had arrived natively on
    /// the upstream interface. That is what continues a multi-hop chain: the
    /// relay rule forwards natively toward native downstreams, the encap
    /// lookup wraps again toward further NBMA neighbours, and the local-in
    /// outputs deliver to this node's own receivers. Only when NO rule matches
    /// the inner (e.g. a source with no rule installed yet) does it fall back to
    /// plain re-emission on the decap rule's outputs,
    /// preserving delivery while signalling converges.
    pub(super) fn handle_decap_datagram(&mut self, data: &[u8]) -> Result<()> {
        let Some((port, _)) = &self.decap_socket else {
            return Ok(());
        };
        let port = *port;
        if !self
            .rules
            .values()
            .any(|r| matches!(r.rule.egress, crate::EgressMode::Decap) && r.rule.input_port == port)
        {
            return Ok(());
        }

        let shim_ok = data.len() >= crate::ENCAP_SHIM_LEN + 20 && {
            u16::from_be_bytes([data[0], data[1]]) == crate::ENCAP_SHIM_MAGIC
                && data[2] == crate::ENCAP_SHIM_VERSION
        };
        if !shim_ok {
            if self.config.track_stats {
                self.stats.decap_bad_shim += 1;
            }
            return Ok(());
        }
        let inner = &data[crate::ENCAP_SHIM_LEN..];
        let inner_total = u16::from_be_bytes([inner[2], inner[3]]) as usize;
        if inner[0] >> 4 != 4 || inner_total < 20 || inner_total > inner.len() {
            if self.config.track_stats {
                self.stats.decap_bad_shim += 1;
            }
            return Ok(());
        }
        let inner = &inner[..inner_total];
        if self.config.track_stats {
            self.stats.decap_packets += 1;
        }

        // Re-fork through the worker's own rules. On a layerless worker
        // (ARPHRD_NONE, L2 offset 0) the inner IP frame is already the shape
        // process_received_packet expects. On an Ethernet-framed worker it is
        // given a synthetic IPv4 Ethernet header first, so a relay rule on
        // that interface forwards the unwrapped frame as if it had arrived on
        // the wire.
        let relayed = if self.l2_header_len == 0 {
            self.process_received_packet(inner)?
        } else {
            let mut frame = vec![0u8; self.l2_header_len];
            frame[self.l2_header_len - 2..].copy_from_slice(&0x0800u16.to_be_bytes());
            frame.extend_from_slice(inner);
            let relayed = self.process_received_packet(&frame)?;
            if relayed {
                self.send_targets(&frame);
                self.push_stats_by_count();
                return Ok(());
            }
            false
        };
        if !relayed {
            // No matching rule (or Ethernet-framed worker): plain re-emission
            // on the decap rule's outputs so local delivery still happens.
            let inner_dst = Ipv4Addr::new(inner[16], inner[17], inner[18], inner[19]);
            if let Some(installed) = self.rules.values().find(|r| {
                matches!(r.rule.egress, crate::EgressMode::Decap) && r.rule.input_port == port
            }) {
                let rule = &installed.rule;
                for (output, &iface) in rule.outputs.iter().zip(&installed.ifaces) {
                    self.targets.push(ForwardingTarget {
                        payload_offset: 0,
                        payload_len: inner.len(),
                        shim: None,
                        dest_addr: SocketAddr::new(inner_dst.into(), 0),
                        iface,
                        ttl: output.ttl.unwrap_or(self.config.multicast_ttl),
                        source_ip: None,
                        protocol: inner[9],
                        egress: crate::EgressMode::Forward,
                        ttl_policy: rule.ttl_policy,
                        dst_mac: output.dst_mac,
                        tos: 0,
                    });
                }
            }
        }
        self.send_targets(inner);
        self.push_stats_by_count();
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::super::tests::*;
    use super::*;
    use crate::OutputDestination;

    /// UDP packet to `dst_ip:port` carrying an arbitrary payload.
    fn make_udp_packet_with_payload(
        dst_ip: [u8; 4],
        dst_port: u16,
        src_ip: [u8; 4],
        payload: &[u8],
    ) -> Vec<u8> {
        use crate::worker::packet_parser::calculate_ip_checksum;
        let mut packet = Vec::new();
        packet.extend_from_slice(&[0x01, 0x00, 0x5e, 0x00, 0x00, 0x01]);
        packet.extend_from_slice(&[0x00, 0x11, 0x22, 0x33, 0x44, 0x55]);
        packet.extend_from_slice(&[0x08, 0x00]);
        packet.push(0x45);
        packet.push(0x00);
        let total = 20 + 8 + payload.len();
        packet.extend_from_slice(&(total as u16).to_be_bytes());
        packet.extend_from_slice(&[0x00, 0x01]);
        packet.extend_from_slice(&[0x00, 0x00]);
        packet.push(64);
        packet.push(17);
        packet.extend_from_slice(&[0x00, 0x00]);
        packet.extend_from_slice(&src_ip);
        packet.extend_from_slice(&dst_ip);
        let ip_checksum = calculate_ip_checksum(&packet[14..34]);
        packet[24] = (ip_checksum >> 8) as u8;
        packet[25] = (ip_checksum & 0xFF) as u8;
        packet.extend_from_slice(&dst_port.to_be_bytes()); // src port (reuse)
        packet.extend_from_slice(&dst_port.to_be_bytes());
        packet.extend_from_slice(&((8 + payload.len()) as u16).to_be_bytes());
        packet.extend_from_slice(&[0x00, 0x00]);
        packet.extend_from_slice(payload);
        packet
    }

    #[test]
    fn encap_rule_wraps_esp_per_neighbour() {
        let (mut dp, _sup) = create_test_data_plane();
        dp.add_rule(create_encap_rule(
            "enc-1",
            "239.0.0.42",
            42,
            &[[10, 9, 0, 8], [10, 9, 0, 9]],
        ))
        .unwrap();
        assert_eq!(dp.encap_rules.len(), 1, "encap rules live in their own map");
        assert!(dp.rules.is_empty());

        let packet = make_esp_packet([239, 0, 0, 42], [10, 0, 0, 1]);
        recv_frame(&mut dp, &packet).unwrap();

        assert_eq!(dp.stats.encap_packets, 1);
        assert_eq!(dp.sent.len(), 2, "one wrapped copy per neighbour");
        let inner_frame = &packet[14..packet.len()]; // full IP datagram (48B)
        for item in &dp.sent {
            assert_eq!(item.egress, crate::EgressMode::Republish);
            assert_eq!(item.protocol, 17, "shim rides plain UDP");
            assert_eq!(item.dest_addr.port(), 45000);
            let p = &item.payload;
            assert_eq!(p.len(), crate::ENCAP_SHIM_LEN + inner_frame.len());
            assert_eq!(
                u16::from_be_bytes([p[0], p[1]]),
                crate::ENCAP_SHIM_MAGIC,
                "shim magic"
            );
            assert_eq!(p[2], crate::ENCAP_SHIM_VERSION);
            assert_eq!(p[3], 0, "reserved byte");
            assert_eq!(u32::from_be_bytes([p[4], p[5], p[6], p[7]]), 42, "vni");
            assert_eq!(
                &p[crate::ENCAP_SHIM_LEN..],
                inner_frame,
                "inner datagram verbatim"
            );
        }
    }

    /// Given two encap rules that match the same packets and wrap toward
    /// different interfaces, each packet is wrapped toward both, however
    /// the rules arrived (two adds, or a full sync in either order), and
    /// removing one leaves the other. Both adds succeed and both rules are
    /// listed, so each must act.
    #[test]
    fn encap_rules_with_the_same_match_all_wrap() {
        let on = |id: &str, interface: &str| {
            let mut rule = create_encap_rule(id, "239.0.0.42", 42, &[[10, 9, 0, 9]]);
            rule.outputs[0].interface = interface.into();
            rule
        };
        let wrapped_toward = |dp: &mut UnifiedDataPlane| {
            dp.sent.clear();
            let packet = make_esp_packet([239, 0, 0, 42], [10, 0, 0, 1]);
            recv_frame(dp, &packet).unwrap();
            let mut interfaces: Vec<String> = dp
                .sent
                .iter()
                .map(|i| i.interface_name.to_string())
                .collect();
            interfaces.sort();
            interfaces
        };
        let both = vec!["wg-a".to_string(), "wg-b".to_string()];

        let (mut dp, _sup) = create_test_data_plane();
        dp.add_rule(on("enc-a", "wg-a")).unwrap();
        dp.add_rule(on("enc-b", "wg-b")).unwrap();
        assert_eq!(wrapped_toward(&mut dp), both, "after two adds");

        dp.sync_rules(vec![on("enc-a", "wg-a"), on("enc-b", "wg-b")])
            .unwrap();
        assert_eq!(wrapped_toward(&mut dp), both, "after a sync");
        dp.sync_rules(vec![on("enc-b", "wg-b"), on("enc-a", "wg-a")])
            .unwrap();
        assert_eq!(wrapped_toward(&mut dp), both, "after a sync, other order");

        // Re-adding a rule replaces it rather than doubling it.
        dp.add_rule(on("enc-a", "wg-a")).unwrap();
        assert_eq!(wrapped_toward(&mut dp), both, "after a re-add");

        assert!(dp.remove_rule("enc-a").unwrap());
        assert_eq!(wrapped_toward(&mut dp), vec!["wg-b".to_string()]);
        assert_eq!(dp.stats.encap_packets, 5, "one per captured packet");
    }

    #[test]
    fn encap_and_relay_rule_coexist_for_same_flow() {
        // At an NBMA boundary the same captured group ESP frame must BOTH
        // forward natively (relay rule) and wrap toward NBMA neighbours
        // (encap rule) — separate maps, both fire.
        let (mut dp, _sup) = create_test_data_plane();
        let mut relay = create_esp_rule("esp-fwd", "239.0.0.42");
        relay.egress = crate::EgressMode::Forward;
        dp.add_rule(relay).unwrap();
        dp.add_rule(create_encap_rule(
            "enc-1",
            "239.0.0.42",
            42,
            &[[10, 9, 0, 9]],
        ))
        .unwrap();

        let packet = make_esp_packet([239, 0, 0, 42], [10, 0, 0, 1]);
        recv_frame(&mut dp, &packet).unwrap();

        assert_eq!(dp.sent.len(), 2, "relay output + encap output");
        let forwards = dp
            .sent
            .iter()
            .filter(|i| i.egress == crate::EgressMode::Forward)
            .count();
        let encaps = dp
            .sent
            .iter()
            .filter(|i| i.egress == crate::EgressMode::Republish && i.dest_addr.port() == 45000)
            .count();
        assert_eq!((forwards, encaps), (1, 1));
        // The relay item carries the RAW frame; the encap item the shim-wrapped one.
        let raw_len = packet.len() - 14;
        assert!(dp.sent.iter().any(|i| i.payload.len() == raw_len));
        assert!(dp
            .sent
            .iter()
            .any(|i| i.payload.len() == raw_len + crate::ENCAP_SHIM_LEN));
    }

    #[test]
    fn decap_udp_listener_reemits_inner_frame() {
        // Socket-path decap: an xfrm-delivered shim datagram arrives
        // on the bound UDP listener, not the AF_PACKET tap. Feed a datagram
        // body (shim + inner IP frame) through the decap recv completion and
        // expect the inner frame re-emitted at L2.
        let (mut dp, _sup) = create_test_data_plane();
        give_decap_listener(&mut dp, 25999);
        dp.add_rule(create_decap_rule("dec-sock", 25999)).unwrap();
        assert!(
            dp.decap_socket.is_some(),
            "decap rule must bind the UDP listener"
        );

        let inner = make_esp_packet([239, 0, 0, 42], [10, 0, 0, 1])[14..].to_vec();
        let mut dgram = Vec::new();
        dgram.extend_from_slice(&crate::ENCAP_SHIM_MAGIC.to_be_bytes());
        dgram.push(crate::ENCAP_SHIM_VERSION);
        dgram.push(0);
        dgram.extend_from_slice(&42u32.to_be_bytes());
        dgram.extend_from_slice(&inner);

        dp.handle_decap_datagram(&dgram).unwrap();

        assert_eq!(dp.stats.decap_packets, 1);
        assert_eq!(dp.stats.decap_bad_shim, 0);
        assert_eq!(dp.sent.len(), 1);
        let item = &dp.sent[0];
        assert_eq!(item.egress, crate::EgressMode::Forward, "re-emitted at L2");
        assert_eq!(&item.payload[..], &inner[..], "inner frame verbatim");
        assert_eq!(item.dest_addr.ip(), std::net::IpAddr::from([239, 0, 0, 42]));
    }

    #[test]
    fn decap_udp_listener_reforks_through_own_rules() {
        // Multi-hop: on a layerless (NBMA-link) worker, the
        // unwrapped inner frame re-runs the worker's own rule set — the
        // matching relay rule forwards natively AND the encap lookup wraps
        // again toward further NBMA neighbours. The decap rule's own outputs
        // (the local-delivery fallback) must NOT be used when a rule matches.
        let (mut dp, _sup) = create_test_data_plane();
        dp.l2_header_len = 0; // layerless interface ingress (ARPHRD_NONE)
        give_decap_listener(&mut dp, 25995);
        dp.add_rule(create_decap_rule("dec-refork", 25995)).unwrap();

        // Relay rule for the inner flow: (src 10.0.0.1, 239.0.0.42, ESP).
        let mut relay = create_test_rule("relay-1", "239.0.0.42", 0);
        relay.input_protocol = 50;
        relay.input_source = Some("10.0.0.1".parse().unwrap());
        relay.egress = crate::EgressMode::Forward;
        relay.outputs = vec![OutputDestination {
            group: std::net::Ipv4Addr::UNSPECIFIED,
            port: 0,
            interface: "veth-native".into(),
            ttl: None,
            source_ip: None,
            dst_mac: None,
        }];
        dp.add_rule(relay).unwrap();
        // Encap rule sharing the capture tuple: wrap onward too.
        let mut enc = create_encap_rule("enc-1", "239.0.0.42", 42, &[[10, 9, 9, 9]]);
        enc.input_source = Some("10.0.0.1".parse().unwrap());
        dp.add_rule(enc).unwrap();

        let inner = make_esp_packet([239, 0, 0, 42], [10, 0, 0, 1])[14..].to_vec();
        let mut dgram = Vec::new();
        dgram.extend_from_slice(&crate::ENCAP_SHIM_MAGIC.to_be_bytes());
        dgram.push(crate::ENCAP_SHIM_VERSION);
        dgram.push(0);
        dgram.extend_from_slice(&42u32.to_be_bytes());
        dgram.extend_from_slice(&inner);

        dp.handle_decap_datagram(&dgram).unwrap();

        assert_eq!(dp.stats.decap_packets, 1);
        let ifaces: Vec<&str> = dp.sent.iter().map(|i| i.interface_name.as_ref()).collect();
        assert!(
            ifaces.contains(&"veth-native"),
            "relay rule must forward the inner natively, got {ifaces:?}"
        );
        assert!(
            ifaces.contains(&"wg-test"),
            "encap rule must wrap onward, got {ifaces:?}"
        );
        assert!(
            !ifaces.contains(&"veth-test"),
            "decap fallback outputs must not fire when a rule matches, got {ifaces:?}"
        );
        let native = dp
            .sent
            .iter()
            .find(|i| i.interface_name.as_ref() == "veth-native")
            .unwrap();
        assert_eq!(native.egress, crate::EgressMode::Forward);
        assert_eq!(&native.payload[..], &inner[..], "inner forwarded verbatim");
        let wrap = dp
            .sent
            .iter()
            .find(|i| i.interface_name.as_ref() == "wg-test")
            .unwrap();
        assert_eq!(wrap.egress, crate::EgressMode::Republish);
        assert_eq!(
            &wrap.payload[crate::ENCAP_SHIM_LEN..],
            &inner[..],
            "re-wrap carries the inner frame behind a fresh shim"
        );
    }

    #[test]
    fn decap_udp_listener_reforks_on_an_ethernet_worker() {
        // The same re-fork on an Ethernet-framed worker: the unwrapped inner
        // frame still reaches the relay and encap rules, so a relay whose
        // interface is Ethernet passes wrapped traffic on instead of only
        // delivering it locally.
        let (mut dp, _sup) = create_test_data_plane();
        dp.l2_header_len = 14; // Ethernet-framed ingress
        give_decap_listener(&mut dp, 25994);
        dp.add_rule(create_decap_rule("dec-refork", 25994)).unwrap();

        // Relay rule for the inner flow: (src 10.0.0.1, 239.0.0.42, ESP).
        let mut relay = create_test_rule("relay-1", "239.0.0.42", 0);
        relay.input_protocol = 50;
        relay.input_source = Some("10.0.0.1".parse().unwrap());
        relay.egress = crate::EgressMode::Forward;
        relay.outputs = vec![OutputDestination {
            group: std::net::Ipv4Addr::UNSPECIFIED,
            port: 0,
            interface: "veth-native".into(),
            ttl: None,
            source_ip: None,
            dst_mac: None,
        }];
        dp.add_rule(relay).unwrap();
        // Encap rule sharing the capture tuple: wrap onward too.
        let mut enc = create_encap_rule("enc-1", "239.0.0.42", 42, &[[10, 9, 9, 9]]);
        enc.input_source = Some("10.0.0.1".parse().unwrap());
        dp.add_rule(enc).unwrap();

        let inner = make_esp_packet([239, 0, 0, 42], [10, 0, 0, 1])[14..].to_vec();
        let mut dgram = Vec::new();
        dgram.extend_from_slice(&crate::ENCAP_SHIM_MAGIC.to_be_bytes());
        dgram.push(crate::ENCAP_SHIM_VERSION);
        dgram.push(0);
        dgram.extend_from_slice(&42u32.to_be_bytes());
        dgram.extend_from_slice(&inner);

        dp.handle_decap_datagram(&dgram).unwrap();

        assert_eq!(dp.stats.decap_packets, 1);
        let ifaces: Vec<&str> = dp.sent.iter().map(|i| i.interface_name.as_ref()).collect();
        assert!(
            ifaces.contains(&"veth-native"),
            "relay rule must forward the inner natively, got {ifaces:?}"
        );
        assert!(
            ifaces.contains(&"wg-test"),
            "encap rule must wrap onward, got {ifaces:?}"
        );
        assert!(
            !ifaces.contains(&"veth-test"),
            "decap fallback outputs must not fire when a rule matches, got {ifaces:?}"
        );
        let native = dp
            .sent
            .iter()
            .find(|i| i.interface_name.as_ref() == "veth-native")
            .unwrap();
        assert_eq!(native.egress, crate::EgressMode::Forward);
        assert_eq!(&native.payload[..], &inner[..], "inner forwarded verbatim");
        let wrap = dp
            .sent
            .iter()
            .find(|i| i.interface_name.as_ref() == "wg-test")
            .unwrap();
        assert_eq!(wrap.egress, crate::EgressMode::Republish);
        assert_eq!(
            &wrap.payload[crate::ENCAP_SHIM_LEN..],
            &inner[..],
            "re-wrap carries the inner frame behind a fresh shim"
        );
    }

    /// A copy that went through the maximum number of relays matches a rule.
    /// It must not take the way of a packet without a rule, out of the outputs
    /// of the Decap rule.
    #[test]
    fn the_last_copy_does_not_leave_through_the_decap_rule() {
        for l2_header_len in [0, 14] {
            let (mut dp, _sup) = create_test_data_plane();
            dp.l2_header_len = l2_header_len;
            give_decap_listener(&mut dp, 25993);
            dp.add_rule(create_decap_rule("dec", 25993)).unwrap();
            let mut relay = create_test_rule("relay", "239.0.0.42", 0);
            relay.input_protocol = 50;
            dp.add_rule(relay).unwrap();
            for (ttl, want) in [(crate::LAST_COPY_TTL, 0), (crate::NO_COPY_TTL, 1)] {
                let mut dgram = crate::ENCAP_SHIM_MAGIC.to_be_bytes().to_vec();
                dgram.extend([crate::ENCAP_SHIM_VERSION, 0, 0, 0, 0, 42]);
                let inner = dgram.len();
                dgram.extend(&make_esp_packet([239, 0, 0, 42], [10, 0, 0, 1])[14..]);
                dgram[inner + 8] = ttl;
                dp.sent.clear();
                dp.handle_decap_datagram(&dgram).unwrap();
                assert_eq!(dp.sent.len(), want, "TTL {ttl}");
            }
            assert_eq!(dp.stats.ttl_expired_dropped, 1);
        }
    }

    #[test]
    fn decap_udp_listener_bad_shim_dropped() {
        let (mut dp, _sup) = create_test_data_plane();
        give_decap_listener(&mut dp, 25998);
        dp.add_rule(create_decap_rule("dec-sock2", 25998)).unwrap();
        let inner = make_esp_packet([239, 0, 0, 42], [10, 0, 0, 1])[14..].to_vec();
        let mut dgram = vec![0xDE, 0xAD, crate::ENCAP_SHIM_VERSION, 0];
        dgram.extend_from_slice(&42u32.to_be_bytes());
        dgram.extend_from_slice(&inner);
        dp.handle_decap_datagram(&dgram).unwrap();
        assert_eq!(dp.stats.decap_packets, 0);
        assert_eq!(dp.stats.decap_bad_shim, 1);
        assert!(dp.sent.is_empty());
    }

    /// A wrapper the capture tap sees matches the decap rule, but the tap
    /// leaves it to the decap listener, which receives every wrapper
    /// addressed to this host: the tap neither unwraps nor counts it.
    #[test]
    fn the_capture_tap_leaves_a_wrapper_to_the_decap_listener() {
        let (mut dp, _sup) = create_test_data_plane();
        give_decap_listener(&mut dp, 25000);
        dp.add_rule(create_decap_rule("dec-1", 25000)).unwrap();

        let inner = make_esp_packet([239, 0, 0, 42], [10, 0, 0, 1])[14..].to_vec();
        let mut shim = Vec::new();
        shim.extend_from_slice(&crate::ENCAP_SHIM_MAGIC.to_be_bytes());
        shim.push(crate::ENCAP_SHIM_VERSION);
        shim.push(0);
        shim.extend_from_slice(&42u32.to_be_bytes());
        shim.extend_from_slice(&inner);
        let packet = make_udp_packet_with_payload([10, 0, 0, 2], 25000, [10, 9, 0, 9], &shim);

        recv_frame(&mut dp, &packet).unwrap();

        assert!(dp.sent.is_empty());
        assert_eq!(dp.stats.decap_packets, 0);
        assert_eq!(dp.stats.decap_bad_shim, 0);
    }

    /// The worker binds no listener of its own: a decap rule without one
    /// from the supervisor unwraps nothing.
    #[test]
    fn a_decap_rule_without_a_listener_from_the_supervisor_binds_none() {
        let (mut dp, _sup) = create_test_data_plane();
        dp.add_rule(create_decap_rule("dec-none", 27331)).unwrap();
        assert!(dp.decap_socket.is_none());
    }

    /// The worker closes its listener when no rule names the port, and
    /// drops a listener that no rule used.
    #[test]
    fn the_last_decap_rule_gone_closes_the_listener() {
        let (mut dp, _sup) = create_test_data_plane();
        give_decap_listener(&mut dp, 27332);
        dp.add_rule(create_decap_rule("dec-1", 27332)).unwrap();
        give_decap_listener(&mut dp, 27333);
        assert!(dp.remove_rule("dec-1").unwrap());
        assert!(dp.decap_socket.is_none());
        assert!(dp.decap_received.is_empty());
    }

    /// Given a decap listener on `port` that the supervisor bound and sent
    /// on the command stream, then a decap rule for the port, the worker
    /// unwraps a wrapper sent to the port. With `as_worker`, this thread
    /// first gives up CAP_NET_BIND_SERVICE, as a worker has not got it.
    fn a_sent_listener_unwraps(port: u16, as_worker: bool) {
        use std::io::Write;
        let (mut dp, mut sup) = create_test_data_plane();
        let (listener, _) =
            crate::supervisor::socket_helpers::open_decap_listener("lo", port).unwrap();
        if as_worker {
            caps::drop(
                None,
                caps::CapSet::Effective,
                caps::Capability::CAP_NET_BIND_SERVICE,
            )
            .unwrap();
            let own = std::net::UdpSocket::bind(("127.0.0.1", port));
            assert!(own.is_err(), "the worker cannot bind port {port} itself");
        }
        send_decap_listener(&sup, port, listener.as_raw_fd());
        drop(listener);
        sup.write_all(&frame_command(&crate::RelayCommand::AddRule(
            create_decap_rule("dec-sent", port),
        )))
        .unwrap();
        for _ in 0..4 {
            if dp.decap_socket.is_some() {
                break;
            }
            let (user_data, result, _) = next_completion(&mut dp).expect("a command");
            dp.handle_completion(user_data, result).unwrap();
        }
        assert_eq!(dp.decap_socket.as_ref().map(|(p, _)| *p), Some(port));

        let mut dgram = crate::ENCAP_SHIM_MAGIC.to_be_bytes().to_vec();
        dgram.push(crate::ENCAP_SHIM_VERSION);
        dgram.push(0);
        dgram.extend_from_slice(&42u32.to_be_bytes());
        dgram.extend_from_slice(&make_esp_packet([239, 0, 0, 42], [10, 0, 0, 1])[14..]);
        let tx = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        tx.send_to(&dgram, ("127.0.0.1", port)).unwrap();
        dp.drain_decap().unwrap();
        assert_eq!(dp.stats.decap_packets, 1);
    }

    #[test]
    fn a_decap_listener_sent_on_the_command_stream_unwraps() {
        a_sent_listener_unwraps(27334, false);
    }

    /// A decap rule on a port below 1024 unwraps, though the worker cannot
    /// bind the port: the supervisor binds it. Needs CAP_NET_ADMIN in a
    /// network namespace of its own: `unshare -Urn <test binary> --ignored
    /// <name>`, or root.
    #[test]
    #[ignore = "requires CAP_NET_ADMIN and CAP_NET_BIND_SERVICE in a network namespace"]
    fn a_decap_rule_below_port_1024_unwraps() {
        in_netns(&["ip link set lo up"], || {
            a_sent_listener_unwraps(639, true)
        });
    }

    /// A shim with room for no inner IP header is dropped and counted, not
    /// parsed.
    #[test]
    fn decap_udp_listener_truncated_shim_dropped() {
        let (mut dp, _sup) = create_test_data_plane();
        give_decap_listener(&mut dp, 25996);
        dp.add_rule(create_decap_rule("dec-short", 25996)).unwrap();
        let mut dgram = crate::ENCAP_SHIM_MAGIC.to_be_bytes().to_vec();
        dgram.push(crate::ENCAP_SHIM_VERSION);
        dgram.push(0);
        dgram.extend_from_slice(&42u32.to_be_bytes());
        dgram.extend_from_slice(&[0x45, 0x00, 0x00]); // 3 bytes, not a header
        dp.handle_decap_datagram(&dgram).unwrap();
        assert_eq!(dp.stats.decap_bad_shim, 1);
        assert!(dp.sent.is_empty());
    }

    /// A rule with the ID of a rule that has another input or mode replaces
    /// it, and nothing else.
    #[test]
    fn a_rule_with_a_new_input_leaves_the_old_one() {
        let (mut dp, _sup) = create_test_data_plane();
        let groups = |dp: &UnifiedDataPlane| {
            let of = |r: &super::super::Installed| r.rule.input_group.to_string();
            let mut relay: Vec<_> = dp.rules.values().map(of).collect();
            relay.sort();
            let encap: Vec<_> = dp.encap_rules.values().flatten().map(of).collect();
            (relay, encap)
        };
        let strings = |g: &[&str]| g.iter().map(|s| s.to_string()).collect::<Vec<_>>();
        let encap = |group| create_encap_rule("x", group, 42, &[[10, 9, 0, 9]]);

        dp.add_rule(create_esp_rule("other", "239.0.0.1")).unwrap();
        dp.add_rule(create_esp_rule("x", "239.0.0.2")).unwrap();
        dp.add_rule(create_esp_rule("x", "239.0.0.3")).unwrap();
        assert_eq!(groups(&dp), (strings(&["239.0.0.1", "239.0.0.3"]), vec![]));
        dp.add_rule(encap("239.0.0.3")).unwrap();
        assert_eq!(
            groups(&dp),
            (strings(&["239.0.0.1"]), strings(&["239.0.0.3"]))
        );
        dp.add_rule(encap("239.0.0.4")).unwrap();
        assert_eq!(
            groups(&dp),
            (strings(&["239.0.0.1"]), strings(&["239.0.0.4"]))
        );

        // At the limit too, because the number of rules stays the same
        dp.add_rule(create_esp_rule("x", "239.0.0.4")).unwrap();
        dp.config.max_rules = 2;
        dp.add_rule(create_esp_rule("x", "239.0.0.5")).unwrap();
        assert_eq!(groups(&dp), (strings(&["239.0.0.1", "239.0.0.5"]), vec![]));
        assert!(dp.add_rule(create_esp_rule("y", "239.0.0.6")).is_err());
    }

    #[test]
    fn encap_rule_remove_and_sync_routing() {
        let (mut dp, _sup) = create_test_data_plane();
        dp.add_rule(create_encap_rule(
            "enc-1",
            "239.0.0.42",
            42,
            &[[10, 9, 0, 9]],
        ))
        .unwrap();
        assert!(dp.remove_rule("enc-1").unwrap(), "enc-1 was present");
        assert!(dp.encap_rules.is_empty());

        dp.sync_rules(vec![
            create_esp_rule("esp-1", "239.0.0.42"),
            create_encap_rule("enc-1", "239.0.0.42", 42, &[[10, 9, 0, 9]]),
        ])
        .unwrap();
        assert_eq!(dp.rules.len(), 1);
        assert_eq!(dp.encap_rules.len(), 1);
    }
}
