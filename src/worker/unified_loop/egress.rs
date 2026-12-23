// SPDX-License-Identifier: Apache-2.0 OR MIT
//! Egress: the sends of each copy of a packet. Republish and Encap copies
//! go out on cached UDP and raw ESP sockets; Forward copies go to
//! `send_forward`. Every send's result is counted here.

use std::net::{Ipv4Addr, SocketAddr};
use std::os::fd::{AsRawFd, OwnedFd, RawFd};
use std::sync::Arc;
use std::time::Instant;

use anyhow::{Context, Result};
use socket2::{Domain, Protocol, Socket, Type};

#[cfg(test)]
use super::SentCopy;
use super::{ForwardingTarget, IfaceId, UnifiedDataPlane, OUTPUT_CHECK_INTERVAL, SOCK_CACHE_LEN};
use crate::logging::Facility;
use crate::supervisor::socket_helpers;

/// SO_SNDBUF requested for every egress socket: the kernel doubles it, so
/// 416 KB, about 185 copies of a 1300-byte packet as the kernel charges them
/// (2304 B on veth). A full buffer drops the copy, so this is the burst a
/// slow output absorbs: nearly three receive batches. 212992 is the untuned
/// `wmem_max` of a 64-bit kernel (256 x SKB_TRUESIZE(256)), the most a
/// worker running as nobody can set there; a 32-bit kernel's default is
/// lower and clamps the request to it.
pub(super) const EGRESS_SNDBUF: usize = 212_992;

fn get_interface_ip(interface_name: &str) -> Result<Ipv4Addr> {
    for iface in crate::supervisor::socket_helpers::get_interfaces() {
        if iface.name == interface_name {
            for ip_net in iface.ips {
                if let std::net::IpAddr::V4(ip) = ip_net.ip() {
                    return Ok(ip);
                }
            }
        }
    }
    Err(anyhow::anyhow!(
        "No IPv4 address found for {}",
        interface_name
    ))
}

fn create_connected_udp_socket(
    source_ip: Ipv4Addr,
    dest_addr: SocketAddr,
    multicast_ttl: u8,
    interface_name: &str,
    is_unnumbered: bool,
) -> Result<OwnedFd> {
    let socket = Socket::new(Domain::IPV4, Type::DGRAM, Some(Protocol::UDP))?;
    socket.set_reuse_address(true)?;

    socket
        .set_send_buffer_size(EGRESS_SNDBUF)
        .context("Failed to set SO_SNDBUF")?;

    // For multicast destinations, set IP_MULTICAST_IF and TTL.
    // For numbered interfaces, use the source IP to select the multicast interface.
    // For unnumbered interfaces (source_ip on a different device), use the interface
    // index directly — the address-based form would select the wrong device.
    if let std::net::IpAddr::V4(dest_ipv4) = dest_addr.ip() {
        if dest_ipv4.is_multicast() {
            if is_unnumbered {
                let if_index = socket_helpers::get_interface_index(interface_name)?;
                socket_helpers::set_multicast_if_by_index(socket.as_raw_fd(), if_index)?;
            } else {
                socket_helpers::set_multicast_if_by_addr(socket.as_raw_fd(), source_ip)?;
            }
            socket_helpers::set_multicast_ttl(socket.as_raw_fd(), multicast_ttl)?;
        }
    }

    // Bind socket to the output interface to force packets out the correct device.
    // This is essential for unnumbered interfaces where source IP alone cannot
    // determine the egress path.
    socket_helpers::bind_to_device(socket.as_raw_fd(), interface_name)?;

    socket.bind(&SocketAddr::new(source_ip.into(), 0).into())?;
    socket.connect(&dest_addr.into())?;
    Ok(socket.into())
}

/// Create a raw ESP socket for Republish mode egress.
///
/// IP_HDRINCL is NOT set. The Republish path extracts ESP data only (SPI +
/// seq + encrypted payload), starting at esp_offset — no IP header in the
/// payload. The kernel prepends a fresh IP header (src from bind, dst from
/// connect, proto=50), producing a valid single-header ESP packet.
fn create_raw_esp_socket(
    source_ip: Ipv4Addr,
    dest_addr: SocketAddr,
    multicast_ttl: u8,
    interface_name: &str,
    is_unnumbered: bool,
) -> Result<OwnedFd> {
    let socket = Socket::new(Domain::IPV4, Type::RAW, Some(Protocol::from(50)))?;
    socket.set_reuse_address(true)?;

    // IP_HDRINCL is intentionally NOT set. The Republish ESP payload is the
    // ESP portion only (from packet_parser esp_offset), not the full IP packet.
    // The kernel adds the IP header from bind/connect addresses — correct behavior.

    socket
        .set_send_buffer_size(EGRESS_SNDBUF)
        .context("Failed to set SO_SNDBUF for ESP socket")?;

    if let std::net::IpAddr::V4(dest_ipv4) = dest_addr.ip() {
        if dest_ipv4.is_multicast() {
            if is_unnumbered {
                let if_index = socket_helpers::get_interface_index(interface_name)?;
                socket_helpers::set_multicast_if_by_index(socket.as_raw_fd(), if_index)?;
            } else {
                socket_helpers::set_multicast_if_by_addr(socket.as_raw_fd(), source_ip)?;
            }
            socket_helpers::set_multicast_ttl(socket.as_raw_fd(), multicast_ttl)?;
        }
    }

    socket_helpers::bind_to_device(socket.as_raw_fd(), interface_name)?;
    socket.bind(&SocketAddr::new(source_ip.into(), 0).into())?;
    socket.connect(&dest_addr.into())?;
    Ok(socket.into())
}

/// One non-blocking send of `prefix` then `payload` on a connected or bound
/// socket; with a nonzero `tos`, the byte rides along as IP_TOS ancillary
/// data. The egress sockets keep the default TOS 0, so one socket per output
/// serves every TOS value: the byte comes from the captured packet, and a
/// socket per value would let a sender choose how many sockets the worker
/// opens. A plain send keeps a connected UDP socket's cached route, which a
/// send with control data does not.
pub(super) fn send_from(
    fd: RawFd,
    prefix: &[u8],
    payload: &[u8],
    tos: u8,
) -> std::io::Result<usize> {
    let sent = if prefix.is_empty() && tos == 0 {
        // SAFETY: `payload` is valid for its length for the whole call.
        unsafe {
            libc::send(
                fd,
                payload.as_ptr().cast(),
                payload.len(),
                libc::MSG_DONTWAIT,
            )
        }
    } else {
        let mut iov = [
            libc::iovec {
                iov_base: prefix.as_ptr() as *mut libc::c_void,
                iov_len: prefix.len(),
            },
            libc::iovec {
                iov_base: payload.as_ptr() as *mut libc::c_void,
                iov_len: payload.len(),
            },
        ];
        // One cmsghdr and its c_int, u64-aligned as CMSG_* expects.
        let mut control = [0u64; 4];
        // SAFETY: an all-zero msghdr is valid (no name, no iov, no control).
        let mut msg: libc::msghdr = unsafe { std::mem::zeroed() };
        let skip = usize::from(prefix.is_empty());
        msg.msg_iov = iov[skip..].as_mut_ptr();
        msg.msg_iovlen = (iov.len() - skip) as _;
        if tos != 0 {
            let int_len = std::mem::size_of::<libc::c_int>() as u32;
            // SAFETY: CMSG_SPACE/CMSG_LEN are arithmetic on a length.
            let (space, len) = unsafe { (libc::CMSG_SPACE(int_len), libc::CMSG_LEN(int_len)) };
            assert!(space as usize <= std::mem::size_of_val(&control));
            msg.msg_control = control.as_mut_ptr().cast();
            msg.msg_controllen = space as _;
            // SAFETY: msg_control points at `control`, which holds `space`
            // bytes, so CMSG_FIRSTHDR is non-null and its header and data fit.
            unsafe {
                let c = libc::CMSG_FIRSTHDR(&msg);
                (*c).cmsg_level = libc::IPPROTO_IP;
                (*c).cmsg_type = libc::IP_TOS;
                (*c).cmsg_len = len as _;
                std::ptr::write_unaligned(
                    libc::CMSG_DATA(c).cast::<libc::c_int>(),
                    tos as libc::c_int,
                );
            }
        }
        // SAFETY: `msg` points at `iov` and `control`, and they at the
        // caller's slices, all of which outlive the call.
        unsafe { libc::sendmsg(fd, &msg, libc::MSG_DONTWAIT) }
    };
    if sent < 0 {
        Err(std::io::Error::last_os_error())
    } else {
        Ok(sent as usize)
    }
}

/// [`send_from`] on a connected socket. An ICMP error that a receiver or a
/// firewall sent for an earlier packet ("port unreachable") is reported by
/// the next send, which then sends nothing. Reporting it clears it, so this
/// packet is sent with a second try. A receiver that captures from its
/// interface, as `mcrd` does, has no socket on the port, so its kernel
/// answers like this about one time each second.
fn send_connected(fd: RawFd, prefix: &[u8], payload: &[u8], tos: u8) -> std::io::Result<usize> {
    let sent = send_from(fd, prefix, payload, tos);
    match sent.as_ref().map_err(std::io::Error::raw_os_error) {
        // Port, administratively prohibited (a firewall), protocol (ESP)
        Err(Some(libc::ECONNREFUSED | libc::EHOSTUNREACH | libc::ENOPROTOOPT)) => {
            send_from(fd, prefix, payload, tos)
        }
        _ => sent,
    }
}

impl UnifiedDataPlane {
    /// Send every target `process_received_packet` left for `frame`.
    pub(super) fn send_targets(&mut self, frame: &[u8]) {
        let targets = std::mem::take(&mut self.targets);
        for target in &targets {
            self.send_target(frame, target);
        }
        self.targets = targets;
    }

    /// Send one copy of `frame` to `target`, from where it was received.
    /// A failed send is counted, and never stops the copies to other outputs.
    fn send_target(&mut self, frame: &[u8], target: &ForwardingTarget) {
        let payload = &frame[target.payload_offset..target.payload_offset + target.payload_len];
        #[cfg(test)]
        self.sent.push(SentCopy {
            payload: [target.shim.as_ref().map_or(&[][..], |s| &s[..]), payload].concat(),
            dest_addr: target.dest_addr,
            interface_name: Arc::clone(&self.ifaces[target.iface as usize].name),
            protocol: target.protocol,
            egress: target.egress,
            tos: target.tos,
        });
        if !self.output_present(target.iface) {
            self.stats.send_errors += 1;
            return;
        }
        if target.egress == crate::EgressMode::Forward {
            return self.send_forward(payload, target);
        }

        // Determine source IP: use explicit source_ip if provided, otherwise derive from interface.
        // Resolution failure (e.g. an unnumbered WireGuard interface and no explicit source) is a
        // drop-and-count, not worker-fatal — one bad output must not kill the data plane.
        let iface = &mut self.ifaces[target.iface as usize];
        let source_ip = match target.source_ip.or(iface.ip) {
            Some(ip) => ip,
            None => match get_interface_ip(&iface.name) {
                Ok(ip) => {
                    iface.ip = Some(ip);
                    ip
                }
                Err(e) => {
                    self.stats.send_errors += 1;
                    if self.forget_if_gone(target.iface, None) {
                        return;
                    }
                    let iface = &self.ifaces[target.iface as usize];
                    self.logger.warning(
                        Facility::Egress,
                        &format!(
                            "Dropping send on {}: no usable source IP ({})",
                            iface.name, e
                        ),
                    );
                    return;
                }
            },
        };

        // Get or create egress socket (keyed by interface, dest, TTL, source IP, protocol)
        let key = (
            target.iface,
            target.dest_addr,
            target.multicast_ttl,
            source_ip,
            target.protocol,
        );
        // The copies of a packet go out in rule order, so the entry after the
        // last one used is most often the one wanted.
        let hint = self.sock_next;
        let at = match self.sock_cache.get(hint) {
            Some((k, _, _)) if *k == key => Some(hint),
            _ => self.sock_cache.iter().position(|(k, _, _)| *k == key),
        };
        let cached = at.map(|i| {
            self.sock_next = if i + 1 < self.sock_cache.len() {
                i + 1
            } else {
                0
            };
            let (_, fd, ifindex) = self.sock_cache[i];
            (fd, ifindex)
        });
        let found = cached.or_else(|| {
            let (socket, ifindex) = self.egress_sockets.get(&key)?;
            let entry = (socket.as_raw_fd(), *ifindex);
            if self.sock_cache.len() < SOCK_CACHE_LEN {
                self.sock_cache.push((key, entry.0, entry.1));
            }
            Some(entry)
        });
        if let Some((fd, ifindex)) = found {
            let prefix = target.shim.as_ref().map_or(&[][..], |s| &s[..]);
            let sent = send_connected(fd, prefix, payload, target.tos);
            return self.count_send(sent, target.iface, ifindex);
        }
        // The map changes below: cached descriptors may be closed.
        self.sock_cache.clear();
        let name = Arc::clone(&self.ifaces[target.iface as usize].name);
        // Check if we need to evict old sockets
        if self.config.max_egress_sockets > 0
            && self.egress_sockets.len() >= self.config.max_egress_sockets
        {
            // Evict an arbitrary socket (first one found)
            // Note: A more sophisticated approach would track last-use time
            if let Some(key_to_evict) = self.egress_sockets.keys().next().cloned() {
                self.egress_sockets.remove(&key_to_evict);
                self.stats.egress_sockets_evicted += 1;
            }
        }

        let socket_result = if target.protocol == 50 {
            create_raw_esp_socket(
                source_ip,
                target.dest_addr,
                target.multicast_ttl,
                &name,
                target.source_ip.is_some(),
            )
        } else {
            create_connected_udp_socket(
                source_ip,
                target.dest_addr,
                target.multicast_ttl,
                &name,
                target.source_ip.is_some(),
            )
        };
        match socket_result {
            Ok(socket) => {
                let ifindex = socket_helpers::get_interface_index(&name).unwrap_or(0);
                let fd = socket.as_raw_fd();
                self.egress_sockets.insert(key, (socket, ifindex));
                let prefix = target.shim.as_ref().map_or(&[][..], |s| &s[..]);
                let sent = send_connected(fd, prefix, payload, target.tos);
                self.count_send(sent, target.iface, ifindex)
            }
            Err(e) => {
                // Drop-and-count: egress socket setup failure must not kill the worker.
                self.stats.send_errors += 1;
                if self.forget_if_gone(target.iface, None) {
                    return;
                }
                self.logger.warning(
                    Facility::Egress,
                    &format!(
                        "Dropping send on {} to {}: socket setup failed ({})",
                        name, target.dest_addr, e
                    ),
                );
            }
        }
    }

    /// Whether the output exists, as far as the worker knows. One found gone
    /// is looked for every OUTPUT_CHECK_INTERVAL.
    fn output_present(&mut self, id: IfaceId) -> bool {
        let iface = &mut self.ifaces[id as usize];
        let Some(until) = iface.gone_until else {
            return true;
        };
        let now = Instant::now();
        if now < until {
            return false;
        }
        if socket_helpers::get_interface_index(&iface.name).is_err() {
            iface.gone_until = Some(now + OUTPUT_CHECK_INTERVAL);
            return false;
        }
        iface.gone_until = None;
        // An MTU read while it was gone is cached as unknown.
        iface.forget_resolved();
        self.logger.info(
            Facility::Egress,
            &format!("Output interface '{}' is back", iface.name),
        );
        true
    }

    /// If the output does not exist, or is no longer the device `bound` that
    /// its sockets are on, close those sockets and forget what was resolved,
    /// so that it starts afresh when it is back. Returns whether it did.
    pub(super) fn forget_if_gone(&mut self, id: IfaceId, bound: Option<i32>) -> bool {
        let current = socket_helpers::get_interface_index(&self.ifaces[id as usize].name).ok();
        if current.is_some() && (bound.is_none() || current == bound) {
            return false;
        }
        self.forget_output(id, bound);
        true
    }

    fn forget_output(&mut self, id: IfaceId, bound: Option<i32>) {
        // Cached descriptors are closed below.
        self.sock_cache.clear();
        self.egress_sockets.retain(|key, _| key.0 != id);
        let iface = &mut self.ifaces[id as usize];
        let resolved = iface.info.map(|(ifindex, _)| ifindex);
        for ifindex in [bound, resolved].into_iter().flatten() {
            self.forward_sockets.remove(&ifindex);
        }
        iface.forget_resolved();
        iface.gone_until = Some(Instant::now() + OUTPUT_CHECK_INTERVAL);
        self.logger.warning(
            Facility::Egress,
            &format!(
                "Output interface '{}' is gone; its copies are dropped until it is back",
                iface.name
            ),
        );
    }

    /// Count a send's result. A socket bound to a deleted ifindex fails every
    /// send: ENXIO for AF_PACKET (Forward), ENODEV for SO_BINDTODEVICE
    /// UDP/raw ESP (Republish, Encap). ENETDOWN is also what a live
    /// admin-down Forward output returns, so it counts only if the ifindex
    /// no longer names the output. The output's sockets are then closed, and
    /// opened again on the current device; the other outputs are not touched.
    pub(super) fn count_send(
        &mut self,
        sent: std::io::Result<usize>,
        iface: IfaceId,
        ifindex: i32,
    ) {
        let errno = match sent {
            Ok(bytes) => {
                if self.config.track_stats {
                    self.stats.packets_sent += 1;
                    // NOTE: Forward counts frame bytes (incl ETH header), Republish counts
                    // payload bytes. These are mixed in the same counter.
                    self.stats.bytes_sent += bytes as u64;
                }
                return;
            }
            Err(e) => e.raw_os_error().unwrap_or(0),
        };
        if errno == libc::EAGAIN || errno == libc::ENOBUFS {
            // The output's send buffer is full (EAGAIN), or, from a Forward
            // AF_PACKET socket, its qdisc dropped the frame (ENOBUFS:
            // packet_snd returns net_xmit_errno). This copy is dropped, and
            // the packet's other copies still go.
            self.stats.egress_full_dropped += 1;
            return;
        }
        let interface = &self.ifaces[iface as usize].name;
        let stale = match errno {
            libc::ENXIO | libc::ENODEV => true,
            libc::ENETDOWN => !socket_helpers::ifindex_names(interface, ifindex),
            _ => false,
        };
        self.stats.send_errors += 1;
        if stale {
            self.forget_output(iface, Some(ifindex));
            return;
        }
        // Rate-limit send error logging to avoid log flooding under
        // sustained failure (e.g. interface down). Log first + every 100th.
        if self.stats.send_errors <= 1 || self.stats.send_errors.is_multiple_of(100) {
            self.logger.warning(
                Facility::DataPlane,
                &format!(
                    "Send error: errno={} (total: {})",
                    errno, self.stats.send_errors
                ),
            );
        }
    }
}

#[cfg(test)]
mod tests {
    use super::super::tests::*;
    use super::*;
    use crate::OutputDestination;

    /// A send that fails for any reason but a gone device is counted, and
    /// the worker keeps running.
    #[test]
    fn test_send_failures_are_counted_not_fatal() {
        let (mut dp, _sup) = create_test_data_plane();
        let lo = dp.intern(&Arc::from("lo"));
        for _ in 0..101 {
            dp.count_send(Err(std::io::Error::from_raw_os_error(libc::EIO)), lo, 1);
        }
        assert_eq!(dp.stats.send_errors, 101);
        assert_eq!(dp.stats.egress_full_dropped, 0);
    }

    /// No program listens on the port of a unicast output on `lo`, where the
    /// kernel does not limit its "port unreachable" answers. So each send
    /// after the first finds the error of the one before. Every copy leaves.
    #[test]
    fn a_copy_is_sent_although_the_one_before_was_refused() {
        let (mut dp, _sup) = create_test_data_plane();
        let closed = std::net::UdpSocket::bind("127.0.0.1:0")
            .unwrap()
            .local_addr()
            .unwrap();
        let lo = dp.intern(&Arc::from("lo"));
        let target = ForwardingTarget {
            payload_offset: 0,
            payload_len: 4,
            shim: None,
            dest_addr: closed,
            iface: lo,
            multicast_ttl: 1,
            source_ip: None,
            protocol: 17,
            egress: crate::EgressMode::Republish,
            ttl_policy: crate::TtlPolicy::Decrement,
            dst_mac: None,
            tos: 0,
        };
        for _ in 0..10 {
            dp.send_target(b"feed", &target);
        }
        assert_eq!((dp.stats.packets_sent, dp.stats.send_errors), (10, 0));
    }

    /// A full send buffer (EAGAIN from a non-blocking send, send(2)) or a
    /// qdisc drop reported to an AF_PACKET sender (ENOBUFS, from
    /// `net_xmit_errno` in the kernel's `packet_snd`) drops that copy and
    /// counts it apart from errors: the drop the synchronous send path makes
    /// instead of holding the packet.
    #[test]
    fn test_a_full_send_buffer_drops_and_counts_the_copy() {
        let (mut dp, _sup) = create_test_data_plane();
        let lo = dp.intern(&Arc::from("lo"));
        for errno in [libc::EAGAIN, libc::ENOBUFS] {
            dp.count_send(Err(std::io::Error::from_raw_os_error(errno)), lo, 1);
        }
        assert_eq!(dp.stats.egress_full_dropped, 2);
        assert_eq!(dp.stats.send_errors, 0);
        assert_eq!(dp.stats.packets_sent, 0);
    }

    /// A send that finds its device gone makes the worker forget that output
    /// only: its sockets are closed, and the other output keeps its own. An
    /// admin-down output (ENETDOWN, and the ifindex still names it) and any
    /// other error forget nothing.
    #[test]
    fn a_send_to_a_dead_ifindex_forgets_that_output_only() {
        let cases = [
            (1, libc::ENXIO, true),
            (1, libc::ENODEV, true),
            (i32::MAX, libc::ENETDOWN, true),
            (1, libc::ENETDOWN, false),
            (1, libc::EIO, false),
        ];
        for (ifindex, errno, forgotten) in cases {
            let (mut dp, _sup) = create_test_data_plane();
            let lo = dp.intern(&Arc::from("lo"));
            let other = dp.intern(&Arc::from("other0"));
            let fd = || OwnedFd::from(std::fs::File::open("/dev/null").unwrap());
            for (iface, index) in [(lo, ifindex), (other, 77)] {
                let dest = "239.1.1.1:5000".parse().unwrap();
                let key = (iface, dest, 1, Ipv4Addr::LOCALHOST, 17);
                dp.egress_sockets.insert(key, (fd(), index));
                dp.forward_sockets.insert(index, fd());
                dp.ifaces[iface as usize].info = Some((index, [0; 6]));
            }

            dp.count_send(Err(std::io::Error::from_raw_os_error(errno)), lo, ifindex);

            let left = if forgotten { 1 } else { 2 };
            assert_eq!(dp.egress_sockets.len(), left, "errno {errno}");
            assert_eq!(dp.forward_sockets.len(), left, "errno {errno}");
            assert!(dp.egress_sockets.keys().any(|key| key.0 == other));
            assert!(dp.forward_sockets.contains_key(&77));
            let gone = &dp.ifaces[lo as usize];
            assert_eq!(gone.gone_until.is_some(), forgotten, "errno {errno}");
            assert_eq!(gone.info.is_none(), forgotten, "errno {errno}");
            assert!(dp.ifaces[other as usize].info.is_some());
            assert_eq!(dp.stats.send_errors, 1);
        }
    }

    /// An output that is gone is not looked for before its time, and starts
    /// afresh when it is found: an MTU read in between is not kept.
    #[test]
    fn a_gone_output_is_looked_for_at_intervals() {
        let (mut dp, _sup) = create_test_data_plane();
        let lo = dp.intern(&Arc::from("lo"));
        let missing = dp.intern(&Arc::from("nosuchif0"));
        assert!(dp.output_present(lo));

        dp.forget_output(lo, None);
        dp.forget_output(missing, None);
        dp.ifaces[lo as usize].mtu = Some(None);
        assert!(!dp.output_present(lo), "looked for too early");

        let due = Some(Instant::now());
        dp.ifaces[lo as usize].gone_until = due;
        dp.ifaces[missing as usize].gone_until = due;
        assert!(dp.output_present(lo));
        assert!(dp.ifaces[lo as usize].mtu.is_none());
        assert!(!dp.output_present(missing));
        assert!(dp.ifaces[missing as usize].gone_until > due);
    }

    #[test]
    fn test_a_send_counts_the_bytes_the_kernel_took() {
        let (mut dp, _sup) = create_test_data_plane();

        let lo = dp.intern(&Arc::from("lo"));
        dp.count_send(Ok(114), lo, 1);

        assert_eq!(dp.stats.packets_sent, 1);
        assert_eq!(dp.stats.bytes_sent, 114);
    }

    /// Given two rules of three and two outputs and packets that alternate
    /// between them out of step, so the socket looked for first is often
    /// another output's, each output group gets each of its rule's packets
    /// once and no other.
    #[test]
    #[ignore]
    fn each_copy_goes_to_its_own_output_when_flows_alternate() {
        let seen = in_netns(
            &[
                "ip link add out0 type dummy",
                "ip addr add 10.80.0.1/24 dev out0",
                "ip link set out0 up",
            ],
            || {
                let (mut dp, _sup) = create_test_data_plane();
                for (group, outs) in [("239.0.0.1", &[11, 12, 13][..]), ("239.0.0.2", &[21, 22])] {
                    let mut rule = create_test_rule(group, group, 5000);
                    rule.outputs = outs
                        .iter()
                        .map(|o| OutputDestination {
                            group: Ipv4Addr::new(239, 0, 1, *o),
                            port: 5001,
                            interface: "out0".into(),
                            ttl: None,
                            source_ip: None,
                            dst_mac: None,
                        })
                        .collect();
                    dp.add_rule(rule).unwrap();
                }
                let tap = witness_tap("out0");
                for flow in [1, 2, 1, 1, 2, 2, 1, 2] {
                    let packet = make_udp_packet([239, 0, 0, flow], 5000, [10, 0, 0, flow]);
                    recv_frame(&mut dp, &packet).unwrap();
                }
                assert_eq!(dp.stats.send_errors, 0);
                let mut seen = std::collections::BTreeMap::new();
                for f in tapped(&tap) {
                    // Ethernet (14), IPv4 with protocol 17, to 239.0.1.x.
                    if f.len() > 34
                        && f[12..14] == [8, 0]
                        && f[23] == 17
                        && f[30..33] == [239, 0, 1]
                    {
                        *seen.entry(f[33]).or_insert(0) += 1;
                    }
                }
                seen
            },
        );
        let want = [(11, 4), (12, 4), (13, 4), (21, 4), (22, 4)];
        assert_eq!(seen, want.into_iter().collect());
    }

    /// Given an output whose qdisc holds every packet (tbf at 8 kbit with a
    /// 10 MB limit, so the qdisc itself drops nothing), its socket's send
    /// buffer fills and further copies to it are dropped and counted, while
    /// every copy to the other output still leaves and no send waits. The
    /// fast output is a dummy with no qdisc, which frees each copy at once.
    #[test]
    #[ignore]
    fn a_full_send_buffer_on_one_output_does_not_stop_the_others() {
        const N: u64 = 2000;
        let (stats, fast, slow_qdisc, elapsed) = in_netns(
            &[
                "ip link add slow0 type dummy",
                "ip addr add 10.80.0.1/24 dev slow0",
                "ip link set slow0 up",
                "tc qdisc add dev slow0 root tbf rate 8kbit burst 1600 limit 10000000",
                "ip link add fast0 type dummy",
                "ip addr add 10.81.0.1/24 dev fast0",
                "ip link set fast0 up",
            ],
            || {
                let (mut dp, _sup) = create_test_data_plane();
                let mut rule = create_test_rule("udp", "239.0.0.7", 5000);
                rule.outputs = ["slow0", "fast0"]
                    .iter()
                    .map(|i| OutputDestination {
                        group: "239.0.0.8".parse().unwrap(),
                        port: 5001,
                        interface: (*i).into(),
                        ttl: None,
                        source_ip: None,
                        dst_mac: None,
                    })
                    .collect();
                dp.add_rule(rule).unwrap();
                let fast = witness_tap("fast0");
                let packet = make_udp_packet([239, 0, 0, 7], 5000, [10, 0, 0, 1]);
                let start = Instant::now();
                for _ in 0..N {
                    recv_frame(&mut dp, &packet).unwrap();
                }
                let elapsed = start.elapsed();
                let fast = tapped(&fast).len() as u64;
                let qdisc = std::process::Command::new("tc")
                    .args(["-s", "qdisc", "show", "dev", "slow0"])
                    .output()
                    .unwrap();
                (
                    dp.stats,
                    fast,
                    String::from_utf8_lossy(&qdisc.stdout).to_string(),
                    elapsed,
                )
            },
        );
        assert_eq!(fast, N, "every copy to the free output left");
        assert!(stats.egress_full_dropped > 0, "{stats:?}");
        assert_eq!(
            stats.packets_sent + stats.egress_full_dropped,
            2 * N,
            "{stats:?}"
        );
        assert_eq!(stats.send_errors, 0, "{stats:?}");
        assert!(
            slow_qdisc.contains("dropped 0,"),
            "the qdisc dropped none: {slow_qdisc}"
        );
        assert!(
            elapsed < std::time::Duration::from_secs(2),
            "no send waited: {elapsed:?}"
        );
    }

    /// Given room for one egress socket and copies to two groups, every
    /// copy reaches its own group. The second copy to group 3 finds its
    /// socket in the map and caches it; the copy to group 4 evicts that
    /// socket, and the next socket gets its descriptor number, so a cache
    /// entry kept past the eviction would send group 3's copy to group 4.
    ///
    /// Needs CAP_NET_ADMIN and CAP_SYS_ADMIN for a private network
    /// namespace: `unshare -Urn <test binary> --ignored <name>`, or root.
    #[test]
    #[ignore]
    fn evicted_egress_sockets_are_not_used_from_the_cache() {
        let dests = std::thread::spawn(|| {
            use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
            // SAFETY: unshare(2) with a flag constant; this thread only.
            let rc = unsafe { libc::unshare(libc::CLONE_NEWNET) };
            assert_eq!(rc, 0, "unshare: {}", std::io::Error::last_os_error());
            for cmd in [
                "ip link add ev0 type dummy",
                "ip addr add 10.78.0.1/24 dev ev0",
                "ip link set ev0 up",
            ] {
                let ok = std::process::Command::new("sh")
                    .args(["-c", cmd])
                    .status()
                    .unwrap();
                assert!(ok.success(), "{cmd}");
            }
            let ifindex = socket_helpers::get_interface_index("ev0").unwrap();
            let eth_p_all = (libc::ETH_P_ALL as u16).to_be();
            // SAFETY: socket(2); the fd is owned by `tap` from here on.
            let tap = unsafe {
                let fd = libc::socket(libc::AF_PACKET, libc::SOCK_DGRAM, i32::from(eth_p_all));
                assert!(fd >= 0, "AF_PACKET: {}", std::io::Error::last_os_error());
                OwnedFd::from_raw_fd(fd)
            };
            // SAFETY: a zeroed sockaddr_ll is valid; bind reads its size.
            unsafe {
                let mut sll: libc::sockaddr_ll = std::mem::zeroed();
                sll.sll_family = libc::AF_PACKET as u16;
                sll.sll_protocol = eth_p_all;
                sll.sll_ifindex = ifindex;
                let r = libc::bind(
                    tap.as_raw_fd(),
                    (&sll as *const libc::sockaddr_ll).cast(),
                    std::mem::size_of::<libc::sockaddr_ll>() as u32,
                );
                assert_eq!(r, 0);
            }

            let (mut dp, _sup) = create_test_data_plane();
            dp.config.max_egress_sockets = 1;
            let ev0 = dp.intern(&Arc::from("ev0"));
            let body = b"copy";
            let groups = [3u8, 3, 4, 3, 4, 4, 3];
            for group in groups {
                let target = ForwardingTarget {
                    payload_offset: 0,
                    payload_len: body.len(),
                    shim: None,
                    dest_addr: format!("239.1.2.{group}:5000").parse().unwrap(),
                    iface: ev0,
                    multicast_ttl: 4,
                    source_ip: None,
                    protocol: 17,
                    egress: crate::EgressMode::Republish,
                    ttl_policy: crate::TtlPolicy::Decrement,
                    dst_mac: None,
                    tos: 0,
                };
                dp.send_target(body, &target);
            }
            assert_eq!(dp.stats.packets_sent, 7);
            assert_eq!(dp.stats.egress_sockets_evicted, 4);

            let mut dests = Vec::new();
            let mut buf = [0u8; 2048];
            while dests.len() < groups.len() {
                // SAFETY: recv writes at most buf.len() bytes into buf.
                let n = unsafe {
                    libc::recv(
                        tap.as_raw_fd(),
                        buf.as_mut_ptr().cast(),
                        buf.len(),
                        libc::MSG_DONTWAIT,
                    )
                };
                if n < 0 {
                    break;
                }
                if n >= 20 && buf[9] == 17 {
                    dests.push(buf[19]);
                }
            }
            dests
        })
        .join()
        .unwrap();
        assert_eq!(dests, [3, 3, 4, 3, 4, 4, 3]);
    }

    /// Given Republish sends queued with two TOS values and an unmarked one
    /// between them on each of the two egress socket kinds (raw ESP to a
    /// group, connected UDP to a peer), each packet leaves with its own TOS
    /// byte, read off the wire by an all-protocol packet tap. The sends of a
    /// kind share one cached socket, so the byte must travel with the send,
    /// and the unmarked one (a plain Send) must not inherit a neighbour's. The expected values
    /// are the bytes queued: an IP_TOS control message sets the whole byte
    /// of that datagram's header (ip(7); the kernel's ip_cmsg_send takes
    /// 0..=255 unmasked).
    ///
    /// Needs CAP_NET_ADMIN and CAP_SYS_ADMIN for a private network
    /// namespace: `unshare -Urn <test binary> --ignored <name>`, or root.
    #[test]
    #[ignore]
    fn republish_sends_put_their_own_tos_byte_on_the_wire() {
        let seen = std::thread::spawn(|| {
            use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
            // A network namespace of this thread's own; the `ip` children
            // fork from it and inherit it.
            // SAFETY: unshare(2) with a flag constant.
            let rc = unsafe { libc::unshare(libc::CLONE_NEWNET) };
            assert_eq!(
                rc,
                0,
                "unshare(CLONE_NEWNET): {}",
                std::io::Error::last_os_error()
            );
            for cmd in [
                "ip link add tos0 type dummy",
                "ip addr add 10.77.0.1/24 dev tos0",
                "ip link set tos0 up",
                "ip neigh add 10.77.0.2 lladdr 02:00:00:00:00:02 nud permanent dev tos0",
            ] {
                let out = std::process::Command::new("sh")
                    .args(["-c", cmd])
                    .output()
                    .unwrap();
                assert!(
                    out.status.success(),
                    "{cmd}: {}",
                    String::from_utf8_lossy(&out.stderr)
                );
            }
            let ifindex = socket_helpers::get_interface_index("tos0").unwrap();
            // ETH_P_ALL: transmitted frames reach only all-protocol taps.
            let eth_p_all = (libc::ETH_P_ALL as u16).to_be();
            // SAFETY: socket(2); the fd is owned by `tap` from here on.
            let tap = unsafe {
                let fd = libc::socket(libc::AF_PACKET, libc::SOCK_DGRAM, eth_p_all as i32);
                assert!(fd >= 0, "AF_PACKET: {}", std::io::Error::last_os_error());
                OwnedFd::from_raw_fd(fd)
            };
            // SAFETY: a zeroed sockaddr_ll is valid; bind and setsockopt read
            // only the sizes given.
            unsafe {
                let mut sll: libc::sockaddr_ll = std::mem::zeroed();
                sll.sll_family = libc::AF_PACKET as u16;
                sll.sll_protocol = eth_p_all;
                sll.sll_ifindex = ifindex;
                let rc = libc::bind(
                    tap.as_raw_fd(),
                    &sll as *const _ as *const libc::sockaddr,
                    std::mem::size_of::<libc::sockaddr_ll>() as u32,
                );
                assert_eq!(rc, 0, "bind tap: {}", std::io::Error::last_os_error());
                let tv = libc::timeval {
                    tv_sec: 0,
                    tv_usec: 200_000,
                };
                libc::setsockopt(
                    tap.as_raw_fd(),
                    libc::SOL_SOCKET,
                    libc::SO_RCVTIMEO,
                    &tv as *const _ as *const libc::c_void,
                    std::mem::size_of::<libc::timeval>() as u32,
                );
            }

            let (mut dp, _sup) = create_test_data_plane();
            let tos0 = dp.intern(&Arc::from("tos0"));
            let target = |dest: &str, protocol: u8, tos: u8, body: &[u8]| ForwardingTarget {
                payload_offset: 0,
                payload_len: body.len(),
                shim: None,
                dest_addr: dest.parse().unwrap(),
                iface: tos0,
                multicast_ttl: 4,
                source_ip: None,
                protocol,
                egress: crate::EgressMode::Republish,
                ttl_policy: crate::TtlPolicy::Decrement,
                dst_mac: None,
                tos,
            };
            let esp = [0u8, 0, 1, 0, 0, 0, 0, 1, 0xaa, 0xbb];
            for tos in [0xb9, 0x00, 0x28] {
                dp.send_target(&esp, &target("239.1.2.3:0", 50, tos, &esp));
            }
            for tos in [0xb8, 0x00, 0x48] {
                dp.send_target(b"shim", &target("10.77.0.2:45000", 17, tos, b"shim"));
            }
            assert_eq!(dp.stats.packets_sent, 6);
            assert_eq!(dp.egress_sockets.len(), 2, "one socket per output");

            let (mut esp_tos, mut udp_tos) = (Vec::new(), Vec::new());
            let mut buf = [0u8; 2048];
            for _ in 0..20 {
                // SAFETY: recv writes at most buf.len() bytes into buf.
                let n =
                    unsafe { libc::recv(tap.as_raw_fd(), buf.as_mut_ptr().cast(), buf.len(), 0) };
                if n < 0 {
                    break;
                }
                let p = &buf[..n as usize];
                if p.len() < 24 || p[0] >> 4 != 4 {
                    continue;
                }
                match p[9] {
                    50 if p[16..20] == [239, 1, 2, 3] => esp_tos.push(p[1]),
                    17 if u16::from_be_bytes([p[22], p[23]]) == 45000 => udp_tos.push(p[1]),
                    _ => {}
                }
                if esp_tos.len() + udp_tos.len() == 6 {
                    break;
                }
            }
            (esp_tos, udp_tos)
        })
        .join()
        .unwrap();

        assert_eq!(seen.0, vec![0xb9, 0x00, 0x28], "raw ESP to the group");
        assert_eq!(seen.1, vec![0xb8, 0x00, 0x48], "connected UDP to the peer");
    }
}
