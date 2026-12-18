// SPDX-License-Identifier: Apache-2.0 OR MIT
//! Unified Single-Threaded Data Plane Loop
//!
//! One thread and one io_uring per worker. The ring carries the receives:
//! the capture socket, the decap listener, the supervisor's command stream
//! and the timers. Every copy of a received packet is sent before the next
//! completion is handled.
//!
//! ## Receive
//!
//! A single-shot io_uring poll on each socket (the AF_PACKET capture socket
//! and the decap listener) says when it is readable, and the worker then
//! reads up to [`RECV_BATCH`] packets with one non-blocking `recvmmsg` into
//! its own fixed buffers. Receiving costs one system call per wakeup, not
//! one request per packet.
//!
//! One pass of the event loop reads one batch from each readable socket. A
//! full batch leaves the socket marked readable, and the loop handles its
//! other completions (commands, timers) without blocking and reads again, so
//! a capture queue that never empties cannot hold them off. A poll is armed
//! only once a batch comes back short. A multishot poll would stay armed
//! while the worker drains, and under a flood every arrival would then wake
//! it, queue task work and interrupt the worker's CPU: 15 to 18% of its CPU
//! at saturation in the 2026-10 measurements. Single-shot polls also work on
//! every kernel with io_uring.
//!
//! ## Send
//!
//! Each copy is sent with a non-blocking `send`/`sendmsg` straight from the
//! receive buffer. Encap puts its shim in a first iovec, and Forward builds
//! its Ethernet and IP headers on the stack. The kernel copies the data into
//! its own buffer before the call returns, so nothing is allocated or copied
//! per packet, and no copy sees another copy's rewrite. A send that finds its
//! socket's buffer full is dropped and counted (`egress_full_dropped`), not
//! held.

use anyhow::{Context, Result};
use io_uring::{opcode, types, EnterFlags, IoUring};
use socket2::{Domain, Protocol, Socket, Type};
use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::os::fd::{AsRawFd, FromRawFd, IntoRawFd, OwnedFd, RawFd};
use std::sync::Arc;

use crate::logging::{Facility, Logger};
use crate::supervisor::socket_helpers;
use crate::worker::packet_parser::{
    finish_offloaded_checksum, parse_packet_any_l2, ParseError, ParsedPacket, ETH_HLEN,
    VNET_HDR_LEN,
};
use crate::ForwardingRule;
use std::time::Instant;

// User data ranges for different operation types
/// `PACKET_VNET_HDR` from linux/if_packet.h. libc defines it for Linux
/// targets but not for Android, whose kernel takes the same value.
const PACKET_VNET_HDR: libc::c_int = 15;
/// `PACKET_STATISTICS` from linux/if_packet.h, likewise.
const PACKET_STATISTICS: libc::c_int = 6;

const SHUTDOWN_USER_DATA: u64 = u64::MAX;
const COMMAND_USER_DATA: u64 = u64::MAX - 1;
const CAPTURE_CHECK_USER_DATA: u64 = u64::MAX - 2;
const CAPTURE_POLL_USER_DATA: u64 = u64::MAX - 3;
const POLL_REMOVE_USER_DATA: u64 = u64::MAX - 4;
const STATS_TIMER_USER_DATA: u64 = u64::MAX - 5;
/// A decap listener's poll carries this plus the listener's generation, so a
/// completion of a replaced listener's poll is told from the current one's.
const DECAP_POLL_BASE: u64 = 1 << 32;
const DECAP_POLL_MAX: u64 = DECAP_POLL_BASE + u32::MAX as u64;
/// Packets one `recvmmsg` reads: the most one pass of the event loop relays
/// from one socket before it looks at its other completions. 64 covers a
/// 64-packet burst in one wake.
const RECV_BATCH: usize = 64;
/// Bytes per receive buffer: an Ethernet frame of a 1500-byte MTU with its
/// virtio-net header fits. The kernel truncates a longer frame, and it is
/// dropped and counted (`oversize_dropped`), not relayed short.
const RECV_BUF_LEN: usize = 2048;
/// SO_SNDBUF requested for every egress socket: the kernel doubles it, so
/// 416 KB, about 185 copies of a 1300-byte packet as the kernel charges them
/// (2304 B on veth). A full buffer drops the copy, so this is the burst a
/// slow output absorbs: nearly three receive batches. 212992 is the untuned
/// `wmem_max` of a 64-bit kernel (256 x SKB_TRUESIZE(256)), the most a
/// worker running as nobody can set there; a 32-bit kernel's default is
/// lower and clamps the request to it.
const EGRESS_SNDBUF: usize = 212_992;
/// How often a capture socket that reported ENETDOWN is checked for having
/// lost its device, until it receives a frame again.
const CAPTURE_CHECK_INTERVAL: std::time::Duration = std::time::Duration::from_secs(1);
const ETHERNET_HEADER_LEN: usize = 14;
/// The longest IPv4 header (IHL 15).
const MAX_IPV4_HEADER_LEN: usize = 60;
/// The two ECN bits of an IPv4 TOS byte (RFC 3168).
const ECN_MASK: u8 = 0x03;

/// A copy `send_target` sent (or tried to), as the tests see it.
#[cfg(test)]
#[derive(Debug, Clone)]
struct SentCopy {
    /// The bytes after the IP header the kernel builds: the shim and
    /// payload for Republish and Encap, the IP packet for Forward
    payload: Vec<u8>,
    dest_addr: SocketAddr,
    interface_name: Arc<str>,
    protocol: u8,
    egress: crate::EgressMode,
    tos: u8,
}

/// Metadata about where to forward a packet
struct ForwardingTarget {
    payload_offset: usize,
    payload_len: usize,
    /// Encap: the shim sent ahead of the payload slice. None for every
    /// other target.
    shim: Option<[u8; crate::ENCAP_SHIM_LEN]>,
    dest_addr: SocketAddr,
    iface: IfaceId,
    multicast_ttl: u8,
    /// Explicit source IP for egress, if specified in the rule
    source_ip: Option<Ipv4Addr>,
    /// IP protocol number (17 = UDP, 50 = ESP)
    protocol: u8,
    /// Egress mode for this target
    egress: crate::EgressMode,
    /// TTL policy for this target
    ttl_policy: crate::TtlPolicy,
    /// Explicit destination MAC for Forward mode (bypasses RFC 1112 derivation)
    dst_mac: Option<[u8; 6]>,
    /// TOS byte of a Republish send's IP header; Forward sends the frame's
    /// own header and ignores it
    tos: u8,
}

/// Configuration for the unified data plane
#[derive(Debug, Clone)]
pub struct UnifiedConfig {
    /// io_uring queue depth
    pub queue_depth: u32,
    /// Track statistics
    pub track_stats: bool,
    /// Stats reporting interval in milliseconds (default: 10000ms = 10 seconds)
    pub stats_interval_ms: u64,
    /// Maximum number of forwarding rules (0 = unlimited, default: 10000)
    pub max_rules: usize,
    /// Maximum number of flow counters to track (0 = unlimited, default: 100000)
    pub max_flow_counters: usize,
    /// Maximum number of cached egress sockets (0 = unlimited, default: 10000)
    pub max_egress_sockets: usize,
    /// TTL for outgoing multicast packets (default: 1)
    pub multicast_ttl: u8,
}

impl Default for UnifiedConfig {
    fn default() -> Self {
        // Get stats interval from environment, default to 10000ms (10 seconds)
        // This matches the ARCHITECTURE.md specification for periodic stats reporting.
        // Set MCR_STATS_INTERVAL_MS=100 for faster reporting in tests.
        let stats_interval_ms = std::env::var("MCR_STATS_INTERVAL_MS")
            .ok()
            .and_then(|v| v.parse().ok())
            .unwrap_or(10000);

        Self {
            queue_depth: 1024, // Increased from 128 for high throughput (300k+ pps)
            track_stats: true,
            stats_interval_ms, // Configurable via MCR_STATS_INTERVAL_MS (default: 10000ms)
            max_rules: 10_000, // Reasonable limit for forwarding rules
            max_flow_counters: 100_000, // Track up to 100k unique flows
            max_egress_sockets: 10_000, // Cache up to 10k egress sockets
            multicast_ttl: std::env::var("MCR_MULTICAST_TTL")
                .ok()
                .and_then(|v| v.parse().ok())
                .unwrap_or(1),
        }
    }
}

#[derive(Debug, Clone, Default, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(default)]
pub struct UnifiedStats {
    pub packets_received: u64,
    pub packets_sent: u64,
    pub recv_errors: u64,
    pub send_errors: u64,
    pub bytes_received: u64,
    pub bytes_sent: u64,
    pub rules_matched: u64,
    pub rules_not_matched: u64,
    pub packets_filtered: u64,  // Non-UDP packets (ARP, IPv6, TCP, etc.)
    pub fragments_dropped: u64, // IPv4 fragments: not reassembled or relayed
    pub stats_pipe_errors: u64, // Stats reports not delivered: write error, or the reader lagged
    // Capacity metrics
    pub rules_rejected: u64,         // Rules rejected due to max_rules limit
    pub flow_counters_evicted: u64,  // Flow counters evicted due to max_flow_counters limit
    pub egress_sockets_evicted: u64, // Egress sockets evicted due to max_egress_sockets limit
    pub esp_not_matched_logged: u64, // Diagnostic: count of logged not-matched ESP packets
    pub rules_default_dropped: u64,  // Packets matched by empty-output rules (intentional drops)
    pub ttl_expired_dropped: u64, // Packets dropped because TTL reached 0 (Forward mode + Decrement)
    // Encap/decap (D27: every drop counted)
    pub encap_packets: u64,       // Captured packets matched by an encap rule
    pub encap_mtu_dropped: u64,   // Encap outputs skipped: shim+frame exceeds egress MTU
    pub decap_packets: u64,       // Shim datagrams successfully decapsulated
    pub decap_bad_shim: u64,      // Shim datagrams dropped: bad magic/version/length
    pub egress_full_dropped: u64, // Copies dropped: send buffer full, or (Forward) the qdisc dropped it
    pub oversize_dropped: u64,    // Received frames dropped: longer than a receive buffer
    pub capture_dropped: u64,     // Frames the kernel dropped: the capture socket's queue was full
}

/// Per-flow counters for stats reporting
#[derive(Debug, Clone, Default)]
struct FlowCounters {
    packets_relayed: u64,
    bytes_relayed: u64,
    // Snapshot values for rate calculation
    last_packets: u64,
    last_bytes: u64,
    last_snapshot_time: Option<Instant>,
}

/// rustc's FxHash: one rotate, xor and multiply per word. On the few-word
/// keys of the per-packet lookups, replacing the std SipHash with it took
/// hashing from about 7% of a relaying worker's CPU to 3% (2026-10 profile).
/// It does not resist chosen collisions, so it keys only maps whose entries
/// come from the rules and their outputs. Under a wildcard-port rule the
/// packet chooses part of the `flow_counters` and `egress_sockets` keys:
/// those use [`SeededMap`].
#[derive(Default, Clone, Copy)]
struct FxHasher {
    hash: u64,
}

impl FxHasher {
    #[inline]
    fn add(&mut self, word: u64) {
        self.hash = (self.hash.rotate_left(5) ^ word).wrapping_mul(0x51_7c_c1_b7_27_22_0a_95);
    }
}

impl std::hash::Hasher for FxHasher {
    #[inline]
    fn write(&mut self, bytes: &[u8]) {
        let (chunks, rest) = bytes.as_chunks::<8>();
        for c in chunks {
            self.add(u64::from_le_bytes(*c));
        }
        if !rest.is_empty() {
            let mut b = [0u8; 8];
            b[..rest.len()].copy_from_slice(rest);
            self.add(u64::from_le_bytes(b));
        }
    }
    #[inline]
    fn write_u8(&mut self, i: u8) {
        self.add(u64::from(i));
    }
    #[inline]
    fn write_u16(&mut self, i: u16) {
        self.add(u64::from(i));
    }
    #[inline]
    fn write_u32(&mut self, i: u32) {
        self.add(u64::from(i));
    }
    #[inline]
    fn write_u64(&mut self, i: u64) {
        self.add(i);
    }
    #[inline]
    fn write_usize(&mut self, i: usize) {
        self.add(i as u64);
    }
    #[inline]
    fn finish(&self) -> u64 {
        self.hash
    }
}

type FastMap<K, V> = HashMap<K, V, std::hash::BuildHasherDefault<FxHasher>>;

/// std's randomly keyed SipHash, run once over the key's bytes in `finish`
/// instead of once per field. On the egress socket key that costs about 200
/// instructions a copy more than FxHash, against about 490 for SipHash fed
/// field by field (fan-out 8, 2026-10). Keys longer than the buffer stream
/// through.
struct PackedSip {
    sip: std::collections::hash_map::DefaultHasher,
    buf: [u8; 48],
    len: usize,
}

impl std::hash::Hasher for PackedSip {
    #[inline]
    fn write(&mut self, bytes: &[u8]) {
        let end = self.len + bytes.len();
        if end <= self.buf.len() {
            self.buf[self.len..end].copy_from_slice(bytes);
            self.len = end;
        } else {
            self.sip.write(&self.buf[..self.len]);
            self.sip.write(bytes);
            self.len = 0;
        }
    }
    #[inline]
    fn finish(&self) -> u64 {
        let mut sip = self.sip.clone();
        sip.write(&self.buf[..self.len]);
        sip.finish()
    }
}

#[derive(Clone, Default)]
struct PackedSipState(std::collections::hash_map::RandomState);

impl std::hash::BuildHasher for PackedSipState {
    type Hasher = PackedSip;
    #[inline]
    fn build_hasher(&self) -> PackedSip {
        PackedSip {
            sip: self.0.build_hasher(),
            buf: [0; 48],
            len: 0,
        }
    }
}

type SeededMap<K, V> = HashMap<K, V, PackedSipState>;

/// A flow: (source, group, protocol, port) of the captured packet.
type FlowKey = (Ipv4Addr, Ipv4Addr, u8, u16);

/// Egress sockets kept in [`UnifiedDataPlane::sock_cache`].
const SOCK_CACHE_LEN: usize = 16;

/// Add to a flow's counters. When the table holds `max` flows (0: no
/// limit), a new flow first evicts the tenth of the flows with the fewest
/// packets. One scan frees room for many new flows, so the cost for each
/// new flow is constant.
fn add_flow(
    flows: &mut SeededMap<FlowKey, FlowCounters>,
    evicted: &mut u64,
    max: usize,
    key: FlowKey,
    packets: u64,
    bytes: u64,
) {
    if max > 0 && flows.len() >= max && !flows.contains_key(&key) {
        *evicted += evict_fewest_packets(flows, (flows.len() / 10).max(1));
    }
    let counter = flows.entry(key).or_default();
    counter.packets_relayed += packets;
    counter.bytes_relayed += bytes;
}

/// Remove `n` flows with the fewest packets. Returns the number removed.
fn evict_fewest_packets(flows: &mut SeededMap<FlowKey, FlowCounters>, n: usize) -> u64 {
    let n = n.min(flows.len());
    if n == 0 {
        return 0;
    }
    let mut counts: Vec<u64> = flows.values().map(|c| c.packets_relayed).collect();
    let (_, &mut threshold, _) = counts.select_nth_unstable(n - 1);
    // Remove the flows below the threshold first, then flows at it, so that
    // exactly `n` go when several flows share the threshold count.
    let below = counts.iter().filter(|&&c| c < threshold).count();
    let mut at_threshold = n - below;
    flows.retain(|_, c| {
        if c.packets_relayed < threshold {
            false
        } else if c.packets_relayed == threshold && at_threshold > 0 {
            at_threshold -= 1;
            false
        } else {
            true
        }
    });
    n as u64
}

/// Key for the egress socket cache: (interface, dest_addr, ttl, source_ip, protocol)
type EgressSocketKey = (IfaceId, SocketAddr, u8, Ipv4Addr, u8);

/// Index of an output interface in the worker's interface table.
type IfaceId = u32;

/// An output interface the worker has seen, by [`IfaceId`], with what it
/// has resolved about it. Names are interned when a rule is installed and
/// kept: a worker sees few distinct interfaces.
struct Iface {
    name: Arc<str>,
    /// Source address for Republish and encap sends without an explicit one.
    ip: Option<Ipv4Addr>,
    /// Forward egress: ifindex and MAC.
    info: Option<(i32, [u8; 6])>,
    /// Encap oversize guard: the MTU (None when it cannot be read), once read.
    mtu: Option<Option<u16>>,
}

impl Iface {
    fn forget_resolved(&mut self) {
        self.ip = None;
        self.info = None;
        self.mtu = None;
    }
}

/// A rule as the worker holds it, with the interface id of each output in
/// output order, so a packet's copies carry an id instead of the name:
/// cloning and dropping an `Arc` name per copy, and hashing it for the
/// socket and address lookups, was most of a copy's user-space cost
/// (2026-10 profile).
struct Installed {
    rule: ForwardingRule,
    ifaces: Box<[IfaceId]>,
}

/// Unified single-threaded data plane loop
/// `ARPHRD_NONE` — a layerless interface with no L2 header (e.g. a WireGuard
/// `wg-*` interface presented to the routing namespace). On such interfaces
/// AF_PACKET `SOCK_RAW` delivers captured packets starting at the IP header.
const ARPHRD_NONE: u32 = 0xFFFE; // 65534

/// L2 header length implied by an interface's ARPHRD type: `0` for a layerless
/// (`ARPHRD_NONE`) interface, [`ETH_HLEN`] otherwise.
fn l2_header_len_for_arphrd(arphrd: u32) -> usize {
    if arphrd == ARPHRD_NONE {
        0
    } else {
        ETH_HLEN
    }
}

/// ARPHRD type of the interface an AF_PACKET socket is bound to, read from the
/// socket itself via `getsockname` (`sockaddr_ll.sll_hatype`). Returns `None`
/// if the socket is not a bound AF_PACKET socket or the call fails.
///
/// This is deliberately *not* a `/sys/class/net/<iface>/type` read: a mcrd
/// worker enters its interface's network namespace via `setns(CLONE_NEWNET)` while
/// keeping the host mount namespace, so sysfs still reflects the host netns and
/// the interface's entry is absent (`ENOENT`). `getsockname` queries the socket's
/// own netns, so it reports the correct type for the exact device being
/// captured, independent of the mount namespace.
fn arphrd_of_bound_socket(fd: RawFd) -> Option<u32> {
    bound_packet_addr(fd).map(|a| a.sll_hatype as u32)
}

/// `getsockname` of a bound AF_PACKET socket, or `None` if `fd` is not one or
/// the call fails.
fn bound_packet_addr(fd: RawFd) -> Option<libc::sockaddr_ll> {
    // SAFETY: an all-zero sockaddr_ll is valid; getsockname fills it and writes
    // the actual address length back into `len`.
    let mut addr: libc::sockaddr_ll = unsafe { std::mem::zeroed() };
    let mut len = std::mem::size_of::<libc::sockaddr_ll>() as libc::socklen_t;
    let r = unsafe { libc::getsockname(fd, &mut addr as *mut _ as *mut libc::sockaddr, &mut len) };
    if r != 0 || addr.sll_family != libc::AF_PACKET as u16 {
        return None;
    }
    Some(addr)
}

/// L2 header length to assume when parsing packets captured on `socket`, a bound
/// AF_PACKET capture socket. Derived from the socket's ARPHRD type (see
/// [`arphrd_of_bound_socket`]). Defaults to Ethernet on any error so an
/// unreadable type never silently mis-parses a normal interface.
fn l2_header_len_for_socket(socket: &Socket) -> usize {
    arphrd_of_bound_socket(socket.as_raw_fd())
        .map(l2_header_len_for_arphrd)
        .unwrap_or(ETH_HLEN)
}

pub struct UnifiedDataPlane {
    ring: IoUring,
    wait_flags: u32,
    recv_batch: RecvBatch,
    capture_poll_armed: bool,
    // Readable as last seen: a poll completion, or a full batch read.
    capture_readable: bool,
    // The capture socket's receive ring, or None to read it with recvmmsg.
    rx_ring: Option<super::rx_ring::RxRing>,
    // Packets queued on the capture socket before its ring was set up; the
    // ring never sees them, so they are read with recvmmsg first.
    queued_before_ring: bool,
    decap_poll_armed: bool,
    decap_readable: bool,
    // Bumped whenever the decap listener is replaced or closed.
    decap_generation: u32,

    // Fragmented ESP datagrams awaiting their remaining fragments.
    esp_reassembly: super::esp_reassembly::EspReassembler,

    // Interface this worker captures on, and the ifindex its capture socket
    // was bound to at startup. The pair stops matching when the interface is
    // deleted, or re-created under the same name with another ifindex.
    interface_name: String,
    bound_ifindex: i32,

    // Set by ENETDOWN on the capture socket while its interface still has
    // the bound ifindex, cleared by the next frame received. While set, the
    // socket is checked every CAPTURE_CHECK_INTERVAL (see
    // `capture_socket_bound`); `capture_check_ts` is the timeout the check
    // waits on, kept here until the ring has read it.
    capture_down: bool,
    capture_check_armed: bool,
    capture_check_ts: types::Timespec,

    // Whether each received frame is preceded by a virtio_net_hdr
    // (PACKET_VNET_HDR), which says when the sender left the L4 checksum to
    // offload. Such a frame is finished before it is relayed.
    vnet_hdr: bool,

    // L2 header length for the bound interface: ETH_HLEN (14) for Ethernet
    // interfaces, 0 for layerless (ARPHRD_NONE) interfaces such as WireGuard, where
    // captured packets carry no Ethernet header. Drives the ingress parse offset.
    l2_header_len: usize,

    // Ingress
    recv_socket: Socket,
    // Decap listener: a bound UDP socket on the shim port. Required when
    // the wrapped datagram is itself carried inside IPsec ESP (an xfrm
    // policy on the link): the kernel decrypts and delivers the inner
    // UDP through the socket layer, ABOVE the AF_PACKET tap — a packet socket
    // never sees it. (port, socket).
    decap_socket: Option<(u16, Socket)>,
    /// The sized, unbound listener made before the worker dropped
    /// privileges; the first decap port binds it.
    decap_spare: Option<OwnedFd>,

    // Forwarding rules keyed by (input_source, input_group, input_protocol, input_port).
    // input_source=None for source-agnostic rules; Some(ip) for per-source rules.
    rules: FastMap<RuleKey, Installed>,

    // Encap rules, keyed identically but stored separately: an encap
    // rule COEXISTS with the normal ESP relay rule for the same capture tuple
    // (a node at an NBMA boundary forwards the group natively AND wraps copies for
    // unicast-only neighbours), so both must fire for one packet — a shared
    // map would clobber one with the other. Several encap rules can share a
    // key (the same flow wrapped toward different interfaces); every one
    // wraps, so each key holds a list.
    encap_rules: FastMap<RuleKey, Vec<Installed>>,

    // Output interfaces by IfaceId, and their ids by name.
    ifaces: Vec<Iface>,
    iface_ids: FastMap<Arc<str>, IfaceId>,

    // Per-flow counters for stats reporting (keyed by input_source,
    // input_group, input_protocol, input_port)
    flow_counters: SeededMap<FlowKey, FlowCounters>,
    // Packets and bytes of the last packet's flow not yet added to
    // `flow_counters`: consecutive packets of one flow cost one hash, not
    // one each. Added when the flow changes and before counters are read.
    flow_pending: Option<(FlowKey, u64, u64)>,

    // Egress (keyed by interface, dest, TTL, source_ip, protocol)
    // Value: the socket and the ifindex of the device it is bound to.
    egress_sockets: SeededMap<EgressSocketKey, (OwnedFd, i32)>,
    // The first SOCK_CACHE_LEN keys found in `egress_sockets`, with their
    // descriptor and ifindex, searched before it: comparing a few keys costs
    // less than hashing one with SipHash. Emptied whenever the map changes.
    sock_cache: Vec<(EgressSocketKey, RawFd, i32)>,
    // Per-output AF_PACKET sockets for Forward-mode sends (keyed by ifindex).
    // Each socket is bound to its output interface so send() targets that interface.
    forward_sockets: FastMap<i32, OwnedFd>,
    // Count Forward ESP packets per (SPI, src_ip, dst_ip) for diagnostics.
    // SipHash: packets alone choose these keys.
    forward_esp_counts: HashMap<(u32, u32, u32), u64>,

    // Control
    shutdown_requested: bool,
    cmd_stream_fd: OwnedFd,
    cmd_buffer: Vec<u8>,
    cmd_reader: crate::worker::command_reader::CommandReader,

    // Pre-allocated scratch buffers for hot-path loops (avoid per-iteration heap alloc)
    completions: Vec<(u64, i32)>,
    targets: Vec<ForwardingTarget>,

    // Stats and config
    config: UnifiedConfig,
    stats: UnifiedStats,
    logger: Logger,
    start_time: Instant,
    last_stats_time: Instant,
    /// The counters as last pushed; while `stats` differs, a timeout is
    /// armed for when the next push is due, so a worker that falls quiet
    /// still reports them. Pushes otherwise ride on packets.
    pushed_stats: UnifiedStats,
    stats_timer_armed: bool,
    stats_timer_ts: types::Timespec,

    // Stats pipe for reporting to supervisor (FD 4), written without waiting
    stats_pipe: Option<super::stats_writer::StatsWriter>,

    #[cfg(test)]
    sent: Vec<SentCopy>,
}

/// Rule storage key: (input_source, input_group, input_protocol, input_port).
/// `input_source` is None for source-agnostic rules, Some(ip) for per-source rules.
type RuleKey = (Option<Ipv4Addr>, Ipv4Addr, u8, u16);

/// Six-tier rule lookup: source-specific before source-agnostic at each tier.
///
/// Returns the matching entry, or None if no rule matches. Priority:
/// 1. Source-specific exact:    (Some(src), dst, proto, port)
/// 2. Source-agnostic exact:    (None, dst, proto, port)
/// 3. Source-specific wildcard: (Some(src), dst, proto, 0)
/// 4. Source-agnostic wildcard: (None, dst, proto, 0)
/// 5. Source-specific default:  (Some(src), 0.0.0.0, proto, 0)
/// 6. Source-agnostic default:  (None, 0.0.0.0, proto, 0)
fn lookup_rule<V, S: std::hash::BuildHasher>(
    rules: &HashMap<RuleKey, V, S>,
    src_ip: Ipv4Addr,
    dst_ip: Ipv4Addr,
    protocol: u8,
    port: u16,
) -> Option<&V> {
    let src = Some(src_ip);
    // Tier 1: exact match
    rules
        .get(&(src, dst_ip, protocol, port))
        .or_else(|| rules.get(&(None, dst_ip, protocol, port)))
        // Tier 2: wildcard port
        .or_else(|| rules.get(&(src, dst_ip, protocol, 0)))
        .or_else(|| rules.get(&(None, dst_ip, protocol, 0)))
        // Tier 3: wildcard destination with explicit port (decap
        // rules match the shim port on any local destination address)
        .or_else(|| rules.get(&(src, Ipv4Addr::UNSPECIFIED, protocol, port)))
        .or_else(|| rules.get(&(None, Ipv4Addr::UNSPECIFIED, protocol, port)))
        // Tier 4: protocol default
        .or_else(|| rules.get(&(src, Ipv4Addr::UNSPECIFIED, protocol, 0)))
        .or_else(|| rules.get(&(None, Ipv4Addr::UNSPECIFIED, protocol, 0)))
}

impl UnifiedDataPlane {
    /// Create a new UnifiedDataPlane using a pre-configured AF_PACKET socket.
    ///
    /// This is the preferred constructor for privilege separation. The supervisor
    /// creates the AF_PACKET socket with CAP_NET_RAW privileges, configures it
    /// (binds to interface, sets PACKET_FANOUT), and passes the FD to the worker.
    /// The worker can then drop all privileges.
    ///
    /// # Arguments
    /// * `interface_name` - Network interface name (used for IP lookups, not socket binding)
    /// * `config` - Configuration for queue depth, batch sizes, etc.
    /// * `cmd_stream_fd` - FD for receiving commands from supervisor
    /// * `af_packet_fd` - Pre-configured AF_PACKET socket FD from supervisor
    /// * `logger` - Logger instance
    pub fn new_with_socket(
        interface_name: &str,
        config: UnifiedConfig,
        cmd_stream_fd: OwnedFd,
        af_packet_fd: OwnedFd,
        logger: Logger,
    ) -> Result<Self> {
        // Convert the pre-configured AF_PACKET FD to a Socket
        // SAFETY: The supervisor created and configured this socket, we're taking ownership
        let recv_socket = unsafe { Socket::from_raw_fd(af_packet_fd.into_raw_fd()) };

        Self::new_internal(interface_name, config, cmd_stream_fd, recv_socket, logger)
    }

    /// Internal constructor.
    fn new_internal(
        interface_name: &str,
        config: UnifiedConfig,
        cmd_stream_fd: OwnedFd,
        recv_socket: Socket,
        logger: Logger,
    ) -> Result<Self> {
        // Open stats pipe for writing stats to supervisor
        // Only available for data plane workers (not in testing mode)
        // FD is passed via MCR_STATS_PIPE_FD environment variable for security
        let stats_pipe = {
            #[cfg(not(feature = "testing"))]
            {
                use nix::fcntl::{fcntl, FcntlArg};
                use std::os::fd::{BorrowedFd, FromRawFd};

                // Read stats pipe FD from environment variable (secure FD passing)
                if let Ok(fd_str) = std::env::var("MCR_STATS_PIPE_FD") {
                    if let Ok(stats_fd) = fd_str.parse::<i32>() {
                        // Validate FD exists before using it
                        let borrowed_fd = unsafe { BorrowedFd::borrow_raw(stats_fd) };
                        match fcntl(borrowed_fd, FcntlArg::F_GETFD) {
                            Ok(_) => {
                                // FD is valid, open it as a File
                                // SAFETY: FD is valid (we just checked), and supervisor gave us ownership
                                let pipe = unsafe { std::fs::File::from_raw_fd(stats_fd) };
                                super::stats_writer::StatsWriter::new(pipe).ok()
                            }
                            Err(_) => None, // FD is invalid
                        }
                    } else {
                        None // Failed to parse FD number
                    }
                } else {
                    None // No stats pipe FD provided (control plane worker or testing)
                }
            }
            #[cfg(feature = "testing")]
            None
        };

        // Detect the bound interface's L2 framing once, from the capture socket
        // itself. A layerless interface (ARPHRD_NONE, e.g. WireGuard) delivers
        // captured packets with no Ethernet header, so the ingress parser must
        // read IP from byte 0. The type is read via getsockname on the bound
        // socket — not sysfs — because the worker's netns (setns'd to the
        // interface's namespace) is not reflected in the shared host mount
        // namespace's /sys.
        let l2_header_len = l2_header_len_for_socket(&recv_socket);
        let bound_ifindex = bound_packet_addr(recv_socket.as_raw_fd()).map_or(0, |a| a.sll_ifindex);
        logger.info(
            Facility::DataPlane,
            &format!(
                "interface {interface_name}: ingress L2 offset {l2_header_len} ({})",
                if l2_header_len == 0 {
                    "layerless / ARPHRD_NONE"
                } else {
                    "ethernet"
                }
            ),
        );

        let vnet_hdr = bound_ifindex != 0 && {
            let on: libc::c_int = 1;
            // SAFETY: `on` outlives the call and its size is passed.
            let r = unsafe {
                libc::setsockopt(
                    recv_socket.as_raw_fd(),
                    libc::SOL_PACKET,
                    PACKET_VNET_HDR,
                    &on as *const _ as *const libc::c_void,
                    std::mem::size_of::<libc::c_int>() as libc::socklen_t,
                )
            };
            if r < 0 {
                logger.warning(
                    Facility::DataPlane,
                    &format!(
                        "interface {interface_name}: PACKET_VNET_HDR failed ({}); \
                         frames whose sender offloads the checksum are relayed unfinished",
                        std::io::Error::last_os_error()
                    ),
                );
            }
            r == 0
        };

        let ring = IoUring::new(config.queue_depth)?;
        let wait_flags = wait_flags(&ring);
        let mut unified = Self {
            ring,
            wait_flags,
            recv_batch: RecvBatch::new(),
            capture_poll_armed: false,
            capture_readable: false,
            decap_poll_armed: false,
            decap_readable: false,
            decap_generation: 0,
            esp_reassembly: Default::default(),
            rx_ring: None,
            queued_before_ring: false,
            flow_pending: None,
            sock_cache: Vec::with_capacity(SOCK_CACHE_LEN),
            interface_name: interface_name.to_string(),
            bound_ifindex,
            capture_down: false,
            capture_check_armed: false,
            capture_check_ts: types::Timespec::from(CAPTURE_CHECK_INTERVAL),
            vnet_hdr,
            l2_header_len,
            recv_socket,
            decap_socket: None,
            decap_spare: None,
            rules: FastMap::default(),
            encap_rules: FastMap::default(),
            ifaces: Vec::new(),
            iface_ids: FastMap::default(),
            flow_counters: SeededMap::default(),
            egress_sockets: SeededMap::default(),
            forward_sockets: FastMap::default(),
            forward_esp_counts: HashMap::new(),
            shutdown_requested: false,
            cmd_stream_fd,
            cmd_buffer: vec![0u8; 4096],
            cmd_reader: crate::worker::command_reader::CommandReader::new(),
            completions: Vec::new(),
            targets: Vec::new(),
            config,
            stats: UnifiedStats::default(),
            logger,
            start_time: Instant::now(),
            last_stats_time: Instant::now(),
            pushed_stats: UnifiedStats::default(),
            stats_timer_armed: false,
            stats_timer_ts: types::Timespec::new(),
            stats_pipe,
            #[cfg(test)]
            sent: Vec::new(),
        };

        // Submit initial command read
        match super::rx_ring::RxRing::new(unified.recv_socket.as_raw_fd()) {
            Ok(ring) => {
                unified.rx_ring = Some(ring);
                unified.queued_before_ring = true;
                unified.logger.info(
                    Facility::DataPlane,
                    &format!(
                        "capture: receive ring of {} frames of {} bytes",
                        super::rx_ring::FRAMES,
                        super::rx_ring::FRAME_SIZE
                    ),
                );
            }
            Err(e) => unified.logger.warning(
                Facility::DataPlane,
                &format!("capture: no receive ring ({e}); reading with recvmmsg"),
            ),
        }
        unified.submit_command_read()?;
        unified.ring.submit()?;

        Ok(unified)
    }

    /// Add a forwarding rule
    pub fn add_rule(&mut self, rule: ForwardingRule) -> Result<()> {
        let key: RuleKey = (
            rule.input_source,
            rule.input_group,
            rule.input_protocol,
            rule.input_port,
        );

        if matches!(
            rule.egress,
            crate::EgressMode::Decap | crate::EgressMode::Encap { .. }
        ) {
            self.logger.info(
                Facility::DataPlane,
                &format!(
                    "rule installed: if={} {:?} key={:?}",
                    self.interface_name, rule.egress, key
                ),
            );
        }

        // Check capacity (if limit is set and key doesn't already exist)
        if self.config.max_rules > 0
            && !self.rules.contains_key(&key)
            && self.rules.len() >= self.config.max_rules
        {
            self.stats.rules_rejected += 1;
            return Err(anyhow::anyhow!(
                "Cannot add rule: max_rules limit ({}) reached",
                self.config.max_rules
            ));
        }

        if matches!(rule.egress, crate::EgressMode::Encap { .. }) {
            self.insert_encap_rule(key, rule);
        } else {
            let is_decap = matches!(rule.egress, crate::EgressMode::Decap);
            let port = rule.input_port;
            let installed = self.install(rule);
            self.rules.insert(key, installed);
            if is_decap {
                self.ensure_decap_socket(port);
            }
        }
        Ok(())
    }

    /// Open (or keep) the decap UDP listener on `port`, the one path that
    /// unwraps: it receives the wrappers addressed to this host, including
    /// those the kernel delivers after decrypting an IPsec packet, which a
    /// capture socket never sees. A bind failure is logged, not fatal (D26),
    /// and leaves the rule unwrapping nothing until a later rule change
    /// binds it.
    fn ensure_decap_socket(&mut self, port: u16) {
        if let Some((p, _)) = &self.decap_socket {
            if *p == port {
                return;
            }
        }
        let (sock, from_spare) = match self.decap_spare.take() {
            Some(fd) => (Socket::from(fd), true),
            None => {
                self.logger.warning(
                    Facility::DataPlane,
                    &format!(
                        "decap listener: if={} port={}: no pre-sized listener left; \
                         its receive queue is clamped to net.core.rmem_max",
                        self.interface_name, port
                    ),
                );
                match socket_helpers::decap_listener_socket() {
                    Ok(fd) => (Socket::from(fd), false),
                    Err(e) => {
                        self.logger.error(
                            Facility::DataPlane,
                            &format!(
                                "decap listener: if={} port={}: {e}; nothing unwraps",
                                self.interface_name, port
                            ),
                        );
                        return;
                    }
                }
            }
        };
        // Scoped to this worker's interface, so a wrapper is unwrapped by
        // the worker of the interface it arrived on.
        let bound = sock
            .bind_device(Some(self.interface_name.as_bytes()))
            .and_then(|()| sock.bind(&SocketAddr::new(Ipv4Addr::UNSPECIFIED.into(), port).into()));
        let sock = match bound {
            Ok(()) => Ok(sock),
            Err(e) => {
                // Keep the sized listener for the next attempt.
                if from_spare {
                    self.decap_spare = Some(sock.into());
                }
                Err(e)
            }
        };
        match sock {
            Ok(sock) => {
                self.logger.info(
                    Facility::DataPlane,
                    &format!(
                        "decap listener bound: if={} port={}",
                        self.interface_name, port
                    ),
                );
                self.retire_decap_poll();
                self.decap_socket = Some((port, sock));
            }
            Err(e) => {
                self.logger.error(
                    Facility::DataPlane,
                    &format!(
                        "decap listener bind failed: if={} port={}: {e}; nothing unwraps",
                        self.interface_name, port
                    ),
                );
            }
        }
    }

    /// Hand the data plane its pre-sized decap listener.
    pub fn set_decap_listener(&mut self, fd: Option<OwnedFd>) {
        self.decap_spare = fd;
    }

    /// Bind the decap listener when a Decap rule names a port.
    fn reconcile_decap_socket(&mut self) {
        let port = self
            .rules
            .values()
            .find(|r| matches!(r.rule.egress, crate::EgressMode::Decap))
            .map(|r| r.rule.input_port);
        // The listener stays bound with no rule left: it cannot be sized
        // again once the worker has dropped privileges. Scoped to this
        // interface, it takes no wrapper meant for another worker, and
        // `handle_decap_datagram` drops what arrives without a rule.
        if let Some(p) = port {
            self.ensure_decap_socket(p);
        }
    }

    /// Remove a rule by id. Idempotent: removing an already-absent rule is
    /// `Ok(false)`, not an error — the supervisor
    /// broadcasts removes defensively, so every worker after the first that
    /// drops the rule sees an absent id, and an error arm here put an
    /// error-level line in the log for each of them. `Ok(true)` = removed now.
    pub fn remove_rule(&mut self, rule_id: &str) -> Result<bool> {
        // Find the rule by rule_id (either map)
        let key_to_remove = self
            .rules
            .iter()
            .find(|(_, installed)| installed.rule.rule_id == rule_id)
            .map(|(key, _)| *key);
        if let Some(key) = key_to_remove {
            self.rules.remove(&key);
            self.reconcile_decap_socket();
            return Ok(true);
        }
        for (key, rules) in self.encap_rules.iter_mut() {
            if let Some(i) = rules.iter().position(|r| r.rule.rule_id == rule_id) {
                rules.remove(i);
                if rules.is_empty() {
                    let key = *key;
                    self.encap_rules.remove(&key);
                }
                return Ok(true);
            }
        }
        Ok(false)
    }

    /// Add an encap rule beside any others with the same key; one with the
    /// same id is replaced.
    fn insert_encap_rule(&mut self, key: RuleKey, rule: ForwardingRule) {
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

    /// `rule` with the id of each output's interface.
    fn install(&mut self, rule: ForwardingRule) -> Installed {
        let ifaces = rule
            .outputs
            .iter()
            .map(|o| self.intern(&o.interface))
            .collect();
        Installed { rule, ifaces }
    }

    /// The id of the interface `name`, given one if it has none.
    fn intern(&mut self, name: &Arc<str>) -> IfaceId {
        if let Some(&id) = self.iface_ids.get(&**name) {
            return id;
        }
        let id = self.ifaces.len() as IfaceId;
        self.ifaces.push(Iface {
            name: Arc::clone(name),
            ip: None,
            info: None,
            mtu: None,
        });
        self.iface_ids.insert(Arc::clone(name), id);
        id
    }

    /// Rebuild the tap's BPF filter from the current rules, so the kernel
    /// copies only frames a rule can use (see `tap_filter`).
    fn refresh_tap_filter(&mut self) {
        let prog = super::tap_filter::program(
            self.rules
                .values()
                .chain(self.encap_rules.values().flatten())
                .map(|installed| &installed.rule),
        );
        if let Err(e) = super::tap_filter::attach(self.recv_socket.as_raw_fd(), &prog) {
            self.logger.warning(
                Facility::DataPlane,
                &format!("Tap filter not updated, previous one stays: {}", e),
            );
        }
    }

    pub fn sync_rules(&mut self, rules: Vec<ForwardingRule>) -> Result<()> {
        // Check if new ruleset exceeds capacity
        if self.config.max_rules > 0 && rules.len() > self.config.max_rules {
            self.stats.rules_rejected += (rules.len() - self.config.max_rules) as u64;
            return Err(anyhow::anyhow!(
                "Cannot sync rules: {} rules exceeds max_rules limit ({})",
                rules.len(),
                self.config.max_rules
            ));
        }

        // Atomically replace entire ruleset. Forget what was resolved about
        // each interface so stale ifindex/MAC/IP/MTU values are re-resolved
        // for the new ruleset. Sockets are kept: one made with an address
        // that has since changed matches no key and goes unused (bounded by
        // max_egress_sockets eviction).
        self.rules.clear();
        self.encap_rules.clear();
        for iface in &mut self.ifaces {
            iface.forget_resolved();
        }
        for rule in rules {
            let key: RuleKey = (
                rule.input_source,
                rule.input_group,
                rule.input_protocol,
                rule.input_port,
            );
            if matches!(rule.egress, crate::EgressMode::Encap { .. }) {
                self.insert_encap_rule(key, rule);
            } else {
                let installed = self.install(rule);
                self.rules.insert(key, installed);
            }
        }
        self.reconcile_decap_socket();
        Ok(())
    }

    /// Get current flow stats with calculated rates
    /// This method is mutable because it updates rate calculation snapshots
    pub fn get_flow_stats(&mut self) -> Vec<crate::FlowStats> {
        if let Some((key, packets, bytes)) = self.flow_pending.take() {
            add_flow(
                &mut self.flow_counters,
                &mut self.stats.flow_counters_evicted,
                self.config.max_flow_counters,
                key,
                packets,
                bytes,
            );
        }
        let now = Instant::now();

        self.flow_counters
            .iter_mut()
            .map(|(key, counters)| {
                // Calculate rates based on time since last snapshot
                let (packets_per_second, bits_per_second) = if let Some(last_time) =
                    counters.last_snapshot_time
                {
                    let elapsed = now.duration_since(last_time).as_secs_f64();

                    if elapsed > 0.0 {
                        let packet_delta = counters
                            .packets_relayed
                            .saturating_sub(counters.last_packets);
                        let byte_delta = counters.bytes_relayed.saturating_sub(counters.last_bytes);

                        let pps = packet_delta as f64 / elapsed;
                        let bps = (byte_delta * 8) as f64 / elapsed; // bits per second

                        // Update snapshots for next calculation
                        counters.last_packets = counters.packets_relayed;
                        counters.last_bytes = counters.bytes_relayed;
                        counters.last_snapshot_time = Some(now);

                        (pps, bps)
                    } else {
                        // Too soon since last snapshot
                        (0.0, 0.0)
                    }
                } else {
                    // First snapshot - initialize
                    counters.last_packets = counters.packets_relayed;
                    counters.last_bytes = counters.bytes_relayed;
                    counters.last_snapshot_time = Some(now);
                    (0.0, 0.0)
                };

                crate::FlowStats {
                    input_group: key.1,
                    input_port: key.3,
                    input_protocol: key.2,
                    input_source: Some(key.0),
                    input_interface: Some(self.interface_name.clone()),
                    packets_relayed: counters.packets_relayed,
                    bytes_relayed: counters.bytes_relayed,
                    packets_per_second,
                    bits_per_second,
                }
            })
            .collect()
    }

    /// Main event loop
    pub fn run(&mut self) -> Result<()> {
        while self.run_pass()? {}

        // Flush final stats to supervisor before exiting
        self.flush_stats_to_pipe();
        self.print_final_stats();
        Ok(())
    }

    /// One pass of the event loop; false once the worker is to stop.
    fn run_pass(&mut self) -> Result<bool> {
        // Handle every completion queued (non-blocking).
        self.process_completions()?;
        if self.shutdown_requested {
            self.logger.debug(Facility::DataPlane, "Shutdown requested");
            return Ok(false);
        }

        // One batch from each readable socket; every copy of each packet is
        // sent in here.
        if self.capture_readable {
            self.drain_capture()?;
        }
        if self.decap_readable {
            self.drain_decap()?;
        }

        self.arm_polls();
        self.arm_capture_check()?;
        // On a busy pass too: a flooded worker never waits, and the timeout
        // is what pushes its stats.
        self.arm_stats_timer();

        if self.capture_readable || self.decap_readable {
            // A full batch: more is queued. Handle what completed meanwhile
            // and read again, entering the kernel only to hand it what was
            // queued, or to move back completions that overflowed the CQ.
            // Under a flood every system call can end with a poll
            // completion, and the overflowed ones (a command's among them)
            // reach the CQ only through io_uring_enter.
            let sq = self.ring.submission();
            let enter = !sq.is_empty() || sq.cq_overflow();
            drop(sq);
            if enter {
                self.ring.submit()?;
            }
            return Ok(true);
        }

        self.wait()?;
        Ok(true)
    }

    /// Submit what was queued and wait for at least one completion: the
    /// only place the loop blocks.
    fn wait(&mut self) -> Result<()> {
        let queued = self.ring.submission().len() as u32;
        // SAFETY: the wait passes no argument for the kernel to read.
        let entered = unsafe {
            self.ring
                .submitter()
                .enter::<libc::sigset_t>(queued, 1, self.wait_flags, None)
        };
        match entered {
            Ok(_) => Ok(()),
            Err(e) if e.raw_os_error() == Some(libc::EINTR) => Ok(()),
            Err(e) => Err(e.into()),
        }
    }

    /// Arm a poll on the capture socket and on the decap listener, each
    /// unless one is armed or the socket is known to be readable.
    fn arm_polls(&mut self) {
        if !self.capture_poll_armed && !self.capture_readable {
            let fd = self.recv_socket.as_raw_fd();
            self.capture_poll_armed = self.push_poll(fd, CAPTURE_POLL_USER_DATA);
        }
        if let Some((_, sock)) = &self.decap_socket {
            if !self.decap_poll_armed && !self.decap_readable {
                let fd = sock.as_raw_fd();
                let user_data = DECAP_POLL_BASE + u64::from(self.decap_generation);
                self.decap_poll_armed = self.push_poll(fd, user_data);
            }
        }
    }

    /// Queue a readability poll on `fd`; false if the SQ is full (the next
    /// loop pass tries again).
    fn push_poll(&mut self, fd: RawFd, user_data: u64) -> bool {
        let poll = opcode::PollAdd::new(types::Fd(fd), libc::POLLIN as u32)
            .build()
            .user_data(user_data);
        // SAFETY: a poll names no memory, and the ring holds its own
        // reference to the socket until the poll ends.
        unsafe { self.ring.submission().push(&poll) }.is_ok()
    }

    /// Stop polling the decap listener being replaced or closed. The ring
    /// holds its own reference to the socket until its poll ends, and until
    /// then the old socket stays bound to the port beside the new one.
    fn retire_decap_poll(&mut self) {
        if self.decap_poll_armed {
            let remove =
                opcode::PollRemove::new(DECAP_POLL_BASE + u64::from(self.decap_generation))
                    .build()
                    .user_data(POLL_REMOVE_USER_DATA);
            // SAFETY: a poll removal names no memory.
            if unsafe { self.ring.submission().push(&remove) }.is_err() {
                let _ = self.ring.submit();
                // SAFETY: as above.
                let _ = unsafe { self.ring.submission().push(&remove) };
            }
        }
        self.decap_generation = self.decap_generation.wrapping_add(1);
        self.decap_poll_armed = false;
        self.decap_readable = false;
    }

    /// While there are counters not yet pushed, queue a timeout for when
    /// the next push is due, unless one is queued. A timeout armed once per
    /// interval, not a bound on every wait: a timed wait starts a kernel
    /// timer each time, about 400 ns per packet at 50k evenly spaced packets
    /// a second (2026-10 measurements).
    fn arm_stats_timer(&mut self) {
        if self.config.stats_interval_ms == 0
            || self.stats_timer_armed
            || self.stats == self.pushed_stats
        {
            return;
        }
        let interval = std::time::Duration::from_millis(self.config.stats_interval_ms);
        let due = interval.saturating_sub(self.last_stats_time.elapsed());
        // One extra millisecond so the push is due when the timeout fires.
        self.stats_timer_ts = types::Timespec::from(due + std::time::Duration::from_millis(1));
        let timeout = opcode::Timeout::new(&self.stats_timer_ts)
            .build()
            .user_data(STATS_TIMER_USER_DATA);
        // SAFETY: the timespec lives in `self`, is not rewritten while the
        // timeout is queued, and the kernel reads it at submission, in this
        // loop pass.
        self.stats_timer_armed = unsafe { self.ring.submission().push(&timeout) }.is_ok();
    }

    /// Whether the capture socket still captures on the device it was bound
    /// to: the kernel resets a packet socket's ifindex to -1 when its device
    /// is unregistered (deleted, or moved to another namespace), and the
    /// interface name must still have that ifindex. A socket that is not
    /// AF_PACKET has only the name check.
    fn capture_socket_bound(&self) -> bool {
        socket_helpers::ifindex_names(&self.interface_name, self.bound_ifindex)
            && bound_packet_addr(self.recv_socket.as_raw_fd())
                .is_none_or(|a| a.sll_ifindex == self.bound_ifindex)
    }

    fn capture_lost(&self) -> anyhow::Error {
        anyhow::anyhow!(
            "capture socket on '{}' lost its device (ifindex {}); exiting to re-bind",
            self.interface_name,
            self.bound_ifindex
        )
    }

    /// Queue the next capture check while the capture socket is down.
    fn arm_capture_check(&mut self) -> Result<()> {
        if !self.capture_down || self.capture_check_armed {
            return Ok(());
        }
        let timeout = opcode::Timeout::new(&self.capture_check_ts)
            .build()
            .user_data(CAPTURE_CHECK_USER_DATA);
        // SAFETY: the timespec lives in `self` and so outlives the
        // submission, which is when the kernel reads it.
        if unsafe { self.ring.submission().push(&timeout) }.is_ok() {
            self.capture_check_armed = true;
        } // else the SQ is full; the next loop pass tries again
        Ok(())
    }

    /// A capture check's timeout fired: exit to re-bind if the socket lost
    /// its device; the main loop re-arms the check while the socket stays
    /// down.
    fn handle_capture_check_completion(&mut self) -> Result<()> {
        self.capture_check_armed = false;
        if self.capture_down && !self.capture_socket_bound() {
            return Err(self.capture_lost());
        }
        Ok(())
    }

    /// Process all available completions
    fn process_completions(&mut self) -> Result<()> {
        self.completions.clear();
        {
            let mut cq = self.ring.completion();
            for cqe in &mut cq {
                self.completions.push((cqe.user_data(), cqe.result()));
            }
            // Sync to mark completions as consumed
            cq.sync();
        }

        if !self.completions.is_empty() && self.stats.packets_received < 5 {
            self.logger.debug(
                Facility::DataPlane,
                &format!("Processing {} completions", self.completions.len()),
            );
        }

        // Iterate by index to avoid borrow conflict with self
        for i in 0..self.completions.len() {
            let (user_data, result) = self.completions[i];
            self.handle_completion(user_data, result)?;
        }
        Ok(())
    }

    fn handle_completion(&mut self, user_data: u64, result: i32) -> Result<()> {
        match user_data {
            COMMAND_USER_DATA => self.handle_command_completion(result)?,
            CAPTURE_CHECK_USER_DATA => self.handle_capture_check_completion()?,
            SHUTDOWN_USER_DATA => self.handle_shutdown_completion(result)?,
            CAPTURE_POLL_USER_DATA => {
                self.capture_poll_armed = false;
                if result >= 0 {
                    self.capture_readable = true;
                } else {
                    self.handle_poll_error("capture socket", result)?;
                }
            }
            POLL_REMOVE_USER_DATA => {}
            STATS_TIMER_USER_DATA => {
                self.stats_timer_armed = false;
                self.maybe_push_stats();
            }
            DECAP_POLL_BASE..=DECAP_POLL_MAX => {
                // A replaced listener's poll ends here too, and is ignored.
                if user_data == DECAP_POLL_BASE + u64::from(self.decap_generation) {
                    self.decap_poll_armed = false;
                    if result >= 0 {
                        self.decap_readable = true;
                    } else {
                        self.handle_poll_error("decap listener", result)?;
                    }
                }
            }
            _ => {
                self.logger.error(
                    Facility::DataPlane,
                    &format!("Unknown user_data: {}", user_data),
                );
            }
        }
        Ok(())
    }

    /// Handle command stream completion.
    // NOTE: Per-command handlers can be extracted if this grows further.
    fn handle_command_completion(&mut self, result: i32) -> Result<()> {
        if result > 0 {
            let commands = self
                .cmd_reader
                .process_bytes(&self.cmd_buffer[..result as usize])
                .context("Failed to parse commands")?;

            for command in commands {
                match command {
                    crate::RelayCommand::Shutdown => {
                        self.logger
                            .debug(Facility::DataPlane, "Shutdown command received");
                        self.shutdown_requested = true;
                        return Ok(());
                    }
                    crate::RelayCommand::AddRule(rule) => {
                        self.logger.debug(
                            Facility::DataPlane,
                            &format!(
                                "Adding rule: input={}:{} outputs={}",
                                rule.input_group,
                                rule.input_port,
                                rule.outputs.len()
                            ),
                        );
                        self.add_rule(rule)?;
                        self.refresh_tap_filter();

                        // Log ruleset hash for drift detection
                        let ruleset_hash =
                            crate::compute_ruleset_hash(self.rules.values().map(|i| &i.rule));
                        self.logger.debug(
                            Facility::DataPlane,
                            &format!(
                                "Ruleset updated: hash={:016x} rule_count={}",
                                ruleset_hash,
                                self.rules.len()
                            ),
                        );
                    }
                    crate::RelayCommand::RemoveRule { rule_id } => {
                        self.logger
                            .debug(Facility::DataPlane, &format!("Removing rule: {}", rule_id));

                        match self.remove_rule(&rule_id) {
                            Ok(true) => {
                                self.refresh_tap_filter();
                                self.logger.debug(
                                    Facility::DataPlane,
                                    &format!("Rule removed successfully: {}", rule_id),
                                );

                                // Log ruleset hash for drift detection
                                let ruleset_hash = crate::compute_ruleset_hash(
                                    self.rules.values().map(|i| &i.rule),
                                );
                                self.logger.debug(
                                    Facility::DataPlane,
                                    &format!(
                                        "Ruleset updated: hash={:016x} rule_count={}",
                                        ruleset_hash,
                                        self.rules.len()
                                    ),
                                );
                            }
                            // Idempotent remove: absent is the goal state, not a
                            // failure. Debug so drift
                            // hunts can still count redundant removes.
                            Ok(false) => {
                                self.logger.debug(
                                    Facility::DataPlane,
                                    &format!("Rule already absent on remove: {}", rule_id),
                                );
                            }
                            Err(e) => {
                                self.logger.error(
                                    Facility::DataPlane,
                                    &format!("Failed to remove rule {}: {}", rule_id, e),
                                );
                            }
                        }
                    }
                    crate::RelayCommand::SyncRules(rules) => {
                        // Diagnostic: show rules received at WARNING level
                        let rule_keys: Vec<String> = rules
                            .iter()
                            .map(|r| {
                                format!(
                                    "({} p{} port{} in={})",
                                    r.input_group,
                                    r.input_protocol,
                                    r.input_port,
                                    r.input_interface
                                )
                            })
                            .collect();
                        self.logger.debug(
                            Facility::DataPlane,
                            &format!("SyncRules received: {} rules {:?}", rules.len(), rule_keys),
                        );
                        self.logger.debug(
                            Facility::DataPlane,
                            &format!("Synchronizing ruleset with {} rules", rules.len()),
                        );

                        // Hashed over the rules as received, so the supervisor can
                        // tell this reply from one to an earlier sync.
                        let ruleset_hash = crate::compute_ruleset_hash(rules.iter());
                        match self.sync_rules(rules) {
                            Ok(()) => {
                                self.refresh_tap_filter();
                                self.logger.debug(
                                    Facility::DataPlane,
                                    &format!(
                                        "Ruleset synchronized: hash={:016x} rule_count={}",
                                        ruleset_hash,
                                        self.rules.len()
                                    ),
                                );

                                // Send ACK back to supervisor
                                let response = crate::WorkerResponse::SyncRulesAck {
                                    rule_count: self.rules.len(),
                                    ruleset_hash,
                                };
                                if let Err(e) = self.send_response(&response) {
                                    self.logger.error(
                                        Facility::DataPlane,
                                        &format!("Failed to send SyncRulesAck: {}", e),
                                    );
                                }
                            }
                            Err(e) => {
                                self.logger.error(
                                    Facility::DataPlane,
                                    &format!("Failed to sync rules: {}", e),
                                );

                                // Send error response
                                let response = crate::WorkerResponse::Error {
                                    message: format!("Failed to sync rules: {}", e),
                                };
                                if let Err(e) = self.send_response(&response) {
                                    self.logger.error(
                                        Facility::DataPlane,
                                        &format!("Failed to send error response: {}", e),
                                    );
                                }
                            }
                        }
                    }
                    crate::RelayCommand::Ping => {
                        self.logger
                            .debug(Facility::DataPlane, "Received health check ping");
                        // No action needed - fire-and-forget health check
                        // Worker readiness is indicated by processing this command
                    }
                    crate::RelayCommand::SetLogLevel { facility, level } => match facility {
                        None => {
                            self.logger.set_global_level(level);
                            self.logger.info(
                                Facility::DataPlane,
                                &format!("Global log level set to {:?}", level),
                            );
                        }
                        Some(f) => {
                            self.logger.set_facility_level(f, level);
                            self.logger.info(
                                Facility::DataPlane,
                                &format!("Log level for {:?} set to {:?}", f, level),
                            );
                        }
                    },
                }
            }

            // Resubmit command read
            self.submit_command_read()?;
        } else {
            match -result {
                libc::EAGAIN | libc::EINTR => self.submit_command_read()?,
                // EOF, or ECONNRESET when the supervisor's end closed with
                // replies still unread in its receive queue. Either way no
                // command will ever reach this worker again.
                0 | libc::ECONNRESET | libc::EPIPE | libc::ENOTCONN => {
                    self.logger.info(
                        Facility::DataPlane,
                        &format!("Command stream closed (result={result}), shutting down"),
                    );
                    self.shutdown_requested = true;
                }
                // Exit non-zero: the supervisor treats a zero exit as graceful
                // and respawns at once, which would loop on a persistent error.
                errno => {
                    return Err(anyhow::anyhow!(
                        "Command read failed: {}",
                        std::io::Error::from_raw_os_error(errno)
                    ));
                }
            }
        }

        Ok(())
    }

    /// Handle shutdown signal completion
    fn handle_shutdown_completion(&mut self, result: i32) -> Result<()> {
        if result < 0 {
            self.logger.error(
                Facility::DataPlane,
                &format!("Shutdown event error: errno={}", -result),
            );
        }
        self.shutdown_requested = true;
        Ok(())
    }

    /// A poll that ended with an error; the main loop re-arms it.
    fn handle_poll_error(&mut self, socket: &str, result: i32) -> Result<()> {
        match -result {
            libc::ECANCELED | libc::EINTR => Ok(()),
            errno => Err(anyhow::anyhow!(
                "poll on the {socket} failed: {}",
                std::io::Error::from_raw_os_error(errno)
            )),
        }
    }

    /// Read one batch from the capture socket and relay it.
    fn drain_capture(&mut self) -> Result<()> {
        if self.rx_ring.is_some() && !self.queued_before_ring {
            return self.drain_ring();
        }
        let mut batch = std::mem::take(&mut self.recv_batch);
        let handled = match batch.recv(self.recv_socket.as_raw_fd()) {
            Ok(n) => {
                self.capture_readable = n == RECV_BATCH;
                if self.queued_before_ring && n < RECV_BATCH {
                    // The queue is empty: read the ring from now on.
                    self.queued_before_ring = false;
                    self.capture_readable = true;
                }
                let mut handled = Ok(());
                for (buf, len, truncated) in batch.datagrams(n) {
                    handled = if truncated {
                        self.count_oversize();
                        Ok(())
                    } else {
                        self.handle_frame(buf, len)
                    };
                    if handled.is_err() {
                        break;
                    }
                }
                handled
            }
            Err(e) => {
                self.capture_readable = false;
                self.handle_recv_error(-e.raw_os_error().unwrap_or(libc::EIO))
            }
        };
        self.recv_batch = batch;
        handled
    }

    /// Relay up to [`RECV_BATCH`] frames from the capture socket's ring.
    fn drain_ring(&mut self) -> Result<()> {
        let Some(mut ring) = self.rx_ring.take() else {
            return Ok(());
        };
        let vnet = if self.vnet_hdr { VNET_HDR_LEN } else { 0 };
        let mut handled = Ok(());
        let n = ring.take(vnet, RECV_BATCH, |frame, truncated| {
            handled = if truncated {
                self.count_oversize();
                Ok(())
            } else {
                let len = frame.len();
                self.handle_frame(frame, len)
            };
            handled.is_ok()
        });
        self.capture_readable = ring.ready();
        self.rx_ring = Some(ring);
        if n == 0 {
            // Woken with an empty ring: the socket has an error (ENETDOWN
            // when the device goes down). Reading SO_ERROR clears it, which
            // a recv would have done; left set, every poll ends at once.
            if let Some(errno) = take_socket_error(self.recv_socket.as_raw_fd()) {
                return self.handle_recv_error(-errno);
            }
        }
        handled
    }

    /// Read one batch from the decap listener and relay it.
    fn drain_decap(&mut self) -> Result<()> {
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

    /// Add the frames the kernel dropped from the capture socket's full
    /// queue since the last call: reading PACKET_STATISTICS resets the
    /// kernel's counts (packet(7)). A socket that is not AF_PACKET has none.
    fn count_capture_drops(&mut self) {
        // struct tpacket_stats { tp_packets, tp_drops }
        let mut counts = [0u32; 2];
        let mut len = std::mem::size_of_val(&counts) as libc::socklen_t;
        // SAFETY: `counts` and `len` outlive the call, and `len` is its size.
        let r = unsafe {
            libc::getsockopt(
                self.recv_socket.as_raw_fd(),
                libc::SOL_PACKET,
                PACKET_STATISTICS,
                counts.as_mut_ptr().cast(),
                &mut len,
            )
        };
        if r == 0 {
            self.stats.capture_dropped += u64::from(counts[1]);
        }
    }

    fn count_oversize(&mut self) {
        if self.config.track_stats {
            self.stats.packets_received += 1;
            self.stats.oversize_dropped += 1;
        }
    }

    fn handle_recv_error(&mut self, result: i32) -> Result<()> {
        if self.config.track_stats {
            self.stats.recv_errors += 1;
        }
        // The kernel reports ENETDOWN once when the capture device goes
        // down, whether it was set admin-down (the socket resumes on up)
        // or is being deleted (the socket is dead for good). A deleted
        // device whose name is already gone or names another ifindex is
        // stale now. One whose name still has the bound ifindex is not
        // settled yet: the removal may not have unlisted the name, and a
        // device re-created under the name can get the same ifindex (one
        // created in a fresh namespace and moved in keeps its index when
        // it is free). Either way nothing more arrives on this socket, so
        // it is checked until it receives a frame again.
        if -result == libc::ENETDOWN {
            if !self.capture_socket_bound() {
                return Err(self.capture_lost());
            }
            self.capture_down = true;
        }
        Ok(())
    }

    /// Relay the `len` received bytes at the start of `buffer`.
    fn handle_frame(&mut self, buffer: &mut [u8], len: usize) -> Result<()> {
        self.capture_down = false;

        let mut bytes_received = len;
        let mut start = 0;
        if self.vnet_hdr {
            // Receive buffers are far longer than the header.
            let hdr: [u8; VNET_HDR_LEN] = buffer[..VNET_HDR_LEN].try_into().unwrap();
            start = VNET_HDR_LEN;
            bytes_received = bytes_received.saturating_sub(VNET_HDR_LEN);
            finish_offloaded_checksum(&hdr, &mut buffer[start..start + bytes_received]);
        }
        let mut frame = &buffer[start..start + bytes_received];

        if self.config.track_stats {
            self.stats.packets_received += 1;
            self.stats.bytes_received += bytes_received as u64;
        }

        // A fragment of an ESP datagram a rule wants is held until the
        // datagram is complete; the reassembled packet is then the frame,
        // so the payload offsets below are taken from the bytes they index.
        let reassembled;
        if self.is_ipv4_fragment(frame) {
            match self.reassemble_esp(frame) {
                Some(whole) => {
                    reassembled = whole;
                    frame = &reassembled;
                }
                None => {
                    self.push_stats_by_count();
                    return Ok(());
                }
            }
        }

        // Parse packet and lookup rule(s) - populates self.targets for fan-out support
        self.process_received_packet(frame)?;
        if !self.targets.is_empty() && self.config.track_stats {
            // Once per matched packet, not per output
            self.stats.rules_matched += 1;
        }
        let sent = self.send_targets(frame);

        self.push_stats_by_count();
        sent
    }

    /// Send every target `process_received_packet` left for `frame`.
    fn send_targets(&mut self, frame: &[u8]) -> Result<()> {
        let targets = std::mem::take(&mut self.targets);
        let mut sent = Ok(());
        for target in &targets {
            sent = self.send_target(frame, target);
            if sent.is_err() {
                break;
            }
        }
        self.targets = targets;
        sent
    }

    /// With no stats interval, stats are pushed by packet count, checked
    /// here per packet. With one, the stats timeout pushes them (see
    /// `arm_stats_timer`), and a packet reads no clock.
    fn push_stats_by_count(&mut self) {
        if self.config.stats_interval_ms == 0 {
            self.maybe_push_stats();
        }
    }

    /// Periodic stats push: log summary + per-flow stats and write to supervisor pipe.
    fn maybe_push_stats(&mut self) {
        let now = Instant::now();
        let should_log_stats = if self.config.stats_interval_ms > 0 {
            let elapsed_ms = now.duration_since(self.last_stats_time).as_millis() as u64;
            if elapsed_ms >= self.config.stats_interval_ms {
                self.last_stats_time = now;
                true
            } else {
                false
            }
        } else {
            self.stats.packets_sent.is_multiple_of(10000)
        };

        if !should_log_stats {
            return;
        }

        self.count_capture_drops();
        let elapsed_ms = now.duration_since(self.start_time).as_millis();
        self.logger.info(
            Facility::DataPlane,
            &format!(
                "[STATS] if={} t_ms={} rx={} tx={} matched={} not_matched={} filtered={} rx_err={} tx_err={} oversize={} default_dropped={}",
                self.interface_name,
                elapsed_ms,
                self.stats.packets_received,
                self.stats.packets_sent,
                self.stats.rules_matched,
                self.stats.rules_not_matched,
                self.stats.packets_filtered,
                self.stats.recv_errors,
                self.stats.send_errors,
                self.stats.oversize_dropped,
                self.stats.rules_default_dropped,
            ),
        );
        self.logger.info(
            Facility::DataPlane,
            &format!(
                "[STATS:DROP] if={} t_ms={} fragments={} capture={} oversize={} egress_full={}",
                self.interface_name,
                elapsed_ms,
                self.stats.fragments_dropped,
                self.stats.capture_dropped,
                self.stats.oversize_dropped,
                self.stats.egress_full_dropped,
            ),
        );
        // Separate line: LogEntry messages cap at 160 bytes, and appending
        // these to [STATS] truncated exactly where the decap counters land.
        self.logger.info(
            Facility::DataPlane,
            &format!(
                "[STATS:ENCAP] if={} t_ms={} encap={} encap_mtu_drop={} decap={} decap_bad_shim={}",
                self.interface_name,
                elapsed_ms,
                self.stats.encap_packets,
                self.stats.encap_mtu_dropped,
                self.stats.decap_packets,
                self.stats.decap_bad_shim
            ),
        );

        // DEBUG, not INFO: one line per flow per interval floods shared log
        // sinks and pushes older lines out of a small log buffer. The [STATS]/
        // [STATS:ENCAP] aggregate lines above stay at INFO.
        let flow_stats = self.get_flow_stats();
        for stats in &flow_stats {
            self.logger.debug(
                Facility::DataPlane,
                &format!(
                    "[FLOW_STATS] {}:{} packets={} bytes={} pps={:.0} bps={:.0}",
                    stats.input_group,
                    stats.input_port,
                    stats.packets_relayed,
                    stats.bytes_relayed,
                    stats.packets_per_second,
                    stats.bits_per_second
                ),
            );
        }

        // Dump Forward ESP SPI counters then clear for next interval.
        for ((spi, src_ip, dst_ip), count) in &self.forward_esp_counts {
            let s = src_ip.to_be_bytes();
            let d = dst_ip.to_be_bytes();
            self.logger.info(
                Facility::DataPlane,
                &format!(
                    "[FWD_ESP] SPI={:08x} src={}.{}.{}.{} dst={}.{}.{}.{} pkts={}",
                    spi, s[0], s[1], s[2], s[3], d[0], d[1], d[2], d[3], count,
                ),
            );
        }
        self.forward_esp_counts.clear();

        self.pushed_stats = self.stats.clone();
        let report = crate::WorkerReport {
            flows: flow_stats,
            counters: self.stats.clone(),
        };
        if let Some(ref mut pipe) = self.stats_pipe {
            if let Ok(json) = serde_json::to_string(&report) {
                self.stats.stats_pipe_errors += pipe.push(&json);
            }
        }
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
    fn handle_decap_datagram(&mut self, data: &[u8]) -> Result<()> {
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
        if self.l2_header_len == 0 {
            self.process_received_packet(inner)?;
        } else {
            let mut frame = vec![0u8; self.l2_header_len];
            frame[self.l2_header_len - 2..].copy_from_slice(&0x0800u16.to_be_bytes());
            frame.extend_from_slice(inner);
            self.process_received_packet(&frame)?;
            if !self.targets.is_empty() {
                let sent = self.send_targets(&frame);
                self.push_stats_by_count();
                return sent;
            }
        }
        if self.targets.is_empty() {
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
                        multicast_ttl: output.ttl.unwrap_or(self.config.multicast_ttl),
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
        let sent = self.send_targets(inner);
        self.push_stats_by_count();
        sent
    }

    /// Whether `frame` holds an IPv4 fragment (MF set or a nonzero offset).
    fn is_ipv4_fragment(&self, frame: &[u8]) -> bool {
        frame.get(self.l2_header_len..).is_some_and(|ip| {
            ip.len() >= 20 && ip[0] >> 4 == 4 && u16::from_be_bytes([ip[6], ip[7]]) & 0x3fff != 0
        })
    }

    /// Hold an ESP fragment for a destination an ESP rule matches until its
    /// datagram is complete, and return the reassembled packet then. Any
    /// other fragment, or one that cannot be reassembled, is dropped and
    /// counted.
    fn reassemble_esp(&mut self, packet: &[u8]) -> Option<Vec<u8>> {
        let ip = packet.get(self.l2_header_len..)?;
        let wanted = ip.len() >= 20 && ip[9] == 50 && {
            let src = Ipv4Addr::new(ip[12], ip[13], ip[14], ip[15]);
            let dst = Ipv4Addr::new(ip[16], ip[17], ip[18], ip[19]);
            lookup_rule(&self.rules, src, dst, 50, 0).is_some()
                || lookup_rule(&self.encap_rules, src, dst, 50, 0).is_some()
        };
        let offer = if wanted {
            self.esp_reassembly
                .offer(packet, self.l2_header_len, std::time::Instant::now())
        } else {
            super::esp_reassembly::Offer::Dropped
        };
        match offer {
            super::esp_reassembly::Offer::Complete(whole) => Some(whole),
            super::esp_reassembly::Offer::Held => None,
            super::esp_reassembly::Offer::Dropped => {
                if self.config.track_stats {
                    self.stats.fragments_dropped += 1;
                }
                None
            }
        }
    }

    /// Process a received packet and determine where to forward it.
    /// Populates `self.targets` with forwarding destinations (supports fan-out).
    fn process_received_packet(&mut self, packet_data: &[u8]) -> Result<()> {
        self.targets.clear();

        // Parse packet headers (Ethernet → IPv4 → UDP/ESP/IGMP/PIM)
        let parsed = match parse_packet_any_l2(packet_data, false, self.l2_header_len) {
            Ok(p) => p,
            Err(ParseError::FragmentedPacket) => {
                if self.config.track_stats {
                    self.stats.fragments_dropped += 1;
                }
                return Ok(());
            }
            Err(_) => {
                // Not a valid packet (could be ARP, IPv6, unsupported protocol, etc.)
                if self.config.track_stats {
                    self.stats.packets_filtered += 1;
                }
                return Ok(());
            }
        };

        // Only forward data packets (UDP, ESP), not control (IGMP, PIM)
        let (dst_ip, protocol, port, payload_offset, payload_len) = match &parsed {
            ParsedPacket::Udp(h) => (
                h.ipv4.dst_ip,
                17u8,
                h.udp.dst_port,
                h.payload_offset,
                h.payload_len,
            ),
            ParsedPacket::Esp {
                ipv4,
                payload_offset,
                payload_len,
                ..
            } => (ipv4.dst_ip, 50u8, 0u16, *payload_offset, *payload_len),
            _ => {
                if self.config.track_stats {
                    self.stats.packets_filtered += 1;
                }
                return Ok(());
            }
        };

        let src_ip = parsed.src_ip();

        let rule = lookup_rule(&self.rules, src_ip, dst_ip, protocol, port);
        // An encap rule COEXISTS with the normal ESP relay rule for
        // the same capture tuple (native forward + wrapped unicast copies),
        // so it is looked up independently and both fire for one packet.
        let encap_rules = if protocol == 50 && !self.encap_rules.is_empty() {
            lookup_rule(&self.encap_rules, src_ip, dst_ip, protocol, port)
        } else {
            None
        };

        if rule.is_none() && encap_rules.is_none() {
            if self.config.track_stats {
                self.stats.rules_not_matched += 1;
            }
            // Diagnostic: log first 10 not-matched ESP packets
            if protocol == 50 && self.stats.esp_not_matched_logged < 10 {
                self.stats.esp_not_matched_logged += 1;
                let rule_keys: Vec<String> = self
                    .rules
                    .keys()
                    .map(|(src, g, p, port)| match src {
                        Some(s) => format!("(src={} {} p{} port{})", s, g, p, port),
                        None => format!("({} p{} port{})", g, p, port),
                    })
                    .collect();
                self.logger.warning(
                    Facility::DataPlane,
                    &format!(
                        "ESP not_matched: dst={} src={} proto={} port={} rules={:?}",
                        dst_ip, src_ip, protocol, port, rule_keys
                    ),
                );
            }
            return Ok(());
        }

        // Source filtering is handled by lookup_rule: source-specific keys
        // (Some(src), group, proto, port) are checked before source-agnostic
        // keys (None, group, proto, port). A matched rule's input_source is
        // guaranteed compatible with the packet's src_ip by construction.

        if let Some(installed) = rule {
            let rule = &installed.rule;
            if matches!(rule.egress, crate::EgressMode::Decap) {
                // The decap listener unwraps. A wrapper is addressed to the
                // host that unwraps it, and the listener receives exactly
                // those, past the kernel's own checks; one seen here in
                // transit is another host's to unwrap.
            } else if rule.outputs.is_empty() {
                // Check if rule has any outputs — empty means intentional drop
                if self.config.track_stats {
                    self.stats.rules_matched += 1;
                    self.stats.rules_default_dropped += 1;
                }
            } else {
                // Forward mode: extract full IP packet (Ethernet stripped) instead of just payload.
                // IP_HDRINCL preserves the original source IP for transit relay.
                let (fwd_payload_offset, fwd_payload_len) =
                    if rule.egress == crate::EgressMode::Forward {
                        // Derive IP header offset from the parsed packet's payload_offset and header sizes,
                        // rather than hardcoding 14, to support potential future VLAN-tagged frames.
                        let (ip_offset, ipv4_total_len) = match &parsed {
                            ParsedPacket::Udp(h) => {
                                // payload_offset = ethernet + ip_header + udp_header(8)
                                let ip_off = h.payload_offset - 8 - h.ipv4.header_len();
                                (ip_off, h.ipv4.total_length as usize)
                            }
                            ParsedPacket::Esp {
                                ipv4,
                                payload_offset: esp_off,
                                ..
                            } => {
                                // ESP payload_offset = ethernet + ip_header (points to ESP header)
                                let ip_off = esp_off - ipv4.header_len();
                                (ip_off, ipv4.total_length as usize)
                            }
                            _ => unreachable!("already filtered above"),
                        };
                        (ip_offset, ipv4_total_len)
                    } else {
                        (payload_offset, payload_len)
                    };

                // Create forwarding targets for ALL outputs (fan-out support)
                // For protocol-learned routes (port=0), preserve the original packet's port
                for (output, &iface) in rule.outputs.iter().zip(&installed.ifaces) {
                    let dest_port = if protocol == 50 {
                        0 // ESP has no port
                    } else if output.port == 0 {
                        port // Preserve original port for wildcard UDP rules
                    } else {
                        output.port
                    };
                    // Forward sends the packet unchanged, so its frame is
                    // addressed from the packet's own destination.
                    let dest_ip = if rule.egress == crate::EgressMode::Forward {
                        dst_ip
                    } else {
                        output.group
                    };
                    self.targets.push(ForwardingTarget {
                        payload_offset: fwd_payload_offset,
                        payload_len: fwd_payload_len,
                        shim: None,
                        dest_addr: SocketAddr::new(dest_ip.into(), dest_port),
                        iface,
                        multicast_ttl: output.ttl.unwrap_or(self.config.multicast_ttl),
                        source_ip: output.source_ip,
                        protocol,
                        egress: rule.egress,
                        ttl_policy: rule.ttl_policy,
                        dst_mac: output.dst_mac,
                        // Republish rebuilds this packet's own header, so
                        // it keeps the whole byte, ECN included.
                        tos: parsed.tos(),
                    });
                }

                // Update per-flow counters (use packet key for granular stats)
                if self.config.track_stats && !self.targets.is_empty() {
                    let flow_key = (src_ip, dst_ip, protocol, port);
                    let bytes = fwd_payload_len as u64;
                    match &mut self.flow_pending {
                        Some((key, packets, sum)) if *key == flow_key => {
                            *packets += 1;
                            *sum += bytes;
                        }
                        pending => {
                            if let Some((key, packets, sum)) = pending.replace((flow_key, 1, bytes))
                            {
                                add_flow(
                                    &mut self.flow_counters,
                                    &mut self.stats.flow_counters_evicted,
                                    self.config.max_flow_counters,
                                    key,
                                    packets,
                                    sum,
                                );
                            }
                        }
                    }
                }
            }
        }

        // Encap: one shim-wrapped unicast UDP copy per output of each
        // encap rule.
        if encap_rules.is_some() && self.config.track_stats {
            self.stats.encap_packets += 1;
        }
        for installed in encap_rules.into_iter().flatten() {
            let er = &installed.rule;
            let crate::EgressMode::Encap { vni } = er.egress else {
                unreachable!("encap_rules holds only Encap-mode rules");
            };
            let (ip_off, ip_total) = match &parsed {
                ParsedPacket::Esp {
                    ipv4,
                    payload_offset: esp_off,
                    ..
                } => (esp_off - ipv4.header_len(), ipv4.total_length as usize),
                _ => unreachable!("encap rules are only looked up for ESP"),
            };
            // The shim goes out ahead of the captured datagram, which is
            // sent from where it was received.
            let mut shim = [0u8; crate::ENCAP_SHIM_LEN];
            shim[..2].copy_from_slice(&crate::ENCAP_SHIM_MAGIC.to_be_bytes());
            shim[2] = crate::ENCAP_SHIM_VERSION;
            // shim[3] reserved, 0
            shim[4..].copy_from_slice(&vni.to_be_bytes());
            // The wrapper carries the captured packet's DSCP. Its ECN stays
            // Not-ECT: decap re-emits the inner frame without folding an
            // outer CE into it, so a CE marked on the wrapper would be lost
            // (RFC 6040 compatibility mode).
            let shim_tos = parsed.tos() & !ECN_MASK;

            for (output, &iface) in er.outputs.iter().zip(&installed.ifaces) {
                // MTU guard: outer IP(20) + UDP(8) + shim + frame
                // must fit the link — refuse (drop and count) rather than
                // fragment; delivery falls back to the catchall tier.
                if let Some(mtu) = interface_mtu(&mut self.ifaces[iface as usize]) {
                    if crate::ENCAP_SHIM_LEN + ip_total + 28 > mtu as usize {
                        if self.config.track_stats {
                            self.stats.encap_mtu_dropped += 1;
                        }
                        continue;
                    }
                }
                self.targets.push(ForwardingTarget {
                    payload_offset: ip_off,
                    payload_len: ip_total,
                    shim: Some(shim),
                    dest_addr: SocketAddr::new(output.group.into(), output.port),
                    iface,
                    multicast_ttl: output.ttl.unwrap_or(self.config.multicast_ttl),
                    source_ip: output.source_ip,
                    // Plain connected-UDP unicast send (Republish path).
                    protocol: 17,
                    egress: crate::EgressMode::Republish,
                    ttl_policy: er.ttl_policy,
                    dst_mac: None,
                    tos: shim_tos,
                });
            }
        }

        Ok(())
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
        let owned = unsafe { OwnedFd::from_raw_fd(fd) };

        // Bind to the output interface so send() targets it.
        let mut addr: libc::sockaddr_ll = unsafe { std::mem::zeroed() };
        addr.sll_family = libc::AF_PACKET as u16;
        addr.sll_protocol = 0; // send-only
        addr.sll_ifindex = ifindex;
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

    /// Send one copy of `frame` to `target`, from where it was received.
    /// A failed send is counted; only an output whose device is gone is an
    /// error, so the worker exits and its replacement re-binds.
    fn send_target(&mut self, frame: &[u8], target: &ForwardingTarget) -> Result<()> {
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
                    self.logger.warning(
                        Facility::Egress,
                        &format!(
                            "Dropping send on {}: no usable source IP ({})",
                            iface.name, e
                        ),
                    );
                    return Ok(());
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
        let cached = self
            .sock_cache
            .iter()
            .find(|(k, _, _)| *k == key)
            .map(|&(_, fd, ifindex)| (fd, ifindex));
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
            let sent = send_from(fd, prefix, payload, target.tos);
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
                let sent = send_from(fd, prefix, payload, target.tos);
                self.count_send(sent, target.iface, ifindex)
            }
            Err(e) => {
                // Drop-and-count: egress socket setup failure must not kill the worker.
                self.stats.send_errors += 1;
                self.logger.warning(
                    Facility::Egress,
                    &format!(
                        "Dropping send on {} to {}: socket setup failed ({})",
                        name, target.dest_addr, e
                    ),
                );
                Ok(())
            }
        }
    }

    /// Forward mode: AF_PACKET L2 egress. The packet keeps its own IP header
    /// (and so its source address), with the rule's TTL policy applied, in a
    /// new Ethernet frame on the output. Bypasses XFRM and nftables.
    fn send_forward(&mut self, ip: &[u8], target: &ForwardingTarget) -> Result<()> {
        if ip.len() < 20 {
            return Ok(()); // Too short for valid IP header
        }

        // Resolve output interface (ifindex + MAC) — cached after first lookup
        let (out_ifindex, src_mac) = match self.resolve_output_interface(target.iface) {
            Ok(info) => info,
            Err(e) => {
                self.stats.send_errors += 1;
                self.logger.warning(
                    Facility::Egress,
                    &format!(
                        "Forward egress: interface '{}' lookup failed: {}",
                        self.ifaces[target.iface as usize].name, e
                    ),
                );
                return Ok(());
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
                    return Ok(());
                }
            }
        };

        let (header, header_len) = match forward_header(&dst_mac, &src_mac, ip, target.ttl_policy) {
            Ok(h) => h,
            Err(ForwardDrop::TtlExpired) => {
                if self.config.track_stats {
                    self.stats.ttl_expired_dropped += 1;
                }
                return Ok(());
            }
            Err(ForwardDrop::BadHeader) => {
                if self.config.track_stats {
                    self.stats.packets_filtered += 1;
                }
                return Ok(());
            }
        };

        // Get or create AF_PACKET socket bound to the output interface.
        // send() on a bound AF_PACKET socket targets the bound interface.
        let forward_fd = match self.get_forward_socket(out_ifindex) {
            Ok(fd) => fd,
            Err(e) => {
                self.stats.send_errors += 1;
                self.logger.warning(
                    Facility::Egress,
                    &format!(
                        "Forward egress: socket for ifindex={} failed: {}",
                        out_ifindex, e
                    ),
                );
                return Ok(());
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
            *self
                .forward_esp_counts
                .entry((spi, src_ip, dst_ip))
                .or_insert(0) += 1;
        }
        self.count_send(sent, target.iface, out_ifindex)
    }

    /// Count a send's result. A socket bound to a deleted ifindex fails every
    /// send: ENXIO for AF_PACKET (Forward), ENODEV for SO_BINDTODEVICE
    /// UDP/raw ESP (Republish, Encap). ENETDOWN is also what a live
    /// admin-down Forward output returns, so it counts only if the ifindex
    /// no longer names the output. That case returns an error so the worker
    /// exits and its replacement opens fresh sockets on the current device.
    fn count_send(
        &mut self,
        sent: std::io::Result<usize>,
        iface: IfaceId,
        ifindex: i32,
    ) -> Result<()> {
        let errno = match sent {
            Ok(bytes) => {
                if self.config.track_stats {
                    self.stats.packets_sent += 1;
                    // NOTE: Forward counts frame bytes (incl ETH header), Republish counts
                    // payload bytes. These are mixed in the same counter.
                    self.stats.bytes_sent += bytes as u64;
                }
                return Ok(());
            }
            Err(e) => e.raw_os_error().unwrap_or(0),
        };
        if errno == libc::EAGAIN || errno == libc::ENOBUFS {
            // The output's send buffer is full (EAGAIN), or, from a Forward
            // AF_PACKET socket, its qdisc dropped the frame (ENOBUFS:
            // packet_snd returns net_xmit_errno). This copy is dropped, and
            // the packet's other copies still go.
            self.stats.egress_full_dropped += 1;
            return Ok(());
        }
        let interface = &self.ifaces[iface as usize].name;
        let stale = match errno {
            libc::ENXIO | libc::ENODEV => true,
            libc::ENETDOWN => !socket_helpers::ifindex_names(interface, ifindex),
            _ => false,
        };
        if stale {
            return Err(anyhow::anyhow!(
                "egress interface '{}' (ifindex {}) is gone (errno {}); exiting to re-bind",
                interface,
                ifindex,
                errno
            ));
        }
        self.stats.send_errors += 1;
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
        Ok(())
    }

    fn submit_command_read(&mut self) -> Result<()> {
        let read_op = opcode::Read::new(
            types::Fd(self.cmd_stream_fd.as_raw_fd()),
            self.cmd_buffer.as_mut_ptr(),
            self.cmd_buffer.len() as u32,
        )
        .build()
        .user_data(COMMAND_USER_DATA);

        unsafe {
            self.ring.submission().push(&read_op)?;
        }
        Ok(())
    }

    /// Send a response back to the supervisor using length-delimited framing.
    /// This is a synchronous write - used only for infrequent ACK responses.
    // NOTE: Blocking write OK for infrequent ACKs; convert to io_uring if command rate increases.
    fn send_response(&self, response: &crate::WorkerResponse) -> Result<()> {
        // Serialize response to JSON
        let payload =
            serde_json::to_vec(response).context("Failed to serialize worker response")?;

        // Length-delimited framing: 4-byte big-endian length prefix + payload
        let len = payload.len() as u32;
        let len_bytes = len.to_be_bytes();

        // Write to the command socket (same socket used for receiving commands)
        // This is safe because the socket is bidirectional (Unix stream socket)
        let fd = self.cmd_stream_fd.as_raw_fd();
        let mut written = 0;

        // Write length prefix
        while written < 4 {
            let result = unsafe {
                libc::write(
                    fd,
                    len_bytes[written..].as_ptr() as *const libc::c_void,
                    4 - written,
                )
            };
            if result < 0 {
                return Err(anyhow::anyhow!(
                    "Failed to write response length: {}",
                    std::io::Error::last_os_error()
                ));
            }
            written += result as usize;
        }

        // Write payload
        written = 0;
        while written < payload.len() {
            let result = unsafe {
                libc::write(
                    fd,
                    payload[written..].as_ptr() as *const libc::c_void,
                    payload.len() - written,
                )
            };
            if result < 0 {
                return Err(anyhow::anyhow!(
                    "Failed to write response payload: {}",
                    std::io::Error::last_os_error()
                ));
            }
            written += result as usize;
        }

        self.logger.debug(
            Facility::DataPlane,
            &format!("Sent response: {} bytes", payload.len()),
        );

        Ok(())
    }

    /// Flush final stats to supervisor via pipe before shutdown.
    /// This ensures the supervisor has up-to-date stats even if the periodic
    /// reporting interval hasn't elapsed yet.
    fn flush_stats_to_pipe(&mut self) {
        self.count_capture_drops();
        // Get flow stats first to avoid borrow conflict with stats_pipe
        let report = crate::WorkerReport {
            flows: self.get_flow_stats(),
            counters: self.stats.clone(),
        };
        if let Some(ref mut pipe) = self.stats_pipe {
            if let Ok(json) = serde_json::to_string(&report) {
                // Best effort: shutdown does not wait for the reader either.
                pipe.push(&json);
            }
        }
    }

    fn print_final_stats(&self) {
        // Log in format expected by test framework:
        // [STATS:Ingress FINAL] total: recv=X matched=X egr_sent=X filtered=X no_match=X oversize=X
        self.logger.info(
            Facility::DataPlane,
            &format!(
                "[STATS:Ingress FINAL] total: recv={} matched={} egr_sent={} filtered={} no_match={} oversize={} default_dropped={} ttl_dropped={}",
                self.stats.packets_received,
                self.stats.rules_matched,
                self.stats.packets_sent,
                self.stats.packets_filtered,
                self.stats.rules_not_matched,
                self.stats.oversize_dropped,
                self.stats.rules_default_dropped,
                self.stats.ttl_expired_dropped
            ),
        );
        self.logger.info(
            Facility::DataPlane,
            &format!(
                "[STATS:Drop FINAL] total: fragments={} capture={} oversize={} egress_full={}",
                self.stats.fragments_dropped,
                self.stats.capture_dropped,
                self.stats.oversize_dropped,
                self.stats.egress_full_dropped,
            ),
        );
        // Sends are synchronous, so `submitted` and `ch_recv` always equal
        // `sent`; they stay in the line for the parsers that read it.
        self.logger.info(
            Facility::DataPlane,
            &format!(
                "[STATS:Egress FINAL] total: sent={} submitted={} ch_recv={} errors={} bytes={}",
                self.stats.packets_sent,
                self.stats.packets_sent,
                self.stats.packets_sent,
                self.stats.send_errors,
                self.stats.bytes_sent
            ),
        );
    }
}

// Helper functions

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

/// Format a MAC address as colon-separated hex.
fn format_mac(mac: &[u8; 6]) -> String {
    format!(
        "{:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x}",
        mac[0], mac[1], mac[2], mac[3], mac[4], mac[5]
    )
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

/// Why a Forward copy is not sent.
#[derive(Debug, PartialEq)]
enum ForwardDrop {
    /// The TTL policy decrements a TTL of 1 or 0.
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
            if header[8] <= 1 {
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

/// One non-blocking send of `prefix` then `payload` on a connected or bound
/// socket; with a nonzero `tos`, the byte rides along as IP_TOS ancillary
/// data. The egress sockets keep the default TOS 0, so one socket per output
/// serves every TOS value: the byte comes from the captured packet, and a
/// socket per value would let a sender choose how many sockets the worker
/// opens. A plain send keeps a connected UDP socket's cached route, which a
/// send with control data does not.
fn send_from(fd: RawFd, prefix: &[u8], payload: &[u8], tos: u8) -> std::io::Result<usize> {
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

/// Read and clear a socket's pending error (SO_ERROR): `Some(errno)`, or
/// `None` if there is none.
fn take_socket_error(fd: RawFd) -> Option<i32> {
    let mut err: libc::c_int = 0;
    let mut len = std::mem::size_of::<libc::c_int>() as libc::socklen_t;
    // SAFETY: `err` and `len` outlive the call, and `len` is its size.
    let r = unsafe {
        libc::getsockopt(
            fd,
            libc::SOL_SOCKET,
            libc::SO_ERROR,
            (&mut err as *mut libc::c_int).cast(),
            &mut len,
        )
    };
    (r == 0 && err != 0).then_some(err)
}

/// [`RECV_BATCH`] buffers of [`RECV_BUF_LEN`] bytes and the `recvmmsg`
/// headers that point at them, built once. Rebuilding the 64 iovecs and
/// headers (about 5 KB) for every call cost about 100 ns a packet when each
/// call reads one packet (2026-10 measurements).
#[derive(Default)]
struct RecvBatch {
    bufs: Box<[u8]>,
    iovs: Box<[libc::iovec]>,
    hdrs: Box<[libc::mmsghdr]>,
}

impl RecvBatch {
    fn new() -> Self {
        let mut bufs = vec![0u8; RECV_BATCH * RECV_BUF_LEN].into_boxed_slice();
        let mut iovs: Box<[libc::iovec]> = bufs
            .chunks_mut(RECV_BUF_LEN)
            .map(|b| libc::iovec {
                iov_base: b.as_mut_ptr().cast(),
                iov_len: b.len(),
            })
            .collect();
        let hdrs = iovs
            .iter_mut()
            .map(|iov| {
                // SAFETY: an all-zero mmsghdr is valid: no name, no control.
                let mut h: libc::mmsghdr = unsafe { std::mem::zeroed() };
                h.msg_hdr.msg_iov = iov;
                h.msg_hdr.msg_iovlen = 1;
                h
            })
            .collect();
        Self { bufs, iovs, hdrs }
    }

    /// One non-blocking `recvmmsg` of up to [`RECV_BATCH`] datagrams from
    /// `fd`. Returns how many arrived: 0 when none was queued.
    fn recv(&mut self, fd: RawFd) -> std::io::Result<usize> {
        debug_assert_eq!(self.iovs.len(), self.hdrs.len());
        // SAFETY: each header points at one iovec of a buffer in `bufs`, all
        // owned by `self`, which outlives the call. The kernel writes only
        // the buffers, `msg_len` and `msg_flags`.
        let n = unsafe {
            libc::recvmmsg(
                fd,
                self.hdrs.as_mut_ptr(),
                self.hdrs.len() as _,
                libc::MSG_DONTWAIT as _,
                std::ptr::null_mut(),
            )
        };
        if n < 0 {
            let e = std::io::Error::last_os_error();
            return if e.kind() == std::io::ErrorKind::WouldBlock {
                Ok(0)
            } else {
                Err(e)
            };
        }
        Ok(n as usize)
    }

    /// The first `n` datagrams of the last `recv`: each one's buffer, its
    /// length, and whether the kernel truncated it.
    fn datagrams(&mut self, n: usize) -> impl Iterator<Item = (&mut [u8], usize, bool)> {
        self.bufs
            .chunks_mut(RECV_BUF_LEN)
            .zip(&self.hdrs[..n])
            .map(|(buf, h)| {
                (
                    buf,
                    h.msg_len as usize,
                    h.msg_hdr.msg_flags & libc::MSG_TRUNC != 0,
                )
            })
    }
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
    let mut ifr: libc::ifreq = unsafe { std::mem::zeroed() };
    let name_bytes = interface_name.as_bytes();
    let copy_len = name_bytes.len().min(libc::IFNAMSIZ - 1);
    unsafe {
        std::ptr::copy_nonoverlapping(
            name_bytes.as_ptr(),
            ifr.ifr_name.as_mut_ptr() as *mut u8,
            copy_len,
        );
    }
    // ioctl request type differs by libc (c_ulong on glibc, c_int on bionic); `as _` fits both.
    let ret = unsafe { libc::ioctl(sock.as_raw_fd(), libc::SIOCGIFHWADDR as _, &mut ifr) };
    if ret < 0 {
        return Err(anyhow::anyhow!(
            "SIOCGIFHWADDR({}): {}",
            interface_name,
            std::io::Error::last_os_error()
        ));
    }
    let mut mac = [0u8; 6];
    unsafe {
        let sa_data = ifr.ifr_ifru.ifru_hwaddr.sa_data;
        for (i, byte) in mac.iter_mut().enumerate() {
            *byte = sa_data[i] as u8;
        }
    }
    Ok(mac)
}

/// Cached interface-MTU lookup for the encap oversize guard.
/// A free function over the cache field (not `&mut self`) so it can run
/// while a rule borrow from another field is live. Unreadable MTUs cache
/// as None — no limit enforced (matches unnumbered/test interfaces).
fn interface_mtu(iface: &mut Iface) -> Option<u16> {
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
    let mut ifr: libc::ifreq = unsafe { std::mem::zeroed() };
    let name_bytes = interface_name.as_bytes();
    let copy_len = name_bytes.len().min(libc::IFNAMSIZ - 1);
    unsafe {
        std::ptr::copy_nonoverlapping(
            name_bytes.as_ptr(),
            ifr.ifr_name.as_mut_ptr() as *mut u8,
            copy_len,
        );
    }
    // ioctl request type differs by libc (c_ulong on glibc, c_int on bionic); `as _` fits both.
    let ret = unsafe { libc::ioctl(sock.as_raw_fd(), libc::SIOCGIFMTU as _, &mut ifr) };
    if ret < 0 {
        return Err(anyhow::anyhow!(
            "SIOCGIFMTU({}): {}",
            interface_name,
            std::io::Error::last_os_error()
        ));
    }
    let mtu = unsafe { ifr.ifr_ifru.ifru_mtu };
    Ok(mtu.clamp(0, u16::MAX as libc::c_int) as u16)
}

/// The flags of the loop's blocking wait: what `submit_and_wait` passes
/// for a ring without kernel-side polling, and `NO_IOWAIT` where the
/// kernel takes it. The worker always has a read in flight, and without
/// the flag the kernel counts a wait with requests in flight as waiting
/// on IO: an idle worker would read as a thread blocked on IO, in
/// iowait, IO pressure and delay accounting alike, for as long as it is
/// idle.
fn wait_flags(ring: &IoUring) -> u32 {
    let mut flags = EnterFlags::GETEVENTS;
    if takes_no_iowait(ring) {
        flags |= EnterFlags::NO_IOWAIT;
    }
    flags.bits()
}

/// Whether the kernel takes `IORING_ENTER_NO_IOWAIT`. It refuses an
/// enter carrying a flag it does not know (EINVAL) before anything else,
/// and an enter that submits nothing and waits for nothing returns at
/// once.
fn takes_no_iowait(ring: &IoUring) -> bool {
    let flags = EnterFlags::NO_IOWAIT.bits();
    // SAFETY: the enter passes no argument for the kernel to read.
    unsafe { ring.submitter().enter::<libc::sigset_t>(0, 0, flags, None) }.is_ok()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{ForwardingRule, OutputDestination};

    #[test]
    fn l2_header_len_maps_arphrd_correctly() {
        // Layerless (ARPHRD_NONE, e.g. WireGuard) → IP at byte 0.
        assert_eq!(l2_header_len_for_arphrd(ARPHRD_NONE), 0);
        // Ethernet and other L2 interfaces → 14-byte header.
        assert_eq!(l2_header_len_for_arphrd(1), ETH_HLEN); // ARPHRD_ETHER
        assert_eq!(l2_header_len_for_arphrd(772), ETH_HLEN); // ARPHRD_LOOPBACK
    }

    fn create_test_rule(rule_id: &str, input_group: &str, input_port: u16) -> ForwardingRule {
        ForwardingRule {
            rule_id: rule_id.to_string(),
            name: None,
            input_interface: "lo".to_string(),
            input_group: input_group.parse().unwrap(),
            input_port,
            input_protocol: 17,
            input_source: None,
            outputs: vec![OutputDestination {
                group: "224.0.0.2".parse().unwrap(),
                port: 5001,
                interface: "lo".into(),
                ttl: None,
                source_ip: None,
                dst_mac: None,
            }],
            egress: crate::EgressMode::Republish,
            ttl_policy: crate::TtlPolicy::Decrement,
            source: crate::RuleSource::Static,
        }
    }

    fn create_test_rules_map() -> HashMap<RuleKey, ForwardingRule> {
        let mut rules = HashMap::new();

        let rule1 = create_test_rule("rule-1", "224.0.0.1", 5000);
        let rule2 = create_test_rule("rule-2", "224.0.0.2", 5001);
        let rule3 = create_test_rule("rule-3", "224.0.0.3", 5002);

        rules.insert(
            (
                rule1.input_source,
                rule1.input_group,
                rule1.input_protocol,
                rule1.input_port,
            ),
            rule1,
        );
        rules.insert(
            (
                rule2.input_source,
                rule2.input_group,
                rule2.input_protocol,
                rule2.input_port,
            ),
            rule2,
        );
        rules.insert(
            (
                rule3.input_source,
                rule3.input_group,
                rule3.input_protocol,
                rule3.input_port,
            ),
            rule3,
        );

        rules
    }

    // Helper function that mimics the remove_rule logic for testing.
    // Mirrors the DCQK contract: Ok(true) removed, Ok(false) already absent.
    fn remove_rule_from_map(
        rules: &mut HashMap<RuleKey, ForwardingRule>,
        rule_id: &str,
    ) -> Result<bool> {
        let key_to_remove = rules
            .iter()
            .find(|(_, rule)| rule.rule_id == rule_id)
            .map(|(key, _)| *key);

        match key_to_remove {
            Some(key) => {
                rules.remove(&key);
                Ok(true)
            }
            None => Ok(false),
        }
    }

    #[test]
    fn test_remove_rule_success() {
        let mut rules = create_test_rules_map();

        assert_eq!(rules.len(), 3);
        assert!(rules.iter().any(|(_, r)| r.rule_id == "rule-2"));

        let result = remove_rule_from_map(&mut rules, "rule-2");

        assert!(result.unwrap(), "rule-2 was present, remove reports true");
        assert_eq!(rules.len(), 2);
        assert!(!rules.iter().any(|(_, r)| r.rule_id == "rule-2"));
        assert!(rules.iter().any(|(_, r)| r.rule_id == "rule-1"));
        assert!(rules.iter().any(|(_, r)| r.rule_id == "rule-3"));
    }

    #[test]
    fn test_remove_rule_absent_is_idempotent_success() {
        // Removing an absent rule is Ok(false), not
        // an error — the supervisor broadcasts removes defensively, so absent
        // ids are the routine case at every worker after the first.
        let mut rules = create_test_rules_map();

        assert_eq!(rules.len(), 3);

        let result = remove_rule_from_map(&mut rules, "nonexistent-rule");

        assert!(!result.unwrap(), "absent rule reports Ok(false)");
        assert_eq!(rules.len(), 3, "nothing was removed");

        // And it stays false on repeat — remove twice, second is absent.
        assert!(remove_rule_from_map(&mut rules, "rule-1").unwrap());
        assert!(!remove_rule_from_map(&mut rules, "rule-1").unwrap());
    }

    #[test]
    fn test_remove_all_rules() {
        let mut rules = create_test_rules_map();

        assert_eq!(rules.len(), 3);

        assert!(remove_rule_from_map(&mut rules, "rule-1").is_ok());
        assert_eq!(rules.len(), 2);

        assert!(remove_rule_from_map(&mut rules, "rule-2").is_ok());
        assert_eq!(rules.len(), 1);

        assert!(remove_rule_from_map(&mut rules, "rule-3").is_ok());
        assert_eq!(rules.len(), 0);
    }

    #[test]
    fn test_remove_rule_from_empty_ruleset() {
        let mut rules = HashMap::new();

        assert_eq!(rules.len(), 0);

        let result = remove_rule_from_map(&mut rules, "any-rule");

        assert!(
            !result.unwrap(),
            "empty ruleset: absent remove is Ok(false)"
        );
        assert_eq!(rules.len(), 0);
    }

    #[test]
    fn test_remove_rule_idempotency() {
        let mut rules = create_test_rules_map();

        assert_eq!(rules.len(), 3);

        let result1 = remove_rule_from_map(&mut rules, "rule-1");
        assert!(result1.unwrap(), "first remove reports true");
        assert_eq!(rules.len(), 2);

        // DCQK: the second remove of the same id is idempotent success.
        let result2 = remove_rule_from_map(&mut rules, "rule-1");
        assert!(
            !result2.unwrap(),
            "second remove reports Ok(false), not error"
        );
        assert_eq!(rules.len(), 2);
    }

    #[test]
    fn test_add_and_remove_rule() {
        let mut rules = create_test_rules_map();

        let new_rule = create_test_rule("rule-4", "224.0.0.4", 5003);
        let key: RuleKey = (
            new_rule.input_source,
            new_rule.input_group,
            new_rule.input_protocol,
            new_rule.input_port,
        );

        rules.insert(key, new_rule.clone());
        assert_eq!(rules.len(), 4);
        assert!(rules.contains_key(&key));

        remove_rule_from_map(&mut rules, "rule-4").unwrap();
        assert_eq!(rules.len(), 3);
        assert!(!rules.contains_key(&key));
    }

    #[test]
    fn test_remove_rule_with_duplicate_ports() {
        let mut rules = HashMap::new();

        // Two rules with same port but different groups
        let rule1 = create_test_rule("rule-a", "224.0.0.1", 5000);
        let rule2 = create_test_rule("rule-b", "224.0.0.2", 5000);

        rules.insert(
            (
                rule1.input_source,
                rule1.input_group,
                rule1.input_protocol,
                rule1.input_port,
            ),
            rule1,
        );
        rules.insert(
            (
                rule2.input_source,
                rule2.input_group,
                rule2.input_protocol,
                rule2.input_port,
            ),
            rule2,
        );

        assert_eq!(rules.len(), 2);

        // Remove by rule_id should work correctly
        remove_rule_from_map(&mut rules, "rule-a").unwrap();
        assert_eq!(rules.len(), 1);
        assert!(rules.iter().any(|(_, r)| r.rule_id == "rule-b"));
        assert!(!rules.iter().any(|(_, r)| r.rule_id == "rule-a"));
    }

    #[test]
    fn test_sync_rules_replaces_ruleset() {
        let mut rules = create_test_rules_map();
        assert_eq!(rules.len(), 3);

        // Sync with a completely new ruleset
        let new_rules = vec![
            create_test_rule("new-rule-1", "224.0.1.1", 6001),
            create_test_rule("new-rule-2", "224.0.1.2", 6002),
        ];

        // Simulate what sync_rules does: clear and insert new rules
        rules.clear();
        for rule in new_rules {
            let key = (
                rule.input_source,
                rule.input_group,
                rule.input_protocol,
                rule.input_port,
            );
            rules.insert(key, rule);
        }

        assert_eq!(rules.len(), 2);
        assert!(rules.iter().any(|(_, r)| r.rule_id == "new-rule-1"));
        assert!(rules.iter().any(|(_, r)| r.rule_id == "new-rule-2"));
        assert!(!rules.iter().any(|(_, r)| r.rule_id == "rule-1"));
    }

    #[test]
    fn test_sync_rules_empty_ruleset() {
        let mut rules = create_test_rules_map();
        assert_eq!(rules.len(), 3);

        // Sync with empty ruleset - should clear all rules
        rules.clear();

        assert_eq!(rules.len(), 0);
    }

    #[test]
    fn test_config_capacity_defaults() {
        let config = UnifiedConfig::default();

        // Verify default capacity limits are set
        assert_eq!(config.max_rules, 10_000);
        assert_eq!(config.max_flow_counters, 100_000);
        assert_eq!(config.max_egress_sockets, 10_000);
    }

    #[test]
    fn test_config_capacity_custom() {
        let config = UnifiedConfig {
            max_rules: 100,
            max_flow_counters: 500,
            max_egress_sockets: 50,
            ..Default::default()
        };

        assert_eq!(config.max_rules, 100);
        assert_eq!(config.max_flow_counters, 500);
        assert_eq!(config.max_egress_sockets, 50);
    }

    #[test]
    fn test_stats_capacity_metrics_default() {
        let stats = UnifiedStats::default();

        // Verify capacity metrics start at zero
        assert_eq!(stats.rules_rejected, 0);
        assert_eq!(stats.flow_counters_evicted, 0);
        assert_eq!(stats.egress_sockets_evicted, 0);
    }

    // === ESP Protocol Matching Tests ===

    /// Create an ESP forwarding rule for testing
    fn create_esp_rule(rule_id: &str, input_group: &str) -> ForwardingRule {
        ForwardingRule {
            rule_id: rule_id.to_string(),
            name: None,
            input_interface: "lo".to_string(),
            input_group: input_group.parse().unwrap(),
            input_port: 0,
            input_protocol: 50,
            input_source: None,
            outputs: vec![OutputDestination {
                group: "224.0.0.2".parse().unwrap(),
                port: 0,
                interface: "lo".into(),
                ttl: None,
                source_ip: None,
                dst_mac: None,
            }],
            egress: crate::EgressMode::Republish,
            ttl_policy: crate::TtlPolicy::Decrement,
            source: crate::RuleSource::Static,
        }
    }

    /// Helper: create a minimal ESP packet for a given multicast group
    fn make_esp_packet(dst_group: [u8; 4], src_ip: [u8; 4]) -> Vec<u8> {
        use crate::worker::packet_parser::calculate_ip_checksum;
        let mut packet = Vec::new();
        // Ethernet header (14 bytes)
        packet.extend_from_slice(&[0x01, 0x00, 0x5e, 0x00, 0x00, 0x01]); // Dst MAC
        packet.extend_from_slice(&[0x00, 0x11, 0x22, 0x33, 0x44, 0x55]); // Src MAC
        packet.extend_from_slice(&[0x08, 0x00]); // EtherType: IPv4
                                                 // IPv4 header (20 bytes)
        packet.push(0x45); // Version 4, IHL 5
        packet.push(0x00);
        packet.extend_from_slice(&[0x00, 0x30]); // Total length: 48 (20 IP + 8 ESP + 20 payload)
        packet.extend_from_slice(&[0x00, 0x01]); // Identification
        packet.extend_from_slice(&[0x00, 0x00]); // Flags, Fragment offset
        packet.push(64); // TTL
        packet.push(50); // Protocol: ESP
        packet.extend_from_slice(&[0x00, 0x00]); // Checksum placeholder
        packet.extend_from_slice(&src_ip);
        packet.extend_from_slice(&dst_group);
        // Calculate IP checksum
        let ip_checksum = calculate_ip_checksum(&packet[14..34]);
        packet[24] = (ip_checksum >> 8) as u8;
        packet[25] = (ip_checksum & 0xFF) as u8;
        // ESP header (8 bytes)
        packet.extend_from_slice(&[0x00, 0x00, 0x01, 0x00]); // SPI = 256
        packet.extend_from_slice(&[0x00, 0x00, 0x00, 0x01]); // SeqNo = 1
                                                             // Payload (20 bytes)
        packet.extend_from_slice(&[0xDE; 20]);
        packet
    }

    /// Helper: create a minimal UDP packet for a given multicast group and port
    fn make_udp_packet(dst_group: [u8; 4], dst_port: u16, src_ip: [u8; 4]) -> Vec<u8> {
        use crate::worker::packet_parser::calculate_ip_checksum;
        let mut packet = Vec::new();
        // Ethernet header (14 bytes)
        packet.extend_from_slice(&[0x01, 0x00, 0x5e, 0x00, 0x00, 0x01]);
        packet.extend_from_slice(&[0x00, 0x11, 0x22, 0x33, 0x44, 0x55]);
        packet.extend_from_slice(&[0x08, 0x00]);
        // IPv4 header (20 bytes)
        packet.push(0x45);
        packet.push(0x00);
        packet.extend_from_slice(&[0x00, 0x2C]); // Total length: 44 (20 IP + 8 UDP + 16 payload)
        packet.extend_from_slice(&[0x00, 0x01]);
        packet.extend_from_slice(&[0x00, 0x00]);
        packet.push(64);
        packet.push(17); // Protocol: UDP
        packet.extend_from_slice(&[0x00, 0x00]);
        packet.extend_from_slice(&src_ip);
        packet.extend_from_slice(&dst_group);
        let ip_checksum = calculate_ip_checksum(&packet[14..34]);
        packet[24] = (ip_checksum >> 8) as u8;
        packet[25] = (ip_checksum & 0xFF) as u8;
        // UDP header (8 bytes)
        packet.extend_from_slice(&[(dst_port >> 8) as u8, (dst_port & 0xFF) as u8]); // Src port (reuse dst)
        packet.extend_from_slice(&[(dst_port >> 8) as u8, (dst_port & 0xFF) as u8]); // Dst port
        packet.extend_from_slice(&[0x00, 0x18]); // Length: 24
        packet.extend_from_slice(&[0x00, 0x00]); // Checksum: 0
                                                 // Payload (16 bytes)
        packet.extend_from_slice(b"Hello, multicast");
        packet
    }

    #[test]
    fn test_esp_rule_lookup() {
        // ESP rule should be findable by (group, protocol=50, port=0)
        let mut rules: HashMap<RuleKey, ForwardingRule> = HashMap::new();
        let rule = create_esp_rule("esp-rule-1", "239.255.0.100");
        rules.insert(
            (
                rule.input_source,
                rule.input_group,
                rule.input_protocol,
                rule.input_port,
            ),
            rule,
        );

        let esp_key: RuleKey = (None, "239.255.0.100".parse().unwrap(), 50, 0);
        assert!(
            rules.contains_key(&esp_key),
            "ESP rule should be found by (group, 50, 0)"
        );

        // UDP key for same group should NOT match
        let udp_key: RuleKey = (None, "239.255.0.100".parse().unwrap(), 17, 5000);
        assert!(
            !rules.contains_key(&udp_key),
            "UDP key should not find ESP rule"
        );
    }

    #[test]
    fn test_esp_udp_coexistence() {
        // Both ESP and UDP rules for the same multicast group should coexist
        let mut rules: HashMap<RuleKey, ForwardingRule> = HashMap::new();

        let esp_rule = create_esp_rule("esp-rule", "239.1.1.1");
        let udp_rule = create_test_rule("udp-rule", "239.1.1.1", 5000);

        rules.insert(
            (
                esp_rule.input_source,
                esp_rule.input_group,
                esp_rule.input_protocol,
                esp_rule.input_port,
            ),
            esp_rule,
        );
        rules.insert(
            (
                udp_rule.input_source,
                udp_rule.input_group,
                udp_rule.input_protocol,
                udp_rule.input_port,
            ),
            udp_rule,
        );

        assert_eq!(
            rules.len(),
            2,
            "ESP and UDP rules for same group should coexist"
        );

        // Each key finds only its own rule
        let esp_found = rules
            .get(&(None, "239.1.1.1".parse().unwrap(), 50u8, 0u16))
            .unwrap();
        assert_eq!(esp_found.rule_id, "esp-rule");
        assert_eq!(esp_found.input_protocol, 50);

        let udp_found = rules
            .get(&(None, "239.1.1.1".parse().unwrap(), 17u8, 5000u16))
            .unwrap();
        assert_eq!(udp_found.rule_id, "udp-rule");
        assert_eq!(udp_found.input_protocol, 17);
    }

    #[test]
    fn test_esp_packet_extracts_correct_key() {
        // Parse an ESP packet and verify the key that process_received_packet would use
        use crate::worker::packet_parser::{parse_packet_any, ParsedPacket};

        let packet = make_esp_packet([239, 255, 0, 100], [10, 1, 0, 1]);
        let parsed = parse_packet_any(&packet, false).unwrap();

        let (dst_ip, protocol, port) = match &parsed {
            ParsedPacket::Esp { ipv4, .. } => (ipv4.dst_ip, 50u8, 0u16),
            _ => panic!("Expected ESP packet"),
        };

        assert_eq!(dst_ip, Ipv4Addr::new(239, 255, 0, 100));
        assert_eq!(protocol, 50);
        assert_eq!(port, 0);

        // This key should match an ESP rule
        let mut rules: HashMap<RuleKey, ForwardingRule> = HashMap::new();
        let rule = create_esp_rule("esp-rule", "239.255.0.100");
        rules.insert(
            (
                rule.input_source,
                rule.input_group,
                rule.input_protocol,
                rule.input_port,
            ),
            rule,
        );

        let key: RuleKey = (None, dst_ip, protocol, port);
        assert!(
            rules.contains_key(&key),
            "ESP packet key should match ESP rule"
        );
    }

    #[test]
    fn test_udp_packet_does_not_match_esp_rule() {
        use crate::worker::packet_parser::{parse_packet_any, ParsedPacket};

        // Only an ESP rule for 239.255.0.100
        let mut rules: HashMap<RuleKey, ForwardingRule> = HashMap::new();
        let rule = create_esp_rule("esp-rule", "239.255.0.100");
        rules.insert(
            (
                rule.input_source,
                rule.input_group,
                rule.input_protocol,
                rule.input_port,
            ),
            rule,
        );

        // UDP packet to the same group
        let packet = make_udp_packet([239, 255, 0, 100], 5000, [10, 1, 0, 1]);
        let parsed = parse_packet_any(&packet, false).unwrap();

        let (dst_ip, protocol, port) = match &parsed {
            ParsedPacket::Udp(h) => (h.ipv4.dst_ip, 17u8, h.udp.dst_port),
            _ => panic!("Expected UDP packet"),
        };

        let exact_key: RuleKey = (None, dst_ip, protocol, port);
        let wildcard_key: RuleKey = (None, dst_ip, protocol, 0u16);
        assert!(
            !rules.contains_key(&exact_key),
            "UDP exact key should not match ESP rule"
        );
        assert!(
            !rules.contains_key(&wildcard_key),
            "UDP wildcard key should not match ESP rule"
        );
    }

    #[test]
    fn test_esp_packet_does_not_match_udp_rule() {
        use crate::worker::packet_parser::{parse_packet_any, ParsedPacket};

        // Only a UDP rule for 239.255.0.100
        let mut rules: HashMap<RuleKey, ForwardingRule> = HashMap::new();
        let rule = create_test_rule("udp-rule", "239.255.0.100", 5000);
        rules.insert(
            (
                rule.input_source,
                rule.input_group,
                rule.input_protocol,
                rule.input_port,
            ),
            rule,
        );

        // ESP packet to the same group
        let packet = make_esp_packet([239, 255, 0, 100], [10, 1, 0, 1]);
        let parsed = parse_packet_any(&packet, false).unwrap();

        let (dst_ip, protocol, port) = match &parsed {
            ParsedPacket::Esp { ipv4, .. } => (ipv4.dst_ip, 50u8, 0u16),
            _ => panic!("Expected ESP packet"),
        };

        let key: RuleKey = (None, dst_ip, protocol, port);
        assert!(
            !rules.contains_key(&key),
            "ESP packet key should not match UDP rule"
        );
    }

    #[test]
    fn test_port_zero_semantic_split() {
        // port=0 for protocol=50 means "ESP, no port"
        // port=0 for protocol=17 means "UDP wildcard port"
        // These are different keys and should not collide
        let mut rules: HashMap<RuleKey, ForwardingRule> = HashMap::new();

        let esp_rule = create_esp_rule("esp-rule", "239.1.1.1");
        let mut udp_wildcard = create_test_rule("udp-wildcard", "239.1.1.1", 0);
        udp_wildcard.input_port = 0; // Wildcard UDP rule

        let esp_key: RuleKey = (
            esp_rule.input_source,
            esp_rule.input_group,
            esp_rule.input_protocol,
            esp_rule.input_port,
        );
        let udp_key: RuleKey = (
            udp_wildcard.input_source,
            udp_wildcard.input_group,
            udp_wildcard.input_protocol,
            udp_wildcard.input_port,
        );

        rules.insert(esp_key, esp_rule);
        rules.insert(udp_key, udp_wildcard);

        assert_eq!(
            rules.len(),
            2,
            "ESP port=0 and UDP port=0 should be distinct keys"
        );

        // ESP lookup: (group, 50, 0)
        assert_eq!(
            rules
                .get(&(None, "239.1.1.1".parse().unwrap(), 50u8, 0u16))
                .unwrap()
                .rule_id,
            "esp-rule"
        );
        // UDP wildcard lookup: (group, 17, 0)
        assert_eq!(
            rules
                .get(&(None, "239.1.1.1".parse().unwrap(), 17u8, 0u16))
                .unwrap()
                .rule_id,
            "udp-wildcard"
        );
    }

    #[test]
    fn test_esp_source_filtering() {
        use crate::worker::packet_parser::parse_packet_any;

        // ESP rule with source filter
        let mut rule = create_esp_rule("esp-sg-rule", "239.255.0.100");
        rule.input_source = Some("10.1.0.1".parse().unwrap());

        let mut rules: HashMap<RuleKey, ForwardingRule> = HashMap::new();
        rules.insert(
            (
                rule.input_source,
                rule.input_group,
                rule.input_protocol,
                rule.input_port,
            ),
            rule,
        );

        // ESP packet from matching source
        let packet_match = make_esp_packet([239, 255, 0, 100], [10, 1, 0, 1]);
        let parsed = parse_packet_any(&packet_match, false).unwrap();
        let src_ip = parsed.src_ip();
        let key: RuleKey = (
            Some(Ipv4Addr::new(10, 1, 0, 1)),
            "239.255.0.100".parse().unwrap(),
            50u8,
            0u16,
        );
        let rule = rules.get(&key).unwrap();
        assert_eq!(rule.input_source, Some(Ipv4Addr::new(10, 1, 0, 1)));
        assert_eq!(src_ip, Ipv4Addr::new(10, 1, 0, 1), "Source should match");

        // ESP packet from non-matching source
        let packet_nomatch = make_esp_packet([239, 255, 0, 100], [10, 2, 0, 1]);
        let parsed = parse_packet_any(&packet_nomatch, false).unwrap();
        let src_ip = parsed.src_ip();
        assert_ne!(
            src_ip,
            rule.input_source.unwrap(),
            "Source should NOT match"
        );
    }

    #[test]
    fn test_esp_flow_counters_separate_from_udp() {
        // Flow counters keyed by (group, protocol, port) — ESP and UDP are distinct
        let mut flow_counters: HashMap<(Ipv4Addr, u8, u16), u64> = HashMap::new();
        let group: Ipv4Addr = "239.1.1.1".parse().unwrap();

        let esp_key = (group, 50u8, 0u16);
        let udp_key = (group, 17u8, 5000u16);

        *flow_counters.entry(esp_key).or_default() += 100;
        *flow_counters.entry(udp_key).or_default() += 200;

        assert_eq!(flow_counters.len(), 2);
        assert_eq!(*flow_counters.get(&esp_key).unwrap(), 100);
        assert_eq!(*flow_counters.get(&udp_key).unwrap(), 200);
    }

    #[test]
    fn test_esp_forwarding_target_port_zero() {
        // When protocol=50, dest_port should always be 0 regardless of output config
        // This mirrors the logic in process_received_packet:
        // if protocol == 50 { 0 } else if output.port == 0 { port } else { output.port }
        let protocol = 50u8;
        let output_port = 5000u16; // Even if misconfigured, ESP should get 0
        let original_port = 0u16;

        let dest_port = if protocol == 50 {
            0
        } else if output_port == 0 {
            original_port
        } else {
            output_port
        };

        assert_eq!(dest_port, 0, "ESP dest_port must always be 0");
    }

    // === Protocol-Default Rule Tests ===
    //
    // These test lookup_rule() — the extracted three-tier cascade used by
    // process_received_packet(). They verify both the matching logic and
    // the counter semantics (matched vs not_matched vs default_dropped).

    /// Helper: create an ESP drop rule (empty outputs) for protocol-default testing.
    fn create_esp_drop_rule(rule_id: &str, input_group: &str) -> ForwardingRule {
        ForwardingRule {
            rule_id: rule_id.to_string(),
            name: Some("esp-unicast-expected@test".to_string()),
            input_interface: "lo".to_string(),
            input_group: input_group.parse().unwrap(),
            input_port: 0,
            input_protocol: 50,
            input_source: None,
            outputs: vec![], // empty = intentional drop
            egress: crate::EgressMode::Republish,
            ttl_policy: crate::TtlPolicy::Decrement,
            source: crate::RuleSource::Dynamic,
        }
    }

    #[test]
    fn test_lookup_rule_exact_match() {
        let mut rules: HashMap<RuleKey, ForwardingRule> = HashMap::new();
        let rule = create_esp_rule("esp-mcast", "239.255.0.100");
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
            Ipv4Addr::new(10, 0, 0, 1),
            "239.255.0.100".parse().unwrap(),
            50,
            0,
        );
        assert_eq!(found.unwrap().rule_id, "esp-mcast");
    }

    #[test]
    fn test_lookup_rule_wildcard_port() {
        let mut rules: HashMap<RuleKey, ForwardingRule> = HashMap::new();
        let rule = create_test_rule("udp-wildcard", "239.1.1.1", 0);
        rules.insert(
            (
                rule.input_source,
                rule.input_group,
                rule.input_protocol,
                rule.input_port,
            ),
            rule,
        );

        // Packet with port=5000 should fall through exact, match wildcard-port
        let found = lookup_rule(
            &rules,
            Ipv4Addr::new(10, 0, 0, 1),
            "239.1.1.1".parse().unwrap(),
            17,
            5000,
        );
        assert_eq!(found.unwrap().rule_id, "udp-wildcard");
    }

    #[test]
    fn test_lookup_rule_protocol_default() {
        let mut rules: HashMap<RuleKey, ForwardingRule> = HashMap::new();

        // Only a protocol-default ESP rule
        let default = create_esp_drop_rule("esp-default", "0.0.0.0");
        rules.insert(
            (
                default.input_source,
                default.input_group,
                default.input_protocol,
                default.input_port,
            ),
            default,
        );

        // Unicast ESP should fall through exact and wildcard, match protocol-default
        let found = lookup_rule(
            &rules,
            Ipv4Addr::new(10, 0, 0, 1),
            "100.64.5.9".parse().unwrap(),
            50,
            0,
        );
        assert_eq!(found.unwrap().rule_id, "esp-default");
        assert!(
            found.unwrap().outputs.is_empty(),
            "Default rule must have empty outputs"
        );
    }

    #[test]
    fn test_lookup_rule_not_matched() {
        let rules: HashMap<RuleKey, ForwardingRule> = HashMap::new();

        // Empty ruleset — nothing matches
        let found = lookup_rule(
            &rules,
            Ipv4Addr::new(10, 0, 0, 1),
            "100.64.5.9".parse().unwrap(),
            50,
            0,
        );
        assert!(found.is_none());
    }

    #[test]
    fn test_lookup_rule_priority_specific_over_default() {
        let mut rules: HashMap<RuleKey, ForwardingRule> = HashMap::new();

        // Specific unicast endpoint rule (with outputs — relay)
        let specific = create_esp_rule("esp-unicast-in", "100.64.5.9");
        rules.insert(
            (
                specific.input_source,
                specific.input_group,
                specific.input_protocol,
                specific.input_port,
            ),
            specific,
        );

        // Protocol-default (empty outputs — drop)
        let default = create_esp_drop_rule("esp-default", "0.0.0.0");
        rules.insert(
            (
                default.input_source,
                default.input_group,
                default.input_protocol,
                default.input_port,
            ),
            default,
        );

        // Specific rule must win
        let found = lookup_rule(
            &rules,
            Ipv4Addr::new(10, 0, 0, 1),
            "100.64.5.9".parse().unwrap(),
            50,
            0,
        );
        assert_eq!(found.unwrap().rule_id, "esp-unicast-in");
        assert!(
            !found.unwrap().outputs.is_empty(),
            "Specific rule should have outputs"
        );

        // Different unicast dst falls to protocol-default
        let found2 = lookup_rule(
            &rules,
            Ipv4Addr::new(10, 0, 0, 1),
            "100.64.99.1".parse().unwrap(),
            50,
            0,
        );
        assert_eq!(found2.unwrap().rule_id, "esp-default");
    }

    #[test]
    fn test_lookup_rule_esp_default_does_not_match_udp() {
        let mut rules: HashMap<RuleKey, ForwardingRule> = HashMap::new();

        // ESP protocol-default only
        let default = create_esp_drop_rule("esp-default", "0.0.0.0");
        rules.insert(
            (
                default.input_source,
                default.input_group,
                default.input_protocol,
                default.input_port,
            ),
            default,
        );

        // UDP packet — protocol-default key is (0.0.0.0, 17, 0) which doesn't exist
        let found = lookup_rule(
            &rules,
            Ipv4Addr::new(10, 0, 0, 1),
            "239.1.1.1".parse().unwrap(),
            17,
            5000,
        );
        assert!(found.is_none(), "ESP default must not match UDP traffic");
    }

    #[test]
    fn test_counter_semantics_default_drop() {
        // Simulate the counter logic from process_received_packet() when
        // a packet matches a protocol-default rule with empty outputs.
        let mut stats = UnifiedStats::default();

        // Packet arrives, lookup_rule returns Some(empty-outputs rule)
        let mut rules: HashMap<RuleKey, ForwardingRule> = HashMap::new();
        let default = create_esp_drop_rule("esp-default", "0.0.0.0");
        rules.insert(
            (
                default.input_source,
                default.input_group,
                default.input_protocol,
                default.input_port,
            ),
            default,
        );

        let rule = lookup_rule(
            &rules,
            Ipv4Addr::new(10, 0, 0, 1),
            "100.64.5.9".parse().unwrap(),
            50,
            0,
        )
        .unwrap();

        // Simulate the empty-outputs branch
        assert!(rule.outputs.is_empty());
        stats.rules_matched += 1;
        stats.rules_default_dropped += 1;

        assert_eq!(
            stats.rules_matched, 1,
            "Matched must increment for empty-output rules"
        );
        assert_eq!(
            stats.rules_default_dropped, 1,
            "Default dropped must track intentional drops"
        );
        assert_eq!(
            stats.rules_not_matched, 0,
            "Not matched must stay 0 when a rule exists"
        );
    }

    #[test]
    fn test_counter_semantics_not_matched() {
        // Simulate the counter logic when no rule matches at all.
        let mut stats = UnifiedStats::default();
        let rules: HashMap<RuleKey, ForwardingRule> = HashMap::new();

        let result = lookup_rule(
            &rules,
            Ipv4Addr::new(10, 0, 0, 1),
            "100.64.5.9".parse().unwrap(),
            50,
            0,
        );
        assert!(result.is_none());

        // Simulate the not-matched branch
        stats.rules_not_matched += 1;

        assert_eq!(stats.rules_not_matched, 1);
        assert_eq!(stats.rules_matched, 0);
        assert_eq!(stats.rules_default_dropped, 0);
    }

    #[test]
    fn test_lookup_rule_with_parsed_esp_packet() {
        // End-to-end: parse a real ESP packet, extract key, lookup rule
        use crate::worker::packet_parser::{parse_packet_any, ParsedPacket};

        let mut rules: HashMap<RuleKey, ForwardingRule> = HashMap::new();

        // Specific multicast group rule
        let mcast = create_esp_rule("esp-mcast", "239.255.0.100");
        rules.insert(
            (
                mcast.input_source,
                mcast.input_group,
                mcast.input_protocol,
                mcast.input_port,
            ),
            mcast,
        );

        // Protocol-default drop
        let default = create_esp_drop_rule("esp-default", "0.0.0.0");
        rules.insert(
            (
                default.input_source,
                default.input_group,
                default.input_protocol,
                default.input_port,
            ),
            default,
        );

        // Multicast ESP packet → should match specific rule
        let mcast_pkt = make_esp_packet([239, 255, 0, 100], [10, 1, 0, 1]);
        let parsed = parse_packet_any(&mcast_pkt, false).unwrap();
        let (dst_ip, protocol, port) = match &parsed {
            ParsedPacket::Esp { ipv4, .. } => (ipv4.dst_ip, 50u8, 0u16),
            _ => panic!("Expected ESP"),
        };
        let found = lookup_rule(&rules, Ipv4Addr::new(10, 0, 0, 1), dst_ip, protocol, port);
        assert_eq!(found.unwrap().rule_id, "esp-mcast");

        // Unicast ESP packet → should fall to protocol-default
        let unicast_pkt = make_esp_packet([100, 64, 5, 9], [10, 1, 0, 1]);
        let parsed = parse_packet_any(&unicast_pkt, false).unwrap();
        let (dst_ip, protocol, port) = match &parsed {
            ParsedPacket::Esp { ipv4, .. } => (ipv4.dst_ip, 50u8, 0u16),
            _ => panic!("Expected ESP"),
        };
        let found = lookup_rule(&rules, Ipv4Addr::new(10, 0, 0, 1), dst_ip, protocol, port);
        assert_eq!(found.unwrap().rule_id, "esp-default");
        assert!(found.unwrap().outputs.is_empty());
    }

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

    // === Component Test Infrastructure ===

    fn test_config() -> UnifiedConfig {
        UnifiedConfig {
            queue_depth: 64,
            stats_interval_ms: 0, // packet-count fallback trigger
            track_stats: true,
            max_rules: 100,
            max_flow_counters: 100,
            max_egress_sockets: 100,
            multicast_ttl: 1,
        }
    }

    /// Create a `UnifiedDataPlane` for component testing.
    /// Returns the data plane and the supervisor end of the command socket
    /// (for writing commands in tests that need it).
    /// Requires io_uring (kernel 5.1+) but NOT root.
    fn create_test_data_plane() -> (UnifiedDataPlane, std::os::unix::net::UnixStream) {
        use std::os::unix::net::UnixStream;

        let logger = crate::logging::Logger::stderr_json();
        let (supervisor_stream, worker_stream) = UnixStream::pair().unwrap();
        let cmd_stream_fd: OwnedFd = worker_stream.into();
        let recv_socket = Socket::new(Domain::IPV4, Type::DGRAM, Some(Protocol::UDP)).unwrap();

        let dp =
            UnifiedDataPlane::new_internal("lo", test_config(), cmd_stream_fd, recv_socket, logger)
                .expect("failed to create test data plane");

        (dp, supervisor_stream)
    }

    /// Relay `packet` as if one receive had read it into a receive buffer.
    fn recv_frame(dp: &mut UnifiedDataPlane, packet: &[u8]) -> Result<()> {
        let mut buf = [0u8; RECV_BUF_LEN];
        buf[..packet.len()].copy_from_slice(packet);
        dp.handle_frame(&mut buf, packet.len())
    }

    #[test]
    fn a_full_flow_table_evicts_a_tenth_with_the_fewest_packets() {
        let mut flows: SeededMap<FlowKey, FlowCounters> = SeededMap::default();
        let mut evicted = 0;
        let key = |i: u16| {
            (
                Ipv4Addr::new(10, 0, 0, 1),
                Ipv4Addr::new(239, 1, 1, 1),
                17,
                i,
            )
        };
        // Flow i has i + 1 packets.
        for i in 0..100u16 {
            add_flow(&mut flows, &mut evicted, 100, key(i), u64::from(i) + 1, 0);
        }
        assert_eq!((flows.len(), evicted), (100, 0));

        // An existing flow does not evict.
        add_flow(&mut flows, &mut evicted, 100, key(50), 1, 0);
        assert_eq!((flows.len(), evicted), (100, 0));

        // A new flow evicts the 10 flows with the fewest packets.
        add_flow(&mut flows, &mut evicted, 100, key(1000), 1, 0);
        assert_eq!((flows.len(), evicted), (91, 10));
        assert!((0..10).all(|i| !flows.contains_key(&key(i))));
        assert!((10..100).all(|i| flows.contains_key(&key(i))));

        // The next 9 new flows fit without a scan.
        for i in 1001..1010 {
            add_flow(&mut flows, &mut evicted, 100, key(i), 1, 0);
        }
        assert_eq!((flows.len(), evicted), (100, 10));
    }

    #[test]
    fn eviction_removes_exactly_n_when_counts_tie() {
        let mut flows: SeededMap<FlowKey, FlowCounters> = SeededMap::default();
        let mut evicted = 0;
        for i in 0..20u16 {
            let k = (
                Ipv4Addr::new(10, 0, 0, 1),
                Ipv4Addr::new(239, 1, 1, 1),
                17,
                i,
            );
            add_flow(&mut flows, &mut evicted, 0, k, 7, 0);
        }
        assert_eq!(evict_fewest_packets(&mut flows, 3), 3);
        assert_eq!(flows.len(), 17);
    }

    #[test]
    fn test_data_plane_construction() {
        let (dp, _supervisor) = create_test_data_plane();
        assert!(dp.rules.is_empty());
        assert!(dp.sent.is_empty());
        assert_eq!(dp.stats.packets_received, 0);
    }

    // === Command-stream read completions ===
    //
    // A read on a Unix stream socket returns -ECONNRESET, not 0, when the
    // peer closed with data still unread in its own receive queue
    // (net/unix/af_unix.c, unix_release_sock). The supervisor leaves some
    // worker replies unread, so its death can reach the worker as a reset.

    /// Given a -ECONNRESET command read, the worker requests shutdown and
    /// does not resubmit the read.
    #[test]
    fn test_command_read_reset_requests_shutdown() {
        let (mut dp, _supervisor) = create_test_data_plane();
        dp.handle_command_completion(-libc::ECONNRESET)
            .expect("a reset command stream is a shutdown, not an error");
        assert!(dp.shutdown_requested);
        assert_eq!(dp.ring.submission().len(), 0);
    }

    /// Given a 0-byte command read (EOF), the worker requests shutdown and
    /// does not resubmit the read, which would complete at once with 0 again
    /// and spin.
    #[test]
    fn test_command_read_eof_requests_shutdown() {
        let (mut dp, _supervisor) = create_test_data_plane();
        dp.handle_command_completion(0).unwrap();
        assert!(dp.shutdown_requested);
        assert_eq!(dp.ring.submission().len(), 0);
    }

    /// Given a -EAGAIN command read, the worker resubmits the read and
    /// keeps running.
    #[test]
    fn test_command_read_eagain_resubmits() {
        let (mut dp, _supervisor) = create_test_data_plane();
        // The constructor submitted the initial read, so the SQ is empty.
        assert_eq!(dp.ring.submission().len(), 0);
        dp.handle_command_completion(-libc::EAGAIN).unwrap();
        assert!(!dp.shutdown_requested);
        assert_eq!(dp.ring.submission().len(), 1);
    }

    /// Given a command read failing with an errno that is neither transient
    /// nor a closed peer (-EINVAL), the completion handler returns an error,
    /// so the worker exits non-zero instead of exiting as if shut down.
    #[test]
    fn test_command_read_unexpected_errno_is_an_error() {
        let (mut dp, _supervisor) = create_test_data_plane();
        assert!(dp.handle_command_completion(-libc::EINVAL).is_err());
        assert!(!dp.shutdown_requested);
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

    // === Component Tests: Send Accounting ===

    /// A send that fails for any reason but a gone device is counted, and
    /// the worker keeps running.
    #[test]
    fn test_send_failures_are_counted_not_fatal() {
        let (mut dp, _sup) = create_test_data_plane();
        let lo = dp.intern(&Arc::from("lo"));
        for _ in 0..101 {
            dp.count_send(Err(std::io::Error::from_raw_os_error(libc::EIO)), lo, 1)
                .unwrap();
        }
        assert_eq!(dp.stats.send_errors, 101);
        assert_eq!(dp.stats.egress_full_dropped, 0);
    }

    /// A Forward target for `dest` on `iface`.
    fn forward_target(iface: IfaceId, dest: &str) -> ForwardingTarget {
        ForwardingTarget {
            payload_offset: 0,
            payload_len: 0,
            shim: None,
            dest_addr: dest.parse().unwrap(),
            iface,
            multicast_ttl: 4,
            source_ip: None,
            protocol: 0,
            egress: crate::EgressMode::Forward,
            ttl_policy: crate::TtlPolicy::Preserve,
            dst_mac: None,
            tos: 0,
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
        dp.send_forward(&ip, &forward_target(missing, "239.1.1.1:0"))
            .unwrap();
        assert_eq!(dp.stats.send_errors, 1, "interface lookup");

        let out = dp.intern(&Arc::from("fwdtest0"));
        dp.ifaces[out as usize].info = Some((i32::MAX, [0x02, 0, 0, 0, 0, 1]));
        dp.send_forward(&ip, &forward_target(out, "10.0.0.2:0"))
            .unwrap();
        assert_eq!(dp.stats.send_errors, 2, "unicast without dst_mac");

        dp.send_forward(&ip, &forward_target(out, "239.1.1.1:0"))
            .unwrap();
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
        dp.send_forward(&esp[ETHERNET_HEADER_LEN..], &target)
            .unwrap();
        assert_eq!(dp.stats.ttl_expired_dropped, 1);
        assert!(dp.forward_esp_counts.is_empty(), "TTL drop counted");

        target.ttl_policy = crate::TtlPolicy::Preserve;
        dp.send_forward(&esp[ETHERNET_HEADER_LEN..], &target)
            .unwrap();
        assert_eq!(dp.stats.send_errors, 1);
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
                dp.send_forward(&udp[ETHERNET_HEADER_LEN..], &target)
                    .unwrap();
                let esp = make_esp_packet([239, 1, 1, 1], [10, 0, 0, 1]);
                for _ in 0..2 {
                    dp.send_forward(&esp[ETHERNET_HEADER_LEN..], &target)
                        .unwrap();
                }
                (dp.stats, dp.forward_esp_counts)
            },
        );
        assert_eq!(stats.packets_sent, 3, "{stats:?}");
        let key = (256, 0x0a00_0001, 0xef01_0101);
        assert_eq!(counts.len(), 1, "{counts:?}");
        assert_eq!(counts.get(&key), Some(&2));
    }

    /// The packet-keyed maps' hasher keeps the contract `HashMap` relies on
    /// (equal keys hash equal: `std::hash::Hash`), and keys that differ only
    /// in the field a sender picks, the port, hash apart, so the key's bytes
    /// reach the hash. Keys longer than the buffer stream through and keep
    /// both properties.
    #[test]
    fn packed_sip_hashes_equal_keys_equal_and_ports_apart() {
        use std::hash::BuildHasher;
        let state = PackedSipState::default();
        let key = |port| -> EgressSocketKey {
            (
                3,
                SocketAddr::from(([239, 1, 2, 3], port)),
                64,
                Ipv4Addr::new(10, 0, 0, 1),
                17,
            )
        };
        assert_eq!(state.hash_one(key(5000)), state.hash_one(key(5000)));
        let hashes: std::collections::HashSet<u64> =
            (5000..5064).map(|p| state.hash_one(key(p))).collect();
        assert_eq!(hashes.len(), 64);
        let long = |b: u8| [b; 100];
        assert_eq!(state.hash_one(long(1)), state.hash_one(long(1)));
        assert_ne!(state.hash_one(long(1)), state.hash_one(long(2)));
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
            dp.count_send(Err(std::io::Error::from_raw_os_error(errno)), lo, 1)
                .unwrap();
        }
        assert_eq!(dp.stats.egress_full_dropped, 2);
        assert_eq!(dp.stats.send_errors, 0);
        assert_eq!(dp.stats.packets_sent, 0);
    }

    #[test]
    fn test_recv_completion_sends_a_copy() {
        // Foundation test: verify the recv→parse→send path works.
        let (mut dp, _sup) = create_test_data_plane();

        // Add a matching rule
        let rule = create_test_rule("udp-1", "239.0.0.1", 5000);
        dp.add_rule(rule).unwrap();

        let packet = make_udp_packet([239, 0, 0, 1], 5000, [10, 0, 0, 1]);
        recv_frame(&mut dp, &packet).unwrap();

        assert_eq!(dp.stats.packets_received, 1);
        assert_eq!(dp.stats.rules_matched, 1);
        assert_eq!(dp.sent.len(), 1, "Should have sent one copy");
    }

    #[test]
    fn test_rules_matched_mutual_exclusion() {
        // Defect #6: rules_matched is incremented at two sites (line ~866 for
        // non-empty outputs, line ~1086 for empty-output drop rules). Verify
        // they are mutually exclusive — a single packet increments exactly once.
        let (mut dp, _sup) = create_test_data_plane();

        // Rule with outputs: matched in handle_frame
        let rule = create_test_rule("udp-with-output", "239.0.0.1", 5000);
        dp.add_rule(rule).unwrap();

        let packet = make_udp_packet([239, 0, 0, 1], 5000, [10, 0, 0, 1]);
        recv_frame(&mut dp, &packet).unwrap();

        assert_eq!(
            dp.stats.rules_matched, 1,
            "Exactly one match for outputs rule"
        );
        assert_eq!(dp.stats.rules_default_dropped, 0);

        // Now test empty-output rule: matched via process_received_packet
        dp.rules.clear();
        dp.stats.rules_matched = 0;
        let mut drop_rule = create_test_rule("udp-drop", "239.0.0.2", 6000);
        drop_rule.outputs.clear(); // intentional drop
        dp.add_rule(drop_rule).unwrap();

        let packet2 = make_udp_packet([239, 0, 0, 2], 6000, [10, 0, 0, 1]);
        recv_frame(&mut dp, &packet2).unwrap();

        assert_eq!(dp.stats.rules_matched, 1, "Exactly one match for drop rule");
        assert_eq!(dp.stats.rules_default_dropped, 1);
    }

    // === Component Tests: Rule Management ===

    #[test]
    fn test_sync_rules_clears_interface_caches() {
        // Defect #3: sync_rules must clear interface caches so stale
        // ifindex/MAC/IP values are re-resolved for the new ruleset.
        let (mut dp, _sup) = create_test_data_plane();

        // Simulate cached interface info from prior rules
        let old = dp.intern(&Arc::from("old-eth0")) as usize;
        dp.ifaces[old].info = Some((99, [0xaa; 6]));
        dp.ifaces[old].ip = Some(Ipv4Addr::new(10, 99, 99, 99));
        dp.ifaces[old].mtu = Some(Some(1400));

        let new_rule = create_test_rule("new-rule", "239.0.0.1", 5000);
        dp.sync_rules(vec![new_rule]).unwrap();

        let old = &dp.ifaces[old];
        assert!(
            old.info.is_none(),
            "ifindex and MAC must be forgotten on sync"
        );
        assert!(old.ip.is_none(), "the address must be forgotten on sync");
        assert!(old.mtu.is_none(), "the MTU must be forgotten on sync");
        assert_eq!(dp.rules.len(), 1, "New rule should be present");
    }

    #[test]
    fn test_sync_rules_preserves_forward_sockets() {
        // forward_sockets are keyed by output device, not by rule, so a rule
        // change has nothing in them to invalidate.
        let (mut dp, _sup) = create_test_data_plane();

        // Simulate a cached forward socket (use a dummy OwnedFd from a pipe)
        let (read_end, _write_end) = std::os::unix::net::UnixStream::pair().unwrap();
        let dummy_fd: OwnedFd = read_end.into();
        dp.forward_sockets.insert(42, dummy_fd);

        let rule = create_test_rule("rule-1", "239.0.0.1", 5000);
        dp.sync_rules(vec![rule]).unwrap();

        assert!(
            !dp.forward_sockets.is_empty(),
            "forward_sockets must be preserved across sync_rules"
        );
    }

    // ── Re-bind exits ──
    //
    // Errno sources (Linux net/packet/af_packet.c, net/ipv4/route.c): a
    // capture socket gets ENETDOWN from packet_notifier at NETDEV_DOWN, both
    // for admin-down and on the way to unregister; AF_PACKET send returns
    // ENXIO when its bound ifindex no longer resolves and ENETDOWN when the
    // device is not IFF_UP; a UDP/raw send with SO_BINDTODEVICE on a deleted
    // ifindex fails the route lookup with ENODEV. "lo" is ifindex 1 in every
    // network namespace (LOOPBACK_IFINDEX), i32::MAX names no device.

    /// Receive `result`: a frame of that many zero bytes, or the error.
    fn recv_completion(dp: &mut UnifiedDataPlane, result: i32) -> Result<()> {
        if result < 0 {
            dp.handle_recv_error(result)
        } else {
            recv_frame(dp, &vec![0u8; result as usize])
        }
    }

    #[test]
    fn capture_enetdown_exits_only_when_ifindex_no_longer_names_interface() {
        let (mut dp, _sup) = create_test_data_plane();
        dp.interface_name = "lo".to_string();

        dp.bound_ifindex = 1; // admin-down: same device, socket resumes on up
        assert!(recv_completion(&mut dp, -libc::ENETDOWN).is_ok());

        dp.bound_ifindex = i32::MAX; // the bound device is gone
        assert!(recv_completion(&mut dp, -libc::ENETDOWN).is_err());
        // Other receive errors are counted, never fatal.
        assert!(recv_completion(&mut dp, -libc::EIO).is_ok());
        assert_eq!(dp.stats.recv_errors, 3);
    }

    /// Given ENETDOWN on a capture interface whose name still has the bound
    /// ifindex, the socket is checked until a frame arrives: a check that
    /// finds the device gone exits, and a received frame ends the checks.
    /// The test socket is not AF_PACKET, so only the name half of the check
    /// runs here; the socket half (the kernel's -1 ifindex after an
    /// unregister) is exercised against a real device by the root
    /// integration test `capture_resumes_after_its_device_is_replaced_at_the_same_ifindex`.
    #[test]
    fn an_enetdown_capture_socket_is_checked_until_a_frame_arrives() {
        let (mut dp, _sup) = create_test_data_plane();
        dp.interface_name = "lo".to_string();
        dp.bound_ifindex = 1;

        assert!(recv_completion(&mut dp, -libc::ENETDOWN).is_ok());
        dp.arm_capture_check().unwrap();
        assert!(dp.capture_check_armed, "a check is queued after ENETDOWN");
        assert!(dp.handle_capture_check_completion().is_ok());
        dp.bound_ifindex = i32::MAX;
        assert!(
            dp.handle_capture_check_completion().is_err(),
            "a check that finds the device gone exits to re-bind"
        );

        dp.bound_ifindex = 1;
        assert!(recv_completion(&mut dp, 64).is_ok());
        dp.capture_check_armed = false;
        dp.arm_capture_check().unwrap();
        assert!(!dp.capture_check_armed, "no check once a frame has arrived");
    }

    #[test]
    fn a_send_exits_on_a_socket_bound_to_a_dead_ifindex() {
        let (mut dp, _sup) = create_test_data_plane();
        let lo = dp.intern(&Arc::from("lo"));
        let mut send = |ifindex: i32, errno: i32| {
            dp.count_send(Err(std::io::Error::from_raw_os_error(errno)), lo, ifindex)
        };
        assert!(send(1, libc::ENXIO).is_err());
        assert!(send(1, libc::ENODEV).is_err());
        // Admin-down output: the ifindex still names it, keep running.
        assert!(send(1, libc::ENETDOWN).is_ok());
        assert!(send(i32::MAX, libc::ENETDOWN).is_err());
        assert!(send(1, libc::EIO).is_ok());
    }

    #[test]
    fn test_a_send_counts_the_bytes_the_kernel_took() {
        let (mut dp, _sup) = create_test_data_plane();

        let lo = dp.intern(&Arc::from("lo"));
        dp.count_send(Ok(114), lo, 1).unwrap();

        assert_eq!(dp.stats.packets_sent, 1);
        assert_eq!(dp.stats.bytes_sent, 114);
    }

    // ── Receive: polls and batches ──
    //
    // The test data plane's capture socket is a UDP socket here: the poll
    // and recvmmsg calls are the same for it as for the AF_PACKET socket.

    /// Bind the test data plane's capture socket to a loopback port, and
    /// return a socket connected to it.
    fn loopback_capture(dp: &UnifiedDataPlane) -> std::net::UdpSocket {
        let any: SocketAddr = "127.0.0.1:0".parse().unwrap();
        dp.recv_socket.bind(&any.into()).unwrap();
        let addr = dp.recv_socket.local_addr().unwrap().as_socket().unwrap();
        let tx = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        tx.connect(addr).unwrap();
        tx
    }

    /// Submit what is queued and take the next completion, or None after
    /// a second.
    fn next_completion(dp: &mut UnifiedDataPlane) -> Option<(u64, i32, u32)> {
        let ts = types::Timespec::from(std::time::Duration::from_secs(1));
        let args = types::SubmitArgs::new().timespec(&ts);
        let _ = dp.ring.submitter().submit_with_args(1, &args);
        let cqe = dp.ring.completion().next()?;
        Some((cqe.user_data(), cqe.result(), cqe.flags()))
    }

    /// This thread's delay-accounted time blocked on IO, in clock ticks:
    /// field 42 of /proc/thread-self/stat (proc_pid_stat(5)).
    fn blkio_ticks() -> u64 {
        let stat = std::fs::read_to_string("/proc/thread-self/stat").unwrap();
        // Fields from the third (state) on follow the parenthesised name.
        let after_name = &stat[stat.rfind(')').unwrap() + 1..];
        after_name
            .split_whitespace()
            .nth(42 - 3)
            .unwrap()
            .parse()
            .unwrap()
    }

    /// Delay accounting on until dropped, then back as it was.
    struct DelayAccounting(String);

    impl DelayAccounting {
        const SYSCTL: &'static str = "/proc/sys/kernel/task_delayacct";

        fn on() -> Self {
            let was = std::fs::read_to_string(Self::SYSCTL).unwrap();
            std::fs::write(Self::SYSCTL, "1").unwrap();
            Self(was)
        }
    }

    impl Drop for DelayAccounting {
        fn drop(&mut self) {
            let _ = std::fs::write(Self::SYSCTL, self.0.trim());
        }
    }

    /// An idle worker waits with its command read in flight. Given a
    /// kernel that takes IORING_ENTER_NO_IOWAIT, that wait is not counted
    /// as blocked on IO: io_uring_enter(2) says the flag stops the kernel
    /// marking such a wait as iowait, and on Linux 7.2 a wait without it
    /// is delay-accounted as blkio for its whole length.
    #[test]
    #[ignore = "requires root to turn on delay accounting (run with: cargo test -- --ignored)"]
    fn an_idle_wait_is_not_counted_as_blocked_on_io() {
        let _accounting = DelayAccounting::on();
        // The kernel keeps delays only for threads started while delay
        // accounting is on: wait on one started now.
        let (supported, blocked) = std::thread::spawn(|| {
            let (mut dp, supervisor) = create_test_data_plane();
            // Asked of the kernel here, not through the code under test.
            let flags = EnterFlags::NO_IOWAIT.bits();
            // SAFETY: the enter passes no argument for the kernel to read.
            let takes = unsafe {
                dp.ring
                    .submitter()
                    .enter::<libc::sigset_t>(0, 0, flags, None)
            };
            if takes.is_err() {
                return (false, 0);
            }
            let waker = std::thread::spawn(move || {
                std::thread::sleep(std::time::Duration::from_secs(1));
                std::io::Write::write_all(&mut &supervisor, &[0]).unwrap();
                supervisor
            });
            let before = blkio_ticks();
            let started = std::time::Instant::now();
            dp.wait().unwrap();
            let waited = started.elapsed();
            let blocked = blkio_ticks() - before;
            let _supervisor = waker.join().unwrap();
            // A wait that returned before the command read completed
            // never slept, and would count nothing however it entered.
            assert!(
                waited >= std::time::Duration::from_millis(900),
                "the wait returned after {waited:?}, before the waker wrote"
            );
            (true, blocked)
        })
        .join()
        .unwrap();
        if !supported {
            eprintln!("kernel refuses IORING_ENTER_NO_IOWAIT; nothing to test");
            return;
        }

        // SAFETY: sysconf reads a constant of the system.
        let tick = unsafe { libc::sysconf(libc::_SC_CLK_TCK) } as u64;
        // A second's wait; a tenth of it allows for any IO the thread
        // really did.
        assert!(
            blocked <= tick / 10,
            "a 1 s idle wait counted {blocked} ticks blocked on IO ({tick} a second)"
        );
    }

    fn frame_command(command: &crate::RelayCommand) -> Vec<u8> {
        let json = serde_json::to_vec(command).unwrap();
        let mut framed = (json.len() as u32).to_be_bytes().to_vec();
        framed.extend_from_slice(&json);
        framed
    }

    /// A poll completes once and ends (no IORING_CQE_F_MORE), marking the
    /// socket readable. While it is readable no poll is armed: the worker
    /// reads it in batches until one comes back short, and only then arms
    /// the next poll.
    #[test]
    fn a_capture_poll_is_armed_again_only_once_the_socket_is_drained() {
        let (mut dp, _sup) = create_test_data_plane();
        let tx = loopback_capture(&dp);
        dp.arm_polls();
        assert!(dp.capture_poll_armed);
        tx.send(b"x").unwrap();

        let (user_data, result, flags) = next_completion(&mut dp).expect("a poll completion");
        assert_eq!(user_data, CAPTURE_POLL_USER_DATA);
        assert!(result & libc::POLLIN as i32 != 0, "readable: {result:#x}");
        assert!(!io_uring::cqueue::more(flags), "a single-shot poll ends");
        dp.handle_completion(user_data, result).unwrap();
        assert!(dp.capture_readable && !dp.capture_poll_armed);

        dp.arm_polls();
        assert!(
            !dp.capture_poll_armed,
            "no poll while the socket is readable"
        );
        dp.drain_capture().unwrap();
        assert!(!dp.capture_readable, "one packet: a short batch");
        dp.arm_polls();
        assert!(dp.capture_poll_armed, "drained: poll again");
    }

    /// One drain reads at most RECV_BATCH packets. A full batch leaves the
    /// socket marked readable, so the next pass reads the rest without
    /// waiting for another arrival; a short batch clears the mark.
    #[test]
    fn a_full_batch_leaves_the_capture_socket_readable() {
        let (mut dp, _sup) = create_test_data_plane();
        let tx = loopback_capture(&dp);
        for _ in 0..RECV_BATCH + 36 {
            tx.send(&[0u8; 20]).unwrap();
        }
        dp.capture_readable = true;
        dp.drain_capture().unwrap();
        assert_eq!(dp.stats.packets_received, RECV_BATCH as u64);
        assert!(dp.capture_readable, "a full batch: more may be queued");
        dp.drain_capture().unwrap();
        assert_eq!(dp.stats.packets_received, RECV_BATCH as u64 + 36);
        assert!(!dp.capture_readable, "a short batch: the queue is empty");
    }

    /// A datagram longer than a receive buffer comes back with MSG_TRUNC
    /// (recvmsg(2)); it is counted and dropped, and the one after it is
    /// read as usual.
    #[test]
    fn a_frame_longer_than_a_receive_buffer_is_counted_and_dropped() {
        let (mut dp, _sup) = create_test_data_plane();
        let tx = loopback_capture(&dp);
        dp.add_rule(create_test_rule("udp-1", "239.0.0.1", 5000))
            .unwrap();
        let mut long = make_udp_packet([239, 0, 0, 1], 5000, [10, 0, 0, 1]);
        long.resize(RECV_BUF_LEN + 1, 0);
        tx.send(&long).unwrap();
        tx.send(&make_udp_packet([239, 0, 0, 1], 5000, [10, 0, 0, 1]))
            .unwrap();

        dp.drain_capture().unwrap();
        assert_eq!(dp.stats.oversize_dropped, 1);
        assert_eq!(dp.stats.packets_received, 2);
        assert_eq!(dp.sent.len(), 1, "only the packet that fit is relayed");
    }

    /// Replacing the decap listener ends its poll: the ring holds the old
    /// socket, bound to the old port, until the poll ends. The ended poll's
    /// completion carries the old generation and leaves the new
    /// listener's poll state alone.
    #[test]
    fn a_replaced_decap_listener_is_no_longer_polled() {
        let (mut dp, _sup) = create_test_data_plane();
        dp.add_rule(create_decap_rule("dec-1", 47311)).unwrap();
        dp.arm_polls();
        dp.ring.submit().unwrap(); // the main loop submits in the same pass
        assert!(dp.decap_poll_armed);
        let old = DECAP_POLL_BASE + u64::from(dp.decap_generation);

        dp.sync_rules(vec![create_decap_rule("dec-2", 47312)])
            .unwrap();
        assert!(!dp.decap_poll_armed, "the old poll is not the new one's");
        let mut ended = None;
        while let Some((user_data, result, _)) = next_completion(&mut dp) {
            if user_data == old {
                ended = Some(result);
            }
            dp.decap_poll_armed = true; // as if the new poll were armed
            dp.handle_completion(user_data, result).unwrap();
            assert!(dp.decap_poll_armed, "{user_data:#x} touched the new poll");
            if ended.is_some() {
                break;
            }
        }
        assert_eq!(ended, Some(-libc::ECANCELED));
    }

    /// Given completions that overflowed the CQ, a command's among them,
    /// and a capture socket that stays readable (so the loop never waits),
    /// the command is still handled within a pass: the overflow is moved
    /// back into the CQ by entering the kernel. The CQ (128 entries for
    /// test_config's queue depth of 64) is filled with no-ops first.
    #[test]
    fn a_command_behind_an_overflowed_cq_is_handled_while_the_socket_stays_readable() {
        use std::io::{Read, Write};
        let (mut dp, mut sup) = create_test_data_plane();
        let tx = loopback_capture(&dp);
        dp.recv_socket.set_recv_buffer_size(1 << 20).unwrap();
        for _ in 0..3 * RECV_BATCH + 1 {
            tx.send(&[0u8; 20]).unwrap();
        }
        dp.capture_readable = true;
        dp.arm_polls(); // so no pass has a request of its own to submit
        let cq_entries = dp.ring.params().cq_entries() as usize;
        for _ in 0..cq_entries + 8 {
            let nop = opcode::Nop::new().build().user_data(POLL_REMOVE_USER_DATA);
            // SAFETY: a no-op names no memory.
            while unsafe { dp.ring.submission().push(&nop) }.is_err() {
                dp.ring.submit().unwrap();
            }
        }
        dp.ring.submit().unwrap();
        assert!(dp.ring.submission().cq_overflow(), "the CQ overflowed");
        sup.write_all(&frame_command(&crate::RelayCommand::SyncRules(vec![])))
            .unwrap();
        std::thread::sleep(std::time::Duration::from_millis(50));

        for _ in 0..3 {
            assert!(dp.run_pass().unwrap());
            assert!(dp.capture_readable, "the loop has not waited");
        }
        sup.set_nonblocking(true).unwrap();
        let mut len = [0u8; 4];
        sup.read_exact(&mut len)
            .expect("the sync was answered while the socket stayed readable");
    }

    /// A worker that falls quiet with counters not yet pushed pushes them
    /// once the stats interval is due, though no packet arrives to trigger
    /// it. A ping at 1 s ends the last wait if nothing else does.
    #[test]
    fn a_quiet_worker_still_pushes_its_last_counters() {
        let (mut dp, sup) = create_test_data_plane();
        dp.config.stats_interval_ms = 50;
        dp.last_stats_time = Instant::now();
        recv_frame(&mut dp, &[0u8; 64]).unwrap();
        assert_ne!(dp.stats, dp.pushed_stats, "a frame not yet pushed");
        let ping = std::thread::spawn(move || {
            use std::io::Write;
            std::thread::sleep(std::time::Duration::from_secs(1));
            let mut sup = sup;
            let _ = sup.write_all(&frame_command(&crate::RelayCommand::Ping));
            sup
        });
        let start = Instant::now();
        while dp.stats != dp.pushed_stats && start.elapsed() < std::time::Duration::from_millis(900)
        {
            assert!(dp.run_pass().unwrap());
        }
        drop(ping.join());
        // The push sets last_stats_time; the pass that pushed then waits on.
        let pushed_after = dp.last_stats_time.duration_since(start);
        assert_eq!(dp.stats, dp.pushed_stats, "never pushed");
        assert!(
            pushed_after < std::time::Duration::from_millis(500),
            "pushed after {pushed_after:?}"
        );
    }

    /// A worker kept busy, every pass reading a full batch so it never
    /// waits, still pushes its counters each stats interval: the stats
    /// timeout is armed on a busy pass too, and no packet reads the clock.
    #[test]
    fn a_worker_that_never_waits_still_pushes_its_counters() {
        let (mut dp, _sup) = create_test_data_plane();
        dp.config.stats_interval_ms = 20;
        dp.last_stats_time = Instant::now();
        let tx = loopback_capture(&dp);
        // The first pass arms the capture poll and waits for it.
        tx.send(&[0u8; 20]).unwrap();
        assert!(dp.run_pass().unwrap());
        let mut pushes = 0;
        let mut last = dp.last_stats_time;
        let start = Instant::now();
        while start.elapsed() < std::time::Duration::from_millis(300) {
            for _ in 0..RECV_BATCH + 1 {
                tx.send(&[0u8; 20]).unwrap();
            }
            assert!(dp.run_pass().unwrap());
            assert!(dp.capture_readable, "the pass read a full batch");
            if dp.last_stats_time != last {
                last = dp.last_stats_time;
                pushes += 1;
            }
        }
        assert!(pushes >= 5, "{pushes} pushes in 300 ms at a 20 ms interval");
    }

    /// Run a test data plane on its own thread with its capture socket on
    /// loopback. `drive` gets the socket that sends to it and the
    /// supervisor's end of the command stream; the worker is shut down
    /// when it returns, and its counters are returned.
    fn run_worker(
        drive: impl FnOnce(std::net::UdpSocket, &mut std::os::unix::net::UnixStream),
    ) -> UnifiedStats {
        let (ready_tx, ready_rx) = std::sync::mpsc::channel();
        let worker = std::thread::spawn(move || {
            let (mut dp, sup) = create_test_data_plane();
            let tx = loopback_capture(&dp);
            ready_tx.send((tx, sup)).unwrap();
            dp.run().unwrap();
            dp.stats
        });
        let (tx, mut sup) = ready_rx.recv().unwrap();
        drive(tx, &mut sup);
        use std::io::Write;
        sup.write_all(&frame_command(&crate::RelayCommand::Shutdown))
            .unwrap();
        worker.join().unwrap()
    }

    /// Packets queued before the worker looks, more than one batch of
    /// them, are all read, though nothing new arrives after the first
    /// wakeup.
    #[test]
    fn packets_queued_beyond_one_batch_are_all_read() {
        let stats = run_worker(|tx, _| {
            for _ in 0..3 * RECV_BATCH + 5 {
                tx.send(&[0u8; 20]).unwrap();
            }
            std::thread::sleep(std::time::Duration::from_millis(300));
        });
        assert_eq!(stats.packets_received, 3 * RECV_BATCH as u64 + 5);
    }

    /// Given a capture socket that never empties (three senders flooding
    /// it on loopback, 64 datagrams a call), the worker still answers a rule sync within 100 ms
    /// and reads its decap listener: one batch per pass, then the other
    /// completions.
    #[test]
    fn a_flooded_capture_socket_does_not_hold_off_commands_or_decap() {
        const PORT: u16 = 47313;
        let stats = run_worker(|tx, sup| {
            let stop = Arc::new(std::sync::atomic::AtomicBool::new(false));
            let target = tx.peer_addr().unwrap();
            let floods: Vec<_> = (0..3)
                .map(|_| {
                    let stop = Arc::clone(&stop);
                    std::thread::spawn(move || {
                        let s = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
                        s.connect(target).unwrap();
                        let mut payload = [0u8; 20];
                        // SAFETY: all-zero iovecs and mmsghdrs are valid;
                        // each points at `payload`, which outlives the calls.
                        let mut iov: libc::iovec = unsafe { std::mem::zeroed() };
                        iov.iov_base = payload.as_mut_ptr().cast();
                        iov.iov_len = payload.len();
                        let mut hdrs: [libc::mmsghdr; RECV_BATCH] = unsafe { std::mem::zeroed() };
                        for h in hdrs.iter_mut() {
                            h.msg_hdr.msg_iov = &mut iov;
                            h.msg_hdr.msg_iovlen = 1;
                        }
                        while !stop.load(std::sync::atomic::Ordering::Relaxed) {
                            // SAFETY: as above.
                            unsafe {
                                libc::sendmmsg(s.as_raw_fd(), hdrs.as_mut_ptr(), RECV_BATCH as _, 0)
                            };
                        }
                    })
                })
                .collect();
            std::thread::sleep(std::time::Duration::from_millis(200));

            use std::io::{Read, Write};
            let sync = crate::RelayCommand::SyncRules(vec![create_decap_rule("dec", PORT)]);
            let asked = Instant::now();
            sup.write_all(&frame_command(&sync)).unwrap();
            sup.set_read_timeout(Some(std::time::Duration::from_secs(2)))
                .unwrap();
            let mut len = [0u8; 4];
            sup.read_exact(&mut len).expect("an answer to the sync");
            let answered = asked.elapsed();
            let mut reply = vec![0u8; u32::from_be_bytes(len) as usize];
            sup.read_exact(&mut reply).unwrap();
            assert!(
                String::from_utf8_lossy(&reply).contains("SyncRulesAck"),
                "{}",
                String::from_utf8_lossy(&reply)
            );
            assert!(
                answered < std::time::Duration::from_millis(100),
                "answered after {answered:?}"
            );

            let decap = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
            for _ in 0..10 {
                decap.send_to(b"not a shim", ("127.0.0.1", PORT)).unwrap();
            }
            std::thread::sleep(std::time::Duration::from_millis(200));
            stop.store(true, std::sync::atomic::Ordering::Relaxed);
            floods.into_iter().for_each(|f| f.join().unwrap());
        });
        assert_eq!(stats.decap_bad_shim, 10, "every decap datagram was read");
        assert!(stats.packets_received > 0);
    }

    // ── encap/decap ──

    fn create_encap_rule(rule_id: &str, group: &str, vni: u32, dsts: &[[u8; 4]]) -> ForwardingRule {
        ForwardingRule {
            rule_id: rule_id.to_string(),
            name: None,
            input_interface: "lo".to_string(),
            input_group: group.parse().unwrap(),
            input_port: 0,
            input_protocol: 50,
            input_source: None,
            outputs: dsts
                .iter()
                .map(|d| OutputDestination {
                    group: (*d).into(),
                    port: 45000,
                    interface: "wg-test".into(),
                    ttl: None,
                    source_ip: None,
                    dst_mac: None,
                })
                .collect(),
            egress: crate::EgressMode::Encap { vni },
            ttl_policy: crate::TtlPolicy::Preserve,
            source: crate::RuleSource::Dynamic,
        }
    }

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

    /// Given packets of two flows interleaved, and the flow stats read
    /// between them, every packet is counted once in its own flow: the
    /// count kept for the last flow is added before the stats are read and
    /// when the flow changes.
    #[test]
    fn interleaved_flows_are_each_counted_once() {
        let (mut dp, _sup) = create_test_data_plane();
        dp.add_rule(create_esp_rule("esp-any", "239.0.0.42"))
            .unwrap();
        let a = make_esp_packet([239, 0, 0, 42], [10, 0, 0, 1]);
        let b = make_esp_packet([239, 0, 0, 42], [10, 0, 0, 2]);
        let count = |dp: &mut UnifiedDataPlane| {
            let mut flows: Vec<(Option<Ipv4Addr>, u64)> = dp
                .get_flow_stats()
                .into_iter()
                .map(|f| (f.input_source, f.packets_relayed))
                .collect();
            flows.sort();
            flows
        };

        for frame in [&a, &a, &b, &a] {
            recv_frame(&mut dp, frame).unwrap();
        }
        let (src_a, src_b) = (
            Some(Ipv4Addr::new(10, 0, 0, 1)),
            Some(Ipv4Addr::new(10, 0, 0, 2)),
        );
        assert_eq!(count(&mut dp), vec![(src_a, 3), (src_b, 1)]);

        for frame in [&a, &b, &b] {
            recv_frame(&mut dp, frame).unwrap();
        }
        assert_eq!(count(&mut dp), vec![(src_a, 4), (src_b, 3)]);
    }

    /// Given one any-source rule for a group and packets to that group from
    /// two sources, the flow stats count each source apart and name the
    /// interface the packets arrived on. A reader can then tell that one
    /// source stopped arriving while the other did not.
    #[test]
    fn flow_stats_count_each_source_apart() {
        let (mut dp, _sup) = create_test_data_plane();
        dp.add_rule(create_esp_rule("esp-any", "239.0.0.42"))
            .unwrap();

        for _ in 0..3 {
            recv_frame(&mut dp, &make_esp_packet([239, 0, 0, 42], [10, 0, 0, 1])).unwrap();
        }
        recv_frame(&mut dp, &make_esp_packet([239, 0, 0, 42], [10, 0, 0, 2])).unwrap();

        let mut flows: Vec<(Option<Ipv4Addr>, Option<String>, u64)> = dp
            .get_flow_stats()
            .into_iter()
            .map(|f| (f.input_source, f.input_interface, f.packets_relayed))
            .collect();
        flows.sort();
        let iface = Some(dp.interface_name.clone());
        assert_eq!(
            flows,
            vec![
                (Some(Ipv4Addr::new(10, 0, 0, 1)), iface.clone(), 3),
                (Some(Ipv4Addr::new(10, 0, 0, 2)), iface, 1),
            ]
        );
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

    fn create_decap_rule(rule_id: &str, port: u16) -> ForwardingRule {
        ForwardingRule {
            rule_id: rule_id.to_string(),
            name: None,
            input_interface: "lo".to_string(),
            input_group: std::net::Ipv4Addr::UNSPECIFIED,
            input_port: port,
            input_protocol: 17,
            input_source: None,
            outputs: vec![OutputDestination {
                group: std::net::Ipv4Addr::UNSPECIFIED,
                port: 0,
                interface: "veth-test".into(),
                ttl: None,
                source_ip: None,
                dst_mac: None,
            }],
            egress: crate::EgressMode::Decap,
            ttl_policy: crate::TtlPolicy::Preserve,
            source: crate::RuleSource::Dynamic,
        }
    }

    #[test]
    fn decap_udp_listener_reemits_inner_frame() {
        // Socket-path decap: an xfrm-delivered shim datagram arrives
        // on the bound UDP listener, not the AF_PACKET tap. Feed a datagram
        // body (shim + inner IP frame) through the decap recv completion and
        // expect the inner frame re-emitted at L2.
        let (mut dp, _sup) = create_test_data_plane();
        dp.add_rule(create_decap_rule("dec-sock", 45999)).unwrap();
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
        dp.add_rule(create_decap_rule("dec-refork", 45997)).unwrap();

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
        dp.add_rule(create_decap_rule("dec-refork", 45997)).unwrap();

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
    fn decap_udp_listener_bad_shim_dropped() {
        let (mut dp, _sup) = create_test_data_plane();
        dp.add_rule(create_decap_rule("dec-sock2", 45998)).unwrap();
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
        dp.add_rule(create_decap_rule("dec-1", 45000)).unwrap();

        let inner = make_esp_packet([239, 0, 0, 42], [10, 0, 0, 1])[14..].to_vec();
        let mut shim = Vec::new();
        shim.extend_from_slice(&crate::ENCAP_SHIM_MAGIC.to_be_bytes());
        shim.push(crate::ENCAP_SHIM_VERSION);
        shim.push(0);
        shim.extend_from_slice(&42u32.to_be_bytes());
        shim.extend_from_slice(&inner);
        let packet = make_udp_packet_with_payload([10, 0, 0, 2], 45000, [10, 9, 0, 9], &shim);

        recv_frame(&mut dp, &packet).unwrap();

        assert!(dp.sent.is_empty());
        assert_eq!(dp.stats.decap_packets, 0);
        assert_eq!(dp.stats.decap_bad_shim, 0);
    }

    /// A shim with room for no inner IP header is dropped and counted, not
    /// parsed.
    #[test]
    fn decap_udp_listener_truncated_shim_dropped() {
        let (mut dp, _sup) = create_test_data_plane();
        dp.add_rule(create_decap_rule("dec-short", 45996)).unwrap();
        let mut dgram = crate::ENCAP_SHIM_MAGIC.to_be_bytes().to_vec();
        dgram.push(crate::ENCAP_SHIM_VERSION);
        dgram.push(0);
        dgram.extend_from_slice(&42u32.to_be_bytes());
        dgram.extend_from_slice(&[0x45, 0x00, 0x00]); // 3 bytes, not a header
        dp.handle_decap_datagram(&dgram).unwrap();
        assert_eq!(dp.stats.decap_bad_shim, 1);
        assert!(dp.sent.is_empty());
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

    // === TOS carry ===

    /// `packet` (Ethernet + IPv4) with its IPv4 TOS byte set to `tos`.
    fn with_tos(mut packet: Vec<u8>, tos: u8) -> Vec<u8> {
        use crate::worker::packet_parser::calculate_ip_checksum;
        packet[15] = tos;
        packet[24] = 0;
        packet[25] = 0;
        let ip_checksum = calculate_ip_checksum(&packet[14..34]);
        packet[24] = (ip_checksum >> 8) as u8;
        packet[25] = (ip_checksum & 0xFF) as u8;
        packet
    }

    /// Given a captured group ESP packet marked EF with ECT(1) (0xb9) and
    /// both a Republish relay rule and an encap rule for its group, the
    /// relayed copy keeps the whole byte and the wrapped copy keeps only the
    /// DSCP. Republish rebuilds the header of the same packet, so the DS
    /// field passes unchanged as at any router (RFC 2474 §3, RFC 3168 §5).
    /// The wrapper is a new outer header whose decap does not fold an outer
    /// CE into the inner frame, so it must stay Not-ECT (RFC 6040
    /// compatibility mode).
    #[test]
    fn republish_keeps_the_tos_byte_and_encap_keeps_only_the_dscp() {
        let (mut dp, _sup) = create_test_data_plane();
        dp.add_rule(create_esp_rule("esp-rep", "239.0.0.42"))
            .unwrap();
        dp.add_rule(create_encap_rule(
            "enc-1",
            "239.0.0.42",
            42,
            &[[10, 9, 0, 9]],
        ))
        .unwrap();

        let packet = with_tos(make_esp_packet([239, 0, 0, 42], [10, 0, 0, 1]), 0xb9);
        recv_frame(&mut dp, &packet).unwrap();

        let tos_of = |protocol: u8| -> Vec<u8> {
            dp.sent
                .iter()
                .filter(|i| i.egress == crate::EgressMode::Republish && i.protocol == protocol)
                .map(|i| i.tos)
                .collect()
        };
        assert_eq!(tos_of(50), vec![0xb9], "relayed ESP copy");
        assert_eq!(tos_of(17), vec![0xb8], "encap copy: EF, Not-ECT");
    }

    /// Given a captured UDP datagram marked AF41 with ECT(0) (0x8a) and a
    /// Republish rule for its group, the relayed copy keeps the whole byte,
    /// as for ESP (RFC 2474 §3, RFC 3168 §5).
    #[test]
    fn udp_republish_keeps_the_tos_byte() {
        let (mut dp, _sup) = create_test_data_plane();
        dp.add_rule(create_test_rule("udp-rep", "239.0.0.43", 5000))
            .unwrap();
        let packet = with_tos(make_udp_packet([239, 0, 0, 43], 5000, [10, 0, 0, 1]), 0x8a);
        recv_frame(&mut dp, &packet).unwrap();
        let tos: Vec<u8> = dp.sent.iter().map(|i| i.tos).collect();
        assert_eq!(tos, vec![0x8a]);
    }

    /// Given an unwrapped inner ESP frame marked 0xb9 that re-forks through
    /// a Republish relay rule and an encap rule, the relayed copy keeps the
    /// inner frame's whole byte and the re-wrap keeps its DSCP only, as for
    /// a captured packet (same authorities as above).
    #[test]
    fn decap_refork_keeps_the_inner_tos_byte() {
        let (mut dp, _sup) = create_test_data_plane();
        dp.l2_header_len = 0; // layerless ingress (ARPHRD_NONE)
        dp.add_rule(create_decap_rule("dec-refork", 45997)).unwrap();
        let mut relay = create_esp_rule("relay-1", "239.0.0.42");
        relay.input_source = Some("10.0.0.1".parse().unwrap());
        dp.add_rule(relay).unwrap();
        let mut enc = create_encap_rule("enc-1", "239.0.0.42", 42, &[[10, 9, 9, 9]]);
        enc.input_source = Some("10.0.0.1".parse().unwrap());
        dp.add_rule(enc).unwrap();

        let inner = with_tos(make_esp_packet([239, 0, 0, 42], [10, 0, 0, 1]), 0xb9)[14..].to_vec();
        let mut dgram = Vec::new();
        dgram.extend_from_slice(&crate::ENCAP_SHIM_MAGIC.to_be_bytes());
        dgram.push(crate::ENCAP_SHIM_VERSION);
        dgram.push(0);
        dgram.extend_from_slice(&42u32.to_be_bytes());
        dgram.extend_from_slice(&inner);
        dp.handle_decap_datagram(&dgram).unwrap();

        let tos_of = |protocol: u8| -> Vec<u8> {
            dp.sent
                .iter()
                .filter(|i| i.egress == crate::EgressMode::Republish && i.protocol == protocol)
                .map(|i| i.tos)
                .collect()
        };
        assert_eq!(tos_of(50), vec![0xb9], "relayed inner ESP");
        assert_eq!(tos_of(17), vec![0xb8], "re-wrap: EF, Not-ECT");
    }

    // ── Root: wire behaviour in a private network namespace ──
    //
    // Each needs CAP_NET_ADMIN and CAP_NET_RAW in a network namespace of its
    // own: `unshare -Urn <test binary> --ignored <name>`, or root.

    /// Run `f` on a thread in a new network namespace, after running each
    /// of `cmds` there with sh.
    fn in_netns<T: Send + 'static>(
        cmds: &'static [&'static str],
        f: impl FnOnce() -> T + Send + 'static,
    ) -> T {
        std::thread::spawn(move || {
            // SAFETY: unshare(2) with a flag constant; it moves only this
            // thread, and the `sh` children fork from it.
            let rc = unsafe { libc::unshare(libc::CLONE_NEWNET) };
            assert_eq!(
                rc,
                0,
                "unshare(CLONE_NEWNET): {}",
                std::io::Error::last_os_error()
            );
            for cmd in cmds {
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
            f()
        })
        .join()
        .unwrap()
    }

    /// A non-blocking all-protocol packet tap on `interface`, which sees
    /// what is sent there as well as what arrives.
    fn witness_tap(interface: &str) -> OwnedFd {
        let eth_p_all = (libc::ETH_P_ALL as u16).to_be();
        // SAFETY: socket(2) with constants; the result is checked.
        let fd = unsafe {
            libc::socket(
                libc::AF_PACKET,
                libc::SOCK_RAW | libc::SOCK_NONBLOCK,
                eth_p_all as i32,
            )
        };
        assert!(fd >= 0, "tap: {}", std::io::Error::last_os_error());
        // SAFETY: a socket just created and owned by nothing else.
        let tap = unsafe { OwnedFd::from_raw_fd(fd) };
        socket_helpers::set_recv_buffer_size(tap.as_raw_fd(), 32 << 20, None);
        // SAFETY: an all-zero sockaddr_ll is valid; the fields used are set.
        let mut sll: libc::sockaddr_ll = unsafe { std::mem::zeroed() };
        sll.sll_family = libc::AF_PACKET as u16;
        sll.sll_protocol = eth_p_all;
        sll.sll_ifindex = socket_helpers::get_interface_index(interface).unwrap();
        // SAFETY: `sll` is a valid sockaddr_ll and its size is passed.
        let rc = unsafe {
            libc::bind(
                tap.as_raw_fd(),
                &sll as *const _ as *const libc::sockaddr,
                std::mem::size_of::<libc::sockaddr_ll>() as u32,
            )
        };
        assert_eq!(rc, 0, "bind tap: {}", std::io::Error::last_os_error());
        tap
    }

    /// Every frame queued on a non-blocking tap.
    fn tapped(tap: &OwnedFd) -> Vec<Vec<u8>> {
        let mut frames = Vec::new();
        let mut buf = [0u8; 4096];
        loop {
            // SAFETY: recv writes at most buf.len() bytes into buf.
            let n = unsafe { libc::recv(tap.as_raw_fd(), buf.as_mut_ptr().cast(), buf.len(), 0) };
            if n < 0 {
                return frames;
            }
            frames.push(buf[..n as usize].to_vec());
        }
    }

    /// Given Linux 6.2 or later (PACKET_FANOUT_FLAG_IGNORE_OUTGOING), a
    /// capture socket made by the supervisor, which makes or joins a fanout
    /// group, is not handed the frames sent on its interface: the kernel skips it
    /// before cloning them (af_packet.c, dev_queue_xmit_nit checks
    /// `ignore_outgoing`). Its BPF filter is replaced by accept-all, so
    /// only the socket option can keep them out. A witness tap shows each
    /// frame was sent.
    #[test]
    #[ignore]
    fn a_capture_socket_is_not_handed_frames_sent_on_its_interface() {
        let leaked = in_netns(
            &["ip link add cap0 type dummy", "ip link set cap0 up"],
            || {
                let logger = crate::logging::Logger::stderr_json();
                let accept_all = [libc::sock_filter {
                    code: 0x06,
                    jt: 0,
                    jf: 0,
                    k: u32::MAX,
                }];
                let mut leaked = Vec::new();
                let mut group = None;
                let mut open = Vec::new();
                for joins in [false, true] {
                    let (capture, _, id) =
                        socket_helpers::create_af_packet_socket("cap0", group, &logger).unwrap();
                    group = Some(id);
                    super::super::tap_filter::attach(capture.as_raw_fd(), &accept_all).unwrap();
                    let witness = witness_tap("cap0");
                    let sender = witness_tap("cap0");
                    let frame = [
                        [0xffu8; 6].as_slice(),
                        &[2, 0, 0, 0, 0, 1],
                        &[0x88, 0xb5],
                        &[0xab; 46],
                    ]
                    .concat();
                    // SAFETY: send reads frame.len() bytes from frame.
                    let n = unsafe {
                        libc::send(sender.as_raw_fd(), frame.as_ptr().cast(), frame.len(), 0)
                    };
                    assert_eq!(
                        n,
                        frame.len() as isize,
                        "send: {}",
                        std::io::Error::last_os_error()
                    );
                    assert!(tapped(&witness).contains(&frame), "the frame was sent");
                    leaked.push((joins, tapped(&capture).len()));
                    // Keep the group open for the socket that joins it.
                    open.push(capture);
                }
                leaked
            },
        );
        assert_eq!(
            leaked,
            vec![(false, 0), (true, 0)],
            "(joined an existing group, frames the capture got)"
        );
    }

    /// Frames the kernel drops from a full capture queue are counted. The
    /// capture socket's buffer is cut to the kernel's minimum, so most of
    /// 200 frames sent into its veth without reading are dropped there.
    /// The count balances: dropped plus still queued is 200. (The kernel's
    /// `tp_packets` would not: it includes the drops.) A second read adds
    /// nothing because the first reset the kernel's count. The filter takes
    /// only the test's ethertype: a new link also carries the kernel's own
    /// IPv6 frames, which would land in either count.
    #[test]
    #[ignore]
    fn frames_dropped_from_a_full_capture_queue_are_counted() {
        let (dropped, again, queued) = in_netns(
            &[
                "ip link add cq0 type veth peer name cq1",
                "ip link set cq0 up",
                "ip link set cq1 up",
            ],
            || {
                let logger = crate::logging::Logger::stderr_json();
                let (capture, _, _) =
                    socket_helpers::create_af_packet_socket("cq0", None, &logger).unwrap();
                // ld skb->protocol; jeq 0x88b5 ? accept : drop
                let only_test_frames = [
                    libc::sock_filter {
                        code: 0x28,
                        jt: 0,
                        jf: 0,
                        k: 0xffff_f000,
                    },
                    libc::sock_filter {
                        code: 0x15,
                        jt: 0,
                        jf: 1,
                        k: 0x88b5,
                    },
                    libc::sock_filter {
                        code: 0x06,
                        jt: 0,
                        jf: 0,
                        k: u32::MAX,
                    },
                    libc::sock_filter {
                        code: 0x06,
                        jt: 0,
                        jf: 0,
                        k: 0,
                    },
                ];
                super::super::tap_filter::attach(capture.as_raw_fd(), &only_test_frames).unwrap();
                // SAFETY: the fd was just made and is owned by nothing else.
                let capture = unsafe { Socket::from_raw_fd(capture.into_raw_fd()) };
                capture.set_recv_buffer_size(0).unwrap();
                let (mut dp, _sup) = create_test_data_plane();
                dp.recv_socket = capture;
                let sender = witness_tap("cq1");
                let frame = [
                    [0xffu8; 6].as_slice(),
                    &[2, 0, 0, 0, 0, 1],
                    &[0x88, 0xb5],
                    &[0xab; 1000],
                ]
                .concat();
                for _ in 0..200 {
                    // SAFETY: send reads frame.len() bytes from frame.
                    unsafe {
                        libc::send(sender.as_raw_fd(), frame.as_ptr().cast(), frame.len(), 0)
                    };
                }
                dp.count_capture_drops();
                let dropped = dp.stats.capture_dropped;
                dp.count_capture_drops();
                let mut queued = 0;
                let mut buf = [0u8; 2048];
                // SAFETY: recv writes at most buf.len() bytes into buf.
                while unsafe {
                    libc::recv(
                        dp.recv_socket.as_raw_fd(),
                        buf.as_mut_ptr().cast(),
                        buf.len(),
                        libc::MSG_DONTWAIT,
                    )
                } > 0
                {
                    queued += 1;
                }
                (dropped, dp.stats.capture_dropped, queued)
            },
        );
        assert!(dropped > 150, "dropped {dropped} of 200");
        assert_eq!(dropped + queued, 200, "dropped {dropped}, queued {queued}");
        assert_eq!(again, dropped, "a second read adds nothing");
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
                dp.send_target(body, &target).unwrap();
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
                dp.send_target(&esp, &target("239.1.2.3:0", 50, tos, &esp))
                    .unwrap();
            }
            for tos in [0xb8, 0x00, 0x48] {
                dp.send_target(b"shim", &target("10.77.0.2:45000", 17, tos, b"shim"))
                    .unwrap();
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

    /// Rewrite the IPv4 total length of an Ethernet frame, and its header
    /// checksum.
    fn with_total_length(mut packet: Vec<u8>, total: u16) -> Vec<u8> {
        use crate::worker::packet_parser::calculate_ip_checksum;
        packet[16..18].copy_from_slice(&total.to_be_bytes());
        packet[24..26].copy_from_slice(&[0, 0]);
        let sum = calculate_ip_checksum(&packet[14..34]);
        packet[24..26].copy_from_slice(&sum.to_be_bytes());
        packet
    }

    /// Given an ESP frame whose total length is below its IP header and a
    /// rule that relays it, the worker counts it filtered and relays
    /// nothing; the next valid frame relays as usual.
    #[test]
    fn an_esp_frame_shorter_than_its_header_is_filtered_not_relayed() {
        let (mut dp, _sup) = create_test_data_plane();
        dp.add_rule(create_esp_rule("esp-1", "239.0.0.42")).unwrap();
        let good = make_esp_packet([239, 0, 0, 42], [10, 0, 0, 1]);
        recv_frame(&mut dp, &with_total_length(good.clone(), 10)).unwrap();
        assert!(dp.sent.is_empty());
        assert_eq!(dp.stats.packets_filtered, 1);
        recv_frame(&mut dp, &good).unwrap();
        assert_eq!(dp.sent.len(), 1);
    }

    /// Given a UDP frame whose total length runs past the captured bytes
    /// and a Forward rule, the worker counts it filtered rather than copy
    /// past the frame.
    #[test]
    fn a_udp_frame_longer_than_captured_is_filtered_not_forwarded() {
        let (mut dp, _sup) = create_test_data_plane();
        let mut rule = create_test_rule("udp-fwd", "239.0.0.1", 5000);
        rule.egress = crate::EgressMode::Forward;
        dp.add_rule(rule).unwrap();
        let good = make_udp_packet([239, 0, 0, 1], 5000, [10, 0, 0, 1]);
        recv_frame(&mut dp, &with_total_length(good.clone(), 1500)).unwrap();
        assert!(dp.sent.is_empty());
        assert_eq!(dp.stats.packets_filtered, 1);
        recv_frame(&mut dp, &good).unwrap();
        assert_eq!(dp.sent.len(), 1);
    }

    /// A frame padded past its datagram is still forwarded, as the datagram:
    /// the copy is the total length's bytes, not the padding. This guards
    /// the fix against rejecting padded frames.
    #[test]
    fn a_padded_frame_forwards_its_datagram_only() {
        let (mut dp, _sup) = create_test_data_plane();
        let mut rule = create_test_rule("udp-fwd", "239.0.0.1", 5000);
        rule.egress = crate::EgressMode::Forward;
        dp.add_rule(rule).unwrap();
        let mut packet = make_udp_packet([239, 0, 0, 1], 5000, [10, 0, 0, 1]);
        packet.resize(80, 0);
        recv_frame(&mut dp, &packet).unwrap();
        assert_eq!(dp.sent.len(), 1);
        assert_eq!(dp.sent[0].payload.len(), 44, "the 44-byte datagram");
    }
}
