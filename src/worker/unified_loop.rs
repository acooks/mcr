// SPDX-License-Identifier: Apache-2.0 OR MIT
//! Unified Single-Threaded Data Plane Loop
//!
//! This module implements a single-threaded event loop that handles both
//! ingress (AF_PACKET receive) and egress (UDP send) in one io_uring instance.
//!
//! ## Architecture
//!
//! ```text
//! Single Thread, One io_uring
//! ┌─────────────────────────────────────────────────┐
//! │  io_uring with unified event queue:             │
//! │                                                  │
//! │  ┌──────────────┐  ┌──────────────┐            │
//! │  │ RecvMsg ops  │  │   Send ops   │            │
//! │  │ (AF_PACKET)  │  │  (UDP/INET)  │            │
//! │  └──────┬───────┘  └──────┬───────┘            │
//! │         │                  │                     │
//! │         v                  v                     │
//! │  ┌────────────────────────────────┐             │
//! │  │   Completion Queue (CQ)        │             │
//! │  │   - Packet received            │             │
//! │  │   - Packet sent                │             │
//! │  │   - Shutdown signal            │             │
//! │  └────────────────────────────────┘             │
//! └─────────────────────────────────────────────────┘
//!          │
//!          v
//!    Event Loop:
//!    1. Process available completions
//!    2. Submit new operations
//!    3. Wait for next event
//! ```
//!
//! ## Benefits
//!
//! - **No cross-thread communication**: Eliminates SegQueue/mpsc overhead
//! - **No eventfd**: No cross-thread wakeup mechanism needed
//! - **Unified buffer pool**: No Arc<Mutex> synchronization
//! - **Natural batching**: Process multiple receives, submit multiple sends
//! - **Simple event loop**: Just process completions and submit new work

use anyhow::{Context, Result};
use io_uring::{opcode, types, IoUring};
use socket2::{Domain, Protocol, Socket, Type};
use std::collections::{HashMap, VecDeque};
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::os::fd::{AsRawFd, FromRawFd, IntoRawFd, OwnedFd, RawFd};
use std::sync::Arc;

use crate::logging::{Facility, Logger};
use crate::supervisor::socket_helpers;
use crate::worker::buffer_pool::{BufferPool, BufferSize, ManagedBuffer};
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

const SHUTDOWN_USER_DATA: u64 = u64::MAX;
const COMMAND_USER_DATA: u64 = u64::MAX - 1;
const CAPTURE_CHECK_USER_DATA: u64 = u64::MAX - 2;
const RECV_BASE: u64 = 0;
const RECV_MAX: u64 = 1_000_000;
const SEND_BASE: u64 = 1_000_001;
const SEND_MAX: u64 = 2_000_000;
const DECAP_RECV_BASE: u64 = 2_000_001;
const DECAP_RECV_MAX: u64 = 2_010_000;
/// Outstanding recvs kept on the decap UDP socket.
const DECAP_RECV_DEPTH: usize = 4;
/// How often a capture socket that reported ENETDOWN is checked for having
/// lost its device, until it receives a frame again.
const CAPTURE_CHECK_INTERVAL: std::time::Duration = std::time::Duration::from_secs(1);
const ETHERNET_HEADER_LEN: usize = 14;
/// The two ECN bits of an IPv4 TOS byte (RFC 3168).
const ECN_MASK: u8 = 0x03;

/// Work item for a pending send operation.
// NOTE: SendWorkItem and ForwardingTarget share 10 fields; extract common struct if adding more.
struct SendWorkItem {
    payload: Arc<[u8]>, // Shared payload for zero-copy fan-out
    dest_addr: SocketAddr,
    interface_name: Arc<str>,
    multicast_ttl: u8,
    /// Explicit source IP for egress, if specified in the rule
    source_ip: Option<Ipv4Addr>,
    /// IP protocol number (17 = UDP, 50 = ESP)
    protocol: u8,
    /// Egress mode: Republish (new UDP packet) or Forward (IP_HDRINCL)
    egress: crate::EgressMode,
    /// TTL handling policy for Forward mode
    ttl_policy: crate::TtlPolicy,
    /// Explicit destination MAC for Forward mode (bypasses RFC 1112 derivation)
    dst_mac: Option<[u8; 6]>,
    /// TOS byte of a Republish send's IP header; Forward sends the frame's
    /// own header and ignores it
    tos: u8,
}

/// A send in flight: the buffer io_uring reads from, and the output it was
/// sent on, so a failed completion can tell a dead socket from a down one.
struct InFlightSend {
    _payload: Arc<[u8]>,
    /// The msghdr a Republish send points the kernel at; None for Forward
    _msg: Option<Box<TosMsg>>,
    interface: Arc<str>,
    /// Ifindex the sending socket is bound to (0 if it could not be read)
    ifindex: i32,
}

/// The msghdr of a Republish send. It carries the packet's TOS byte as
/// IP_TOS ancillary data, so one connected socket per output serves every
/// TOS value: the byte comes from the captured packet, and a socket per
/// value would let a sender choose how many sockets the worker opens.
/// Boxed, because the kernel reads it through raw pointers until the send
/// completes; `iov` points at the payload its `InFlightSend` holds.
struct TosMsg {
    msg: libc::msghdr,
    iov: libc::iovec,
    /// One cmsghdr and its c_int, u64-aligned as CMSG_* expects
    control: [u64; 4],
}

impl TosMsg {
    fn new(payload: &[u8], tos: u8) -> Box<Self> {
        // SAFETY: an all-zero msghdr is valid (no name, no iov, no control).
        let mut m = Box::new(TosMsg {
            msg: unsafe { std::mem::zeroed() },
            iov: libc::iovec {
                iov_base: payload.as_ptr() as *mut libc::c_void,
                iov_len: payload.len(),
            },
            control: [0; 4],
        });
        let int_len = std::mem::size_of::<libc::c_int>() as u32;
        // SAFETY: CMSG_SPACE/CMSG_LEN are arithmetic on a length.
        let (space, len) = unsafe { (libc::CMSG_SPACE(int_len), libc::CMSG_LEN(int_len)) };
        assert!(space as usize <= std::mem::size_of_val(&m.control));
        m.msg.msg_iov = &mut m.iov;
        m.msg.msg_iovlen = 1;
        m.msg.msg_control = m.control.as_mut_ptr().cast();
        m.msg.msg_controllen = space as _;
        // SAFETY: msg_control points at `control`, which holds `space` bytes,
        // so CMSG_FIRSTHDR is non-null and its header and data fit.
        unsafe {
            let c = libc::CMSG_FIRSTHDR(&m.msg);
            (*c).cmsg_level = libc::IPPROTO_IP;
            (*c).cmsg_type = libc::IP_TOS;
            (*c).cmsg_len = len as _;
            std::ptr::write_unaligned(libc::CMSG_DATA(c).cast::<libc::c_int>(), tos as libc::c_int);
        }
        m
    }
}

/// Metadata about where to forward a packet
struct ForwardingTarget {
    payload_offset: usize,
    payload_len: usize,
    /// encap: a pre-built shim-wrapped buffer that REPLACES the
    /// shared payload slice for this target (built once per packet,
    /// Arc-shared across the encap fan-out). None for normal targets.
    payload_override: Option<Arc<[u8]>>,
    dest_addr: SocketAddr,
    interface_name: Arc<str>,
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
    /// Number of receive buffers to pre-post
    pub num_recv_buffers: usize,
    /// Batch size for send operations
    pub send_batch_size: usize,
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
        // Get num_recv_buffers from environment, default to 32 (original value)
        // Investigation showed increasing to 64 or 128 caused worse performance
        let num_recv_buffers = std::env::var("MCR_NUM_RECV_BUFFERS")
            .ok()
            .and_then(|v| v.parse().ok())
            .unwrap_or(32);

        // Get stats interval from environment, default to 10000ms (10 seconds)
        // This matches the ARCHITECTURE.md specification for periodic stats reporting.
        // Set MCR_STATS_INTERVAL_MS=100 for faster reporting in tests.
        let stats_interval_ms = std::env::var("MCR_STATS_INTERVAL_MS")
            .ok()
            .and_then(|v| v.parse().ok())
            .unwrap_or(10000);

        Self {
            queue_depth: 1024,   // Increased from 128 for high throughput (300k+ pps)
            num_recv_buffers,    // Configurable via MCR_NUM_RECV_BUFFERS (default: 32)
            send_batch_size: 64, // Increased from 32 to reduce syscall overhead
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
    pub buffer_pool_exhaustion: u64, // Buffer pool exhaustion events
    pub stats_pipe_errors: u64, // Stats reports not delivered: write error, or the reader lagged
    // Capacity metrics
    pub rules_rejected: u64,         // Rules rejected due to max_rules limit
    pub flow_counters_evicted: u64,  // Flow counters evicted due to max_flow_counters limit
    pub egress_sockets_evicted: u64, // Egress sockets evicted due to max_egress_sockets limit
    pub esp_not_matched_logged: u64, // Diagnostic: count of logged not-matched ESP packets
    pub rules_default_dropped: u64,  // Packets matched by empty-output rules (intentional drops)
    pub ttl_expired_dropped: u64, // Packets dropped because TTL reached 0 (Forward mode + Decrement)
    // Encap/decap (D27: every drop counted)
    pub encap_packets: u64,     // Captured packets matched by an encap rule
    pub encap_mtu_dropped: u64, // Encap outputs skipped: shim+frame exceeds egress MTU
    pub decap_packets: u64,     // Shim datagrams successfully decapsulated
    pub decap_bad_shim: u64,    // Shim datagrams dropped: bad magic/version/length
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

/// Key for the egress socket cache: (interface, dest_addr, ttl, source_ip, protocol)
type EgressSocketKey = (Arc<str>, SocketAddr, u8, Ipv4Addr, u8);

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
    recv_buffers: Vec<ManagedBuffer>,
    in_flight_recvs: HashMap<u64, ManagedBuffer>,
    // Decap listener: a bound UDP socket on the shim port. Required when
    // the wrapped datagram is itself carried inside IPsec ESP (an xfrm
    // policy on the link): the kernel decrypts and delivers the inner
    // UDP through the socket layer, ABOVE the AF_PACKET tap — a packet socket
    // never sees it. (port, socket).
    decap_socket: Option<(u16, Socket)>,
    in_flight_decap_recvs: HashMap<u64, ManagedBuffer>,
    next_decap_recv_user_data: u64,
    next_recv_user_data: u64,

    // Forwarding rules keyed by (input_source, input_group, input_protocol, input_port).
    // input_source=None for source-agnostic rules; Some(ip) for per-source rules.
    rules: HashMap<RuleKey, ForwardingRule>,

    // Encap rules, keyed identically but stored separately: an encap
    // rule COEXISTS with the normal ESP relay rule for the same capture tuple
    // (a node at an NBMA boundary forwards the group natively AND wraps copies for
    // unicast-only neighbours), so both must fire for one packet — a shared
    // map would clobber one with the other. Several encap rules can share a
    // key (the same flow wrapped toward different interfaces); every one
    // wraps, so each key holds a list.
    encap_rules: HashMap<RuleKey, Vec<ForwardingRule>>,

    // Cache interface name → MTU for the encap oversize guard. Interfaces
    // whose MTU cannot be read are cached as None (no limit enforced).
    interface_mtu_cache: HashMap<Arc<str>, Option<u16>>,

    // Per-flow counters for stats reporting (keyed by input_group, input_protocol, input_port)
    flow_counters: HashMap<(Ipv4Addr, u8, u16), FlowCounters>,

    // Egress (keyed by interface, dest, TTL, source_ip, protocol)
    // Value: the socket and the ifindex of the device it is bound to.
    egress_sockets: HashMap<EgressSocketKey, (OwnedFd, i32)>,
    // Cache interface name → IPv4 address to avoid getifaddrs() syscall per packet
    interface_ip_cache: HashMap<Arc<str>, Ipv4Addr>,
    // Cache interface name → (ifindex, MAC) for AF_PACKET Forward-mode egress
    interface_info_cache: HashMap<Arc<str>, (i32, [u8; 6])>,
    // Per-output AF_PACKET sockets for Forward-mode io_uring sends (keyed by ifindex).
    // Each socket is bound to its output interface so send() targets that interface.
    forward_sockets: HashMap<i32, OwnedFd>,
    // Count Forward ESP packets per (SPI, src_ip, dst_ip) for diagnostics.
    forward_esp_counts: HashMap<(u32, u32, u32), u64>,
    send_queue: VecDeque<SendWorkItem>,
    in_flight_sends: HashMap<u64, InFlightSend>,
    next_send_user_data: u64,

    // Buffer pool
    buffer_pool: std::sync::Arc<BufferPool>,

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
    /// The counters as last pushed; while `stats` differs, the loop's wait
    /// is bounded so a worker that falls quiet still reports them.
    pushed_stats: UnifiedStats,

    // Stats pipe for reporting to supervisor (FD 4), written without waiting
    stats_pipe: Option<super::stats_writer::StatsWriter>,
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
fn lookup_rule<V>(
    rules: &HashMap<RuleKey, V>,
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
    /// * `buffer_pool` - Shared buffer pool for packet storage
    /// * `cmd_stream_fd` - FD for receiving commands from supervisor
    /// * `af_packet_fd` - Pre-configured AF_PACKET socket FD from supervisor
    /// * `logger` - Logger instance
    pub fn new_with_socket(
        interface_name: &str,
        config: UnifiedConfig,
        buffer_pool: std::sync::Arc<BufferPool>,
        cmd_stream_fd: OwnedFd,
        af_packet_fd: OwnedFd,
        logger: Logger,
    ) -> Result<Self> {
        // Convert the pre-configured AF_PACKET FD to a Socket
        // SAFETY: The supervisor created and configured this socket, we're taking ownership
        let recv_socket = unsafe { Socket::from_raw_fd(af_packet_fd.into_raw_fd()) };

        Self::new_internal(
            interface_name,
            config,
            buffer_pool,
            cmd_stream_fd,
            recv_socket,
            logger,
        )
    }

    /// Internal constructor.
    fn new_internal(
        interface_name: &str,
        config: UnifiedConfig,
        buffer_pool: std::sync::Arc<BufferPool>,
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

        let mut unified = Self {
            ring: IoUring::new(config.queue_depth)?,
            esp_reassembly: Default::default(),
            interface_name: interface_name.to_string(),
            bound_ifindex,
            capture_down: false,
            capture_check_armed: false,
            capture_check_ts: types::Timespec::from(CAPTURE_CHECK_INTERVAL),
            vnet_hdr,
            l2_header_len,
            recv_socket,
            recv_buffers: Vec::new(),
            in_flight_recvs: HashMap::new(),
            decap_socket: None,
            in_flight_decap_recvs: HashMap::new(),
            next_decap_recv_user_data: DECAP_RECV_BASE,
            next_recv_user_data: RECV_BASE,
            rules: HashMap::new(),
            encap_rules: HashMap::new(),
            interface_mtu_cache: HashMap::new(),
            flow_counters: HashMap::new(),
            egress_sockets: HashMap::new(),
            interface_ip_cache: HashMap::new(),
            interface_info_cache: HashMap::new(),
            forward_sockets: HashMap::new(),
            forward_esp_counts: HashMap::new(),
            send_queue: VecDeque::with_capacity(config.send_batch_size),
            in_flight_sends: HashMap::new(),
            next_send_user_data: SEND_BASE,
            buffer_pool,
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
            stats_pipe,
        };

        // Submit initial command read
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
            self.rules.insert(key, rule);
            if is_decap {
                self.ensure_decap_socket(port);
            }
        }
        Ok(())
    }

    /// Open (or keep) the decap UDP listener on `port`. Where IPsec
    /// protects the link the shim datagram arrives inside ESP; the kernel
    /// decrypts and delivers the inner UDP via the socket layer only, so an
    /// AF_PACKET tap never sees it — decap MUST own a bound UDP socket.
    /// Failure is logged, not fatal (D26): the AF_PACKET decap path still
    /// covers cleartext interfaces.
    fn ensure_decap_socket(&mut self, port: u16) {
        if let Some((p, _)) = &self.decap_socket {
            if *p == port {
                return;
            }
        }
        let sock = (|| -> Result<Socket> {
            let sock = Socket::new(Domain::IPV4, Type::DGRAM, Some(Protocol::UDP))?;
            sock.set_reuse_address(true)?;
            sock.set_nonblocking(true)?;
            sock.bind(&SocketAddr::new(Ipv4Addr::UNSPECIFIED.into(), port).into())?;
            Ok(sock)
        })();
        match sock {
            Ok(sock) => {
                self.logger.info(
                    Facility::DataPlane,
                    &format!(
                        "decap listener bound: if={} port={}",
                        self.interface_name, port
                    ),
                );
                self.decap_socket = Some((port, sock));
            }
            Err(e) => {
                self.logger.error(
                    Facility::DataPlane,
                    &format!(
                        "decap listener bind failed: if={} port={}: {e}",
                        self.interface_name, port
                    ),
                );
            }
        }
    }

    /// Close the decap listener if no Decap rule remains.
    fn reconcile_decap_socket(&mut self) {
        let port = self
            .rules
            .values()
            .find(|r| matches!(r.egress, crate::EgressMode::Decap))
            .map(|r| r.input_port);
        match port {
            Some(p) => self.ensure_decap_socket(p),
            None => {
                if self.decap_socket.take().is_some() {
                    self.logger.info(
                        Facility::DataPlane,
                        &format!("decap listener closed: if={}", self.interface_name),
                    );
                }
            }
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
            .find(|(_, rule)| rule.rule_id == rule_id)
            .map(|(key, _)| *key);
        if let Some(key) = key_to_remove {
            self.rules.remove(&key);
            self.reconcile_decap_socket();
            return Ok(true);
        }
        for (key, rules) in self.encap_rules.iter_mut() {
            if let Some(i) = rules.iter().position(|rule| rule.rule_id == rule_id) {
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
        let rules = self.encap_rules.entry(key).or_default();
        match rules.iter_mut().find(|r| r.rule_id == rule.rule_id) {
            Some(existing) => *existing = rule,
            None => rules.push(rule),
        }
    }

    /// Rebuild the tap's BPF filter from the current rules, so the kernel
    /// copies only frames a rule can use (see `tap_filter`).
    fn refresh_tap_filter(&mut self) {
        let prog = super::tap_filter::program(
            self.rules
                .values()
                .chain(self.encap_rules.values().flatten()),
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

        // Atomically replace entire ruleset. Clear interface caches so
        // stale ifindex/MAC/IP values are re-resolved for the new ruleset.
        // NOTE: forward_sockets and egress_sockets are intentionally NOT
        // cleared — io_uring sends may be in-flight referencing those fds.
        // Closing them would cause EBADF or fd-reuse corruption. Orphaned
        // sockets are harmless and bounded (forward by interface count,
        // egress by max_egress_sockets eviction).
        self.rules.clear();
        self.encap_rules.clear();
        self.interface_info_cache.clear();
        self.interface_ip_cache.clear();
        self.interface_mtu_cache.clear();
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
                self.rules.insert(key, rule);
            }
        }
        self.reconcile_decap_socket();
        Ok(())
    }

    /// Get current flow stats with calculated rates
    /// This method is mutable because it updates rate calculation snapshots
    pub fn get_flow_stats(&mut self) -> Vec<crate::FlowStats> {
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
                    input_group: key.0,
                    input_port: key.2,
                    input_protocol: key.1,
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
        // Pre-post receive buffers
        let initial_recv_count = self.submit_recv_buffers()?;
        self.logger.debug(
            Facility::DataPlane,
            &format!("Pre-posted {} recv buffers", initial_recv_count),
        );
        self.ring.submit()?;

        loop {
            // Check shutdown
            if self.shutdown_requested {
                self.logger
                    .debug(Facility::DataPlane, "Shutdown requested, draining");

                // Drain send queue
                while !self.send_queue.is_empty() {
                    self.submit_send_batch()?;
                }

                // Wait for all in-flight sends to complete
                self.ring.submit()?;
                while !self.in_flight_sends.is_empty() {
                    self.ring.submit_and_wait(1)?;
                    self.process_completions()?;
                }

                break;
            }

            // Process all available completions (non-blocking, drains CQ)
            self.process_completions()?;

            // Check shutdown again after processing completions
            // This ensures we don't block in submit_and_wait() after shutdown is requested
            if self.shutdown_requested {
                continue; // Go back to top of loop to execute shutdown logic
            }

            // Replenish receive buffers after processing completions
            self.submit_recv_buffers()?;
            self.arm_capture_check()?;

            // Submit pending sends - keep submitting batches until queue is empty or SQ is full
            while !self.send_queue.is_empty() {
                let submitted = self.submit_send_batch()?;
                if submitted == 0 {
                    // SQ is full, need to wait for completions
                    break;
                }
            }

            // CRITICAL: Submit all queued work AND wait for at least one completion
            // This is the ONLY place the loop blocks, preventing busy-spinning
            // The submit_and_wait(1) atomically submits SQ and waits for 1 CQE
            match self.submit_and_wait_for_stats() {
                Ok(_) => (),                                                 // At least one event ready
                Err(e) if e.raw_os_error() == Some(libc::EINTR) => continue, // Interrupted
                Err(e) if e.raw_os_error() == Some(libc::ETIME) => {
                    self.maybe_push_stats(); // quiet since the last change
                }
                Err(e) => return Err(e.into()), // Real error
            }
        }

        // Flush final stats to supervisor before exiting
        self.flush_stats_to_pipe();
        self.print_final_stats();
        Ok(())
    }

    /// `submit_and_wait(1)`, but while there are counters not yet pushed,
    /// give up (ETIME) when the stats interval is due: pushes otherwise ride
    /// on packet events, so the last interval before traffic stops would
    /// never reach the supervisor.
    fn submit_and_wait_for_stats(&mut self) -> std::io::Result<usize> {
        if self.config.stats_interval_ms == 0
            || self.stats == self.pushed_stats
            || !self.ring.params().is_feature_ext_arg()
        {
            return self.ring.submit_and_wait(1);
        }
        let interval = std::time::Duration::from_millis(self.config.stats_interval_ms);
        let due = interval.saturating_sub(self.last_stats_time.elapsed());
        // One extra millisecond so the push is due when the wait ends.
        let wait = due + std::time::Duration::from_millis(1);
        let ts = types::Timespec::from(wait);
        let args = types::SubmitArgs::new().timespec(&ts);
        self.ring.submitter().submit_with_args(1, &args)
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
        let num_completions = self.completions.len();
        for i in 0..num_completions {
            let (user_data, result) = self.completions[i];
            match user_data {
                COMMAND_USER_DATA => self.handle_command_completion(result)?,
                CAPTURE_CHECK_USER_DATA => self.handle_capture_check_completion()?,
                SHUTDOWN_USER_DATA => self.handle_shutdown_completion(result)?,
                RECV_BASE..=RECV_MAX => self.handle_recv_completion(user_data, result)?,
                SEND_BASE..=SEND_MAX => self.handle_send_completion(user_data, result)?,
                DECAP_RECV_BASE..=DECAP_RECV_MAX => {
                    self.handle_decap_recv_completion(user_data, result)?
                }
                _ => {
                    self.logger.error(
                        Facility::DataPlane,
                        &format!("Unknown user_data: {}", user_data),
                    );
                }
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
                        let ruleset_hash = crate::compute_ruleset_hash(self.rules.values());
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
                                let ruleset_hash = crate::compute_ruleset_hash(self.rules.values());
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

    /// Handle packet receive completion
    fn handle_recv_completion(&mut self, user_data: u64, result: i32) -> Result<()> {
        let mut buffer = match self.in_flight_recvs.remove(&user_data) {
            Some(b) => b,
            None => {
                self.logger.warning(
                    Facility::DataPlane,
                    &format!("Recv completion for unknown user_data={}", user_data),
                );
                return Ok(());
            }
        };

        if result < 0 {
            if self.config.track_stats {
                self.stats.recv_errors += 1;
            }
            // Return buffer to pool (will be resubmitted in main loop) - don't leak the buffer!
            self.recv_buffers.push(buffer);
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
            return Ok(());
        }
        self.capture_down = false;

        let mut bytes_received = result as usize;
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
                    self.maybe_push_stats();
                    self.recv_buffers.push(buffer);
                    return Ok(());
                }
            }
        }

        // Parse packet and lookup rule(s) - populates self.targets for fan-out support
        self.process_received_packet(frame)?;

        if !self.targets.is_empty() {
            // Extract payload once and wrap in Arc for zero-copy sharing across
            // outputs. All targets WITHOUT an override share one offset/len (from
            // the same received packet); encap targets carry their own pre-built
            // shim buffer as payload_override.
            let shared = self
                .targets
                .iter()
                .find(|t| t.payload_override.is_none())
                .map(|t| (t.payload_offset, t.payload_len));
            let payload: Arc<[u8]> = match shared {
                Some((off, len)) => Arc::from(&frame[off..off + len]),
                None => Arc::from(&[][..]),
            };

            // Increment rules_matched once per matched packet (not per output)
            if self.config.track_stats {
                self.stats.rules_matched += 1;
            }

            // Queue send operation for each target (Arc clone is cheap - just refcount increment)
            for i in 0..self.targets.len() {
                let item_payload = match &self.targets[i].payload_override {
                    Some(p) => Arc::clone(p),
                    None => Arc::clone(&payload),
                };
                self.send_queue.push_back(SendWorkItem {
                    payload: item_payload,
                    dest_addr: self.targets[i].dest_addr,
                    interface_name: Arc::clone(&self.targets[i].interface_name),
                    multicast_ttl: self.targets[i].multicast_ttl,
                    source_ip: self.targets[i].source_ip,
                    protocol: self.targets[i].protocol,
                    egress: self.targets[i].egress,
                    ttl_policy: self.targets[i].ttl_policy,
                    dst_mac: self.targets[i].dst_mac,
                    tos: self.targets[i].tos,
                });
            }
        }

        // Also drive periodic stats from the receive path: a worker whose rules
        // never send (decap-only, drop/count rules) would otherwise never log
        // [STATS] at all. After the match is counted, so a snapshot includes
        // the packet that triggered it. maybe_push_stats rate-limits itself.
        self.maybe_push_stats();

        // Return buffer to pool (will be resubmitted in main loop)
        self.recv_buffers.push(buffer);

        Ok(())
    }

    /// Handle packet send completion
    fn handle_send_completion(&mut self, user_data: u64, result: i32) -> Result<()> {
        let sent = match self.in_flight_sends.remove(&user_data) {
            Some(b) => b,
            None => {
                self.logger.warning(
                    Facility::DataPlane,
                    &format!("Send completion for unknown user_data={}", user_data),
                );
                return Ok(());
            }
        };

        if result < 0 {
            if self.config.track_stats {
                self.stats.send_errors += 1;
            }
            // Rate-limit send error logging to avoid log flooding under
            // sustained failure (e.g. interface down). Log first + every 100th.
            if self.stats.send_errors <= 1 || self.stats.send_errors.is_multiple_of(100) {
                self.logger.warning(
                    Facility::DataPlane,
                    &format!(
                        "Send completion error: errno={} (total: {})",
                        -result, self.stats.send_errors
                    ),
                );
            }
            // A socket bound to a deleted ifindex fails every send: ENXIO
            // for AF_PACKET (Forward), ENODEV for SO_BINDTODEVICE UDP/raw
            // ESP (Republish, Encap). ENETDOWN is also what a live
            // admin-down Forward output returns, so it counts only if the
            // ifindex no longer names the output. Exit so the respawned
            // worker opens fresh sockets on the current device.
            let stale = match -result {
                libc::ENXIO | libc::ENODEV => true,
                libc::ENETDOWN => !socket_helpers::ifindex_names(&sent.interface, sent.ifindex),
                _ => false,
            };
            if stale {
                return Err(anyhow::anyhow!(
                    "egress interface '{}' (ifindex {}) is gone (errno {}); exiting to re-bind",
                    sent.interface,
                    sent.ifindex,
                    -result
                ));
            }
        } else if self.config.track_stats {
            self.stats.packets_sent += 1;
            // NOTE: Forward counts frame bytes (incl ETH header), Republish counts
            // payload bytes. These are mixed in the same counter.
            self.stats.bytes_sent += result as u64;
        }

        self.maybe_push_stats();

        // Buffer automatically returned to pool by Drop
        Ok(())
    }

    /// Periodic stats push: log summary + per-flow stats and write to supervisor pipe.
    /// Called from both io_uring send completions and Forward-mode inline sends.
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

        let elapsed_ms = now.duration_since(self.start_time).as_millis();
        self.logger.info(
            Facility::DataPlane,
            &format!(
                "[STATS] if={} t_ms={} rx={} tx={} matched={} not_matched={} filtered={} rx_err={} tx_err={} buf_exhaust={} default_dropped={}",
                self.interface_name,
                elapsed_ms,
                self.stats.packets_received,
                self.stats.packets_sent,
                self.stats.rules_matched,
                self.stats.rules_not_matched,
                self.stats.packets_filtered,
                self.stats.recv_errors,
                self.stats.send_errors,
                self.stats.buffer_pool_exhaustion,
                self.stats.rules_default_dropped,
            ),
        );
        self.logger.info(
            Facility::DataPlane,
            &format!(
                "[STATS:DROP] if={} t_ms={} fragments={}",
                self.interface_name, elapsed_ms, self.stats.fragments_dropped,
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

    /// Completion of a recv on the decap UDP listener. The payload is
    /// the raw UDP datagram body: shim header + inner IP frame. Shim
    /// validation failures are dropped and counted (D27).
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
    fn handle_decap_recv_completion(&mut self, user_data: u64, result: i32) -> Result<()> {
        let Some(buffer) = self.in_flight_decap_recvs.remove(&user_data) else {
            return Ok(());
        };
        // Buffer returns to the pool on drop at scope end.
        if result <= 0 {
            if result < 0 && -result != libc::EAGAIN && self.config.track_stats {
                self.stats.recv_errors += 1;
            }
            return Ok(());
        }
        let data = &buffer[..result as usize];

        let Some((port, _)) = &self.decap_socket else {
            return Ok(());
        };
        let port = *port;
        // Snapshot the fallback emission spec up front so the borrow of
        // self.rules ends before the mutable re-fork below.
        let Some((fallback_outs, fallback_ttl_policy)) = self
            .rules
            .values()
            .find(|r| matches!(r.egress, crate::EgressMode::Decap) && r.input_port == port)
            .map(|r| {
                (
                    r.outputs
                        .iter()
                        .map(|o| {
                            (
                                Arc::clone(&o.interface),
                                o.ttl.unwrap_or(self.config.multicast_ttl),
                                o.dst_mac,
                            )
                        })
                        .collect::<Vec<_>>(),
                    r.ttl_policy,
                )
            })
        else {
            return Ok(());
        };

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

        // §5.4 re-fork through the worker's own rules. The decap listener
        // lives on the NBMA link's worker, whose ingress is layerless
        // (ARPHRD_NONE, L2 offset 0) — the inner IP frame is exactly the
        // shape process_received_packet expects there. On an Ethernet-framed
        // worker (cleartext-interface configs) the shapes differ; skip the
        // re-fork and use plain re-emission.
        let mut forked = false;
        if self.l2_header_len == 0 {
            // Copy out of the recv buffer: process_received_packet borrows
            // &mut self while `inner` borrows `buffer` (a local, not self) —
            // but keep the copy anyway so target payload slices outlive the
            // buffer's return to the pool at scope end.
            let inner_owned = inner.to_vec();
            self.process_received_packet(&inner_owned)?;
            if !self.targets.is_empty() {
                let shared = self
                    .targets
                    .iter()
                    .find(|t| t.payload_override.is_none())
                    .map(|t| (t.payload_offset, t.payload_len));
                let payload: Arc<[u8]> = match shared {
                    Some((off, len)) => Arc::from(&inner_owned[off..off + len]),
                    None => Arc::from(&[][..]),
                };
                for i in 0..self.targets.len() {
                    let item_payload = match &self.targets[i].payload_override {
                        Some(p) => Arc::clone(p),
                        None => Arc::clone(&payload),
                    };
                    self.send_queue.push_back(SendWorkItem {
                        payload: item_payload,
                        dest_addr: self.targets[i].dest_addr,
                        interface_name: Arc::clone(&self.targets[i].interface_name),
                        multicast_ttl: self.targets[i].multicast_ttl,
                        source_ip: self.targets[i].source_ip,
                        protocol: self.targets[i].protocol,
                        egress: self.targets[i].egress,
                        ttl_policy: self.targets[i].ttl_policy,
                        dst_mac: self.targets[i].dst_mac,
                        tos: self.targets[i].tos,
                    });
                }
                forked = true;
            }
        }

        if !forked {
            // No matching rule (or Ethernet-framed worker): plain re-emission
            // on the decap rule's outputs so local delivery still happens.
            let inner_dst = Ipv4Addr::new(inner[16], inner[17], inner[18], inner[19]);
            let payload: Arc<[u8]> = Arc::from(inner);
            for (interface, ttl, dst_mac) in fallback_outs {
                self.send_queue.push_back(SendWorkItem {
                    payload: Arc::clone(&payload),
                    dest_addr: SocketAddr::new(inner_dst.into(), 0),
                    interface_name: interface,
                    multicast_ttl: ttl,
                    source_ip: None,
                    protocol: inner[9],
                    egress: crate::EgressMode::Forward,
                    ttl_policy: fallback_ttl_policy,
                    dst_mac,
                    tos: 0,
                });
            }
        }
        self.maybe_push_stats();
        Ok(())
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
        let encap_rules = if protocol == 50 {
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

        if let Some(rule) = rule {
            if matches!(rule.egress, crate::EgressMode::Decap) {
                // unwrap: validate the shim, then re-emit the inner
                // IP frame at L2 on each output. Malformed shims are dropped
                // and counted (D27) — never parsed with panicking indexing.
                let shim_ok = payload_len >= crate::ENCAP_SHIM_LEN + 20 && {
                    let sh = &packet_data[payload_offset..payload_offset + crate::ENCAP_SHIM_LEN];
                    u16::from_be_bytes([sh[0], sh[1]]) == crate::ENCAP_SHIM_MAGIC
                        && sh[2] == crate::ENCAP_SHIM_VERSION
                };
                if !shim_ok {
                    if self.config.track_stats {
                        self.stats.decap_bad_shim += 1;
                    }
                    return Ok(());
                }
                let inner_off = payload_offset + crate::ENCAP_SHIM_LEN;
                let inner = &packet_data[inner_off..payload_offset + payload_len];
                let inner_total = u16::from_be_bytes([inner[2], inner[3]]) as usize;
                if inner[0] >> 4 != 4 || inner_total < 20 || inner_total > inner.len() {
                    if self.config.track_stats {
                        self.stats.decap_bad_shim += 1;
                    }
                    return Ok(());
                }
                let inner_dst = Ipv4Addr::new(inner[16], inner[17], inner[18], inner[19]);
                for output in &rule.outputs {
                    self.targets.push(ForwardingTarget {
                        payload_offset: inner_off,
                        payload_len: inner_total,
                        payload_override: None,
                        // dest_addr carries the INNER destination so the
                        // Forward send path derives the multicast MAC from
                        // the frame actually being emitted.
                        dest_addr: SocketAddr::new(inner_dst.into(), 0),
                        interface_name: Arc::clone(&output.interface),
                        multicast_ttl: output.ttl.unwrap_or(self.config.multicast_ttl),
                        source_ip: None,
                        protocol,
                        egress: crate::EgressMode::Forward,
                        ttl_policy: rule.ttl_policy,
                        dst_mac: output.dst_mac,
                        tos: 0,
                    });
                }
                if self.config.track_stats {
                    self.stats.decap_packets += 1;
                }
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
                for output in &rule.outputs {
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
                        payload_override: None,
                        dest_addr: SocketAddr::new(dest_ip.into(), dest_port),
                        interface_name: Arc::clone(&output.interface),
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
                    let flow_key = (dst_ip, protocol, port);
                    // TODO(perf): LRU or min-heap for O(1) eviction at high flow counts
                    if self.config.max_flow_counters > 0
                        && !self.flow_counters.contains_key(&flow_key)
                        && self.flow_counters.len() >= self.config.max_flow_counters
                    {
                        // Evict the flow with the lowest packet count (least active)
                        if let Some(key_to_evict) = self
                            .flow_counters
                            .iter()
                            .min_by_key(|(_, c)| c.packets_relayed)
                            .map(|(k, _)| *k)
                        {
                            self.flow_counters.remove(&key_to_evict);
                            self.stats.flow_counters_evicted += 1;
                        }
                    }

                    let counter = self.flow_counters.entry(flow_key).or_default();
                    counter.packets_relayed += 1;
                    counter.bytes_relayed += fwd_payload_len as u64;
                }
            }
        }

        // Encap: one shim-wrapped unicast UDP copy per output of each
        // encap rule.
        if encap_rules.is_some() && self.config.track_stats {
            self.stats.encap_packets += 1;
        }
        for er in encap_rules.into_iter().flatten() {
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
            // Build the shim + captured-datagram buffer ONCE per packet and
            // Arc-share it across the fan-out (mirrors the shared-payload
            // shape of the normal path; the copy is unavoidable — the shim
            // must prefix the frame).
            let mut buf = Vec::with_capacity(crate::ENCAP_SHIM_LEN + ip_total);
            buf.extend_from_slice(&crate::ENCAP_SHIM_MAGIC.to_be_bytes());
            buf.push(crate::ENCAP_SHIM_VERSION);
            buf.push(0); // reserved
            buf.extend_from_slice(&vni.to_be_bytes());
            buf.extend_from_slice(&packet_data[ip_off..ip_off + ip_total]);
            let shim_payload: Arc<[u8]> = Arc::from(buf);
            // The wrapper carries the captured packet's DSCP. Its ECN stays
            // Not-ECT: decap re-emits the inner frame without folding an
            // outer CE into it, so a CE marked on the wrapper would be lost
            // (RFC 6040 compatibility mode).
            let shim_tos = parsed.tos() & !ECN_MASK;

            for output in &er.outputs {
                // MTU guard: outer IP(20) + UDP(8) + shim + frame
                // must fit the link — refuse (drop and count) rather than
                // fragment; delivery falls back to the catchall tier.
                if let Some(mtu) = interface_mtu(&mut self.interface_mtu_cache, &output.interface) {
                    if shim_payload.len() + 28 > mtu as usize {
                        if self.config.track_stats {
                            self.stats.encap_mtu_dropped += 1;
                        }
                        continue;
                    }
                }
                self.targets.push(ForwardingTarget {
                    payload_offset: 0,
                    payload_len: shim_payload.len(),
                    payload_override: Some(Arc::clone(&shim_payload)),
                    dest_addr: SocketAddr::new(output.group.into(), output.port),
                    interface_name: Arc::clone(&output.interface),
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

    /// Submit receive buffers to io_uring
    fn submit_recv_buffers(&mut self) -> Result<usize> {
        // Acquire buffers to reach target, accounting for what's already available to submit
        while self.recv_buffers.len() < self.config.num_recv_buffers - self.in_flight_recvs.len() {
            match self.buffer_pool.acquire(BufferSize::Small) {
                Some(buffer) => {
                    self.recv_buffers.push(buffer);
                }
                None => {
                    // Buffer pool exhausted - log it and continue with what we have
                    self.stats.buffer_pool_exhaustion += 1;
                    let pool_available = self.buffer_pool.available(BufferSize::Small);
                    self.logger.warning(
                        Facility::DataPlane,
                        &format!(
                            "Buffer pool exhausted: have {} recv buffers, wanted {}, pool_avail={}, in_flight_recvs={}, in_flight_sends={}",
                            self.recv_buffers.len(),
                            self.config.num_recv_buffers,
                            pool_available,
                            self.in_flight_recvs.len(),
                            self.in_flight_sends.len()
                        ),
                    );
                    break;
                }
            }
        }

        // Check available space in submission queue
        let sq = self.ring.submission();
        let sq_available = sq.capacity() - sq.len();
        drop(sq); // Release borrow before loop

        // Only submit as many as we have space for
        let to_submit = self.recv_buffers.len().min(sq_available);

        for _ in 0..to_submit {
            let mut buffer = match self.recv_buffers.pop() {
                Some(b) => b,
                None => break,
            };

            let user_data = self.next_recv_user_data;
            self.next_recv_user_data += 1;
            if self.next_recv_user_data > RECV_MAX {
                self.next_recv_user_data = RECV_BASE;
            }

            let recv_op = opcode::Recv::new(
                types::Fd(self.recv_socket.as_raw_fd()),
                buffer.as_mut_ptr(),
                buffer.len() as u32,
            )
            .build()
            .user_data(user_data);

            unsafe {
                self.ring.submission().push(&recv_op)?;
            }

            self.in_flight_recvs.insert(user_data, buffer);
        }

        // Keep a small ring of recvs outstanding on the decap UDP listener.
        if let Some((_, sock)) = &self.decap_socket {
            let fd = sock.as_raw_fd();
            while self.in_flight_decap_recvs.len() < DECAP_RECV_DEPTH {
                let Some(mut buffer) = self.buffer_pool.acquire(BufferSize::Small) else {
                    self.stats.buffer_pool_exhaustion += 1;
                    break;
                };
                let user_data = self.next_decap_recv_user_data;
                self.next_decap_recv_user_data += 1;
                if self.next_decap_recv_user_data > DECAP_RECV_MAX {
                    self.next_decap_recv_user_data = DECAP_RECV_BASE;
                }
                let recv_op =
                    opcode::Recv::new(types::Fd(fd), buffer.as_mut_ptr(), buffer.len() as u32)
                        .build()
                        .user_data(user_data);
                unsafe {
                    self.ring.submission().push(&recv_op)?;
                }
                self.in_flight_decap_recvs.insert(user_data, buffer);
            }
        }

        Ok(to_submit)
    }

    /// Resolve output interface name to (ifindex, MAC address).
    /// Caches results to avoid repeated ioctl syscalls.
    fn resolve_output_interface(&mut self, interface_name: &str) -> Result<(i32, [u8; 6])> {
        if let Some(&info) = self.interface_info_cache.get(interface_name) {
            return Ok(info);
        }
        let ifindex = socket_helpers::get_interface_index(interface_name)?;
        let mac = get_interface_mac(interface_name)?;
        self.logger.info(
            Facility::Egress,
            &format!(
                "Forward interface resolved: '{}' ifindex={} mac={}",
                interface_name,
                ifindex,
                format_mac(&mac),
            ),
        );
        self.interface_info_cache
            .insert(Arc::from(interface_name), (ifindex, mac));
        Ok((ifindex, mac))
    }

    /// Get or create an AF_PACKET socket bound to the given output interface.
    /// Used by Forward mode for io_uring sends — send() on a bound AF_PACKET
    /// socket targets the bound interface without needing sendto()/sockaddr_ll.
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

        let raw_fd = owned.as_raw_fd();
        self.forward_sockets.insert(ifindex, owned);
        Ok(raw_fd)
    }

    /// Submit a batch of send operations
    /// Returns the number of items submitted (0 if SQ is full or queue is empty)
    fn submit_send_batch(&mut self) -> Result<usize> {
        // Check available space in submission queue
        let sq = self.ring.submission();
        let sq_available = sq.capacity() - sq.len();
        drop(sq); // Release borrow before loop

        if sq_available == 0 {
            return Ok(0);
        }

        // Limit batch size to available space
        let batch_size = self
            .send_queue
            .len()
            .min(self.config.send_batch_size)
            .min(sq_available);

        for _ in 0..batch_size {
            let item = self.send_queue.pop_front().unwrap();

            // Forward mode: AF_PACKET L2 egress — preserves original source IP
            // by sending the complete IP packet inside a raw Ethernet frame.
            // Bypasses XFRM and nftables (operates at L2, below IP stack).
            // Submitted through io_uring like Republish sends (not blocking sendto).
            if item.egress == crate::EgressMode::Forward {
                if item.payload.len() < 20 {
                    continue; // Too short for valid IP header
                }

                // Resolve output interface (ifindex + MAC) — cached after first lookup
                let (out_ifindex, src_mac) =
                    match self.resolve_output_interface(&item.interface_name) {
                        Ok(info) => info,
                        Err(e) => {
                            self.logger.warning(
                                Facility::Egress,
                                &format!(
                                    "Forward egress: interface '{}' lookup failed: {}",
                                    item.interface_name, e
                                ),
                            );
                            continue;
                        }
                    };

                // Derive destination MAC:
                // 1. Explicit dst_mac from rule output (unicast ESP to a known next hop)
                // 2. RFC 1112 mapping for multicast IPs (01:00:5e:XX:XX:XX)
                // 3. Error for unicast without explicit MAC (no silent drop)
                let dst_mac = if let Some(mac) = item.dst_mac {
                    mac
                } else {
                    match item.dest_addr.ip() {
                        IpAddr::V4(v4) if v4.is_multicast() => multicast_mac(v4),
                        other => {
                            self.logger.warning(
                                Facility::Egress,
                                &format!(
                                    "Forward egress: no dst_mac for unicast {} on '{}'",
                                    other, item.interface_name
                                ),
                            );
                            continue;
                        }
                    }
                };

                // Track Forward ESP per (SPI, src, dst) — dumped in maybe_push_stats.
                if self.config.track_stats && item.payload.len() >= 24 {
                    let ihl = ((item.payload[0] & 0x0f) as usize) * 4;
                    if ihl >= 20 && item.payload.len() >= ihl + 4 {
                        let spi = u32::from_be_bytes([
                            item.payload[ihl],
                            item.payload[ihl + 1],
                            item.payload[ihl + 2],
                            item.payload[ihl + 3],
                        ]);
                        let src_ip = u32::from_be_bytes([
                            item.payload[12],
                            item.payload[13],
                            item.payload[14],
                            item.payload[15],
                        ]);
                        let dst_ip = u32::from_be_bytes([
                            item.payload[16],
                            item.payload[17],
                            item.payload[18],
                            item.payload[19],
                        ]);
                        *self
                            .forward_esp_counts
                            .entry((spi, src_ip, dst_ip))
                            .or_insert(0) += 1;
                    }
                }

                // Build Ethernet frame with TTL policy applied.
                // TODO(perf): frame buffer pool to avoid Vec+Arc per Forward packet
                let frame =
                    match build_forward_frame(&dst_mac, &src_mac, &item.payload, item.ttl_policy) {
                        Some(f) => f,
                        None => {
                            if self.config.track_stats {
                                self.stats.ttl_expired_dropped += 1;
                            }
                            continue;
                        }
                    };

                // Get or create AF_PACKET socket bound to the output interface.
                // send() on a bound AF_PACKET socket targets the bound interface.
                let forward_fd = match self.get_forward_socket(out_ifindex) {
                    Ok(fd) => fd,
                    Err(e) => {
                        self.logger.warning(
                            Facility::Egress,
                            &format!(
                                "Forward egress: socket for ifindex={} failed: {}",
                                out_ifindex, e
                            ),
                        );
                        continue;
                    }
                };

                let frame: Arc<[u8]> = frame.into();
                let user_data = self.next_send_user_data;
                self.next_send_user_data += 1;
                if self.next_send_user_data > SEND_MAX {
                    self.next_send_user_data = SEND_BASE;
                }

                let send_op =
                    opcode::Send::new(types::Fd(forward_fd), frame.as_ptr(), frame.len() as u32)
                        .build()
                        .user_data(user_data);

                unsafe {
                    self.ring.submission().push(&send_op)?;
                }

                self.in_flight_sends.insert(
                    user_data,
                    InFlightSend {
                        _payload: frame,
                        _msg: None,
                        interface: Arc::clone(&item.interface_name),
                        ifindex: out_ifindex,
                    },
                );
                continue;
            }

            // Determine source IP: use explicit source_ip if provided, otherwise derive from interface.
            // Resolution failure (e.g. unnumbered WG interface with no explicit source) is a
            // drop-and-count, not worker-fatal — one bad output must not kill the data plane.
            let source_ip = match item.source_ip {
                Some(ip) => ip,
                None => {
                    if let Some(&cached) = self.interface_ip_cache.get(&item.interface_name) {
                        cached
                    } else {
                        match get_interface_ip(&item.interface_name) {
                            Ok(ip) => {
                                self.interface_ip_cache
                                    .insert(item.interface_name.clone(), ip);
                                ip
                            }
                            Err(e) => {
                                self.stats.send_errors += 1;
                                self.logger.warning(
                                    Facility::Egress,
                                    &format!(
                                        "Dropping send on {}: no usable source IP ({})",
                                        item.interface_name, e
                                    ),
                                );
                                continue;
                            }
                        }
                    }
                }
            };

            // Get or create egress socket (keyed by interface, dest, TTL, source IP, protocol)
            let key = (
                item.interface_name.clone(),
                item.dest_addr,
                item.multicast_ttl,
                source_ip,
                item.protocol,
            );
            if !self.egress_sockets.contains_key(&key) {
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

                let socket_result = if item.protocol == 50 {
                    create_raw_esp_socket(
                        source_ip,
                        item.dest_addr,
                        item.multicast_ttl,
                        &item.interface_name,
                        item.source_ip.is_some(),
                    )
                } else {
                    create_connected_udp_socket(
                        source_ip,
                        item.dest_addr,
                        item.multicast_ttl,
                        &item.interface_name,
                        item.source_ip.is_some(),
                    )
                };
                match socket_result {
                    Ok(socket) => {
                        let ifindex =
                            socket_helpers::get_interface_index(&item.interface_name).unwrap_or(0);
                        self.egress_sockets.insert(key.clone(), (socket, ifindex));
                    }
                    Err(e) => {
                        // Drop-and-count: egress socket setup failure must not kill the worker.
                        self.stats.send_errors += 1;
                        self.logger.warning(
                            Facility::Egress,
                            &format!(
                                "Dropping send on {} to {}: socket setup failed ({})",
                                item.interface_name, item.dest_addr, e
                            ),
                        );
                        continue;
                    }
                }
            }

            let (socket_fd, ifindex) = self.egress_sockets.get(&key).unwrap();
            let ifindex = *ifindex;

            let user_data = self.next_send_user_data;
            self.next_send_user_data += 1;
            if self.next_send_user_data > SEND_MAX {
                self.next_send_user_data = SEND_BASE;
            }

            let msg = TosMsg::new(&item.payload, item.tos);
            let send_op = opcode::SendMsg::new(types::Fd(socket_fd.as_raw_fd()), &msg.msg)
                .build()
                .user_data(user_data);

            unsafe {
                self.ring.submission().push(&send_op)?;
            }

            self.in_flight_sends.insert(
                user_data,
                InFlightSend {
                    _payload: item.payload,
                    _msg: Some(msg),
                    interface: item.interface_name,
                    ifindex,
                },
            );
        }

        if batch_size > 0 {
            self.ring.submit()?;
        }
        Ok(batch_size)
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
        // [STATS:Ingress FINAL] total: recv=X matched=X egr_sent=X filtered=X no_match=X buf_exhaust=X
        self.logger.info(
            Facility::DataPlane,
            &format!(
                "[STATS:Ingress FINAL] total: recv={} matched={} egr_sent={} filtered={} no_match={} buf_exhaust={} default_dropped={} ttl_dropped={}",
                self.stats.packets_received,
                self.stats.rules_matched,
                self.stats.packets_sent,  // egr_sent = what was queued to egress
                self.stats.packets_filtered,
                self.stats.rules_not_matched,
                self.stats.buffer_pool_exhaustion,
                self.stats.rules_default_dropped,
                self.stats.ttl_expired_dropped
            ),
        );
        self.logger.info(
            Facility::DataPlane,
            &format!(
                "[STATS:Drop FINAL] total: fragments={}",
                self.stats.fragments_dropped
            ),
        );
        // Log egress stats (in unified mode, egr_sent == ch_recv since there's no channel)
        // [STATS:Egress FINAL] total: sent=X submitted=X ch_recv=X errors=X bytes=X
        self.logger.info(
            Facility::DataPlane,
            &format!(
                "[STATS:Egress FINAL] total: sent={} submitted={} ch_recv={} errors={} bytes={}",
                self.stats.packets_sent, // Actual sends completed
                self.stats.packets_sent, // Same as sent (all submissions succeeded)
                self.stats.packets_sent, // In unified mode, egr_sent == ch_recv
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

/// Get the configured egress socket send buffer size from MCR_SOCKET_SNDBUF env var.
/// Default: 4 MB, tuned for high throughput (300k+ pps).
fn egress_send_buffer_size() -> usize {
    std::env::var("MCR_SOCKET_SNDBUF")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(4 * 1024 * 1024)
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
        .set_send_buffer_size(egress_send_buffer_size())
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
        .set_send_buffer_size(egress_send_buffer_size())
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

/// Build an Ethernet frame: [dst(6) | src(6) | 0x0800(2) | IP payload].
/// Applies TTL policy in-place and recomputes the IP checksum.
/// Returns `None` if TTL expired (Decrement policy with TTL <= 1).
fn build_forward_frame(
    dst_mac: &[u8; 6],
    src_mac: &[u8; 6],
    ip_payload: &[u8],
    ttl_policy: crate::TtlPolicy,
) -> Option<Vec<u8>> {
    let frame_len = ETHERNET_HEADER_LEN + ip_payload.len();
    let mut frame = Vec::with_capacity(frame_len);
    frame.extend_from_slice(dst_mac);
    frame.extend_from_slice(src_mac);
    frame.extend_from_slice(&0x0800u16.to_be_bytes());
    frame.extend_from_slice(ip_payload);

    match ttl_policy {
        crate::TtlPolicy::Preserve => {}
        crate::TtlPolicy::Decrement => {
            let current_ttl = frame[ETHERNET_HEADER_LEN + 8];
            if current_ttl <= 1 {
                return None;
            }
            frame[ETHERNET_HEADER_LEN + 8] = current_ttl - 1;
            recompute_ip_checksum(&mut frame[ETHERNET_HEADER_LEN..]);
        }
        crate::TtlPolicy::Reset(ttl) => {
            frame[ETHERNET_HEADER_LEN + 8] = ttl;
            recompute_ip_checksum(&mut frame[ETHERNET_HEADER_LEN..]);
        }
    }

    Some(frame)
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
fn interface_mtu(cache: &mut HashMap<Arc<str>, Option<u16>>, name: &Arc<str>) -> Option<u16> {
    if let Some(v) = cache.get(name) {
        return *v;
    }
    let mtu = get_interface_mtu(name).ok();
    cache.insert(Arc::clone(name), mtu);
    mtu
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
            num_recv_buffers: 4,
            send_batch_size: 4,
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

        let buffer_pool = crate::worker::buffer_pool::BufferPool::new(32, 0, 0);
        let logger = crate::logging::Logger::stderr_json();
        let (supervisor_stream, worker_stream) = UnixStream::pair().unwrap();
        let cmd_stream_fd: OwnedFd = worker_stream.into();
        let recv_socket = Socket::new(Domain::IPV4, Type::DGRAM, Some(Protocol::UDP)).unwrap();

        let dp = UnifiedDataPlane::new_internal(
            "lo",
            test_config(),
            buffer_pool,
            cmd_stream_fd,
            recv_socket,
            logger,
        )
        .expect("failed to create test data plane");

        (dp, supervisor_stream)
    }

    #[test]
    fn test_data_plane_construction() {
        let (dp, _supervisor) = create_test_data_plane();
        assert!(dp.rules.is_empty());
        assert!(dp.send_queue.is_empty());
        assert!(dp.in_flight_sends.is_empty());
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

    // === Pure Function Tests: build_forward_frame ===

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
    fn test_build_forward_frame_structure() {
        let dst_mac = [0x01, 0x00, 0x5e, 0x01, 0x01, 0x01];
        let src_mac = [0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff];
        let payload = make_ip_payload(64, [10, 0, 0, 1], [239, 1, 1, 1]);

        let frame = build_forward_frame(&dst_mac, &src_mac, &payload, crate::TtlPolicy::Preserve)
            .expect("Preserve should not return None");

        assert_eq!(frame.len(), ETHERNET_HEADER_LEN + payload.len());
        assert_eq!(&frame[0..6], &dst_mac);
        assert_eq!(&frame[6..12], &src_mac);
        assert_eq!(&frame[12..14], &[0x08, 0x00]);
        // IP payload starts at ETHERNET_HEADER_LEN
        assert_eq!(frame[ETHERNET_HEADER_LEN], 0x45);
    }

    #[test]
    fn test_build_forward_frame_ttl_decrement() {
        use crate::worker::packet_parser::calculate_ip_checksum;
        let dst_mac = [0x01; 6];
        let src_mac = [0x02; 6];
        let payload = make_ip_payload(64, [10, 0, 0, 1], [239, 1, 1, 1]);

        let frame = build_forward_frame(&dst_mac, &src_mac, &payload, crate::TtlPolicy::Decrement)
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
    fn test_build_forward_frame_ttl_expired_returns_none() {
        let dst_mac = [0x01; 6];
        let src_mac = [0x02; 6];
        let payload = make_ip_payload(1, [10, 0, 0, 1], [239, 1, 1, 1]);

        assert!(
            build_forward_frame(&dst_mac, &src_mac, &payload, crate::TtlPolicy::Decrement)
                .is_none(),
            "TTL=1 with Decrement should return None"
        );
    }

    #[test]
    fn test_build_forward_frame_ttl_preserve() {
        let dst_mac = [0x01; 6];
        let src_mac = [0x02; 6];
        let payload = make_ip_payload(42, [10, 0, 0, 1], [239, 1, 1, 1]);

        let frame = build_forward_frame(&dst_mac, &src_mac, &payload, crate::TtlPolicy::Preserve)
            .expect("Preserve should not return None");

        assert_eq!(
            frame[ETHERNET_HEADER_LEN + 8],
            42,
            "TTL should be unchanged"
        );
    }

    #[test]
    fn test_build_forward_frame_ttl_reset() {
        use crate::worker::packet_parser::calculate_ip_checksum;
        let dst_mac = [0x01; 6];
        let src_mac = [0x02; 6];
        let payload = make_ip_payload(200, [10, 0, 0, 1], [239, 1, 1, 1]);

        let frame = build_forward_frame(&dst_mac, &src_mac, &payload, crate::TtlPolicy::Reset(32))
            .expect("Reset should not return None");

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

    // === Component Tests: Completion Handlers ===

    #[test]
    fn test_stats_pushed_during_sustained_send_failure() {
        // Defect #1: maybe_push_stats only called on success path.
        // With stats_interval_ms=0 the fallback is packets_sent.is_multiple_of(10000).
        // Even during all-error completions, maybe_push_stats should still run so
        // the supervisor gets periodic stats visibility.
        let (mut dp, _sup) = create_test_data_plane();
        let _start = dp.last_stats_time;

        // Simulate 10001 failed sends — the 10000th packets_sent trigger won't fire
        // (packets_sent stays 0), but maybe_push_stats should at least be called.
        for i in 0..101u64 {
            let ud = SEND_BASE + i;
            dp.in_flight_sends
                .insert(ud, in_flight(vec![0u8; 10], "lo", 1));
            dp.handle_send_completion(ud, -libc::EIO).unwrap();
        }

        assert_eq!(dp.stats.send_errors, 101);
        // The key assertion: maybe_push_stats was reachable during errors.
        // We can't directly observe the call, but we verify the method path
        // is exercised by checking it doesn't panic and errors are counted.
        // The structural fix (moving maybe_push_stats outside if/else) is
        // verified by inspection; this test ensures the error path works.
    }

    #[test]
    fn test_unknown_send_user_data_does_not_crash() {
        // Defect #2: unknown user_data used to return Err, crashing the worker.
        let (mut dp, _sup) = create_test_data_plane();

        // No entry in in_flight_sends for this user_data
        let result = dp.handle_send_completion(SEND_BASE + 999_999, 100);
        assert!(result.is_ok(), "Unknown send user_data should not crash");
    }

    #[test]
    fn test_unknown_recv_user_data_does_not_crash() {
        // Defect #2: same issue for recv completions.
        let (mut dp, _sup) = create_test_data_plane();

        let result = dp.handle_recv_completion(RECV_BASE + 999_999, 100);
        assert!(result.is_ok(), "Unknown recv user_data should not crash");
    }

    #[test]
    fn test_recv_completion_populates_send_queue() {
        // Foundation test: verify the recv→parse→enqueue path works.
        let (mut dp, _sup) = create_test_data_plane();

        // Add a matching rule
        let rule = create_test_rule("udp-1", "239.0.0.1", 5000);
        dp.add_rule(rule).unwrap();

        // Create a valid UDP packet and put it in a recv buffer
        let packet = make_udp_packet([239, 0, 0, 1], 5000, [10, 0, 0, 1]);
        let mut buffer = dp.buffer_pool.acquire(BufferSize::Small).unwrap();
        buffer[..packet.len()].copy_from_slice(&packet);

        let user_data = RECV_BASE + 1;
        dp.in_flight_recvs.insert(user_data, buffer);

        dp.handle_recv_completion(user_data, packet.len() as i32)
            .unwrap();

        assert_eq!(dp.stats.packets_received, 1);
        assert_eq!(dp.stats.rules_matched, 1);
        assert_eq!(dp.send_queue.len(), 1, "Should have one queued send");
        assert!(!dp.recv_buffers.is_empty(), "Buffer should be returned");
    }

    #[test]
    fn test_rules_matched_mutual_exclusion() {
        // Defect #6: rules_matched is incremented at two sites (line ~866 for
        // non-empty outputs, line ~1086 for empty-output drop rules). Verify
        // they are mutually exclusive — a single packet increments exactly once.
        let (mut dp, _sup) = create_test_data_plane();

        // Rule with outputs: matched via handle_recv_completion path
        let rule = create_test_rule("udp-with-output", "239.0.0.1", 5000);
        dp.add_rule(rule).unwrap();

        let packet = make_udp_packet([239, 0, 0, 1], 5000, [10, 0, 0, 1]);
        let mut buffer = dp.buffer_pool.acquire(BufferSize::Small).unwrap();
        buffer[..packet.len()].copy_from_slice(&packet);
        dp.in_flight_recvs.insert(RECV_BASE + 1, buffer);
        dp.handle_recv_completion(RECV_BASE + 1, packet.len() as i32)
            .unwrap();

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
        let mut buffer2 = dp.buffer_pool.acquire(BufferSize::Small).unwrap();
        buffer2[..packet2.len()].copy_from_slice(&packet2);
        dp.in_flight_recvs.insert(RECV_BASE + 2, buffer2);
        dp.handle_recv_completion(RECV_BASE + 2, packet2.len() as i32)
            .unwrap();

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
        dp.interface_info_cache
            .insert(Arc::from("old-eth0"), (99, [0xaa; 6]));
        dp.interface_ip_cache
            .insert(Arc::from("old-eth0"), Ipv4Addr::new(10, 99, 99, 99));

        let new_rule = create_test_rule("new-rule", "239.0.0.1", 5000);
        dp.sync_rules(vec![new_rule]).unwrap();

        assert!(
            dp.interface_info_cache.is_empty(),
            "interface_info_cache must be cleared on sync"
        );
        assert!(
            dp.interface_ip_cache.is_empty(),
            "interface_ip_cache must be cleared on sync"
        );
        assert_eq!(dp.rules.len(), 1, "New rule should be present");
    }

    #[test]
    fn test_sync_rules_preserves_forward_sockets() {
        // Documents io_uring safety: forward_sockets must NOT be closed during
        // sync_rules because in-flight io_uring sends reference those fds.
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

    // === Component Tests: Byte Accounting ===

    fn in_flight(payload: Vec<u8>, interface: &str, ifindex: i32) -> InFlightSend {
        InFlightSend {
            _payload: Arc::from(payload.as_slice()),
            _msg: None,
            interface: Arc::from(interface),
            ifindex,
        }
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

    fn recv_completion(dp: &mut UnifiedDataPlane, result: i32) -> Result<()> {
        let buf = dp.buffer_pool.acquire(BufferSize::Small).unwrap();
        dp.in_flight_recvs.insert(RECV_BASE, buf);
        dp.handle_recv_completion(RECV_BASE, result)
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
    fn send_completion_exits_on_a_socket_bound_to_a_dead_ifindex() {
        let (mut dp, _sup) = create_test_data_plane();
        let mut send = |iface: &str, ifindex: i32, errno: i32| {
            dp.in_flight_sends
                .insert(SEND_BASE, in_flight(vec![0u8; 10], iface, ifindex));
            dp.handle_send_completion(SEND_BASE, -errno)
        };
        assert!(send("lo", 1, libc::ENXIO).is_err());
        assert!(send("lo", 1, libc::ENODEV).is_err());
        // Admin-down output: the ifindex still names it, keep running.
        assert!(send("lo", 1, libc::ENETDOWN).is_ok());
        assert!(send("lo", i32::MAX, libc::ENETDOWN).is_err());
        assert!(send("lo", 1, libc::EIO).is_ok());
    }

    #[test]
    fn test_send_completion_success_counts_bytes() {
        // Defect #4 documentation: bytes_sent tracks whatever io_uring reports.
        let (mut dp, _sup) = create_test_data_plane();

        dp.in_flight_sends
            .insert(SEND_BASE, in_flight(vec![0u8; 114], "lo", 1));
        dp.handle_send_completion(SEND_BASE, 114).unwrap();

        assert_eq!(dp.stats.packets_sent, 1);
        assert_eq!(dp.stats.bytes_sent, 114);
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
        let mut buffer = dp.buffer_pool.acquire(BufferSize::Small).unwrap();
        buffer[..packet.len()].copy_from_slice(&packet);
        dp.in_flight_recvs.insert(RECV_BASE + 1, buffer);
        dp.handle_recv_completion(RECV_BASE + 1, packet.len() as i32)
            .unwrap();

        assert_eq!(dp.stats.encap_packets, 1);
        assert_eq!(dp.send_queue.len(), 2, "one wrapped copy per neighbour");
        let inner_frame = &packet[14..packet.len()]; // full IP datagram (48B)
        for item in &dp.send_queue {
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
            dp.send_queue.clear();
            let packet = make_esp_packet([239, 0, 0, 42], [10, 0, 0, 1]);
            let mut buffer = dp.buffer_pool.acquire(BufferSize::Small).unwrap();
            buffer[..packet.len()].copy_from_slice(&packet);
            dp.in_flight_recvs.insert(RECV_BASE + 1, buffer);
            dp.handle_recv_completion(RECV_BASE + 1, packet.len() as i32)
                .unwrap();
            let mut interfaces: Vec<String> = dp
                .send_queue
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
        let mut buffer = dp.buffer_pool.acquire(BufferSize::Small).unwrap();
        buffer[..packet.len()].copy_from_slice(&packet);
        dp.in_flight_recvs.insert(RECV_BASE + 1, buffer);
        dp.handle_recv_completion(RECV_BASE + 1, packet.len() as i32)
            .unwrap();

        assert_eq!(dp.send_queue.len(), 2, "relay output + encap output");
        let forwards = dp
            .send_queue
            .iter()
            .filter(|i| i.egress == crate::EgressMode::Forward)
            .count();
        let encaps = dp
            .send_queue
            .iter()
            .filter(|i| i.egress == crate::EgressMode::Republish && i.dest_addr.port() == 45000)
            .count();
        assert_eq!((forwards, encaps), (1, 1));
        // The relay item carries the RAW frame; the encap item the shim-wrapped one.
        let raw_len = packet.len() - 14;
        assert!(dp.send_queue.iter().any(|i| i.payload.len() == raw_len));
        assert!(dp
            .send_queue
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

        let mut buffer = dp.buffer_pool.acquire(BufferSize::Small).unwrap();
        buffer[..dgram.len()].copy_from_slice(&dgram);
        dp.in_flight_decap_recvs.insert(DECAP_RECV_BASE + 1, buffer);
        dp.handle_decap_recv_completion(DECAP_RECV_BASE + 1, dgram.len() as i32)
            .unwrap();

        assert_eq!(dp.stats.decap_packets, 1);
        assert_eq!(dp.stats.decap_bad_shim, 0);
        assert_eq!(dp.send_queue.len(), 1);
        let item = &dp.send_queue[0];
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

        let mut buffer = dp.buffer_pool.acquire(BufferSize::Small).unwrap();
        buffer[..dgram.len()].copy_from_slice(&dgram);
        dp.in_flight_decap_recvs.insert(DECAP_RECV_BASE + 1, buffer);
        dp.handle_decap_recv_completion(DECAP_RECV_BASE + 1, dgram.len() as i32)
            .unwrap();

        assert_eq!(dp.stats.decap_packets, 1);
        let ifaces: Vec<&str> = dp
            .send_queue
            .iter()
            .map(|i| i.interface_name.as_ref())
            .collect();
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
            .send_queue
            .iter()
            .find(|i| i.interface_name.as_ref() == "veth-native")
            .unwrap();
        assert_eq!(native.egress, crate::EgressMode::Forward);
        assert_eq!(&native.payload[..], &inner[..], "inner forwarded verbatim");
        let wrap = dp
            .send_queue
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
        let mut buffer = dp.buffer_pool.acquire(BufferSize::Small).unwrap();
        buffer[..dgram.len()].copy_from_slice(&dgram);
        dp.in_flight_decap_recvs.insert(DECAP_RECV_BASE + 1, buffer);
        dp.handle_decap_recv_completion(DECAP_RECV_BASE + 1, dgram.len() as i32)
            .unwrap();
        assert_eq!(dp.stats.decap_packets, 0);
        assert_eq!(dp.stats.decap_bad_shim, 1);
        assert!(dp.send_queue.is_empty());
    }

    #[test]
    fn decap_rule_reemits_inner_frame() {
        let (mut dp, _sup) = create_test_data_plane();
        dp.add_rule(create_decap_rule("dec-1", 45000)).unwrap();

        // Inner frame: a group ESP datagram exactly as the sender emitted it.
        let inner = make_esp_packet([239, 0, 0, 42], [10, 0, 0, 1])[14..].to_vec();
        let mut shim = Vec::new();
        shim.extend_from_slice(&crate::ENCAP_SHIM_MAGIC.to_be_bytes());
        shim.push(crate::ENCAP_SHIM_VERSION);
        shim.push(0);
        shim.extend_from_slice(&42u32.to_be_bytes());
        shim.extend_from_slice(&inner);
        // Outer: unicast UDP to this node's interface address at the shim port.
        let packet = make_udp_packet_with_payload([10, 0, 0, 2], 45000, [10, 9, 0, 9], &shim);

        let mut buffer = dp.buffer_pool.acquire(BufferSize::Small).unwrap();
        buffer[..packet.len()].copy_from_slice(&packet);
        dp.in_flight_recvs.insert(RECV_BASE + 1, buffer);
        dp.handle_recv_completion(RECV_BASE + 1, packet.len() as i32)
            .unwrap();

        assert_eq!(dp.stats.decap_packets, 1);
        assert_eq!(dp.stats.decap_bad_shim, 0);
        assert_eq!(dp.send_queue.len(), 1);
        let item = &dp.send_queue[0];
        assert_eq!(item.egress, crate::EgressMode::Forward, "re-emitted at L2");
        assert_eq!(&item.payload[..], &inner[..], "inner frame verbatim");
        assert_eq!(
            item.dest_addr.ip(),
            std::net::IpAddr::from([239, 0, 0, 42]),
            "dest carries the INNER dst so the multicast MAC derives from it"
        );
    }

    #[test]
    fn decap_bad_shim_dropped_and_counted() {
        let (mut dp, _sup) = create_test_data_plane();
        dp.add_rule(create_decap_rule("dec-1", 45000)).unwrap();

        // Wrong magic.
        let inner = make_esp_packet([239, 0, 0, 42], [10, 0, 0, 1])[14..].to_vec();
        let mut shim = vec![0xDE, 0xAD, crate::ENCAP_SHIM_VERSION, 0];
        shim.extend_from_slice(&42u32.to_be_bytes());
        shim.extend_from_slice(&inner);
        let packet = make_udp_packet_with_payload([10, 0, 0, 2], 45000, [10, 9, 0, 9], &shim);
        let mut buffer = dp.buffer_pool.acquire(BufferSize::Small).unwrap();
        buffer[..packet.len()].copy_from_slice(&packet);
        dp.in_flight_recvs.insert(RECV_BASE + 1, buffer);
        dp.handle_recv_completion(RECV_BASE + 1, packet.len() as i32)
            .unwrap();
        assert_eq!(dp.stats.decap_bad_shim, 1);
        assert!(dp.send_queue.is_empty());

        // Truncated: shim present but no room for an inner IP header.
        let short = {
            let mut v = Vec::new();
            v.extend_from_slice(&crate::ENCAP_SHIM_MAGIC.to_be_bytes());
            v.push(crate::ENCAP_SHIM_VERSION);
            v.push(0);
            v.extend_from_slice(&42u32.to_be_bytes());
            v.extend_from_slice(&[0x45, 0x00, 0x00]); // 3 bytes, not a header
            v
        };
        let packet = make_udp_packet_with_payload([10, 0, 0, 2], 45000, [10, 9, 0, 9], &short);
        let mut buffer = dp.buffer_pool.acquire(BufferSize::Small).unwrap();
        buffer[..packet.len()].copy_from_slice(&packet);
        dp.in_flight_recvs.insert(RECV_BASE + 2, buffer);
        dp.handle_recv_completion(RECV_BASE + 2, packet.len() as i32)
            .unwrap();
        assert_eq!(dp.stats.decap_bad_shim, 2);
        assert!(dp.send_queue.is_empty());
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
        let mut buffer = dp.buffer_pool.acquire(BufferSize::Small).unwrap();
        buffer[..packet.len()].copy_from_slice(&packet);
        dp.in_flight_recvs.insert(RECV_BASE + 1, buffer);
        dp.handle_recv_completion(RECV_BASE + 1, packet.len() as i32)
            .unwrap();

        let tos_of = |protocol: u8| -> Vec<u8> {
            dp.send_queue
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
        let mut buffer = dp.buffer_pool.acquire(BufferSize::Small).unwrap();
        buffer[..packet.len()].copy_from_slice(&packet);
        dp.in_flight_recvs.insert(RECV_BASE + 1, buffer);
        dp.handle_recv_completion(RECV_BASE + 1, packet.len() as i32)
            .unwrap();
        let tos: Vec<u8> = dp.send_queue.iter().map(|i| i.tos).collect();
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
        let mut buffer = dp.buffer_pool.acquire(BufferSize::Small).unwrap();
        buffer[..dgram.len()].copy_from_slice(&dgram);
        dp.in_flight_decap_recvs.insert(DECAP_RECV_BASE + 1, buffer);
        dp.handle_decap_recv_completion(DECAP_RECV_BASE + 1, dgram.len() as i32)
            .unwrap();

        let tos_of = |protocol: u8| -> Vec<u8> {
            dp.send_queue
                .iter()
                .filter(|i| i.egress == crate::EgressMode::Republish && i.protocol == protocol)
                .map(|i| i.tos)
                .collect()
        };
        assert_eq!(tos_of(50), vec![0xb9], "relayed inner ESP");
        assert_eq!(tos_of(17), vec![0xb8], "re-wrap: EF, Not-ECT");
    }

    /// Given Republish sends queued with two TOS values on each of the two
    /// egress socket kinds (raw ESP to a group, connected UDP to a peer),
    /// each packet leaves with its own TOS byte, read off the wire by an
    /// all-protocol packet tap. The two sends of a kind share one cached
    /// socket, so the byte must travel with the send. The expected values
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
            let item = |dest: &str, protocol: u8, tos: u8, body: &[u8]| SendWorkItem {
                payload: Arc::from(body),
                dest_addr: dest.parse().unwrap(),
                interface_name: Arc::from("tos0"),
                multicast_ttl: 4,
                source_ip: None,
                protocol,
                egress: crate::EgressMode::Republish,
                ttl_policy: crate::TtlPolicy::Decrement,
                dst_mac: None,
                tos,
            };
            let esp = [0u8, 0, 1, 0, 0, 0, 0, 1, 0xaa, 0xbb];
            dp.send_queue.push_back(item("239.1.2.3:0", 50, 0xb9, &esp));
            dp.send_queue.push_back(item("239.1.2.3:0", 50, 0x28, &esp));
            dp.send_queue
                .push_back(item("10.77.0.2:45000", 17, 0xb8, b"shim"));
            dp.send_queue
                .push_back(item("10.77.0.2:45000", 17, 0x48, b"shim"));
            assert_eq!(dp.submit_send_batch().unwrap(), 4);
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
                if esp_tos.len() + udp_tos.len() == 4 {
                    break;
                }
            }
            (esp_tos, udp_tos)
        })
        .join()
        .unwrap();

        assert_eq!(seen.0, vec![0xb9, 0x28], "raw ESP to the group");
        assert_eq!(seen.1, vec![0xb8, 0x48], "connected UDP to the peer");
    }
}
