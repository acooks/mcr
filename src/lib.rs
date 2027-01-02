// SPDX-License-Identifier: Apache-2.0 OR MIT
use clap::Parser;
pub mod config;
pub mod logging;
pub mod validation;

use serde::{Deserialize, Serialize};
use std::hash::{Hash, Hasher};
use std::net::Ipv4Addr;
use std::path::PathBuf;
use std::sync::Arc;

pub use config::{Config, ConfigRule, InputSpec, OutputSpec};

pub mod mroute;
pub mod protocols;

/// Protocol version for supervisor-client communication.
/// Increment when making breaking changes to SupervisorCommand or Response.
/// v2: AddEncapRule / AddDecapRule (NBMA head-end replication —
/// wrap captured group ESP in the UDP shim toward unicast-only neighbours,
/// and the symmetric decap ingress). Clients gate on GetVersion >= 2.
pub const PROTOCOL_VERSION: u32 = 2;

/// Encap shim: an 8-byte header prepended to the captured IP
/// datagram, sent as a UDP payload to each subscribed NBMA neighbour:
/// magic (u16 BE) | version (u8) | reserved (u8) | vni (u32 BE).
/// The inner frame is carried VERBATIM (ciphertext untouched — zero crypto
/// at the relay); the receiver's decap rule strips the shim and re-emits
/// the inner frame, so its receivers decrypt it as if it arrived natively.
pub const ENCAP_SHIM_MAGIC: u16 = 0x4D43;
/// Shim format version.
pub const ENCAP_SHIM_VERSION: u8 = 1;
/// Total shim length in bytes.
pub const ENCAP_SHIM_LEN: usize = 8;

/// IP protocol numbers for PIM, IGMP, and ESP
pub const IP_PROTO_IGMP: u8 = 2;
pub const IP_PROTO_ESP: u8 = 50;
pub const IP_PROTO_PIM: u8 = 103;

/// Default IP protocol for serde deserialization (UDP).
fn default_udp_protocol() -> u8 {
    17
}

/// Egress mode for a forwarding rule.
///
/// Controls how MCR sends packets on the egress path:
/// - `Republish` (default): extract payload, create new UDP packet from relay's own IP
/// - `Forward`: preserve original IP packet via IP_HDRINCL (transit relay, ESP)
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, Hash, Default)]
#[serde(rename_all = "lowercase")]
pub enum EgressMode {
    /// Default: extract payload and send as new UDP datagram from relay's own IP.
    /// Compatible with all interface types (VPNs, tunnels, etc.).
    #[default]
    Republish,
    /// Preserve original IP packet (header + payload) via AF_PACKET L2 egress.
    /// Bypasses XFRM and nftables by constructing a raw Ethernet frame.
    /// Used for transit relay (source IP preservation) and non-UDP protocols (ESP).
    Forward,
    /// Wrap the captured IP datagram (header + payload, verbatim)
    /// in the 8-byte encap shim and send it as a plain UDP payload to each
    /// output's unicast destination (`group` field = neighbour address,
    /// `port` = shim port). Head-end replication toward NBMA neighbours.
    Encap {
        /// VXLAN Network Identifier carried in the shim header.
        vni: u32,
    },
    /// The symmetric ingress. Matches shim UDP datagrams, strips
    /// the shim, and re-emits the inner IP frame at L2 on each output
    /// interface (Forward-style; dst MAC derived from the inner IP dst).
    Decap,
}

/// TTL handling policy for Forward-mode egress.
///
/// Only meaningful when `egress` is `Forward`. In `Republish` mode, TTL is
/// controlled by the per-output `ttl` field and this policy is ignored.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, Hash, Default)]
#[serde(rename_all = "lowercase")]
pub enum TtlPolicy {
    /// Decrement TTL by 1, drop packet if TTL reaches 0.
    /// Standard router behavior — provides loop protection.
    #[default]
    Decrement,
    /// Pass TTL through unchanged.
    /// For transparent relay where TTL is managed elsewhere.
    Preserve,
    /// Set TTL to a fixed value.
    /// For known topology depth where predictable TTL at receivers is needed.
    Reset(u8),
}

impl EgressMode {
    /// Returns true if this is the default value.
    /// Used by serde skip_serializing_if.
    pub fn is_default(&self) -> bool {
        *self == Self::default()
    }
}

impl TtlPolicy {
    /// Returns true if this is the default value.
    /// Used by serde skip_serializing_if.
    pub fn is_default(&self) -> bool {
        *self == Self::default()
    }
}

/// The TTL of a copy for PIM marks it and counts its relays, because a
/// Republish copy has nothing else of the packet that it came from. See ADR 006.
///
/// An output with this TTL sends the packet of a sender, but no copy. The RP
/// uses it: copies go away from the RP, so one that arrives there came back.
pub const NO_COPY_TTL: u8 = 208;
/// An output with this TTL sends the packet of a sender with it, and a copy
/// with one less than what arrived.
pub const FIRST_COPY_TTL: u8 = 207;
/// A copy with this TTL is not relayed. Eight routers before it can relay.
pub const LAST_COPY_TTL: u8 = 200;

/// A packet with one of these TTLs is a copy. The range goes below
/// `LAST_COPY_TTL`, because a router between two relays also decreases the TTL.
pub const COPY_TTLS: std::ops::RangeInclusive<u8> = 193..=NO_COPY_TTL;

/// PIM tree type for (S,G) vs (*,G) routing
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, Hash)]
pub enum PimTreeType {
    /// (*,G) shared tree rooted at RP
    StarG,
    /// (S,G) shortest-path tree rooted at source
    SG,
}

impl std::fmt::Display for PimTreeType {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            PimTreeType::StarG => write!(f, "(*,G)"),
            PimTreeType::SG => write!(f, "(S,G)"),
        }
    }
}

/// Source of a forwarding rule - distinguishes static from protocol-learned routes
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Hash, Default)]
pub enum RuleSource {
    /// Rule loaded from config file at startup
    #[default]
    Static,
    /// Rule added dynamically via CLI at runtime
    Dynamic,
    /// Rule created by PIM state machine
    Pim {
        tree_type: PimTreeType,
        /// Unix timestamp when the route was created
        created_at: u64,
    },
    /// Rule created by IGMP membership
    Igmp {
        /// Unix timestamp when the membership was learned
        created_at: u64,
    },
}

impl std::fmt::Display for RuleSource {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            RuleSource::Static => write!(f, "static"),
            RuleSource::Dynamic => write!(f, "dynamic"),
            RuleSource::Pim { tree_type, .. } => write!(f, "pim-{}", tree_type),
            RuleSource::Igmp { .. } => write!(f, "igmp"),
        }
    }
}

#[derive(Debug, Serialize, Deserialize, Clone, PartialEq)]
pub enum WorkerStatus {
    Running,
    Restarting {
        backoff_ms: u64,
        /// The interface of the worker, if it does not exist: the worker
        /// starts when it appears.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        waiting_for_interface: Option<String>,
    },
}

/// A data plane worker's packet counters since it started.
pub type WorkerCounters = worker::unified_loop::UnifiedStats;

/// What a data plane worker sends on its stats pipe each reporting interval.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
pub struct WorkerReport {
    pub flows: Vec<FlowStats>,
    pub counters: WorkerCounters,
}

/// One worker's counters as of its latest report.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct WorkerStats {
    pub pid: u32,
    pub interface: Option<String>,
    pub counters: WorkerCounters,
}

#[derive(Debug, Serialize, Deserialize, Clone, PartialEq)]
pub struct WorkerInfo {
    pub pid: u32,
    pub worker_type: String,
    pub core_id: Option<u32>,
    pub interface: Option<String>,
    pub status: WorkerStatus,
}

pub mod supervisor;
pub mod worker;

#[derive(Parser, Debug, PartialEq, serde::Deserialize)]
#[command(author, version, about, long_about = None)]
pub struct Args {
    /// Output logs as JSON to stderr (for supervisor log collection)
    #[arg(long, global = true)]
    #[serde(default)]
    pub log_json: bool,

    #[command(subcommand)]
    pub command: Command,
}

#[derive(Parser, Debug, PartialEq, serde::Deserialize)]
pub enum Command {
    /// Run the supervisor process
    Supervisor {
        /// Path to JSON5 configuration file.
        /// If provided, loads startup config from this file.
        #[arg(long)]
        config: Option<PathBuf>,

        /// Path to the Unix socket for client command and control.
        #[clap(long, default_value = "/tmp/mcrd_control.sock")]
        control_socket_path: PathBuf,

        /// Not used. Workers capture on the interfaces that the configuration
        /// names: rule inputs and outputs, and `pinning` keys. See
        /// developer_docs/WORKERS_AND_CPUS.md.
        #[clap(long, default_value = "lo")]
        interface: String,

        /// Workers for each interface that the startup configuration names
        /// and does not pin. Defaults to one.
        #[arg(long)]
        num_workers: Option<usize>,
    },
    /// Run the worker process (intended to be called by the supervisor)
    Worker {
        #[arg(long)]
        data_plane: bool,
        #[arg(long)]
        core_id: Option<u32>,
        /// Pin the worker to `core_id` (a `pinning` entry names its core)
        #[arg(long)]
        pin_cpu: bool,
        #[arg(long)]
        input_interface_name: Option<String>,
        #[arg(long)]
        input_group: Option<Ipv4Addr>,
        #[arg(long)]
        input_port: Option<u16>,
        #[arg(long)]
        output_group: Option<Ipv4Addr>,
        #[arg(long)]
        output_port: Option<u16>,
        #[arg(long)]
        output_interface: Option<String>,
        #[arg(long)]
        reporting_interval: Option<u64>,
        #[arg(long)]
        fanout_group_id: Option<u16>,
    },
}

pub struct DataPlaneConfig {
    pub supervisor_pid: u32, // PID of the supervisor process (for shared memory paths)
    pub core_id: Option<u32>,
    /// Pin the worker to `core_id`; otherwise the scheduler places it
    pub pin_cpu: bool,
    pub input_interface_name: Option<String>,
    pub input_group: Option<Ipv4Addr>,
    pub input_port: Option<u16>,
    pub output_group: Option<Ipv4Addr>,
    pub output_port: Option<u16>,
    pub output_interface: Option<String>,
    pub reporting_interval: u64,
    pub fanout_group_id: Option<u16>,
}

#[derive(Debug, Serialize, Deserialize, Clone, PartialEq, Eq, Hash)]
pub struct OutputDestination {
    pub group: Ipv4Addr,
    pub port: u16,
    pub interface: Arc<str>,
    /// Per-output multicast TTL override (falls back to global `multicast_ttl`)
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ttl: Option<u8>,
    /// Explicit source IP for egress socket binding.
    /// If None, the source IP is derived from the output interface's IP address.
    /// Use this when forwarding to unnumbered interfaces (e.g., veths without IP addresses).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source_ip: Option<Ipv4Addr>,
    /// Explicit destination MAC for Forward mode egress.
    /// When present, used directly instead of deriving from the group IP.
    /// Required for unicast ESP delivery to a known next hop, where RFC 1112
    /// multicast MAC derivation doesn't apply.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dst_mac: Option<[u8; 6]>,
}

/// One output of an `AddEncapRule`: the captured datagram is shim-wrapped
/// and sent as a UDP payload to `dst:port` out of `interface`.
#[derive(Debug, Serialize, Deserialize, Clone, PartialEq, Eq)]
pub struct EncapOutput {
    pub dst: Ipv4Addr,
    pub port: u16,
    pub interface: String,
    /// Explicit source IP for the outer UDP send. REQUIRED in practice for
    /// WireGuard interfaces with no IPv4 address — without it the egress
    /// socket cannot bind and the output is dropped. The caller passes its
    /// endpoint address (owned host-wide, so bind succeeds regardless of
    /// `SO_BINDTODEVICE`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source_ip: Option<Ipv4Addr>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub enum SupervisorCommand {
    AddRule {
        #[serde(default = "default_rule_id")]
        rule_id: String,
        /// Optional human-friendly name for the rule
        #[serde(skip_serializing_if = "Option::is_none")]
        name: Option<String>,
        input_interface: String,
        input_group: Ipv4Addr,
        input_port: u16,
        /// IP protocol number (default: 17 = UDP, 50 = ESP)
        #[serde(default = "default_udp_protocol")]
        input_protocol: u8,
        /// Source IP filter. When present, only relay packets whose IP
        /// source address matches. Used for per-source relay rules that
        /// prevent forwarding loops in ring topologies.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        input_source: Option<Ipv4Addr>,
        outputs: Vec<OutputDestination>,
        /// Egress mode: Republish (default) or Forward (IP_HDRINCL transit relay)
        #[serde(default)]
        egress: EgressMode,
        /// TTL handling policy for Forward mode
        #[serde(default)]
        ttl_policy: TtlPolicy,
    },
    /// Head-end replication toward NBMA (unicast-only) neighbours:
    /// capture like `AddRule` (input interface/group/protocol/source) and
    /// send one shim-wrapped unicast copy of the captured IP datagram per
    /// output. Protocol v2+.
    AddEncapRule {
        #[serde(default = "default_rule_id")]
        rule_id: String,
        #[serde(skip_serializing_if = "Option::is_none")]
        name: Option<String>,
        input_interface: String,
        input_group: Ipv4Addr,
        /// Must be 50 (ESP): only encrypted group frames are wrapped.
        #[serde(default = "default_udp_protocol")]
        input_protocol: u8,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        input_source: Option<Ipv4Addr>,
        /// Carried in the shim header for the receiver's decap.
        vni: u32,
        outputs: Vec<EncapOutput>,
    },
    /// Decap ingress: receive the shim UDP datagrams addressed to
    /// this host at `port` (a bound UDP listener, so the kernel's own
    /// delivery checks apply), strip the shim, and re-emit the inner IP
    /// frame at L2 on each output interface. A wrapper in transit to
    /// another host is that host's to unwrap. `input_interface` picks the
    /// worker that binds the listener; the listener does not check which
    /// interface a wrapper arrived on. Protocol v2+.
    AddDecapRule {
        #[serde(default = "default_rule_id")]
        rule_id: String,
        #[serde(skip_serializing_if = "Option::is_none")]
        name: Option<String>,
        input_interface: String,
        /// Shim UDP destination port to match.
        port: u16,
        /// Interfaces to re-emit the inner frame on.
        outputs: Vec<String>,
    },
    RemoveRule {
        rule_id: String,
    },
    /// Remove a rule by its human-friendly name
    RemoveRuleByName {
        name: String,
    },
    ListRules,
    GetStats,
    /// Each worker's packet counters: received, matched, filtered, dropped
    GetWorkerStats,
    ListWorkers,
    /// Health check - returns OK if supervisor is ready to process traffic
    Ping,
    /// Set the global minimum log level
    SetGlobalLogLevel {
        level: logging::Severity,
    },
    /// Set the minimum log level for a specific facility
    SetFacilityLogLevel {
        facility: logging::Facility,
        level: logging::Severity,
    },
    /// Get all configured log levels (global + per-facility overrides)
    GetLogLevels,
    /// Get protocol version for compatibility checking
    GetVersion,
    /// Get the full running configuration (for `mcrctl show`)
    GetConfig,
    /// Load configuration from provided config (for `mcrctl load`)
    LoadConfig {
        config: Config,
        /// If true, replace all existing rules; if false, merge with existing
        replace: bool,
    },
    /// Save running configuration to a file (for `mcrctl save`)
    SaveConfig {
        /// Path to save to; None means use startup config path
        path: Option<PathBuf>,
    },
    /// Validate a configuration without loading it (for `mcrctl check`)
    CheckConfig {
        config: Config,
    },
    /// Get control plane integration configuration
    GetControlPlaneConfig,
    // --- PIM Commands ---
    /// Get PIM neighbor table
    GetPimNeighbors,
    /// Enable PIM on an interface
    EnablePim {
        interface: String,
        dr_priority: Option<u32>,
    },
    /// Disable PIM on an interface
    DisablePim {
        interface: String,
    },
    /// Set a static RP mapping
    SetStaticRp {
        group_prefix: String,
        rp_address: Ipv4Addr,
    },
    /// Declare this router as an RP at the specified address
    SetRpAddress {
        /// The RP address (must be a local interface address)
        address: Ipv4Addr,
    },
    /// Add an external PIM neighbor (injected by external control plane)
    AddExternalNeighbor {
        neighbor: ExternalNeighbor,
    },
    /// Remove an external PIM neighbor
    RemoveExternalNeighbor {
        address: Ipv4Addr,
        interface: String,
    },
    /// List external PIM neighbors
    ListExternalNeighbors,
    /// Clear all external PIM neighbors (optionally filtered by interface)
    ClearExternalNeighbors {
        interface: Option<String>,
    },
    // --- RPF Commands ---
    /// Set the RPF provider (disabled or static)
    SetRpfProvider {
        provider: RpfProvider,
    },
    /// Get current RPF provider configuration
    GetRpfProvider,
    /// Query RPF for a specific source (for debugging)
    QueryRpf {
        source: Ipv4Addr,
    },
    /// Add a static RPF entry
    AddRpfRoute {
        source: Ipv4Addr,
        rpf: RpfInfo,
    },
    /// Remove a static RPF entry
    RemoveRpfRoute {
        source: Ipv4Addr,
    },
    /// List all static RPF entries
    ListRpfRoutes,
    /// Clear all static RPF entries
    ClearRpfRoutes,
    // --- IGMP Commands ---
    /// Get IGMP group membership table
    GetIgmpGroups,
    /// Enable IGMP querier on an interface
    EnableIgmpQuerier {
        interface: String,
    },
    /// Disable IGMP querier on an interface
    DisableIgmpQuerier {
        interface: String,
    },
    // --- Multicast Routing Table ---
    /// Get the multicast routing table (merged static + dynamic)
    GetMroute,
    // --- MSDP Commands ---
    /// Get MSDP peer status
    GetMsdpPeers,
    /// Get MSDP SA cache
    GetMsdpSaCache,
    /// Add an MSDP peer
    AddMsdpPeer {
        address: Ipv4Addr,
        description: Option<String>,
        mesh_group: Option<String>,
        default_peer: bool,
    },
    /// Remove an MSDP peer
    RemoveMsdpPeer {
        address: Ipv4Addr,
    },
    /// Clear MSDP SA cache
    ClearMsdpSaCache,
    // --- Event Subscription Commands ---
    /// Subscribe to protocol events (returns subscription ID)
    Subscribe {
        /// Event types to subscribe to
        events: Vec<EventType>,
    },
    /// Unsubscribe from events (by subscription ID)
    Unsubscribe {
        /// Subscription ID to cancel
        subscription_id: SubscriptionId,
    },
    /// List active subscriptions for this connection
    ListSubscriptions,
}

#[derive(Debug, Serialize, Deserialize, PartialEq)]
pub enum Response {
    Success(String),
    Error(String),
    Rules(Vec<ForwardingRule>),
    Stats(Vec<FlowStats>),
    WorkerStats(Vec<WorkerStats>),
    Workers(Vec<WorkerInfo>),
    LogLevels {
        global: logging::Severity,
        facility_overrides: std::collections::HashMap<logging::Facility, logging::Severity>,
    },
    Version {
        protocol_version: u32,
        /// Release version of `mcrd`. Absent in replies from before 0.2.0.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        version: Option<String>,
    },
    /// Running configuration response (for `mcrctl show`)
    Config(Config),
    /// Configuration validation result
    ConfigValidation {
        valid: bool,
        errors: Vec<String>,
    },
    /// Control plane integration configuration response
    ControlPlaneConfig {
        rpf_provider: String,
        external_neighbors_enabled: bool,
        event_buffer_size: usize,
    },
    /// PIM neighbor table response
    PimNeighbors(Vec<PimNeighborInfo>),
    /// External PIM neighbors response
    ExternalNeighbors(Vec<PimNeighborInfo>),
    /// IGMP group membership response
    IgmpGroups(Vec<IgmpGroupInfo>),
    /// Multicast routing table response
    Mroute(Vec<MrouteEntry>),
    /// MSDP peer table response
    MsdpPeers(Vec<MsdpPeerInfo>),
    /// MSDP SA cache response
    MsdpSaCache(Vec<MsdpSaCacheInfo>),
    /// RPF provider configuration response
    RpfProvider(RpfProviderInfo),
    /// RPF query result response
    RpfResult(Option<RpfInfo>),
    /// Static RPF routes response
    RpfRoutes(Vec<RpfRouteEntry>),
    /// Subscription created successfully
    Subscribed {
        /// Unique subscription ID for managing this subscription
        subscription_id: SubscriptionId,
        /// Event types subscribed to
        events: Vec<EventType>,
    },
    /// List of active subscriptions
    Subscriptions(Vec<SubscriptionInfo>),
    /// Protocol event notification (pushed to subscribers)
    Event(ProtocolEventNotification),
}

/// Source of a PIM neighbor - distinguishes Hello-learned from externally-injected
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Hash, Default)]
pub enum NeighborSource {
    /// Discovered via PIM Hello exchange (default)
    #[default]
    PimHello,
    /// Injected by external control plane
    External {
        /// Optional tag for tracking the source (e.g., "babel", "ospf")
        tag: Option<String>,
    },
}

impl std::fmt::Display for NeighborSource {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            NeighborSource::PimHello => write!(f, "pim-hello"),
            NeighborSource::External { tag: Some(t) } => write!(f, "external:{}", t),
            NeighborSource::External { tag: None } => write!(f, "external"),
        }
    }
}

/// External neighbor injection request
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct ExternalNeighbor {
    /// Neighbor's IP address
    pub address: Ipv4Addr,
    /// Interface where neighbor is reachable
    pub interface: String,
    /// Optional DR priority (defaults to 1)
    pub dr_priority: Option<u32>,
    /// Optional tag for tracking source (e.g., "babel", "ospf")
    pub tag: Option<String>,
}

/// RPF (Reverse Path Forwarding) lookup result
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct RpfInfo {
    /// Interface toward the source (RPF interface)
    pub upstream_interface: String,
    /// Next-hop neighbor toward the source (optional, for Join targeting)
    pub upstream_neighbor: Option<Ipv4Addr>,
    /// Metric/preference (lower is better, for choosing between multiple paths)
    pub metric: Option<u32>,
}

/// RPF provider configuration - determines how RPF lookups are performed
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Default)]
pub enum RpfProvider {
    /// No RPF check (accept from any interface) - default for backwards compatibility
    #[default]
    Disabled,
    /// Use static RPF entries only
    Static,
}

impl std::fmt::Display for RpfProvider {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            RpfProvider::Disabled => write!(f, "disabled"),
            RpfProvider::Static => write!(f, "static"),
        }
    }
}

/// Information about the current RPF provider configuration
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct RpfProviderInfo {
    /// Current RPF provider type
    pub provider: RpfProvider,
    /// Number of static RPF entries
    pub static_entries: usize,
    /// Number of cached external RPF lookups
    pub cached_entries: usize,
}

/// Entry in the static RPF table
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct RpfRouteEntry {
    /// Source IP address this RPF entry applies to
    pub source: Ipv4Addr,
    /// RPF information (upstream interface and neighbor)
    pub rpf: RpfInfo,
}

/// Information about a PIM neighbor
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct PimNeighborInfo {
    /// Interface where neighbor was discovered
    pub interface: String,
    /// Neighbor's IP address
    pub address: Ipv4Addr,
    /// Neighbor's DR priority
    pub dr_priority: u32,
    /// Whether this neighbor is the DR on this interface
    pub is_dr: bool,
    /// Seconds until neighbor expires (None for external neighbors)
    pub expires_in_secs: Option<u64>,
    /// Neighbor's generation ID (None for external neighbors)
    pub generation_id: Option<u32>,
    /// Source of this neighbor (Hello-learned or external)
    pub source: NeighborSource,
}

/// Information about an IGMP group membership
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct IgmpGroupInfo {
    /// Interface where membership was learned
    pub interface: String,
    /// Multicast group address
    pub group: Ipv4Addr,
    /// Seconds until membership expires
    pub expires_in_secs: u64,
    /// IP address of the last host that reported membership
    pub last_reporter: Option<Ipv4Addr>,
    /// Whether we are the querier on this interface
    pub is_querier: bool,
}

/// Entry in the multicast routing table
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct MrouteEntry {
    /// Source IP (None = (*,G) entry)
    pub source: Option<Ipv4Addr>,
    /// Multicast group address
    pub group: Ipv4Addr,
    /// Input interface
    pub input_interface: String,
    /// Output interfaces
    pub output_interfaces: Vec<String>,
    /// Type of entry (static, (*,G), (S,G), igmp)
    pub entry_type: MrouteEntryType,
    /// Age in seconds (how long ago was this entry created)
    pub age_secs: u64,
}

/// Type of multicast route entry
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub enum MrouteEntryType {
    /// Static rule from config/CLI
    Static,
    /// PIM (*,G) shared tree
    StarG,
    /// PIM (S,G) shortest-path tree
    SG,
    /// IGMP membership (local receivers)
    Igmp,
}

/// Information about an MSDP peer
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct MsdpPeerInfo {
    /// Peer's IP address
    pub address: Ipv4Addr,
    /// Peer state (disabled, connecting, established, active)
    pub state: String,
    /// Optional description
    pub description: Option<String>,
    /// Mesh group name (if configured)
    pub mesh_group: Option<String>,
    /// Whether this peer is a default peer
    pub default_peer: bool,
    /// Uptime in seconds (if connected)
    pub uptime_secs: Option<u64>,
    /// Number of SA messages received
    pub sa_received: u64,
    /// Number of SA messages sent
    pub sa_sent: u64,
    /// Whether we initiated (active) or received (passive) the connection
    pub is_active: bool,
}

/// Information about an MSDP SA cache entry
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct MsdpSaCacheInfo {
    /// Source IP address
    pub source: Ipv4Addr,
    /// Multicast group address
    pub group: Ipv4Addr,
    /// RP that originated this SA
    pub origin_rp: Ipv4Addr,
    /// Peer from which we learned this SA (None if local)
    pub learned_from: Option<Ipv4Addr>,
    /// Age in seconds
    pub age_secs: u64,
    /// Seconds until expiry
    pub expires_in_secs: u64,
    /// Whether this is a local source
    pub is_local: bool,
}

// ============================================================================
// Event Subscription Types (Phase 3: Control Plane Integration)
// ============================================================================

/// Event types that can be subscribed to for push notifications
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Hash)]
pub enum EventType {
    /// IGMP membership changes (join/leave)
    IgmpMembership,
    /// PIM neighbor changes (up/down)
    PimNeighbor,
    /// PIM route changes (add/remove/update)
    PimRoute,
    /// MSDP SA cache changes (add/remove/refresh)
    MsdpSaCache,
}

impl std::fmt::Display for EventType {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            EventType::IgmpMembership => write!(f, "igmp-membership"),
            EventType::PimNeighbor => write!(f, "pim-neighbor"),
            EventType::PimRoute => write!(f, "pim-route"),
            EventType::MsdpSaCache => write!(f, "msdp-sa-cache"),
        }
    }
}

/// Protocol event notification payload - sent to subscribers
///
/// This is the external event notification type for control plane integration.
/// It differs from `protocols::ProtocolEvent` which is used internally for
/// state machine communication.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub enum ProtocolEventNotification {
    /// IGMP membership change on an interface
    IgmpMembershipChange {
        /// Interface where membership changed
        interface: String,
        /// Multicast group address
        group: Ipv4Addr,
        /// Join or leave action
        action: MembershipAction,
        /// IP address of the reporting host (if available)
        reporter: Option<Ipv4Addr>,
        /// Unix timestamp (seconds since epoch)
        timestamp: u64,
    },
    /// PIM neighbor state change
    PimNeighborChange {
        /// Interface where neighbor changed
        interface: String,
        /// Neighbor IP address
        neighbor: Ipv4Addr,
        /// Up or down action
        action: NeighborAction,
        /// Source of the neighbor (Hello-learned or external)
        source: NeighborSource,
        /// Unix timestamp (seconds since epoch)
        timestamp: u64,
    },
    /// PIM route state change
    PimRouteChange {
        /// Type of route ((*,G) or (S,G))
        route_type: PimTreeType,
        /// Multicast group address
        group: Ipv4Addr,
        /// Source address (None for (*,G))
        source: Option<Ipv4Addr>,
        /// Add, remove, or update action
        action: RouteAction,
        /// Unix timestamp (seconds since epoch)
        timestamp: u64,
    },
    /// MSDP SA cache change
    MsdpSaCacheChange {
        /// Source IP address
        source: Ipv4Addr,
        /// Multicast group address
        group: Ipv4Addr,
        /// RP that originated this SA
        rp: Ipv4Addr,
        /// Add, remove, or refresh action
        action: SaCacheAction,
        /// Unix timestamp (seconds since epoch)
        timestamp: u64,
    },
}

impl ProtocolEventNotification {
    /// Get the event type for this notification
    pub fn event_type(&self) -> EventType {
        match self {
            ProtocolEventNotification::IgmpMembershipChange { .. } => EventType::IgmpMembership,
            ProtocolEventNotification::PimNeighborChange { .. } => EventType::PimNeighbor,
            ProtocolEventNotification::PimRouteChange { .. } => EventType::PimRoute,
            ProtocolEventNotification::MsdpSaCacheChange { .. } => EventType::MsdpSaCache,
        }
    }

    /// Get the timestamp for this event
    pub fn timestamp(&self) -> u64 {
        match self {
            ProtocolEventNotification::IgmpMembershipChange { timestamp, .. } => *timestamp,
            ProtocolEventNotification::PimNeighborChange { timestamp, .. } => *timestamp,
            ProtocolEventNotification::PimRouteChange { timestamp, .. } => *timestamp,
            ProtocolEventNotification::MsdpSaCacheChange { timestamp, .. } => *timestamp,
        }
    }
}

/// IGMP membership action
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
pub enum MembershipAction {
    /// Host joined the group
    Join,
    /// Host left the group (or membership expired)
    Leave,
}

impl std::fmt::Display for MembershipAction {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            MembershipAction::Join => write!(f, "join"),
            MembershipAction::Leave => write!(f, "leave"),
        }
    }
}

/// PIM neighbor action
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
pub enum NeighborAction {
    /// Neighbor came up (Hello received or externally injected)
    Up,
    /// Neighbor went down (timeout or externally removed)
    Down,
}

impl std::fmt::Display for NeighborAction {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            NeighborAction::Up => write!(f, "up"),
            NeighborAction::Down => write!(f, "down"),
        }
    }
}

/// PIM route action
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
pub enum RouteAction {
    /// Route was added
    Add,
    /// Route was removed
    Remove,
    /// Route was updated (e.g., OIL changed)
    Update,
}

impl std::fmt::Display for RouteAction {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            RouteAction::Add => write!(f, "add"),
            RouteAction::Remove => write!(f, "remove"),
            RouteAction::Update => write!(f, "update"),
        }
    }
}

/// MSDP SA cache action
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
pub enum SaCacheAction {
    /// SA entry was added
    Add,
    /// SA entry was removed (expired or withdrawn)
    Remove,
    /// SA entry was refreshed
    Refresh,
}

impl std::fmt::Display for SaCacheAction {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            SaCacheAction::Add => write!(f, "add"),
            SaCacheAction::Remove => write!(f, "remove"),
            SaCacheAction::Refresh => write!(f, "refresh"),
        }
    }
}

/// Subscription identifier for tracking active subscriptions
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Hash)]
pub struct SubscriptionId(pub String);

impl SubscriptionId {
    /// Generate a new unique subscription ID
    pub fn new() -> Self {
        use std::time::{SystemTime, UNIX_EPOCH};
        let ts = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_nanos();
        SubscriptionId(format!("sub-{:x}", ts))
    }
}

impl Default for SubscriptionId {
    fn default() -> Self {
        Self::new()
    }
}

impl std::fmt::Display for SubscriptionId {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}", self.0)
    }
}

/// Information about an active subscription
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct SubscriptionInfo {
    /// Unique subscription ID
    pub id: SubscriptionId,
    /// Event types subscribed to
    pub events: Vec<EventType>,
    /// Unix timestamp when subscription was created
    pub created_at: u64,
    /// Number of events delivered on this subscription
    pub events_delivered: u64,
}

#[derive(Debug, Serialize, Deserialize, Clone, PartialEq, Eq, Hash)]
pub struct ForwardingRule {
    pub rule_id: String,
    /// Optional human-friendly name for display/logging
    #[serde(skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    pub input_interface: String,
    pub input_group: Ipv4Addr,
    pub input_port: u16,
    /// IP protocol number (default: 17 = UDP, 50 = ESP)
    #[serde(default = "default_udp_protocol")]
    pub input_protocol: u8,
    /// Optional source IP filter for PIM (S,G) matching.
    /// If Some, only packets from this source are matched.
    /// If None, packets from any source are matched ((*,G) or static rules).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub input_source: Option<Ipv4Addr>,
    pub outputs: Vec<OutputDestination>,
    /// Egress mode: Republish (default) or Forward (IP_HDRINCL transit relay).
    /// Forward mode preserves the original source IP for transit relay and
    /// is required for non-UDP protocols (ESP).
    #[serde(default, skip_serializing_if = "EgressMode::is_default")]
    pub egress: EgressMode,
    /// TTL handling policy for Forward mode.
    /// Decrement (default) provides loop protection; Preserve passes through
    /// unchanged; Reset overrides to a fixed value.
    #[serde(default, skip_serializing_if = "TtlPolicy::is_default")]
    pub ttl_policy: TtlPolicy,
    /// Source of this rule (static, dynamic, PIM, IGMP)
    #[serde(default)]
    pub source: RuleSource,
}

impl ForwardingRule {
    /// Whether a worker can hold only one of the two rules, because they have
    /// the same input. An encap rule shares its input with other rules.
    pub fn has_input_of(&self, other: &ForwardingRule) -> bool {
        let is_encap = |rule: &ForwardingRule| matches!(rule.egress, EgressMode::Encap { .. });
        !is_encap(self)
            && !is_encap(other)
            && self.input_interface == other.input_interface
            && self.input_group == other.input_group
            && self.input_port == other.input_port
            && self.input_protocol == other.input_protocol
            && self.input_source == other.input_source
    }
}

#[derive(Debug, Serialize, Deserialize, Clone, PartialEq)]
pub struct FlowStats {
    pub input_group: Ipv4Addr,
    pub input_port: u16,
    /// Outer source address of the flow's packets. Flows from different
    /// sources to the same group are counted apart, so a reader can tell
    /// which source stopped arriving. Absent from older daemons.
    #[serde(default)]
    pub input_source: Option<Ipv4Addr>,
    /// Interface the flow's packets arrived on. Absent from older daemons.
    #[serde(default)]
    pub input_interface: Option<String>,
    /// IP protocol number (default: 17 = UDP, 50 = ESP)
    #[serde(default = "default_udp_protocol")]
    pub input_protocol: u8,
    pub packets_relayed: u64,
    pub bytes_relayed: u64,
    pub packets_per_second: f64,
    pub bits_per_second: f64,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub enum RelayCommand {
    AddRule(ForwardingRule),
    RemoveRule {
        rule_id: String,
    },
    /// Synchronize the complete ruleset - used when workers start to ensure they have all existing rules
    SyncRules(Vec<ForwardingRule>),
    /// The decap listener for UDP `port` on the worker's interface. The
    /// supervisor binds it and sends the socket with this frame as
    /// SCM_RIGHTS, before the rules that name the port.
    DecapListener {
        port: u16,
    },
    Shutdown,
    /// Ping command for readiness check - workers should respond when fully initialized
    Ping,
    /// Set log level for workers - sent from supervisor when log levels are changed
    SetLogLevel {
        /// If None, set global level. If Some(facility), set facility-specific level.
        facility: Option<logging::Facility>,
        level: logging::Severity,
    },
}

/// Response from worker to supervisor for commands that require acknowledgment
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub enum WorkerResponse {
    /// Acknowledgment that SyncRules was processed successfully
    SyncRulesAck {
        /// Number of rules now in the worker's ruleset
        rule_count: usize,
        /// `compute_ruleset_hash` over the `SyncRules` rules this answers
        ruleset_hash: u64,
    },
    /// The worker has the rule of an `AddRule`, and its capture accepts the
    /// packets of the rule.
    AddRuleAck { rule_id: String },
    /// Error response
    Error { message: String },
}

impl RelayCommand {
    pub fn rule_id(&self) -> Option<String> {
        match self {
            RelayCommand::AddRule(rule) => Some(rule.rule_id.clone()),
            RelayCommand::RemoveRule { rule_id } => Some(rule_id.clone()),
            RelayCommand::SyncRules(_) => None,
            RelayCommand::DecapListener { .. } => None,
            RelayCommand::Shutdown => None,
            RelayCommand::Ping => None,
            RelayCommand::SetLogLevel { .. } => None,
        }
    }
}

/// Default rule_id for serde deserialization.
/// Returns empty string, signaling that the supervisor should generate a hash-based ID.
fn default_rule_id() -> String {
    String::new()
}

/// Generate a stable rule ID from the input tuple (interface, group, port,
/// protocol, and source when there is one). This produces a deterministic
/// 16-character hex string that is stable across reloads. Workers keep one
/// rule per source, so rules for different sources need different IDs; a
/// rule without a source hashes as it always has.
pub fn generate_rule_id(
    interface: &str,
    group: Ipv4Addr,
    port: u16,
    protocol: u8,
    source: Option<Ipv4Addr>,
) -> String {
    let mut hasher = std::collections::hash_map::DefaultHasher::new();
    interface.hash(&mut hasher);
    group.hash(&mut hasher);
    port.hash(&mut hasher);
    protocol.hash(&mut hasher);
    if let Some(source) = source {
        source.hash(&mut hasher);
    }
    format!("{:016x}", hasher.finish())
}

/// Compute a deterministic hash of a ruleset for drift detection.
/// Returns a hash of the sorted rule IDs to detect when worker rules don't match supervisor's master_rules.
pub fn compute_ruleset_hash<'a, I>(rules: I) -> u64
where
    I: Iterator<Item = &'a ForwardingRule>,
{
    use std::collections::BTreeSet;
    use std::hash::{Hash, Hasher};

    // Collect and sort rule_ids for deterministic ordering
    let rule_ids: BTreeSet<&str> = rules.map(|r| r.rule_id.as_str()).collect();

    // Compute hash
    let mut hasher = std::collections::hash_map::DefaultHasher::new();
    for rule_id in rule_ids {
        rule_id.hash(&mut hasher);
    }
    hasher.finish()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_supervisor_command_serialization() {
        let add_command = SupervisorCommand::AddRule {
            rule_id: "test-uuid".to_string(),
            name: None,
            input_interface: "eth0".to_string(),
            input_group: "224.0.0.1".parse().unwrap(),
            input_port: 5000,
            input_protocol: 17,
            input_source: None,
            outputs: vec![OutputDestination {
                group: "224.0.0.2".parse().unwrap(),
                port: 5001,
                interface: "127.0.0.1".into(),
                ttl: None,
                source_ip: None,
                dst_mac: None,
            }],
            egress: EgressMode::Republish,
            ttl_policy: TtlPolicy::Decrement,
        };
        let json = serde_json::to_string(&add_command).unwrap();
        let deserialized: SupervisorCommand = serde_json::from_str(&json).unwrap();
        assert_eq!(add_command, deserialized);

        let remove_command = SupervisorCommand::RemoveRule {
            rule_id: "test-uuid".to_string(),
        };
        let json = serde_json::to_string(&remove_command).unwrap();
        let deserialized: SupervisorCommand = serde_json::from_str(&json).unwrap();
        assert_eq!(remove_command, deserialized);

        let list_command = SupervisorCommand::ListRules;
        let json = serde_json::to_string(&list_command).unwrap();
        let deserialized: SupervisorCommand = serde_json::from_str(&json).unwrap();
        assert_eq!(list_command, deserialized);

        let stats_command = SupervisorCommand::GetStats;
        let json = serde_json::to_string(&stats_command).unwrap();
        let deserialized: SupervisorCommand = serde_json::from_str(&json).unwrap();
        assert_eq!(stats_command, deserialized);
    }

    #[test]
    fn test_response_serialization() {
        let success_response = Response::Success("OK".to_string());
        let json = serde_json::to_string(&success_response).unwrap();
        let deserialized: Response = serde_json::from_str(&json).unwrap();
        assert_eq!(success_response, deserialized);

        let error_response = Response::Error("Something went wrong".to_string());
        let json = serde_json::to_string(&error_response).unwrap();
        let deserialized: Response = serde_json::from_str(&json).unwrap();
        assert_eq!(error_response, deserialized);

        let rule = ForwardingRule {
            rule_id: "test-uuid".to_string(),
            name: None,
            input_interface: "eth0".to_string(),
            input_group: "224.0.0.1".parse().unwrap(),
            input_port: 5000,
            input_protocol: 17,
            input_source: None,
            outputs: vec![],
            egress: EgressMode::Republish,
            ttl_policy: TtlPolicy::Decrement,
            source: RuleSource::Static,
        };
        let rules_response = Response::Rules(vec![rule]);
        let json = serde_json::to_string(&rules_response).unwrap();
        let deserialized: Response = serde_json::from_str(&json).unwrap();
        assert_eq!(rules_response, deserialized);

        let stats = FlowStats {
            input_group: "224.0.0.1".parse().unwrap(),
            input_port: 5000,
            input_source: None,
            input_interface: None,
            input_protocol: 17,
            packets_relayed: 100,
            bytes_relayed: 12345,
            packets_per_second: 10.0,
            bits_per_second: 12345.0 * 8.0,
        };
        let stats_response = Response::Stats(vec![stats]);
        let json = serde_json::to_string(&stats_response).unwrap();
        let deserialized: Response = serde_json::from_str(&json).unwrap();
        assert_eq!(stats_response, deserialized);
    }

    #[test]
    fn test_forwarding_rule_serialization() {
        let rule = ForwardingRule {
            rule_id: "test-uuid".to_string(),
            name: None,
            input_interface: "eth0".to_string(),
            input_group: "224.0.0.1".parse().unwrap(),
            input_port: 5000,
            input_protocol: 17,
            input_source: None,
            outputs: vec![OutputDestination {
                group: "224.0.0.2".parse().unwrap(),
                port: 5001,
                interface: "127.0.0.1".into(),
                ttl: None,
                source_ip: None,
                dst_mac: None,
            }],
            egress: EgressMode::Republish,
            ttl_policy: TtlPolicy::Decrement,
            source: RuleSource::Static,
        };
        let json = serde_json::to_string(&rule).unwrap();
        let deserialized: ForwardingRule = serde_json::from_str(&json).unwrap();
        assert_eq!(rule, deserialized);
    }

    #[test]
    fn test_forwarding_rule_with_source_filter() {
        let rule = ForwardingRule {
            rule_id: "sg-rule".to_string(),
            name: Some("S,G rule".to_string()),
            input_interface: "eth0".to_string(),
            input_group: "239.1.1.1".parse().unwrap(),
            input_port: 5000,
            input_protocol: 17,
            input_source: Some("10.0.0.5".parse().unwrap()),
            outputs: vec![OutputDestination {
                group: "239.1.1.1".parse().unwrap(),
                port: 5000,
                interface: "eth1".into(),
                ttl: None,
                source_ip: None,
                dst_mac: None,
            }],
            egress: EgressMode::Republish,
            ttl_policy: TtlPolicy::Decrement,
            source: RuleSource::Pim {
                tree_type: PimTreeType::SG,
                created_at: 1234567890,
            },
        };
        let json = serde_json::to_string(&rule).unwrap();
        let deserialized: ForwardingRule = serde_json::from_str(&json).unwrap();
        assert_eq!(rule, deserialized);
        assert_eq!(rule.input_source, Some("10.0.0.5".parse().unwrap()));
        assert!(matches!(
            rule.source,
            RuleSource::Pim {
                tree_type: PimTreeType::SG,
                ..
            }
        ));
    }

    #[test]
    fn test_rule_source_display() {
        assert_eq!(RuleSource::Static.to_string(), "static");
        assert_eq!(RuleSource::Dynamic.to_string(), "dynamic");
        assert_eq!(
            RuleSource::Pim {
                tree_type: PimTreeType::StarG,
                created_at: 0
            }
            .to_string(),
            "pim-(*,G)"
        );
        assert_eq!(
            RuleSource::Pim {
                tree_type: PimTreeType::SG,
                created_at: 0
            }
            .to_string(),
            "pim-(S,G)"
        );
        assert_eq!(RuleSource::Igmp { created_at: 0 }.to_string(), "igmp");
    }

    #[test]
    fn test_flow_stats_serialization() {
        let stats = FlowStats {
            input_group: "224.0.0.1".parse().unwrap(),
            input_port: 5000,
            input_source: None,
            input_interface: None,
            input_protocol: 17,
            packets_relayed: 100,
            bytes_relayed: 12345,
            packets_per_second: 10.0,
            bits_per_second: 12345.0 * 8.0,
        };
        let json = serde_json::to_string(&stats).unwrap();
        let deserialized: FlowStats = serde_json::from_str(&json).unwrap();
        assert_eq!(stats, deserialized);
    }

    #[test]
    fn test_default_rule_id_is_empty() {
        let rule_id = default_rule_id();
        assert!(
            rule_id.is_empty(),
            "default_rule_id() should return empty string (supervisor generates hash-based ID)"
        );
    }

    #[test]
    fn test_generate_rule_id_is_stable() {
        // Same inputs should produce same ID
        let id1 = generate_rule_id("eth0", "224.0.0.1".parse().unwrap(), 5000, 17, None);
        let id2 = generate_rule_id("eth0", "224.0.0.1".parse().unwrap(), 5000, 17, None);
        assert_eq!(id1, id2, "Same inputs should generate same ID");

        // ID should be 16 hex characters
        assert_eq!(id1.len(), 16, "Rule ID should be 16 hex characters");
        assert!(
            id1.chars().all(|c| c.is_ascii_hexdigit()),
            "Rule ID should contain only hex digits"
        );

        // Different inputs should produce different IDs
        let id3 = generate_rule_id("eth0", "224.0.0.1".parse().unwrap(), 5001, 17, None);
        assert_ne!(id1, id3, "Different port should generate different ID");

        let id4 = generate_rule_id("eth1", "224.0.0.1".parse().unwrap(), 5000, 17, None);
        assert_ne!(id1, id4, "Different interface should generate different ID");

        let id5 = generate_rule_id("eth0", "224.0.0.2".parse().unwrap(), 5000, 17, None);
        assert_ne!(id1, id5, "Different group should generate different ID");

        // Different protocol should generate different ID
        let id6 = generate_rule_id("eth0", "224.0.0.1".parse().unwrap(), 5000, 50, None);
        assert_ne!(id1, id6, "Different protocol should generate different ID");
    }

    #[test]
    fn test_event_type_display() {
        assert_eq!(EventType::IgmpMembership.to_string(), "igmp-membership");
        assert_eq!(EventType::PimNeighbor.to_string(), "pim-neighbor");
        assert_eq!(EventType::PimRoute.to_string(), "pim-route");
        assert_eq!(EventType::MsdpSaCache.to_string(), "msdp-sa-cache");
    }

    #[test]
    fn test_event_type_serialization() {
        let events = vec![
            EventType::IgmpMembership,
            EventType::PimNeighbor,
            EventType::PimRoute,
            EventType::MsdpSaCache,
        ];
        for event in events {
            let json = serde_json::to_string(&event).unwrap();
            let deserialized: EventType = serde_json::from_str(&json).unwrap();
            assert_eq!(event, deserialized);
        }
    }

    #[test]
    fn test_protocol_event_notification_igmp() {
        let event = ProtocolEventNotification::IgmpMembershipChange {
            interface: "eth0".to_string(),
            group: "239.1.1.1".parse().unwrap(),
            action: MembershipAction::Join,
            reporter: Some("10.0.0.5".parse().unwrap()),
            timestamp: 1706012345,
        };
        assert_eq!(event.event_type(), EventType::IgmpMembership);
        assert_eq!(event.timestamp(), 1706012345);

        let json = serde_json::to_string(&event).unwrap();
        let deserialized: ProtocolEventNotification = serde_json::from_str(&json).unwrap();
        assert_eq!(event, deserialized);
    }

    #[test]
    fn test_protocol_event_notification_pim_neighbor() {
        let event = ProtocolEventNotification::PimNeighborChange {
            interface: "eth0".to_string(),
            neighbor: "10.0.0.1".parse().unwrap(),
            action: NeighborAction::Up,
            source: NeighborSource::PimHello,
            timestamp: 1706012345,
        };
        assert_eq!(event.event_type(), EventType::PimNeighbor);

        let json = serde_json::to_string(&event).unwrap();
        let deserialized: ProtocolEventNotification = serde_json::from_str(&json).unwrap();
        assert_eq!(event, deserialized);
    }

    #[test]
    fn test_protocol_event_notification_pim_route() {
        let event = ProtocolEventNotification::PimRouteChange {
            route_type: PimTreeType::SG,
            group: "239.1.1.1".parse().unwrap(),
            source: Some("10.0.0.5".parse().unwrap()),
            action: RouteAction::Add,
            timestamp: 1706012345,
        };
        assert_eq!(event.event_type(), EventType::PimRoute);

        let json = serde_json::to_string(&event).unwrap();
        let deserialized: ProtocolEventNotification = serde_json::from_str(&json).unwrap();
        assert_eq!(event, deserialized);
    }

    #[test]
    fn test_protocol_event_notification_msdp() {
        let event = ProtocolEventNotification::MsdpSaCacheChange {
            source: "10.0.0.5".parse().unwrap(),
            group: "239.1.1.1".parse().unwrap(),
            rp: "10.0.0.1".parse().unwrap(),
            action: SaCacheAction::Add,
            timestamp: 1706012345,
        };
        assert_eq!(event.event_type(), EventType::MsdpSaCache);

        let json = serde_json::to_string(&event).unwrap();
        let deserialized: ProtocolEventNotification = serde_json::from_str(&json).unwrap();
        assert_eq!(event, deserialized);
    }

    #[test]
    fn test_action_enum_display() {
        assert_eq!(MembershipAction::Join.to_string(), "join");
        assert_eq!(MembershipAction::Leave.to_string(), "leave");
        assert_eq!(NeighborAction::Up.to_string(), "up");
        assert_eq!(NeighborAction::Down.to_string(), "down");
        assert_eq!(RouteAction::Add.to_string(), "add");
        assert_eq!(RouteAction::Remove.to_string(), "remove");
        assert_eq!(RouteAction::Update.to_string(), "update");
        assert_eq!(SaCacheAction::Add.to_string(), "add");
        assert_eq!(SaCacheAction::Remove.to_string(), "remove");
        assert_eq!(SaCacheAction::Refresh.to_string(), "refresh");
    }

    #[test]
    fn test_subscription_id_unique() {
        let id1 = SubscriptionId::new();
        let id2 = SubscriptionId::new();
        // IDs should be unique (different nanosecond timestamps)
        assert_ne!(id1.0, id2.0);
        assert!(id1.0.starts_with("sub-"));
        assert!(id2.0.starts_with("sub-"));
    }

    #[test]
    fn test_subscribe_command_serialization() {
        let cmd = SupervisorCommand::Subscribe {
            events: vec![EventType::IgmpMembership, EventType::PimNeighbor],
        };
        let json = serde_json::to_string(&cmd).unwrap();
        let deserialized: SupervisorCommand = serde_json::from_str(&json).unwrap();
        assert_eq!(cmd, deserialized);
    }

    #[test]
    fn test_subscribed_response_serialization() {
        let resp = Response::Subscribed {
            subscription_id: SubscriptionId("sub-12345".to_string()),
            events: vec![EventType::IgmpMembership],
        };
        let json = serde_json::to_string(&resp).unwrap();
        let deserialized: Response = serde_json::from_str(&json).unwrap();
        assert_eq!(resp, deserialized);
    }

    #[test]
    fn test_event_response_serialization() {
        let event = ProtocolEventNotification::IgmpMembershipChange {
            interface: "eth0".to_string(),
            group: "239.1.1.1".parse().unwrap(),
            action: MembershipAction::Join,
            reporter: None,
            timestamp: 1706012345,
        };
        let resp = Response::Event(event.clone());
        let json = serde_json::to_string(&resp).unwrap();
        let deserialized: Response = serde_json::from_str(&json).unwrap();
        assert_eq!(resp, deserialized);
    }

    #[test]
    fn test_forwarding_rule_esp_serialization() {
        let rule = ForwardingRule {
            rule_id: "esp-rule".to_string(),
            name: Some("ESP relay".to_string()),
            input_interface: "eth0".to_string(),
            input_group: "239.255.0.100".parse().unwrap(),
            input_port: 0,
            input_protocol: 50,
            input_source: None,
            outputs: vec![OutputDestination {
                group: "239.255.0.100".parse().unwrap(),
                port: 0,
                interface: "eth1".into(),
                ttl: None,
                source_ip: None,
                dst_mac: None,
            }],
            egress: EgressMode::Republish,
            ttl_policy: TtlPolicy::Decrement,
            source: RuleSource::Static,
        };
        let json = serde_json::to_string(&rule).unwrap();
        // Protocol should be serialized
        assert!(
            json.contains("\"input_protocol\":50"),
            "ESP protocol should be in JSON: {}",
            json
        );
        // Round-trip
        let deserialized: ForwardingRule = serde_json::from_str(&json).unwrap();
        assert_eq!(rule, deserialized);
        assert_eq!(deserialized.input_protocol, 50);
    }

    #[test]
    fn test_forwarding_rule_backward_compat_no_protocol_field() {
        // JSON from an older MCR version that doesn't have input_protocol
        let json = r#"{
            "rule_id": "old-rule",
            "input_interface": "eth0",
            "input_group": "224.0.0.1",
            "input_port": 5000,
            "input_source": null,
            "outputs": [],
            "source": "Static"
        }"#;
        let rule: ForwardingRule = serde_json::from_str(json).unwrap();
        assert_eq!(
            rule.input_protocol, 17,
            "Missing input_protocol should default to 17 (UDP)"
        );
        assert_eq!(rule.input_port, 5000);
    }

    #[test]
    fn test_flow_stats_backward_compat_no_protocol_field() {
        // JSON from an older MCR version
        let json = r#"{
            "input_group": "224.0.0.1",
            "input_port": 5000,
            "packets_relayed": 100,
            "bytes_relayed": 50000,
            "packets_per_second": 10.0,
            "bits_per_second": 400000.0
        }"#;
        let stats: FlowStats = serde_json::from_str(json).unwrap();
        assert_eq!(
            stats.input_protocol, 17,
            "Missing input_protocol should default to 17 (UDP)"
        );
    }

    #[test]
    fn test_flow_stats_esp_serialization() {
        let stats = FlowStats {
            input_group: "239.255.0.100".parse().unwrap(),
            input_port: 0,
            input_source: None,
            input_interface: None,
            input_protocol: 50,
            packets_relayed: 1000,
            bytes_relayed: 500000,
            packets_per_second: 100.0,
            bits_per_second: 4000000.0,
        };
        let json = serde_json::to_string(&stats).unwrap();
        assert!(json.contains("\"input_protocol\":50"));
        let deserialized: FlowStats = serde_json::from_str(&json).unwrap();
        assert_eq!(stats, deserialized);
    }

    #[test]
    fn test_supervisor_command_backward_compat_no_protocol() {
        // AddRule from an older client without input_protocol field
        let json = r#"{"AddRule": {
            "rule_id": "old-cmd",
            "input_interface": "eth0",
            "input_group": "224.0.0.1",
            "input_port": 5000,
            "outputs": []
        }}"#;
        let cmd: SupervisorCommand = serde_json::from_str(json).unwrap();
        match cmd {
            SupervisorCommand::AddRule {
                input_protocol,
                input_port,
                egress,
                ttl_policy,
                ..
            } => {
                assert_eq!(
                    egress,
                    EgressMode::Republish,
                    "Missing egress should default to Republish"
                );
                assert_eq!(
                    ttl_policy,
                    TtlPolicy::Decrement,
                    "Missing ttl_policy should default to Decrement"
                );
                assert_eq!(
                    input_protocol, 17,
                    "Missing input_protocol should default to 17"
                );
                assert_eq!(input_port, 5000);
            }
            _ => panic!("Expected AddRule"),
        }
    }

    #[test]
    fn test_supervisor_command_esp_serialization() {
        let cmd = SupervisorCommand::AddRule {
            rule_id: "esp-cmd".to_string(),
            name: None,
            input_interface: "eth0".to_string(),
            input_group: "239.255.0.100".parse().unwrap(),
            input_port: 0,
            input_protocol: 50,
            input_source: None,
            outputs: vec![],
            egress: EgressMode::Republish,
            ttl_policy: TtlPolicy::Decrement,
        };
        let json = serde_json::to_string(&cmd).unwrap();
        assert!(json.contains("\"input_protocol\":50"));
        let deserialized: SupervisorCommand = serde_json::from_str(&json).unwrap();
        assert_eq!(cmd, deserialized);
    }

    #[test]
    fn test_forwarding_rule_egress_mode_serialization() {
        let rule = ForwardingRule {
            rule_id: "forward-test".to_string(),
            name: Some("transit relay rule".to_string()),
            input_interface: "vr-link".to_string(),
            input_group: "239.0.0.100".parse().unwrap(),
            input_port: 4789,
            input_protocol: 17,
            input_source: Some("100.64.1.1".parse().unwrap()),
            outputs: vec![OutputDestination {
                group: "239.0.0.100".parse().unwrap(),
                port: 4789,
                interface: "vr-link2".into(),
                ttl: None,
                source_ip: None,
                dst_mac: None,
            }],
            egress: EgressMode::Forward,
            ttl_policy: TtlPolicy::Decrement,
            source: RuleSource::Dynamic,
        };
        let json = serde_json::to_string(&rule).unwrap();
        assert!(
            json.contains("\"egress\":\"forward\""),
            "egress:forward must appear in JSON: {json}"
        );
        let deserialized: ForwardingRule = serde_json::from_str(&json).unwrap();
        assert_eq!(rule, deserialized);
        assert_eq!(deserialized.egress, EgressMode::Forward);
        assert_eq!(deserialized.ttl_policy, TtlPolicy::Decrement);
    }

    #[test]
    fn test_ttl_policy_serialization() {
        // Reset variant serializes with value
        let rule = ForwardingRule {
            rule_id: "ttl-test".to_string(),
            name: None,
            input_interface: "eth0".to_string(),
            input_group: "239.1.1.1".parse().unwrap(),
            input_port: 5000,
            input_protocol: 17,
            input_source: None,
            outputs: vec![],
            egress: EgressMode::Forward,
            ttl_policy: TtlPolicy::Reset(64),
            source: RuleSource::Static,
        };
        let json = serde_json::to_string(&rule).unwrap();
        assert!(
            json.contains("\"ttl_policy\""),
            "ttl_policy must appear: {json}"
        );
        let deserialized: ForwardingRule = serde_json::from_str(&json).unwrap();
        assert_eq!(deserialized.ttl_policy, TtlPolicy::Reset(64));
    }
}
