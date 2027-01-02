// SPDX-License-Identifier: Apache-2.0 OR MIT
//! Configuration file types and parsing for mcrd.
//!
//! JSON5 configuration format supporting:
//! - Core pinning per interface
//! - Forwarding rules with optional human-friendly names
//! - Comments and trailing commas

use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::net::Ipv4Addr;
use std::path::Path;
use std::sync::Arc;

use crate::validation;
use crate::{EgressMode, TtlPolicy};
use crate::{ForwardingRule, OutputDestination, RuleSource};

/// Startup/running configuration (JSON5 file format)
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Default)]
#[serde(deny_unknown_fields)]
pub struct Config {
    /// Optional core pinning per interface.
    /// Interfaces not listed get 1 worker on auto-assigned core.
    #[serde(default)]
    pub pinning: HashMap<String, Vec<u32>>,

    /// Forwarding rules
    #[serde(default)]
    pub rules: Vec<ConfigRule>,

    /// PIM-SM configuration (optional)
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pim: Option<PimConfig>,

    /// IGMP configuration (optional)
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub igmp: Option<IgmpConfig>,

    /// MSDP configuration (optional)
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub msdp: Option<MsdpConfig>,

    /// Control plane integration configuration (optional)
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub control_plane: Option<ControlPlaneConfig>,

    /// TTL for outgoing multicast packets (default: 1)
    ///
    /// Controls the IP_MULTICAST_TTL socket option on egress UDP sockets.
    /// TTL=1 restricts packets to the local link (safe default).
    /// Increase for relaying across routed subnets.
    /// Copies for PIM have their own TTL: see ADR 006.
    #[serde(default)]
    pub multicast_ttl: Option<u8>,

    /// Join the input groups of the rules (default: true). See ADR 005.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub join_groups: Option<bool>,
}

/// PIM-SM configuration
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Default)]
#[serde(deny_unknown_fields)]
pub struct PimConfig {
    /// Enable PIM-SM
    #[serde(default)]
    pub enabled: bool,

    /// Router ID (typically highest loopback IP)
    #[serde(skip_serializing_if = "Option::is_none")]
    pub router_id: Option<Ipv4Addr>,

    /// Per-interface PIM configuration
    #[serde(default)]
    pub interfaces: Vec<PimInterfaceConfig>,

    /// Static RP mappings (group prefix -> RP address)
    #[serde(default)]
    pub static_rp: Vec<StaticRpConfig>,

    /// Our RP address (if we are an RP)
    #[serde(skip_serializing_if = "Option::is_none")]
    pub rp_address: Option<Ipv4Addr>,
}

/// Per-interface PIM configuration
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct PimInterfaceConfig {
    /// Interface name
    pub name: String,

    /// DR priority (higher wins, default 1)
    #[serde(default = "default_dr_priority")]
    pub dr_priority: u32,

    /// Hello period in seconds (default 30)
    #[serde(default = "default_hello_period")]
    pub hello_period: u64,
}

pub(crate) fn default_dr_priority() -> u32 {
    1
}

pub(crate) fn default_hello_period() -> u64 {
    30
}

/// Static RP configuration
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct StaticRpConfig {
    /// Multicast group or prefix (e.g., "239.0.0.0/8" or "239.1.1.1")
    pub group: String,

    /// RP address for this group
    pub rp: Ipv4Addr,
}

/// IGMP configuration
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct IgmpConfig {
    /// Interfaces to act as IGMP querier on
    #[serde(default)]
    pub querier_interfaces: Vec<String>,

    /// Query interval in seconds (default 125)
    #[serde(default = "default_query_interval")]
    pub query_interval: u32,

    /// Robustness variable (default 2)
    #[serde(default = "default_robustness")]
    pub robustness: u8,

    /// Query response interval in seconds (default 10)
    #[serde(default = "default_query_response_interval")]
    pub query_response_interval: u32,
}

/// The same values as for an empty section in a file
impl Default for IgmpConfig {
    fn default() -> Self {
        Self {
            querier_interfaces: Vec::new(),
            query_interval: default_query_interval(),
            robustness: default_robustness(),
            query_response_interval: default_query_response_interval(),
        }
    }
}

fn default_query_interval() -> u32 {
    125
}

fn default_robustness() -> u8 {
    2
}

fn default_query_response_interval() -> u32 {
    10
}

/// MSDP (Multicast Source Discovery Protocol) configuration
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct MsdpConfig {
    /// Enable MSDP
    #[serde(default)]
    pub enabled: bool,

    /// Local address for MSDP connections (source IP for outbound TCP)
    #[serde(skip_serializing_if = "Option::is_none")]
    pub local_address: Option<Ipv4Addr>,

    /// MSDP peer configurations
    #[serde(default)]
    pub peers: Vec<MsdpPeerConfig>,

    /// Keepalive interval in seconds (default 60)
    #[serde(default = "default_msdp_keepalive_interval")]
    pub keepalive_interval: u32,

    /// Hold time in seconds (default 75)
    #[serde(default = "default_msdp_hold_time")]
    pub hold_time: u32,
}

/// Per-peer MSDP configuration
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct MsdpPeerConfig {
    /// Peer's IP address
    pub address: Ipv4Addr,

    /// Optional description for this peer
    #[serde(skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,

    /// Mesh group name (peers in the same mesh group don't flood SA to each other)
    #[serde(skip_serializing_if = "Option::is_none")]
    pub mesh_group: Option<String>,

    /// Whether this is a default peer (used when no other peer available)
    #[serde(default)]
    pub default_peer: bool,
}

/// The same values as for an empty section in a file
impl Default for MsdpConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            local_address: None,
            peers: Vec::new(),
            keepalive_interval: default_msdp_keepalive_interval(),
            hold_time: default_msdp_hold_time(),
        }
    }
}

fn default_msdp_keepalive_interval() -> u32 {
    60
}

fn default_msdp_hold_time() -> u32 {
    75
}

/// Control plane integration configuration
///
/// Settings for external control plane integration including RPF providers,
/// external neighbor injection, and event subscriptions.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct ControlPlaneConfig {
    /// RPF provider configuration: "disabled" or "static"
    #[serde(default = "default_rpf_provider")]
    pub rpf_provider: String,

    /// Allow external neighbor injection via control socket
    #[serde(default = "default_external_neighbors_enabled")]
    pub external_neighbors_enabled: bool,

    /// Event subscription buffer size (number of events to buffer)
    #[serde(default = "default_event_buffer_size")]
    pub event_buffer_size: usize,
}

impl Default for ControlPlaneConfig {
    fn default() -> Self {
        Self {
            rpf_provider: "disabled".to_string(),
            external_neighbors_enabled: true,
            event_buffer_size: default_event_buffer_size(),
        }
    }
}

fn default_rpf_provider() -> String {
    "disabled".to_string()
}

fn default_external_neighbors_enabled() -> bool {
    true
}

fn default_event_buffer_size() -> usize {
    256
}

/// Rule as stored in config file
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct ConfigRule {
    /// Optional human-friendly name for display/logging
    #[serde(skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,

    /// Input specification (interface, multicast group, port)
    pub input: InputSpec,

    /// Output destinations
    pub outputs: Vec<OutputSpec>,

    /// Egress mode: "republish" (default) or "forward"
    #[serde(default, skip_serializing_if = "EgressMode::is_default")]
    pub egress: EgressMode,

    /// TTL policy for Forward mode: "decrement" (default), "preserve", or {"reset": N}
    #[serde(default, skip_serializing_if = "TtlPolicy::is_default")]
    pub ttl_policy: TtlPolicy,
}

/// Input specification for a rule
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct InputSpec {
    /// Network interface name
    pub interface: String,

    /// Multicast group address
    pub group: Ipv4Addr,

    /// UDP port
    pub port: u16,

    /// IP protocol ("esp" for ESP/50, default UDP/17)
    #[serde(default)]
    pub protocol: Option<String>,

    /// Relay only packets from this sender (default: from every sender)
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source: Option<Ipv4Addr>,
}

/// Output specification for a rule
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct OutputSpec {
    /// Multicast group address
    pub group: Ipv4Addr,

    /// UDP port
    pub port: u16,

    /// Network interface name
    pub interface: String,

    /// Per-output multicast TTL override (falls back to global `multicast_ttl`)
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ttl: Option<u8>,
}

impl Config {
    /// Load configuration from a JSON5 file
    pub fn load_from_file(path: &Path) -> Result<Self, ConfigError> {
        let content = std::fs::read_to_string(path)
            .map_err(|e| ConfigError::IoError(path.to_path_buf(), e.to_string()))?;
        Self::parse(&content)
    }

    /// Parse configuration from a JSON5 string
    pub fn parse(content: &str) -> Result<Self, ConfigError> {
        json5::from_str(content).map_err(|e| ConfigError::ParseError(e.to_string()))
    }

    /// Serialize configuration to JSON5 string (with pretty formatting)
    pub fn to_json5(&self) -> String {
        // json5 crate doesn't have pretty printing, so we use serde_json for output
        // and rely on json5 for input (which handles comments and trailing commas)
        serde_json::to_string_pretty(self).unwrap_or_else(|_| "{}".to_string())
    }

    /// Validate the configuration
    pub fn validate(&self) -> Result<(), ConfigError> {
        if let Some(ttl) = self.multicast_ttl {
            validation::validate_ttl(ttl, "multicast_ttl")
                .map_err(|reason| ConfigError::InvalidTtl { reason })?;
        }

        // Check for duplicate rules (same input tuple including protocol and source)
        type Input = (String, Ipv4Addr, u16, u8, Option<Ipv4Addr>);
        let mut seen_inputs: HashMap<Input, usize> = HashMap::new();
        for (idx, rule) in self.rules.iter().enumerate() {
            let protocol: u8 = match rule.input.protocol.as_deref() {
                Some("esp") => 50,
                _ => 17,
            };
            let key = (
                rule.input.interface.clone(),
                rule.input.group,
                rule.input.port,
                protocol,
                rule.input.source,
            );
            if let Some(prev_idx) = seen_inputs.get(&key) {
                return Err(ConfigError::DuplicateRule {
                    interface: key.0,
                    group: key.1,
                    port: key.2,
                    rule_indices: (*prev_idx, idx),
                });
            }
            seen_inputs.insert(key, idx);

            // Validate interface names
            validate_interface_name(&rule.input.interface)?;
            for output in &rule.outputs {
                validate_interface_name(&output.interface)?;
            }

            let ttls = rule.outputs.iter().filter_map(|output| output.ttl);
            for ttl in ttls.chain(match rule.ttl_policy {
                crate::TtlPolicy::Reset(ttl) => Some(ttl),
                _ => None,
            }) {
                validation::validate_ttl(ttl, &format!("rule {idx}"))
                    .map_err(|reason| ConfigError::InvalidTtl { reason })?;
            }

            let is_esp = protocol == 50;

            // Validate ports (port=0 is valid for ESP since ESP has no port concept)
            if rule.input.port == 0 && !is_esp {
                return Err(ConfigError::InvalidPort {
                    port: 0,
                    context: format!("rule {}", idx),
                });
            }
            for output in &rule.outputs {
                if output.port == 0 {
                    return Err(ConfigError::InvalidPort {
                        port: 0,
                        context: format!("rule {} output", idx),
                    });
                }
            }

            // Both input and output addresses can be unicast or multicast.
            // This enables flexible forwarding scenarios:
            // - Multicast → Multicast (standard relay)
            // - Multicast → Unicast (conversion for legacy/cloud systems)
            // - Unicast → Multicast (injection from unicast tunnel)
            // - Unicast → Unicast (general packet forwarding)
            //
            // ...but never the 224.0.0.0/24 Local Network Control Block (RFC 5771
            // §4): link-local protocols use that block and a router must not
            // forward it off-segment. Guarding it here — the config-load choke point
            // that startup and `LoadConfig` both pass through — closes the second
            // install path, so a control-block rule is unrepresentable regardless
            // of how it arrives (the `AddRule` IPC path is guarded in parallel).
            if crate::validation::is_local_control_block(rule.input.group) {
                return Err(ConfigError::NonForwardableGroup {
                    group: rule.input.group,
                    context: format!("rule {} input group", idx),
                });
            }
            for output in &rule.outputs {
                if crate::validation::is_local_control_block(output.group) {
                    return Err(ConfigError::NonForwardableGroup {
                        group: output.group,
                        context: format!("rule {} output group", idx),
                    });
                }
            }
        }

        crate::validation::check_rule_set(&self.to_forwarding_rules())
            .map_err(|reason| ConfigError::RuleSetTooLarge { reason })?;

        // Validate pinning configuration
        for (interface, cores) in &self.pinning {
            validate_interface_name(interface)?;
            if cores.is_empty() {
                return Err(ConfigError::EmptyPinning {
                    interface: interface.clone(),
                });
            }
        }

        // Validate PIM configuration
        if let Some(pim) = &self.pim {
            validate_pim_config(pim)?;
        }

        // Validate IGMP configuration
        if let Some(igmp) = &self.igmp {
            validate_igmp_config(igmp)?;
        }

        // Validate MSDP configuration
        if let Some(msdp) = &self.msdp {
            validate_msdp_config(msdp)?;
        }

        // Validate control plane configuration
        if let Some(control_plane) = &self.control_plane {
            validate_control_plane_config(control_plane)?;
        }

        Ok(())
    }

    /// Get all unique interfaces referenced in the configuration
    pub fn get_interfaces(&self) -> Vec<String> {
        let mut interfaces: Vec<String> = self
            .rules
            .iter()
            .flat_map(|r| {
                std::iter::once(r.input.interface.clone())
                    .chain(r.outputs.iter().map(|o| o.interface.clone()))
            })
            .chain(self.pinning.keys().cloned())
            .collect();
        interfaces.sort();
        interfaces.dedup();
        interfaces
    }

    /// Convert config rules to ForwardingRules with generated IDs
    pub fn to_forwarding_rules(&self) -> Vec<ForwardingRule> {
        self.rules
            .iter()
            .map(|rule| rule.to_forwarding_rule())
            .collect()
    }

    /// Create a Config from existing ForwardingRules
    pub fn from_forwarding_rules(rules: &[ForwardingRule]) -> Self {
        Config {
            pinning: HashMap::new(),
            rules: rules.iter().map(ConfigRule::from_forwarding_rule).collect(),
            pim: None,
            igmp: None,
            msdp: None,
            control_plane: None,
            multicast_ttl: None,
            join_groups: None,
        }
    }
}

impl ConfigRule {
    /// Convert to a ForwardingRule with a generated ID (hash of input tuple)
    pub fn to_forwarding_rule(&self) -> ForwardingRule {
        let input_protocol = match self.input.protocol.as_deref() {
            Some("esp") => 50,
            _ => 17,
        };
        ForwardingRule {
            rule_id: self.generate_rule_id(),
            name: self.name.clone(),
            input_interface: self.input.interface.clone(),
            input_group: self.input.group,
            input_port: if input_protocol == 50 {
                0
            } else {
                self.input.port
            },
            input_protocol,
            input_source: self.input.source,
            outputs: self
                .outputs
                .iter()
                .map(|o| OutputDestination {
                    group: o.group,
                    port: o.port,
                    interface: Arc::from(o.interface.as_str()),
                    ttl: o.ttl,
                    source_ip: None, // Static config rules don't specify source_ip
                    dst_mac: None,
                })
                .collect(),
            egress: self.egress,
            ttl_policy: self.ttl_policy,
            source: RuleSource::Static, // Config file rules are static
        }
    }

    /// Create from an existing ForwardingRule
    pub fn from_forwarding_rule(rule: &ForwardingRule) -> Self {
        ConfigRule {
            name: rule.name.clone(),
            input: InputSpec {
                interface: rule.input_interface.clone(),
                group: rule.input_group,
                port: rule.input_port,
                protocol: if rule.input_protocol == 50 {
                    Some("esp".into())
                } else {
                    None
                },
                source: rule.input_source,
            },
            outputs: rule
                .outputs
                .iter()
                .map(|o| OutputSpec {
                    group: o.group,
                    port: o.port,
                    interface: o.interface.to_string(),
                    ttl: o.ttl,
                })
                .collect(),
            egress: rule.egress,
            ttl_policy: rule.ttl_policy,
        }
    }

    /// Generate a stable rule ID from the input tuple (hash-based)
    fn generate_rule_id(&self) -> String {
        let protocol = match self.input.protocol.as_deref() {
            Some("esp") => 50,
            _ => 17,
        };
        crate::generate_rule_id(
            &self.input.interface,
            self.input.group,
            self.input.port,
            protocol,
            self.input.source,
        )
    }
}

/// Validate an interface name using shared validation logic
fn validate_interface_name(name: &str) -> Result<(), ConfigError> {
    validation::validate_interface_name(name).map_err(|reason| ConfigError::InvalidInterfaceName {
        name: name.to_string(),
        reason,
    })
}

/// Validate PIM configuration
fn validate_pim_config(pim: &PimConfig) -> Result<(), ConfigError> {
    // Validate router_id if provided (must be unicast)
    if let Some(router_id) = pim.router_id {
        validation::validate_unicast_address(router_id, "router_id")
            .map_err(|reason| ConfigError::InvalidPimConfig { reason })?;
    }

    // Validate rp_address if provided (must be unicast)
    if let Some(rp_address) = pim.rp_address {
        validation::validate_unicast_address(rp_address, "rp_address")
            .map_err(|reason| ConfigError::InvalidPimConfig { reason })?;
    }

    // Validate interface configurations
    let mut seen_interfaces = std::collections::HashSet::new();
    for iface_config in &pim.interfaces {
        validate_interface_name(&iface_config.name)?;

        // Check for duplicate interface entries
        if !seen_interfaces.insert(&iface_config.name) {
            return Err(ConfigError::InvalidPimConfig {
                reason: format!(
                    "duplicate interface '{}' in PIM configuration",
                    iface_config.name
                ),
            });
        }
    }

    // Validate static RP configurations
    for rp_config in &pim.static_rp {
        validate_group_prefix(&rp_config.group)?;

        // RP address must be unicast
        validation::validate_unicast_address(
            rp_config.rp,
            &format!("static RP address for group {}", rp_config.group),
        )
        .map_err(|reason| ConfigError::InvalidPimConfig { reason })?;
    }

    Ok(())
}

/// Validate IGMP configuration
fn validate_igmp_config(igmp: &IgmpConfig) -> Result<(), ConfigError> {
    // Validate all querier interface names
    let mut seen_interfaces = std::collections::HashSet::new();
    for iface in &igmp.querier_interfaces {
        validate_interface_name(iface)?;

        // Check for duplicate interface entries
        if !seen_interfaces.insert(iface) {
            return Err(ConfigError::InvalidIgmpConfig {
                reason: format!("duplicate interface '{}' in IGMP querier_interfaces", iface),
            });
        }
    }

    // Validate query_interval (must be > 0)
    if igmp.query_interval == 0 {
        return Err(ConfigError::InvalidIgmpConfig {
            reason: "query_interval must be greater than 0".to_string(),
        });
    }

    // Validate robustness (must be > 0)
    if igmp.robustness == 0 {
        return Err(ConfigError::InvalidIgmpConfig {
            reason: "robustness must be greater than 0".to_string(),
        });
    }

    // Validate query_response_interval (should be less than query_interval)
    if igmp.query_response_interval >= igmp.query_interval {
        return Err(ConfigError::InvalidIgmpConfig {
            reason: format!(
                "query_response_interval ({}) must be less than query_interval ({})",
                igmp.query_response_interval, igmp.query_interval
            ),
        });
    }

    Ok(())
}

/// Validate MSDP configuration
fn validate_msdp_config(msdp: &MsdpConfig) -> Result<(), ConfigError> {
    // Validate local_address if provided (must be unicast)
    if let Some(local_addr) = msdp.local_address {
        validation::validate_unicast_address(local_addr, "local_address")
            .map_err(|reason| ConfigError::InvalidMsdpConfig { reason })?;
    }

    // Validate keepalive_interval (must be > 0)
    if msdp.keepalive_interval == 0 {
        return Err(ConfigError::InvalidMsdpConfig {
            reason: "keepalive_interval must be greater than 0".to_string(),
        });
    }

    // Validate hold_time (must be > keepalive_interval)
    if msdp.hold_time <= msdp.keepalive_interval {
        return Err(ConfigError::InvalidMsdpConfig {
            reason: format!(
                "hold_time ({}) must be greater than keepalive_interval ({})",
                msdp.hold_time, msdp.keepalive_interval
            ),
        });
    }

    // Validate peer configurations
    let mut seen_peers = std::collections::HashSet::new();
    for peer_config in &msdp.peers {
        // Peer address must be unicast
        validation::validate_unicast_address(peer_config.address, "peer address")
            .map_err(|reason| ConfigError::InvalidMsdpConfig { reason })?;

        // Check for duplicate peers
        if !seen_peers.insert(peer_config.address) {
            return Err(ConfigError::InvalidMsdpConfig {
                reason: format!("duplicate peer address: {}", peer_config.address),
            });
        }

        // Validate mesh_group name if provided
        if let Some(ref mesh_group) = peer_config.mesh_group {
            if mesh_group.is_empty() {
                return Err(ConfigError::InvalidMsdpConfig {
                    reason: "mesh_group name cannot be empty".to_string(),
                });
            }
            if mesh_group.len() > 64 {
                return Err(ConfigError::InvalidMsdpConfig {
                    reason: "mesh_group name too long (max 64 chars)".to_string(),
                });
            }
        }
    }

    Ok(())
}

/// Validate control plane integration configuration
fn validate_control_plane_config(config: &ControlPlaneConfig) -> Result<(), ConfigError> {
    // Validate RPF provider value
    let rpf = config.rpf_provider.as_str();
    if rpf != "disabled" && rpf != "static" {
        let hint = if rpf.starts_with('/') {
            "; MCR has no external RPF provider, so a socket path is not accepted"
        } else {
            ""
        };
        return Err(ConfigError::InvalidControlPlane {
            reason: format!(
                "rpf_provider must be 'disabled' or 'static' (got '{}'){}",
                rpf, hint
            ),
        });
    }

    // Validate event buffer size
    if config.event_buffer_size == 0 {
        return Err(ConfigError::InvalidControlPlane {
            reason: "event_buffer_size must be greater than 0".to_string(),
        });
    }

    if config.event_buffer_size > 65536 {
        return Err(ConfigError::InvalidControlPlane {
            reason: "event_buffer_size must be <= 65536".to_string(),
        });
    }

    Ok(())
}

/// Validate a multicast group prefix (e.g., "239.0.0.0/8" or "239.1.1.1")
fn validate_group_prefix(prefix: &str) -> Result<(), ConfigError> {
    // Check if it's a CIDR prefix or single address
    if let Some((addr_str, prefix_len_str)) = prefix.split_once('/') {
        // CIDR format: addr/prefix_len
        let addr: Ipv4Addr = addr_str
            .parse()
            .map_err(|_| ConfigError::InvalidGroupPrefix {
                prefix: prefix.to_string(),
                reason: "invalid IPv4 address".to_string(),
            })?;

        let prefix_len: u8 =
            prefix_len_str
                .parse()
                .map_err(|_| ConfigError::InvalidGroupPrefix {
                    prefix: prefix.to_string(),
                    reason: "invalid prefix length".to_string(),
                })?;

        if prefix_len > 32 {
            return Err(ConfigError::InvalidGroupPrefix {
                prefix: prefix.to_string(),
                reason: "prefix length must be <= 32".to_string(),
            });
        }

        // For PIM, the base address should be a multicast address
        if !addr.is_multicast() {
            return Err(ConfigError::InvalidGroupPrefix {
                prefix: prefix.to_string(),
                reason: "group prefix must be a multicast address (224.0.0.0/4)".to_string(),
            });
        }
    } else {
        // Single address format
        let addr: Ipv4Addr = prefix
            .parse()
            .map_err(|_| ConfigError::InvalidGroupPrefix {
                prefix: prefix.to_string(),
                reason: "invalid IPv4 address".to_string(),
            })?;

        if !addr.is_multicast() {
            return Err(ConfigError::InvalidGroupPrefix {
                prefix: prefix.to_string(),
                reason: "group address must be a multicast address (224.0.0.0/4)".to_string(),
            });
        }
    }

    Ok(())
}

/// Configuration errors
#[derive(Debug, Clone, PartialEq)]
pub enum ConfigError {
    IoError(std::path::PathBuf, String),
    ParseError(String),
    DuplicateRule {
        interface: String,
        group: Ipv4Addr,
        port: u16,
        rule_indices: (usize, usize),
    },
    InvalidInterfaceName {
        name: String,
        reason: String,
    },
    InvalidPort {
        port: u16,
        context: String,
    },
    InvalidTtl {
        reason: String,
    },
    EmptyPinning {
        interface: String,
    },
    InvalidPimConfig {
        reason: String,
    },
    InvalidIgmpConfig {
        reason: String,
    },
    InvalidGroupPrefix {
        prefix: String,
        reason: String,
    },
    InvalidMsdpConfig {
        reason: String,
    },
    InvalidControlPlane {
        reason: String,
    },
    /// The workers cannot take the rules: too many, or too large.
    RuleSetTooLarge {
        reason: String,
    },
    /// A rule names a group in the 224.0.0.0/24 Local Network Control Block,
    /// which is never forwardable (RFC 5771 §4).
    NonForwardableGroup {
        group: Ipv4Addr,
        context: String,
    },
}

impl std::fmt::Display for ConfigError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            ConfigError::IoError(path, msg) => {
                write!(
                    f,
                    "failed to read config file '{}': {}",
                    path.display(),
                    msg
                )
            }
            ConfigError::ParseError(msg) => write!(f, "failed to parse config: {}", msg),
            ConfigError::DuplicateRule {
                interface,
                group,
                port,
                rule_indices,
            } => write!(
                f,
                "duplicate rule for input {}:{}:{} (rules {} and {})",
                interface, group, port, rule_indices.0, rule_indices.1
            ),
            ConfigError::InvalidInterfaceName { name, reason } => {
                write!(f, "invalid interface name '{}': {}", name, reason)
            }
            ConfigError::InvalidPort { port, context } => {
                write!(f, "invalid port {} in {}", port, context)
            }
            ConfigError::EmptyPinning { interface } => {
                write!(f, "empty core list for pinned interface '{}'", interface)
            }
            ConfigError::RuleSetTooLarge { reason } | ConfigError::InvalidTtl { reason } => {
                write!(f, "{}", reason)
            }
            ConfigError::InvalidPimConfig { reason } => {
                write!(f, "invalid PIM configuration: {}", reason)
            }
            ConfigError::InvalidIgmpConfig { reason } => {
                write!(f, "invalid IGMP configuration: {}", reason)
            }
            ConfigError::InvalidGroupPrefix { prefix, reason } => {
                write!(f, "invalid group prefix '{}': {}", prefix, reason)
            }
            ConfigError::InvalidMsdpConfig { reason } => {
                write!(f, "invalid MSDP configuration: {}", reason)
            }
            ConfigError::InvalidControlPlane { reason } => {
                write!(f, "invalid control plane configuration: {}", reason)
            }
            ConfigError::NonForwardableGroup { group, context } => write!(
                f,
                "{} {} is in the 224.0.0.0/24 Local Network Control Block, which is \
                 never forwardable (RFC 5771 §4)",
                context, group
            ),
        }
    }
}

impl std::error::Error for ConfigError {}

#[cfg(test)]
mod tests {
    use super::*;

    /// A misspelled name is an error, in each section: if it were ignored,
    /// the setting would have its default and no one would know.
    /// A rule for one sender is still a rule for that sender after it is
    /// saved and loaded. If the file lost the sender, the loaded rule would
    /// relay every sender.
    #[test]
    fn a_saved_rule_keeps_its_source() {
        let file = r#"{ rules: [
            { input: { interface: "eth0", group: "232.1.1.1", port: 5000, source: "10.0.0.9" }, outputs: [] },
            { input: { interface: "eth0", group: "232.1.1.1", port: 5000, source: "10.0.0.8" }, outputs: [] },
            { input: { interface: "eth0", group: "232.1.1.1", port: 5000 }, outputs: [] },
        ] }"#;
        let config = Config::parse(file).unwrap();
        config
            .validate()
            .expect("rules for different senders are different rules");

        let rules = config.to_forwarding_rules();
        let sources =
            |rules: &[ForwardingRule]| -> Vec<_> { rules.iter().map(|r| r.input_source).collect() };
        let expected = vec![
            Some(Ipv4Addr::new(10, 0, 0, 9)),
            Some(Ipv4Addr::new(10, 0, 0, 8)),
            None,
        ];
        assert_eq!(sources(&rules), expected);
        let ids: std::collections::HashSet<_> = rules.iter().map(|r| &r.rule_id).collect();
        assert_eq!(ids.len(), 3, "each rule has its own ID");

        let saved = Config::from_forwarding_rules(&rules).to_json5();
        let loaded = Config::parse(&saved).unwrap().to_forwarding_rules();
        assert_eq!(sources(&loaded), expected);

        let twice = file.replace("10.0.0.8", "10.0.0.9");
        let error = Config::parse(&twice).unwrap().validate();
        assert!(matches!(error, Err(ConfigError::DuplicateRule { .. })));
    }

    #[test]
    fn an_unknown_name_is_refused_in_each_section() {
        let rule = |input: &str, output: &str, more: &str| {
            format!(
                r#"{{ rules: [{{ input: {{ interface: "eth0", group: "239.1.1.1", port: 5000 {input} }},
                    outputs: [{{ group: "239.1.1.2", port: 5000, interface: "eth1" {output} }}] {more} }}] }}"#
            )
        };
        Config::parse(&rule("", "", "")).expect("the correct file is valid");
        for (name, file) in [
            ("igpm", r#"{ igpm: {} }"#.to_string()),
            ("src", rule(r#", src: "10.0.0.9""#, "", "")),
            ("tll", rule("", ", tll: 5", "")),
            ("ttlpolicy", rule("", "", r#", ttlpolicy: "preserve""#)),
            ("enable", "{ pim: { enable: true } }".to_string()),
            (
                "priority",
                r#"{ pim: { interfaces: [{ name: "eth0", priority: 9 }] } }"#.to_string(),
            ),
            (
                "address",
                r#"{ pim: { static_rp: [{ group: "239.0.0.0/8", rp: "10.0.0.1", address: "10.0.0.1" }] } }"#
                    .to_string(),
            ),
            ("enabled", "{ igmp: { enabled: true } }".to_string()),
            ("holdtime", "{ msdp: { holdtime: 9 } }".to_string()),
            (
                "port",
                r#"{ msdp: { peers: [{ address: "10.0.0.2", port: 639 }] } }"#.to_string(),
            ),
            ("rpf", "{ control_plane: { rpf: 1 } }".to_string()),
        ] {
            let error = Config::parse(&file)
                .expect_err(&format!("{name} is not a setting"))
                .to_string();
            assert!(
                error.contains(&format!("unknown field `{name}`")) && error.contains("expected"),
                "the error names the field and the permitted ones: {error}"
            );
        }
    }

    #[test]
    fn test_parse_minimal_config() {
        let config: Config = Config::parse("{}").unwrap();
        assert!(config.rules.is_empty());
        assert!(config.pinning.is_empty());
    }

    #[test]
    fn test_parse_config_with_rules() {
        let json5 = r#"{
            rules: [
                {
                    name: "test-rule",
                    input: { interface: "eth0", group: "239.1.1.1", port: 5000 },
                    outputs: [
                        { group: "239.2.2.2", port: 5001, interface: "eth1" },
                    ],
                },
            ],
        }"#;

        let config = Config::parse(json5).unwrap();
        assert_eq!(config.rules.len(), 1);
        assert_eq!(config.rules[0].name, Some("test-rule".to_string()));
        assert_eq!(config.rules[0].input.interface, "eth0");
        assert_eq!(
            config.rules[0].input.group,
            "239.1.1.1".parse::<Ipv4Addr>().unwrap()
        );
        assert_eq!(config.rules[0].input.port, 5000);
        assert_eq!(config.rules[0].outputs.len(), 1);
    }

    #[test]
    fn test_parse_config_with_comments() {
        let json5 = r#"{
            // This is a comment
            rules: [
                {
                    // Rule comment
                    input: { interface: "lo", group: "239.0.0.1", port: 1234 },
                    outputs: [],
                },
            ],
        }"#;

        let config = Config::parse(json5).unwrap();
        assert_eq!(config.rules.len(), 1);
    }

    #[test]
    fn test_parse_config_with_pinning() {
        let json5 = r#"{
            pinning: {
                eth1: [4, 5, 6, 7],
                eth2: [0, 1],
            },
            rules: [],
        }"#;

        let config = Config::parse(json5).unwrap();
        assert_eq!(config.pinning.len(), 2);
        assert_eq!(config.pinning.get("eth1"), Some(&vec![4, 5, 6, 7]));
        assert_eq!(config.pinning.get("eth2"), Some(&vec![0, 1]));
    }

    #[test]
    fn test_validate_duplicate_rules() {
        let config = Config {
            pinning: HashMap::new(),
            rules: vec![
                ConfigRule {
                    name: Some("rule1".to_string()),
                    input: InputSpec {
                        interface: "eth0".to_string(),
                        group: "239.1.1.1".parse().unwrap(),
                        port: 5000,
                        protocol: None,
                        source: None,
                    },
                    outputs: vec![],
                    egress: EgressMode::Republish,
                    ttl_policy: TtlPolicy::Decrement,
                },
                ConfigRule {
                    name: Some("rule2".to_string()),
                    input: InputSpec {
                        interface: "eth0".to_string(),
                        group: "239.1.1.1".parse().unwrap(),
                        port: 5000,
                        protocol: None,
                        source: None,
                    },
                    outputs: vec![],
                    egress: EgressMode::Republish,
                    ttl_policy: TtlPolicy::Decrement,
                },
            ],
            pim: None,
            igmp: None,
            msdp: None,
            control_plane: None,
            multicast_ttl: None,
            join_groups: None,
        };

        let result = config.validate();
        assert!(matches!(result, Err(ConfigError::DuplicateRule { .. })));
    }

    #[test]
    fn test_validate_rejects_control_block_group() {
        // RFC 5771 §4: a config-loaded rule naming a 224.0.0.0/24 group (input
        // or output) is rejected at validate() — the startup/LoadConfig choke
        // point — so the guard can't be bypassed by loading a config.
        let rule = |in_group: &str, out_group: &str| ConfigRule {
            name: Some("r".to_string()),
            input: InputSpec {
                interface: "eth0".to_string(),
                group: in_group.parse().unwrap(),
                port: 5000,
                protocol: None,
                source: None,
            },
            outputs: vec![OutputSpec {
                group: out_group.parse().unwrap(),
                port: 5001,
                interface: "eth1".to_string(),
                ttl: None,
            }],
            egress: EgressMode::Republish,
            ttl_policy: TtlPolicy::Decrement,
        };
        let cfg = |r: ConfigRule| Config {
            pinning: HashMap::new(),
            rules: vec![r],
            pim: None,
            igmp: None,
            msdp: None,
            control_plane: None,
            multicast_ttl: None,
            join_groups: None,
        };

        // Control block as input group (OSPF).
        assert!(matches!(
            cfg(rule("224.0.0.5", "239.2.2.2")).validate(),
            Err(ConfigError::NonForwardableGroup { .. })
        ));
        // Control block as output group (mDNS).
        assert!(matches!(
            cfg(rule("239.1.1.1", "224.0.0.251")).validate(),
            Err(ConfigError::NonForwardableGroup { .. })
        ));
        // Routable 239.x on both sides validates cleanly.
        assert!(cfg(rule("239.1.1.1", "239.2.2.2")).validate().is_ok());
    }

    #[test]
    fn test_validate_invalid_interface_name_empty() {
        let config = Config {
            pinning: HashMap::new(),
            rules: vec![ConfigRule {
                name: None,
                input: InputSpec {
                    interface: "".to_string(),
                    group: "239.1.1.1".parse().unwrap(),
                    port: 5000,
                    protocol: None,
                    source: None,
                },
                outputs: vec![],
                egress: EgressMode::Republish,
                ttl_policy: TtlPolicy::Decrement,
            }],
            pim: None,
            igmp: None,
            msdp: None,
            control_plane: None,
            multicast_ttl: None,
            join_groups: None,
        };

        let result = config.validate();
        assert!(matches!(
            result,
            Err(ConfigError::InvalidInterfaceName { .. })
        ));
    }

    #[test]
    fn test_validate_invalid_interface_name_too_long() {
        let config = Config {
            pinning: HashMap::new(),
            rules: vec![ConfigRule {
                name: None,
                input: InputSpec {
                    interface: "thisinterfaceistoolong".to_string(), // > 15 chars
                    group: "239.1.1.1".parse().unwrap(),
                    port: 5000,
                    protocol: None,
                    source: None,
                },
                outputs: vec![],
                egress: EgressMode::Republish,
                ttl_policy: TtlPolicy::Decrement,
            }],
            pim: None,
            igmp: None,
            msdp: None,
            control_plane: None,
            multicast_ttl: None,
            join_groups: None,
        };

        let result = config.validate();
        match result {
            Err(ConfigError::InvalidInterfaceName { reason, .. }) => {
                assert!(reason.contains("exceeds maximum length"));
            }
            _ => panic!("Expected InvalidInterfaceName error for too long name"),
        }
    }

    #[test]
    fn test_validate_invalid_interface_name_invalid_chars() {
        let config = Config {
            pinning: HashMap::new(),
            rules: vec![ConfigRule {
                name: None,
                input: InputSpec {
                    interface: "eth0/bad".to_string(), // contains '/'
                    group: "239.1.1.1".parse().unwrap(),
                    port: 5000,
                    protocol: None,
                    source: None,
                },
                outputs: vec![],
                egress: EgressMode::Republish,
                ttl_policy: TtlPolicy::Decrement,
            }],
            pim: None,
            igmp: None,
            msdp: None,
            control_plane: None,
            multicast_ttl: None,
            join_groups: None,
        };

        let result = config.validate();
        match result {
            Err(ConfigError::InvalidInterfaceName { reason, .. }) => {
                assert!(reason.contains("invalid character"));
            }
            _ => panic!("Expected InvalidInterfaceName error for invalid chars"),
        }
    }

    #[test]
    fn test_validate_invalid_interface_name_starts_with_digit() {
        let config = Config {
            pinning: HashMap::new(),
            rules: vec![ConfigRule {
                name: None,
                input: InputSpec {
                    interface: "0eth".to_string(), // starts with digit
                    group: "239.1.1.1".parse().unwrap(),
                    port: 5000,
                    protocol: None,
                    source: None,
                },
                outputs: vec![],
                egress: EgressMode::Republish,
                ttl_policy: TtlPolicy::Decrement,
            }],
            pim: None,
            igmp: None,
            msdp: None,
            control_plane: None,
            multicast_ttl: None,
            join_groups: None,
        };

        let result = config.validate();
        match result {
            Err(ConfigError::InvalidInterfaceName { reason, .. }) => {
                assert!(reason.contains("cannot start with a digit"));
            }
            _ => panic!("Expected InvalidInterfaceName error for digit start"),
        }
    }

    #[test]
    fn test_validate_invalid_output_interface() {
        let config = Config {
            pinning: HashMap::new(),
            rules: vec![ConfigRule {
                name: None,
                input: InputSpec {
                    interface: "eth0".to_string(),
                    group: "239.1.1.1".parse().unwrap(),
                    port: 5000,
                    protocol: None,
                    source: None,
                },
                outputs: vec![OutputSpec {
                    group: "239.2.2.2".parse().unwrap(),
                    port: 5001,
                    interface: "".to_string(), // Invalid empty output interface
                    ttl: None,
                }],
                egress: EgressMode::Republish,
                ttl_policy: TtlPolicy::Decrement,
            }],
            pim: None,
            igmp: None,
            msdp: None,
            control_plane: None,
            multicast_ttl: None,
            join_groups: None,
        };

        let result = config.validate();
        assert!(matches!(
            result,
            Err(ConfigError::InvalidInterfaceName { .. })
        ));
    }

    #[test]
    fn test_validate_invalid_input_port() {
        let config = Config {
            pinning: HashMap::new(),
            rules: vec![ConfigRule {
                name: None,
                input: InputSpec {
                    interface: "eth0".to_string(),
                    group: "239.1.1.1".parse().unwrap(),
                    port: 0,
                    protocol: None,
                    source: None,
                },
                outputs: vec![],
                egress: EgressMode::Republish,
                ttl_policy: TtlPolicy::Decrement,
            }],
            pim: None,
            igmp: None,
            msdp: None,
            control_plane: None,
            multicast_ttl: None,
            join_groups: None,
        };

        let result = config.validate();
        assert!(matches!(result, Err(ConfigError::InvalidPort { .. })));
    }

    /// The next MCR would not relay these packets, see ADR 006.
    #[test]
    fn the_ttls_of_pim_copies_are_refused() {
        let setting = |ttl: u8| format!("{{ rules: [], multicast_ttl: {ttl} }}");
        let rule = |egress: &str, output: &str| {
            format!(
                r#"{{ rules: [{{
                    input: {{ interface: "eth0", group: "239.1.1.1", port: 5000 }},
                    outputs: [{{ interface: "eth1", group: "239.1.1.1", port: 5000 {output} }}]
                    {egress}
                }}] }}"#
            )
        };
        let output = |ttl: u8| rule("", &format!(", ttl: {ttl}"));
        let reset = |ttl: u8| {
            let egress = format!(r#", egress: "forward", ttl_policy: {{ reset: {ttl} }}"#);
            rule(&egress, "")
        };
        let validate = |text: String| Config::parse(&text).unwrap().validate();
        for (ttl, allowed) in [
            (0, true),
            (192, true),
            (193, false),
            (208, false),
            (209, true),
        ] {
            for text in [setting(ttl), output(ttl), reset(ttl)] {
                match validate(text.clone()) {
                    Ok(()) => assert!(allowed, "{text}"),
                    Err(e) => assert!(
                        !allowed && matches!(e, ConfigError::InvalidTtl { .. }),
                        "{e}"
                    ),
                }
            }
        }
    }

    #[test]
    fn test_validate_invalid_output_port() {
        let config = Config {
            pinning: HashMap::new(),
            rules: vec![ConfigRule {
                name: None,
                input: InputSpec {
                    interface: "eth0".to_string(),
                    group: "239.1.1.1".parse().unwrap(),
                    port: 5000,
                    protocol: None,
                    source: None,
                },
                outputs: vec![OutputSpec {
                    group: "239.2.2.2".parse().unwrap(),
                    port: 0, // Invalid port
                    interface: "eth1".to_string(),
                    ttl: None,
                }],
                egress: EgressMode::Republish,
                ttl_policy: TtlPolicy::Decrement,
            }],
            pim: None,
            igmp: None,
            msdp: None,
            control_plane: None,
            multicast_ttl: None,
            join_groups: None,
        };

        let result = config.validate();
        match result {
            Err(ConfigError::InvalidPort { port, context }) => {
                assert_eq!(port, 0);
                assert!(context.contains("output"));
            }
            _ => panic!("Expected InvalidPort error for output"),
        }
    }

    #[test]
    fn test_unicast_input_address_allowed() {
        // Unicast input addresses are allowed for unicast-to-multicast conversion
        // (e.g., receiving from a unicast tunnel and forwarding to multicast)
        let config = Config {
            pinning: HashMap::new(),
            rules: vec![ConfigRule {
                name: None,
                input: InputSpec {
                    interface: "eth0".to_string(),
                    group: "192.168.1.1".parse().unwrap(), // Unicast input is allowed
                    port: 5000,
                    protocol: None,
                    source: None,
                },
                outputs: vec![OutputSpec {
                    group: "239.1.1.1".parse().unwrap(), // Multicast output
                    port: 5001,
                    interface: "eth1".to_string(),
                    ttl: None,
                }],
                egress: EgressMode::Republish,
                ttl_policy: TtlPolicy::Decrement,
            }],
            pim: None,
            igmp: None,
            msdp: None,
            control_plane: None,
            multicast_ttl: None,
            join_groups: None,
        };

        let result = config.validate();
        assert!(result.is_ok(), "Unicast input addresses should be allowed");
    }

    #[test]
    fn test_unicast_output_address_allowed() {
        // Unicast output addresses are allowed for multicast-to-unicast conversion
        let config = Config {
            pinning: HashMap::new(),
            rules: vec![ConfigRule {
                name: None,
                input: InputSpec {
                    interface: "eth0".to_string(),
                    group: "239.1.1.1".parse().unwrap(),
                    port: 5000,
                    protocol: None,
                    source: None,
                },
                outputs: vec![OutputSpec {
                    group: "10.0.0.1".parse().unwrap(), // Unicast is allowed
                    port: 5001,
                    interface: "eth1".to_string(),
                    ttl: None,
                }],
                egress: EgressMode::Republish,
                ttl_policy: TtlPolicy::Decrement,
            }],
            pim: None,
            igmp: None,
            msdp: None,
            control_plane: None,
            multicast_ttl: None,
            join_groups: None,
        };

        let result = config.validate();
        assert!(result.is_ok(), "Unicast output addresses should be allowed");
    }

    #[test]
    fn test_validate_empty_pinning() {
        let config = Config {
            pinning: [("eth0".to_string(), vec![])].into_iter().collect(), // Empty cores
            rules: vec![],
            pim: None,
            igmp: None,
            msdp: None,
            control_plane: None,
            multicast_ttl: None,
            join_groups: None,
        };

        let result = config.validate();
        match result {
            Err(ConfigError::EmptyPinning { interface }) => {
                assert_eq!(interface, "eth0");
            }
            _ => panic!("Expected EmptyPinning error"),
        }
    }

    #[test]
    fn test_validate_invalid_pinning_interface() {
        let config = Config {
            pinning: [("".to_string(), vec![0, 1])].into_iter().collect(), // Empty interface name
            rules: vec![],
            pim: None,
            igmp: None,
            msdp: None,
            control_plane: None,
            multicast_ttl: None,
            join_groups: None,
        };

        let result = config.validate();
        assert!(matches!(
            result,
            Err(ConfigError::InvalidInterfaceName { .. })
        ));
    }

    #[test]
    fn test_config_rule_to_forwarding_rule() {
        let rule = ConfigRule {
            name: Some("test".to_string()),
            input: InputSpec {
                interface: "eth0".to_string(),
                group: "239.1.1.1".parse().unwrap(),
                port: 5000,
                protocol: None,
                source: None,
            },
            outputs: vec![OutputSpec {
                group: "239.2.2.2".parse().unwrap(),
                port: 5001,
                interface: "eth1".to_string(),
                ttl: None,
            }],
            egress: EgressMode::Republish,
            ttl_policy: TtlPolicy::Decrement,
        };

        let forwarding_rule = rule.to_forwarding_rule();
        assert!(!forwarding_rule.rule_id.is_empty());
        assert_eq!(forwarding_rule.input_interface, "eth0");
        assert_eq!(
            forwarding_rule.input_group,
            "239.1.1.1".parse::<Ipv4Addr>().unwrap()
        );
        assert_eq!(forwarding_rule.input_port, 5000);
        assert_eq!(forwarding_rule.outputs.len(), 1);
    }

    #[test]
    fn test_rule_id_is_stable() {
        let rule1 = ConfigRule {
            name: None,
            input: InputSpec {
                interface: "eth0".to_string(),
                group: "239.1.1.1".parse().unwrap(),
                port: 5000,
                protocol: None,
                source: None,
            },
            outputs: vec![],
            egress: EgressMode::Republish,
            ttl_policy: TtlPolicy::Decrement,
        };

        let rule2 = ConfigRule {
            name: Some("different-name".to_string()), // Name shouldn't affect ID
            input: InputSpec {
                interface: "eth0".to_string(),
                group: "239.1.1.1".parse().unwrap(),
                port: 5000,
                protocol: None,
                source: None,
            },
            outputs: vec![],
            egress: EgressMode::Republish,
            ttl_policy: TtlPolicy::Decrement,
        };

        // Same input tuple should generate same ID
        assert_eq!(rule1.generate_rule_id(), rule2.generate_rule_id());

        // Different input should generate different ID
        let rule3 = ConfigRule {
            name: None,
            input: InputSpec {
                interface: "eth0".to_string(),
                group: "239.1.1.1".parse().unwrap(),
                port: 5001, // Different port
                protocol: None,
                source: None,
            },
            outputs: vec![],
            egress: EgressMode::Republish,
            ttl_policy: TtlPolicy::Decrement,
        };
        assert_ne!(rule1.generate_rule_id(), rule3.generate_rule_id());
    }

    #[test]
    fn test_get_interfaces() {
        let config = Config {
            pinning: [("eth2".to_string(), vec![0, 1])].into_iter().collect(),
            rules: vec![ConfigRule {
                name: None,
                input: InputSpec {
                    interface: "eth0".to_string(),
                    group: "239.1.1.1".parse().unwrap(),
                    port: 5000,
                    protocol: None,
                    source: None,
                },
                outputs: vec![OutputSpec {
                    group: "239.2.2.2".parse().unwrap(),
                    port: 5001,
                    interface: "eth1".to_string(),
                    ttl: None,
                }],
                egress: EgressMode::Republish,
                ttl_policy: TtlPolicy::Decrement,
            }],
            pim: None,
            igmp: None,
            msdp: None,
            control_plane: None,
            multicast_ttl: None,
            join_groups: None,
        };

        let interfaces = config.get_interfaces();
        assert_eq!(interfaces, vec!["eth0", "eth1", "eth2"]);
    }

    #[test]
    fn test_config_roundtrip() {
        let config = Config {
            pinning: [("eth1".to_string(), vec![4, 5])].into_iter().collect(),
            rules: vec![ConfigRule {
                name: Some("test-rule".to_string()),
                input: InputSpec {
                    interface: "eth0".to_string(),
                    group: "239.1.1.1".parse().unwrap(),
                    port: 5000,
                    protocol: None,
                    source: None,
                },
                outputs: vec![OutputSpec {
                    group: "239.2.2.2".parse().unwrap(),
                    port: 5001,
                    interface: "eth1".to_string(),
                    ttl: None,
                }],
                egress: EgressMode::Republish,
                ttl_policy: TtlPolicy::Decrement,
            }],
            pim: None,
            igmp: None,
            msdp: None,
            control_plane: None,
            multicast_ttl: None,
            join_groups: None,
        };

        // Serialize to JSON5 and parse back
        let json5 = config.to_json5();
        let parsed = Config::parse(&json5).unwrap();
        assert_eq!(config, parsed);
    }

    // PIM configuration validation tests
    #[test]
    fn test_pim_config_valid() {
        let config = Config {
            pinning: HashMap::new(),
            rules: vec![],
            pim: Some(PimConfig {
                enabled: true,
                router_id: Some("10.0.0.1".parse().unwrap()),
                interfaces: vec![PimInterfaceConfig {
                    name: "eth0".to_string(),
                    dr_priority: 100,
                    hello_period: 30,
                }],
                static_rp: vec![StaticRpConfig {
                    group: "239.0.0.0/8".to_string(),
                    rp: "10.0.0.1".parse().unwrap(),
                }],
                rp_address: Some("10.0.0.1".parse().unwrap()),
            }),
            igmp: None,
            msdp: None,
            control_plane: None,
            multicast_ttl: None,
            join_groups: None,
        };

        assert!(config.validate().is_ok());
    }

    #[test]
    fn test_pim_config_invalid_router_id_multicast() {
        let config = Config {
            pinning: HashMap::new(),
            rules: vec![],
            pim: Some(PimConfig {
                enabled: true,
                router_id: Some("224.0.0.1".parse().unwrap()), // Multicast address
                interfaces: vec![],
                static_rp: vec![],
                rp_address: None,
            }),
            igmp: None,
            msdp: None,
            control_plane: None,
            multicast_ttl: None,
            join_groups: None,
        };

        let result = config.validate();
        assert!(matches!(result, Err(ConfigError::InvalidPimConfig { .. })));
    }

    #[test]
    fn test_pim_config_invalid_rp_address_multicast() {
        let config = Config {
            pinning: HashMap::new(),
            rules: vec![],
            pim: Some(PimConfig {
                enabled: true,
                router_id: Some("10.0.0.1".parse().unwrap()),
                interfaces: vec![],
                static_rp: vec![],
                rp_address: Some("224.0.0.1".parse().unwrap()), // Multicast address
            }),
            igmp: None,
            msdp: None,
            control_plane: None,
            multicast_ttl: None,
            join_groups: None,
        };

        let result = config.validate();
        assert!(matches!(result, Err(ConfigError::InvalidPimConfig { .. })));
    }

    #[test]
    fn test_pim_config_duplicate_interface() {
        let config = Config {
            pinning: HashMap::new(),
            rules: vec![],
            pim: Some(PimConfig {
                enabled: true,
                router_id: None,
                interfaces: vec![
                    PimInterfaceConfig {
                        name: "eth0".to_string(),
                        dr_priority: 100,
                        hello_period: 30,
                    },
                    PimInterfaceConfig {
                        name: "eth0".to_string(), // Duplicate
                        dr_priority: 50,
                        hello_period: 30,
                    },
                ],
                static_rp: vec![],
                rp_address: None,
            }),
            igmp: None,
            msdp: None,
            control_plane: None,
            multicast_ttl: None,
            join_groups: None,
        };

        let result = config.validate();
        assert!(matches!(result, Err(ConfigError::InvalidPimConfig { .. })));
    }

    #[test]
    fn test_pim_config_invalid_interface_name() {
        let config = Config {
            pinning: HashMap::new(),
            rules: vec![],
            pim: Some(PimConfig {
                enabled: true,
                router_id: None,
                interfaces: vec![PimInterfaceConfig {
                    name: "".to_string(), // Empty name
                    dr_priority: 100,
                    hello_period: 30,
                }],
                static_rp: vec![],
                rp_address: None,
            }),
            igmp: None,
            msdp: None,
            control_plane: None,
            multicast_ttl: None,
            join_groups: None,
        };

        let result = config.validate();
        assert!(matches!(
            result,
            Err(ConfigError::InvalidInterfaceName { .. })
        ));
    }

    #[test]
    fn test_pim_config_invalid_static_rp_unicast_group() {
        let config = Config {
            pinning: HashMap::new(),
            rules: vec![],
            pim: Some(PimConfig {
                enabled: true,
                router_id: None,
                interfaces: vec![],
                static_rp: vec![StaticRpConfig {
                    group: "192.168.1.0/24".to_string(), // Unicast prefix
                    rp: "10.0.0.1".parse().unwrap(),
                }],
                rp_address: None,
            }),
            igmp: None,
            msdp: None,
            control_plane: None,
            multicast_ttl: None,
            join_groups: None,
        };

        let result = config.validate();
        assert!(matches!(
            result,
            Err(ConfigError::InvalidGroupPrefix { .. })
        ));
    }

    #[test]
    fn test_pim_config_invalid_static_rp_multicast_rp() {
        let config = Config {
            pinning: HashMap::new(),
            rules: vec![],
            pim: Some(PimConfig {
                enabled: true,
                router_id: None,
                interfaces: vec![],
                static_rp: vec![StaticRpConfig {
                    group: "239.0.0.0/8".to_string(),
                    rp: "224.0.0.1".parse().unwrap(), // RP is multicast (invalid)
                }],
                rp_address: None,
            }),
            igmp: None,
            msdp: None,
            control_plane: None,
            multicast_ttl: None,
            join_groups: None,
        };

        let result = config.validate();
        assert!(matches!(result, Err(ConfigError::InvalidPimConfig { .. })));
    }

    // IGMP configuration validation tests
    #[test]
    fn test_igmp_config_valid() {
        let config = Config {
            pinning: HashMap::new(),
            rules: vec![],
            pim: None,
            igmp: Some(IgmpConfig {
                querier_interfaces: vec!["eth0".to_string(), "eth1".to_string()],
                query_interval: 125,
                robustness: 2,
                query_response_interval: 10,
            }),
            msdp: None,
            control_plane: None,
            multicast_ttl: None,
            join_groups: None,
        };

        assert!(config.validate().is_ok());
    }

    #[test]
    fn test_igmp_config_invalid_interface_name() {
        let config = Config {
            pinning: HashMap::new(),
            rules: vec![],
            pim: None,
            igmp: Some(IgmpConfig {
                querier_interfaces: vec!["".to_string()], // Empty name
                query_interval: 125,
                robustness: 2,
                query_response_interval: 10,
            }),
            msdp: None,
            control_plane: None,
            multicast_ttl: None,
            join_groups: None,
        };

        let result = config.validate();
        assert!(matches!(
            result,
            Err(ConfigError::InvalidInterfaceName { .. })
        ));
    }

    #[test]
    fn test_igmp_config_duplicate_interface() {
        let config = Config {
            pinning: HashMap::new(),
            rules: vec![],
            pim: None,
            igmp: Some(IgmpConfig {
                querier_interfaces: vec!["eth0".to_string(), "eth0".to_string()], // Duplicate
                query_interval: 125,
                robustness: 2,
                query_response_interval: 10,
            }),
            msdp: None,
            control_plane: None,
            multicast_ttl: None,
            join_groups: None,
        };

        let result = config.validate();
        assert!(matches!(result, Err(ConfigError::InvalidIgmpConfig { .. })));
    }

    #[test]
    fn test_igmp_config_invalid_query_interval() {
        let config = Config {
            pinning: HashMap::new(),
            rules: vec![],
            pim: None,
            igmp: Some(IgmpConfig {
                querier_interfaces: vec![],
                query_interval: 0, // Invalid
                robustness: 2,
                query_response_interval: 0,
            }),
            msdp: None,
            control_plane: None,
            multicast_ttl: None,
            join_groups: None,
        };

        let result = config.validate();
        assert!(matches!(result, Err(ConfigError::InvalidIgmpConfig { .. })));
    }

    #[test]
    fn test_igmp_config_invalid_robustness() {
        let config = Config {
            pinning: HashMap::new(),
            rules: vec![],
            pim: None,
            igmp: Some(IgmpConfig {
                querier_interfaces: vec![],
                query_interval: 125,
                robustness: 0, // Invalid
                query_response_interval: 10,
            }),
            msdp: None,
            control_plane: None,
            multicast_ttl: None,
            join_groups: None,
        };

        let result = config.validate();
        assert!(matches!(result, Err(ConfigError::InvalidIgmpConfig { .. })));
    }

    #[test]
    fn test_igmp_config_response_interval_too_large() {
        let config = Config {
            pinning: HashMap::new(),
            rules: vec![],
            pim: None,
            igmp: Some(IgmpConfig {
                querier_interfaces: vec![],
                query_interval: 125,
                robustness: 2,
                query_response_interval: 125, // Must be < query_interval
            }),
            msdp: None,
            control_plane: None,
            multicast_ttl: None,
            join_groups: None,
        };

        let result = config.validate();
        assert!(matches!(result, Err(ConfigError::InvalidIgmpConfig { .. })));
    }

    // Group prefix validation tests
    #[test]
    fn test_group_prefix_cidr_valid() {
        let result = validate_group_prefix("239.0.0.0/8");
        assert!(result.is_ok());
    }

    #[test]
    fn test_group_prefix_single_address_valid() {
        let result = validate_group_prefix("239.1.1.1");
        assert!(result.is_ok());
    }

    #[test]
    fn test_group_prefix_invalid_address() {
        let result = validate_group_prefix("not.an.ip");
        assert!(matches!(
            result,
            Err(ConfigError::InvalidGroupPrefix { .. })
        ));
    }

    #[test]
    fn test_group_prefix_invalid_prefix_len() {
        let result = validate_group_prefix("239.0.0.0/33");
        assert!(matches!(
            result,
            Err(ConfigError::InvalidGroupPrefix { .. })
        ));
    }

    #[test]
    fn test_parse_pim_igmp_config() {
        let json5 = r#"{
            pim: {
                enabled: true,
                router_id: "10.0.0.1",
                interfaces: [
                    { name: "eth0", dr_priority: 100 },
                ],
                static_rp: [
                    { group: "239.0.0.0/8", rp: "10.0.0.1" },
                ],
                rp_address: "10.0.0.1",
            },
            igmp: {
                querier_interfaces: ["eth0", "eth1"],
                query_interval: 125,
                robustness: 2,
                query_response_interval: 10,
            },
        }"#;

        let config = Config::parse(json5).unwrap();
        assert!(config.pim.is_some());
        assert!(config.igmp.is_some());

        let pim = config.pim.unwrap();
        assert!(pim.enabled);
        assert_eq!(pim.router_id, Some("10.0.0.1".parse().unwrap()));
        assert_eq!(pim.interfaces.len(), 1);
        assert_eq!(pim.interfaces[0].name, "eth0");
        assert_eq!(pim.interfaces[0].dr_priority, 100);

        let igmp = config.igmp.unwrap();
        assert_eq!(igmp.querier_interfaces.len(), 2);
        assert_eq!(igmp.query_interval, 125);
        assert_eq!(igmp.robustness, 2);
    }

    // MSDP configuration validation tests
    #[test]
    fn test_msdp_config_valid() {
        let config = Config {
            pinning: HashMap::new(),
            rules: vec![],
            pim: None,
            igmp: None,
            msdp: Some(MsdpConfig {
                enabled: true,
                local_address: Some("10.0.0.1".parse().unwrap()),
                peers: vec![MsdpPeerConfig {
                    address: "10.1.0.1".parse().unwrap(),
                    description: Some("Remote RP".to_string()),
                    mesh_group: None,
                    default_peer: false,
                }],
                keepalive_interval: 60,
                hold_time: 75,
            }),
            control_plane: None,
            multicast_ttl: None,
            join_groups: None,
        };

        assert!(config.validate().is_ok());
    }

    #[test]
    fn test_msdp_config_invalid_local_address_multicast() {
        let config = Config {
            pinning: HashMap::new(),
            rules: vec![],
            pim: None,
            igmp: None,
            msdp: Some(MsdpConfig {
                enabled: true,
                local_address: Some("224.0.0.1".parse().unwrap()), // Multicast address
                peers: vec![],
                keepalive_interval: 60,
                hold_time: 75,
            }),
            control_plane: None,
            multicast_ttl: None,
            join_groups: None,
        };

        let result = config.validate();
        assert!(matches!(result, Err(ConfigError::InvalidMsdpConfig { .. })));
    }

    #[test]
    fn test_msdp_config_invalid_peer_address_multicast() {
        let config = Config {
            pinning: HashMap::new(),
            rules: vec![],
            pim: None,
            igmp: None,
            msdp: Some(MsdpConfig {
                enabled: true,
                local_address: Some("10.0.0.1".parse().unwrap()),
                peers: vec![MsdpPeerConfig {
                    address: "239.1.1.1".parse().unwrap(), // Multicast address
                    description: None,
                    mesh_group: None,
                    default_peer: false,
                }],
                keepalive_interval: 60,
                hold_time: 75,
            }),
            control_plane: None,
            multicast_ttl: None,
            join_groups: None,
        };

        let result = config.validate();
        assert!(matches!(result, Err(ConfigError::InvalidMsdpConfig { .. })));
    }

    #[test]
    fn test_msdp_config_invalid_keepalive_zero() {
        let config = Config {
            pinning: HashMap::new(),
            rules: vec![],
            pim: None,
            igmp: None,
            msdp: Some(MsdpConfig {
                enabled: true,
                local_address: None,
                peers: vec![],
                keepalive_interval: 0, // Invalid
                hold_time: 75,
            }),
            control_plane: None,
            multicast_ttl: None,
            join_groups: None,
        };

        let result = config.validate();
        assert!(matches!(result, Err(ConfigError::InvalidMsdpConfig { .. })));
    }

    #[test]
    fn test_msdp_config_invalid_hold_time_less_than_keepalive() {
        let config = Config {
            pinning: HashMap::new(),
            rules: vec![],
            pim: None,
            igmp: None,
            msdp: Some(MsdpConfig {
                enabled: true,
                local_address: None,
                peers: vec![],
                keepalive_interval: 60,
                hold_time: 50, // Must be > keepalive_interval
            }),
            control_plane: None,
            multicast_ttl: None,
            join_groups: None,
        };

        let result = config.validate();
        assert!(matches!(result, Err(ConfigError::InvalidMsdpConfig { .. })));
    }

    #[test]
    fn test_msdp_config_duplicate_peers() {
        let config = Config {
            pinning: HashMap::new(),
            rules: vec![],
            pim: None,
            igmp: None,
            msdp: Some(MsdpConfig {
                enabled: true,
                local_address: None,
                peers: vec![
                    MsdpPeerConfig {
                        address: "10.0.0.1".parse().unwrap(),
                        description: None,
                        mesh_group: None,
                        default_peer: false,
                    },
                    MsdpPeerConfig {
                        address: "10.0.0.1".parse().unwrap(), // Duplicate
                        description: None,
                        mesh_group: None,
                        default_peer: false,
                    },
                ],
                keepalive_interval: 60,
                hold_time: 75,
            }),
            control_plane: None,
            multicast_ttl: None,
            join_groups: None,
        };

        let result = config.validate();
        assert!(matches!(result, Err(ConfigError::InvalidMsdpConfig { .. })));
    }

    #[test]
    fn test_msdp_config_invalid_mesh_group_empty() {
        let config = Config {
            pinning: HashMap::new(),
            rules: vec![],
            pim: None,
            igmp: None,
            msdp: Some(MsdpConfig {
                enabled: true,
                local_address: None,
                peers: vec![MsdpPeerConfig {
                    address: "10.0.0.1".parse().unwrap(),
                    description: None,
                    mesh_group: Some("".to_string()), // Empty mesh group
                    default_peer: false,
                }],
                keepalive_interval: 60,
                hold_time: 75,
            }),
            control_plane: None,
            multicast_ttl: None,
            join_groups: None,
        };

        let result = config.validate();
        assert!(matches!(result, Err(ConfigError::InvalidMsdpConfig { .. })));
    }

    #[test]
    fn test_parse_msdp_config() {
        let json5 = r#"{
            msdp: {
                enabled: true,
                local_address: "10.0.0.1",
                keepalive_interval: 60,
                hold_time: 75,
                peers: [
                    { address: "10.1.0.1", description: "Remote RP" },
                    { address: "10.2.0.1", mesh_group: "anycast-rp" },
                ],
            },
        }"#;

        let config = Config::parse(json5).unwrap();
        assert!(config.msdp.is_some());

        let msdp = config.msdp.unwrap();
        assert!(msdp.enabled);
        assert_eq!(msdp.local_address, Some("10.0.0.1".parse().unwrap()));
        assert_eq!(msdp.keepalive_interval, 60);
        assert_eq!(msdp.hold_time, 75);
        assert_eq!(msdp.peers.len(), 2);
        assert_eq!(
            msdp.peers[0].address,
            "10.1.0.1".parse::<Ipv4Addr>().unwrap()
        );
        assert_eq!(msdp.peers[0].description, Some("Remote RP".to_string()));
        assert_eq!(msdp.peers[1].mesh_group, Some("anycast-rp".to_string()));
    }

    #[test]
    fn test_control_plane_config_valid_disabled() {
        let config = Config {
            pinning: HashMap::new(),
            rules: vec![],
            pim: None,
            igmp: None,
            msdp: None,
            control_plane: Some(ControlPlaneConfig {
                rpf_provider: "disabled".to_string(),
                external_neighbors_enabled: true,
                event_buffer_size: 256,
            }),
            multicast_ttl: None,
            join_groups: None,
        };

        assert!(config.validate().is_ok());
    }

    #[test]
    fn test_control_plane_config_valid_static() {
        let config = Config {
            pinning: HashMap::new(),
            rules: vec![],
            pim: None,
            igmp: None,
            msdp: None,
            control_plane: Some(ControlPlaneConfig {
                rpf_provider: "static".to_string(),
                external_neighbors_enabled: false,
                event_buffer_size: 1024,
            }),
            multicast_ttl: None,
            join_groups: None,
        };

        assert!(config.validate().is_ok());
    }

    #[test]
    fn test_control_plane_config_rejects_socket_path() {
        let config = Config {
            pinning: HashMap::new(),
            rules: vec![],
            pim: None,
            igmp: None,
            msdp: None,
            control_plane: Some(ControlPlaneConfig {
                rpf_provider: "/var/run/rpf.sock".to_string(),
                external_neighbors_enabled: true,
                event_buffer_size: 512,
            }),
            multicast_ttl: None,
            join_groups: None,
        };

        match config.validate() {
            Err(ConfigError::InvalidControlPlane { reason }) => {
                assert!(reason.contains("socket path"), "{}", reason);
            }
            other => panic!("expected InvalidControlPlane, got {:?}", other),
        }
    }

    #[test]
    fn test_control_plane_config_invalid_rpf_provider() {
        let config = Config {
            pinning: HashMap::new(),
            rules: vec![],
            pim: None,
            igmp: None,
            msdp: None,
            control_plane: Some(ControlPlaneConfig {
                rpf_provider: "invalid".to_string(), // Not disabled or static
                external_neighbors_enabled: true,
                event_buffer_size: 256,
            }),
            multicast_ttl: None,
            join_groups: None,
        };

        let result = config.validate();
        assert!(matches!(
            result,
            Err(ConfigError::InvalidControlPlane { .. })
        ));
    }

    #[test]
    fn test_control_plane_config_invalid_buffer_size_zero() {
        let config = Config {
            pinning: HashMap::new(),
            rules: vec![],
            pim: None,
            igmp: None,
            msdp: None,
            control_plane: Some(ControlPlaneConfig {
                rpf_provider: "disabled".to_string(),
                external_neighbors_enabled: true,
                event_buffer_size: 0, // Invalid
            }),
            multicast_ttl: None,
            join_groups: None,
        };

        let result = config.validate();
        assert!(matches!(
            result,
            Err(ConfigError::InvalidControlPlane { .. })
        ));
    }

    #[test]
    fn test_control_plane_config_invalid_buffer_size_too_large() {
        let config = Config {
            pinning: HashMap::new(),
            rules: vec![],
            pim: None,
            igmp: None,
            msdp: None,
            control_plane: Some(ControlPlaneConfig {
                rpf_provider: "disabled".to_string(),
                external_neighbors_enabled: true,
                event_buffer_size: 100000, // Too large
            }),
            multicast_ttl: None,
            join_groups: None,
        };

        let result = config.validate();
        assert!(matches!(
            result,
            Err(ConfigError::InvalidControlPlane { .. })
        ));
    }

    #[test]
    fn test_parse_control_plane_config() {
        let json5 = r#"{
            control_plane: {
                rpf_provider: "static",
                external_neighbors_enabled: false,
                event_buffer_size: 512,
            },
        }"#;

        let config = Config::parse(json5).unwrap();
        assert!(config.control_plane.is_some());

        let cp = config.control_plane.unwrap();
        assert_eq!(cp.rpf_provider, "static");
        assert!(!cp.external_neighbors_enabled);
        assert_eq!(cp.event_buffer_size, 512);
    }

    #[test]
    fn test_control_plane_config_defaults() {
        let json5 = r#"{
            control_plane: {},
        }"#;

        let config = Config::parse(json5).unwrap();
        assert!(config.control_plane.is_some());

        let cp = config.control_plane.unwrap();
        assert_eq!(cp.rpf_provider, "disabled");
        assert!(cp.external_neighbors_enabled);
        assert_eq!(cp.event_buffer_size, 256);
    }

    #[test]
    fn test_parse_esp_config_rule() {
        let json5 = r#"{
            rules: [
                {
                    input: { interface: "eth0", group: "239.255.0.100", port: 0, protocol: "esp" },
                    outputs: [
                        { group: "239.255.0.100", port: 0, interface: "eth1" }
                    ]
                }
            ]
        }"#;
        let config = Config::parse(json5).unwrap();
        assert_eq!(config.rules.len(), 1);
        assert_eq!(config.rules[0].input.protocol, Some("esp".to_string()));
        assert_eq!(config.rules[0].input.port, 0);
    }

    #[test]
    fn test_esp_config_to_forwarding_rule() {
        let config_rule = ConfigRule {
            name: Some("ESP relay".to_string()),
            input: InputSpec {
                interface: "eth0".to_string(),
                group: "239.255.0.100".parse().unwrap(),
                port: 0,
                protocol: Some("esp".to_string()),
                source: None,
            },
            outputs: vec![OutputSpec {
                group: "239.255.0.100".parse().unwrap(),
                port: 0,
                interface: "eth1".to_string(),
                ttl: None,
            }],
            egress: EgressMode::Republish,
            ttl_policy: TtlPolicy::Decrement,
        };

        let rule = config_rule.to_forwarding_rule();
        assert_eq!(
            rule.input_protocol, 50,
            "ESP config should produce protocol 50"
        );
        assert_eq!(rule.input_port, 0, "ESP rule should have port 0");
        assert_eq!(
            rule.input_group,
            "239.255.0.100".parse::<std::net::Ipv4Addr>().unwrap()
        );
    }

    #[test]
    fn test_esp_config_port_forced_to_zero() {
        // Even if port is non-zero in config, ESP rules should force port=0
        let config_rule = ConfigRule {
            name: None,
            input: InputSpec {
                interface: "eth0".to_string(),
                group: "239.255.0.100".parse().unwrap(),
                port: 5000, // Non-zero, but ESP should override to 0
                protocol: Some("esp".to_string()),
                source: None,
            },
            outputs: vec![OutputSpec {
                group: "239.255.0.100".parse().unwrap(),
                port: 0,
                interface: "eth1".to_string(),
                ttl: None,
            }],
            egress: EgressMode::Republish,
            ttl_policy: TtlPolicy::Decrement,
        };

        let rule = config_rule.to_forwarding_rule();
        assert_eq!(
            rule.input_port, 0,
            "ESP should force input_port to 0 regardless of config"
        );
        assert_eq!(rule.input_protocol, 50);
    }

    #[test]
    fn test_esp_config_validation_accepts_port_zero() {
        let config = Config {
            pinning: HashMap::new(),
            rules: vec![ConfigRule {
                name: None,
                input: InputSpec {
                    interface: "eth0".to_string(),
                    group: "239.255.0.100".parse().unwrap(),
                    port: 0,
                    protocol: Some("esp".to_string()),
                    source: None,
                },
                outputs: vec![OutputSpec {
                    group: "239.255.0.100".parse().unwrap(),
                    port: 5000,
                    interface: "eth1".to_string(),
                    ttl: None,
                }],
                egress: EgressMode::Republish,
                ttl_policy: TtlPolicy::Decrement,
            }],
            pim: None,
            igmp: None,
            msdp: None,
            control_plane: None,
            multicast_ttl: None,
            join_groups: None,
        };
        // ESP with input port=0 should be valid (output port must be non-zero)
        assert!(
            config.validate().is_ok(),
            "ESP rules with input port=0 should pass validation"
        );
    }

    #[test]
    fn test_udp_config_validation_rejects_port_zero() {
        let config = Config {
            pinning: HashMap::new(),
            rules: vec![ConfigRule {
                name: None,
                input: InputSpec {
                    interface: "eth0".to_string(),
                    group: "239.255.0.100".parse().unwrap(),
                    port: 0,
                    protocol: None, // UDP (default)
                    source: None,
                },
                outputs: vec![OutputSpec {
                    group: "239.255.0.100".parse().unwrap(),
                    port: 5000,
                    interface: "eth1".to_string(),
                    ttl: None,
                }],
                egress: EgressMode::Republish,
                ttl_policy: TtlPolicy::Decrement,
            }],
            pim: None,
            igmp: None,
            msdp: None,
            control_plane: None,
            multicast_ttl: None,
            join_groups: None,
        };
        // UDP with port=0 should be rejected
        let result = config.validate();
        assert!(
            result.is_err(),
            "UDP rules with port=0 should fail validation"
        );
    }

    #[test]
    fn test_duplicate_detection_allows_different_protocols() {
        // Same (interface, group, port) but different protocol should NOT be duplicates
        let config = Config {
            pinning: HashMap::new(),
            rules: vec![
                ConfigRule {
                    name: Some("UDP rule".to_string()),
                    input: InputSpec {
                        interface: "eth0".to_string(),
                        group: "239.1.1.1".parse().unwrap(),
                        port: 0,
                        protocol: None, // This will fail validation for UDP port=0, use port=5000
                        source: None,
                    },
                    outputs: vec![OutputSpec {
                        group: "239.1.1.1".parse().unwrap(),
                        port: 5000,
                        interface: "eth1".to_string(),
                        ttl: None,
                    }],
                    egress: EgressMode::Republish,
                    ttl_policy: TtlPolicy::Decrement,
                },
                ConfigRule {
                    name: Some("ESP rule".to_string()),
                    input: InputSpec {
                        interface: "eth0".to_string(),
                        group: "239.1.1.1".parse().unwrap(),
                        port: 0,
                        protocol: Some("esp".to_string()),
                        source: None,
                    },
                    outputs: vec![OutputSpec {
                        group: "239.1.1.1".parse().unwrap(),
                        port: 5000,
                        interface: "eth1".to_string(),
                        ttl: None,
                    }],
                    egress: EgressMode::Republish,
                    ttl_policy: TtlPolicy::Decrement,
                },
            ],
            pim: None,
            igmp: None,
            msdp: None,
            control_plane: None,
            multicast_ttl: None,
            join_groups: None,
        };

        // Fix: UDP rule needs a non-zero port
        let mut config = config;
        config.rules[0].input.port = 5000;

        let result = config.validate();
        assert!(
            result.is_ok(),
            "Same group with different protocols should not be duplicate: {:?}",
            result.err()
        );
    }

    #[test]
    fn test_esp_config_roundtrip() {
        // ForwardingRule(ESP) -> ConfigRule -> ForwardingRule(ESP)
        let original = crate::ForwardingRule {
            rule_id: "esp-round".to_string(),
            name: Some("ESP roundtrip".to_string()),
            input_interface: "eth0".to_string(),
            input_group: "239.255.0.100".parse().unwrap(),
            input_port: 0,
            input_protocol: 50,
            input_source: None,
            outputs: vec![crate::OutputDestination {
                group: "239.255.0.100".parse().unwrap(),
                port: 0,
                interface: "eth1".into(),
                ttl: None,
                source_ip: None,
                dst_mac: None,
            }],
            egress: EgressMode::Republish,
            ttl_policy: TtlPolicy::Decrement,
            source: crate::RuleSource::Static,
        };

        let config_rule = ConfigRule::from_forwarding_rule(&original);
        assert_eq!(config_rule.input.protocol, Some("esp".to_string()));
        assert_eq!(config_rule.input.port, 0);

        let roundtripped = config_rule.to_forwarding_rule();
        assert_eq!(roundtripped.input_protocol, 50);
        assert_eq!(roundtripped.input_port, 0);
        assert_eq!(roundtripped.input_group, original.input_group);
        assert_eq!(roundtripped.input_interface, original.input_interface);
    }

    #[test]
    fn test_udp_config_roundtrip_no_protocol_field() {
        // UDP ForwardingRule -> ConfigRule should NOT have protocol field
        let original = crate::ForwardingRule {
            rule_id: "udp-round".to_string(),
            name: None,
            input_interface: "eth0".to_string(),
            input_group: "224.0.0.1".parse().unwrap(),
            input_port: 5000,
            input_protocol: 17,
            input_source: None,
            outputs: vec![],
            egress: EgressMode::Republish,
            ttl_policy: TtlPolicy::Decrement,
            source: crate::RuleSource::Static,
        };

        let config_rule = ConfigRule::from_forwarding_rule(&original);
        assert_eq!(
            config_rule.input.protocol, None,
            "UDP rules should have protocol=None in config"
        );

        let roundtripped = config_rule.to_forwarding_rule();
        assert_eq!(roundtripped.input_protocol, 17);
    }

    #[test]
    fn test_unknown_protocol_defaults_to_udp() {
        // Unknown protocol string should default to UDP (17)
        let config_rule = ConfigRule {
            name: None,
            input: InputSpec {
                interface: "eth0".to_string(),
                group: "239.1.1.1".parse().unwrap(),
                port: 5000,
                protocol: Some("unknown_proto".to_string()),
                source: None,
            },
            outputs: vec![OutputSpec {
                group: "239.1.1.1".parse().unwrap(),
                port: 5000,
                interface: "eth1".to_string(),
                ttl: None,
            }],
            egress: EgressMode::Republish,
            ttl_policy: TtlPolicy::Decrement,
        };

        let rule = config_rule.to_forwarding_rule();
        assert_eq!(
            rule.input_protocol, 17,
            "Unknown protocol string should default to UDP (17)"
        );
    }
}
