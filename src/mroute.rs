// SPDX-License-Identifier: Apache-2.0 OR MIT
//! Multicast Routing Information Base (MRIB)
//!
//! This module provides a unified abstraction for multicast routing that merges
//! static forwarding rules with protocol-learned routes from PIM and IGMP.
//!
//! ## Design Principles
//!
//! 1. **Static rules are explicit operator intent** - they always take precedence
//! 2. **PIM/IGMP are learned routes** - they fill gaps where no static rules exist
//! 3. **Union semantics for outputs** - static and dynamic outputs are merged
//! 4. **Unified view** - single interface for all routing sources
//!
//! ## Route Priority (highest to lowest)
//!
//! 1. Static rules (from config file)
//! 2. PIM (S,G) routes (source-specific shortest-path trees)
//! 3. PIM (*,G) routes (shared trees rooted at RP)
//! 4. IGMP-learned membership (local receiver interest)

use crate::{EgressMode, TtlPolicy, FIRST_COPY_TTL, NO_COPY_TTL};
use std::collections::{HashMap, HashSet};
use std::net::Ipv4Addr;
use std::sync::Arc;
use std::time::Instant;

use crate::protocols::pim::{SGState, StarGState};
use crate::{ForwardingRule, OutputDestination, PimTreeType, RuleSource};

/// PIM (*,G) shared tree state
#[derive(Debug, Clone)]
pub struct StarGRoute {
    /// Multicast group address
    pub group: Ipv4Addr,
    /// RP (Rendezvous Point) for this group
    pub rp: Ipv4Addr,
    /// Interface toward the RP (upstream)
    pub upstream_interface: Option<String>,
    /// Interfaces with downstream receivers or PIM neighbors
    pub downstream_interfaces: HashSet<String>,
    /// When this entry was created
    pub created_at: Instant,
    /// When this entry expires (if no refresh)
    pub expires_at: Option<Instant>,
}

impl StarGRoute {
    /// Create a new (*,G) route
    pub fn new(group: Ipv4Addr, rp: Ipv4Addr) -> Self {
        Self {
            group,
            rp,
            upstream_interface: None,
            downstream_interfaces: HashSet::new(),
            created_at: Instant::now(),
            expires_at: None,
        }
    }

    /// Add a downstream interface
    pub fn add_downstream(&mut self, interface: &str) {
        self.downstream_interfaces.insert(interface.to_string());
    }

    /// Remove a downstream interface
    pub fn remove_downstream(&mut self, interface: &str) {
        self.downstream_interfaces.remove(interface);
    }

    /// Check if this route has any downstream interfaces
    pub fn has_downstream(&self) -> bool {
        !self.downstream_interfaces.is_empty()
    }

    /// Convert to forwarding rules for a specific input interface and port
    pub fn to_forwarding_rules(&self, input_interface: &str, port: u16) -> Vec<ForwardingRule> {
        if self.downstream_interfaces.is_empty() {
            return Vec::new();
        }

        let outputs: Vec<OutputDestination> = self
            .downstream_interfaces
            .iter()
            .map(|iface| OutputDestination {
                group: self.group,
                port,
                interface: Arc::from(iface.as_str()),
                ttl: Some(FIRST_COPY_TTL),
                source_ip: None,
                dst_mac: None,
            })
            .collect();

        let rule_id = format!("pim-star-g-{}-{}-{}", input_interface, self.group, port);

        vec![ForwardingRule {
            rule_id,
            name: Some(format!("(*,{}) PIM shared tree", self.group)),
            input_interface: input_interface.to_string(),
            input_group: self.group,
            input_port: port,
            input_protocol: 17,
            input_source: None, // (*,G) matches any source
            outputs,
            egress: EgressMode::Republish,
            ttl_policy: TtlPolicy::Decrement,
            source: RuleSource::Pim {
                tree_type: PimTreeType::StarG,
                created_at: self.created_at.elapsed().as_secs().saturating_add(
                    std::time::SystemTime::now()
                        .duration_since(std::time::UNIX_EPOCH)
                        .unwrap_or_default()
                        .as_secs()
                        .saturating_sub(self.created_at.elapsed().as_secs()),
                ),
            },
        }]
    }
}

impl From<&StarGState> for StarGRoute {
    fn from(state: &StarGState) -> Self {
        Self {
            group: state.group,
            rp: state.rp,
            upstream_interface: state.upstream_interface.clone(),
            downstream_interfaces: state.downstream_interfaces.clone(),
            created_at: state.created_at,
            expires_at: state.expires_at,
        }
    }
}

/// PIM (S,G) shortest-path tree state
#[derive(Debug, Clone)]
pub struct SGRoute {
    /// Source IP address
    pub source: Ipv4Addr,
    /// Multicast group address
    pub group: Ipv4Addr,
    /// Interface toward the source (upstream)
    pub upstream_interface: Option<String>,
    /// Interfaces with downstream receivers
    pub downstream_interfaces: HashSet<String>,
    /// Whether SPT (shortest-path tree) bit is set
    pub spt_bit: bool,
    /// When this entry was created
    pub created_at: Instant,
    /// When this entry expires (if no refresh)
    pub expires_at: Option<Instant>,
}

impl SGRoute {
    /// Create a new (S,G) route
    pub fn new(source: Ipv4Addr, group: Ipv4Addr) -> Self {
        Self {
            source,
            group,
            upstream_interface: None,
            downstream_interfaces: HashSet::new(),
            spt_bit: false,
            created_at: Instant::now(),
            expires_at: None,
        }
    }

    /// Add a downstream interface
    pub fn add_downstream(&mut self, interface: &str) {
        self.downstream_interfaces.insert(interface.to_string());
    }

    /// Remove a downstream interface
    pub fn remove_downstream(&mut self, interface: &str) {
        self.downstream_interfaces.remove(interface);
    }

    /// Check if this route has any downstream interfaces
    pub fn has_downstream(&self) -> bool {
        !self.downstream_interfaces.is_empty()
    }

    /// Convert to forwarding rules for a specific input interface and port
    pub fn to_forwarding_rules(&self, input_interface: &str, port: u16) -> Vec<ForwardingRule> {
        if self.downstream_interfaces.is_empty() {
            return Vec::new();
        }

        let outputs: Vec<OutputDestination> = self
            .downstream_interfaces
            .iter()
            .map(|iface| OutputDestination {
                group: self.group,
                port,
                interface: Arc::from(iface.as_str()),
                ttl: Some(FIRST_COPY_TTL),
                source_ip: None,
                dst_mac: None,
            })
            .collect();

        let rule_id = format!(
            "pim-sg-{}-{}-{}-{}",
            input_interface, self.source, self.group, port
        );

        vec![ForwardingRule {
            rule_id,
            name: Some(format!("({},{}) PIM SPT", self.source, self.group)),
            input_interface: input_interface.to_string(),
            input_group: self.group,
            input_port: port,
            input_protocol: 17,
            input_source: Some(self.source), // (S,G) matches specific source
            outputs,
            egress: EgressMode::Republish,
            ttl_policy: TtlPolicy::Decrement,
            source: RuleSource::Pim {
                tree_type: PimTreeType::SG,
                created_at: self.created_at.elapsed().as_secs().saturating_add(
                    std::time::SystemTime::now()
                        .duration_since(std::time::UNIX_EPOCH)
                        .unwrap_or_default()
                        .as_secs()
                        .saturating_sub(self.created_at.elapsed().as_secs()),
                ),
            },
        }]
    }
}

impl From<&SGState> for SGRoute {
    fn from(state: &SGState) -> Self {
        Self {
            source: state.source,
            group: state.group,
            upstream_interface: state.upstream_interface.clone(),
            downstream_interfaces: state.downstream_interfaces.clone(),
            spt_bit: state.spt_bit,
            created_at: state.created_at,
            expires_at: state.expires_at,
        }
    }
}

/// IGMP group membership on an interface
#[derive(Debug, Clone)]
pub struct IgmpMembership {
    /// Multicast group address
    pub group: Ipv4Addr,
    /// When this membership expires
    pub expires_at: Instant,
    /// IP address of the last host that reported membership
    pub last_reporter: Option<Ipv4Addr>,
}

/// Multicast Routing Information Base (MRIB)
///
/// Unified table for static rules and protocol-learned routes.
/// Provides methods to merge different route sources and compile
/// forwarding rules for the data plane.
#[derive(Debug, Default)]
pub struct MulticastRib {
    /// Static forwarding rules (from config/CLI), keyed by rule_id
    pub static_rules: HashMap<String, ForwardingRule>,

    /// PIM-learned (*,G) entries, keyed by group address
    pub star_g_routes: HashMap<Ipv4Addr, StarGRoute>,

    /// PIM-learned (S,G) entries, keyed by (source, group) tuple
    pub sg_routes: HashMap<(Ipv4Addr, Ipv4Addr), SGRoute>,

    /// IGMP group membership per interface, keyed by interface name
    /// Value is a map of group -> membership info
    pub igmp_membership: HashMap<String, HashMap<Ipv4Addr, IgmpMembership>>,
}

impl MulticastRib {
    /// Create a new empty MRIB
    pub fn new() -> Self {
        Self::default()
    }

    /// Add or update a static rule
    pub fn add_static_rule(&mut self, rule: ForwardingRule) {
        self.static_rules.insert(rule.rule_id.clone(), rule);
    }

    /// Remove a static rule by ID
    pub fn remove_static_rule(&mut self, rule_id: &str) -> Option<ForwardingRule> {
        self.static_rules.remove(rule_id)
    }

    /// Get a static rule by ID
    pub fn get_static_rule(&self, rule_id: &str) -> Option<&ForwardingRule> {
        self.static_rules.get(rule_id)
    }

    /// Add or update a (*,G) route
    pub fn add_star_g_route(&mut self, route: StarGRoute) {
        self.star_g_routes.insert(route.group, route);
    }

    /// Get a (*,G) route
    pub fn get_star_g_route(&self, group: Ipv4Addr) -> Option<&StarGRoute> {
        self.star_g_routes.get(&group)
    }

    /// Get a mutable (*,G) route
    pub fn get_star_g_route_mut(&mut self, group: Ipv4Addr) -> Option<&mut StarGRoute> {
        self.star_g_routes.get_mut(&group)
    }

    /// Remove a (*,G) route
    pub fn remove_star_g_route(&mut self, group: Ipv4Addr) -> Option<StarGRoute> {
        self.star_g_routes.remove(&group)
    }

    /// Add or update an (S,G) route
    pub fn add_sg_route(&mut self, route: SGRoute) {
        self.sg_routes.insert((route.source, route.group), route);
    }

    /// Get an (S,G) route
    pub fn get_sg_route(&self, source: Ipv4Addr, group: Ipv4Addr) -> Option<&SGRoute> {
        self.sg_routes.get(&(source, group))
    }

    /// Get a mutable (S,G) route
    pub fn get_sg_route_mut(&mut self, source: Ipv4Addr, group: Ipv4Addr) -> Option<&mut SGRoute> {
        self.sg_routes.get_mut(&(source, group))
    }

    /// Remove an (S,G) route
    pub fn remove_sg_route(&mut self, source: Ipv4Addr, group: Ipv4Addr) -> Option<SGRoute> {
        self.sg_routes.remove(&(source, group))
    }

    /// Add IGMP membership for a group on an interface
    pub fn add_igmp_membership(
        &mut self,
        interface: &str,
        group: Ipv4Addr,
        membership: IgmpMembership,
    ) {
        self.igmp_membership
            .entry(interface.to_string())
            .or_default()
            .insert(group, membership);
    }

    /// Remove IGMP membership for a group on an interface
    pub fn remove_igmp_membership(
        &mut self,
        interface: &str,
        group: Ipv4Addr,
    ) -> Option<IgmpMembership> {
        self.igmp_membership
            .get_mut(interface)
            .and_then(|groups| groups.remove(&group))
    }

    /// Get all interfaces with IGMP membership for a group
    pub fn get_igmp_interfaces_for_group(&self, group: Ipv4Addr) -> Vec<String> {
        self.igmp_membership
            .iter()
            .filter(|(_, groups)| groups.contains_key(&group))
            .map(|(iface, _)| iface.clone())
            .collect()
    }

    /// Check if there's a static rule for a specific (interface, group, port) tuple
    pub fn has_static_rule_for(&self, interface: &str, group: Ipv4Addr, port: u16) -> bool {
        self.static_rules.values().any(|r| {
            r.input_interface == interface && r.input_group == group && r.input_port == port
        })
    }

    /// Check if there's any static rule for a group (any interface/port)
    pub fn has_static_rule_for_group(&self, group: Ipv4Addr) -> bool {
        self.static_rules.values().any(|r| r.input_group == group)
    }

    /// Compile all routes into forwarding rules for distribution to workers.
    ///
    /// This merges static rules with PIM and IGMP learned routes using union semantics:
    /// - Static rule outputs + IGMP-joined interfaces
    /// - Static rule outputs + PIM downstream interfaces
    /// - (S,G) is more specific than (*,G) for the same group
    ///
    /// The `pim_interfaces` parameter specifies which interfaces are PIM-enabled.
    /// The `local_rp_address` is this router's RP address (if it is an RP).
    ///
    /// When this router is the RP for a (*,G) route (route.rp == local_rp_address),
    /// forwarding rules are generated for each PIM interface as a potential input
    /// interface, since multicast traffic can arrive from any direction when at the RP.
    ///
    /// The resulting rules can be sent to workers via SyncRules command.
    pub fn compile_forwarding_rules_with_pim_interfaces(
        &self,
        pim_interfaces: &HashSet<String>,
        local_rp_address: Option<std::net::Ipv4Addr>,
    ) -> Vec<ForwardingRule> {
        // Static rules keep their identity: two static rules can differ only by
        // input_source (per-source relay), so they are not deduplicated below.
        let mut static_rules = Vec::with_capacity(self.static_rules.len());
        let mut rules = Vec::new();

        // Build a map of group -> IGMP-learned interfaces for efficient lookup
        let mut igmp_interfaces_by_group: HashMap<Ipv4Addr, HashSet<String>> = HashMap::new();
        for (interface, groups) in &self.igmp_membership {
            for group in groups.keys() {
                igmp_interfaces_by_group
                    .entry(*group)
                    .or_default()
                    .insert(interface.clone());
            }
        }

        // Whether this router is the RP of a (*,G) route:
        // 1. Explicit: local_rp_address matches route.rp (config has rp_address set)
        // 2. Fallback: upstream is "lo" (RPF lookup returned loopback, meaning RP is local)
        let is_local_rp = |route: &StarGRoute| {
            local_rp_address == Some(route.rp) || route.upstream_interface.as_deref() == Some("lo")
        };

        // The TTL of the learned outputs of a group. The RP relays no copy.
        let copy_ttl = |group: &Ipv4Addr| match self.star_g_routes.get(group) {
            Some(route) if is_local_rp(route) => NO_COPY_TTL,
            _ => FIRST_COPY_TTL,
        };

        // 1. Add all static rules, merging IGMP and PIM (*,G) interfaces into outputs
        for rule in self.static_rules.values() {
            let mut rule = rule.clone();

            // An Encap or Decap output is a tunnel endpoint, not a multicast
            // interface, so a protocol-learned interface is no output for it.
            if matches!(rule.egress, EgressMode::Encap { .. } | EgressMode::Decap) {
                static_rules.push(rule);
                continue;
            }

            // When PIM routes the group, a copy can come back through another
            // router. Otherwise a learned output has the configured TTL, as
            // the outputs of the rule.
            let star_g_route = self.star_g_routes.get(&rule.input_group);
            let learned_ttl = star_g_route.map(|_| copy_ttl(&rule.input_group));

            // Check if there are IGMP-learned interfaces for this group
            if let Some(igmp_interfaces) = igmp_interfaces_by_group.get(&rule.input_group) {
                // Add IGMP interfaces that aren't already in outputs
                for igmp_iface in igmp_interfaces {
                    // Don't add the input interface as an output (would create a loop)
                    if igmp_iface == &rule.input_interface {
                        continue;
                    }

                    // Check if this interface is already in outputs
                    let already_present = rule
                        .outputs
                        .iter()
                        .any(|o| *o.interface == **igmp_iface && o.group == rule.input_group);

                    if !already_present {
                        rule.outputs.push(OutputDestination {
                            group: rule.input_group,
                            port: rule.input_port,
                            interface: Arc::from(igmp_iface.as_str()),
                            ttl: learned_ttl,
                            source_ip: None,
                            dst_mac: None,
                        });
                    }
                }
            }

            // Merge PIM (*,G) downstream interfaces into static rule outputs (additive)
            // This allows protocol-learned receivers to extend static rule forwarding
            if let Some(star_g_route) = star_g_route {
                for downstream_iface in &star_g_route.downstream_interfaces {
                    // Don't add the input interface as an output (would create a loop)
                    if downstream_iface == &rule.input_interface {
                        continue;
                    }

                    // Check if this interface is already in outputs
                    let already_present = rule
                        .outputs
                        .iter()
                        .any(|o| *o.interface == **downstream_iface);

                    if !already_present {
                        rule.outputs.push(OutputDestination {
                            group: rule.input_group,
                            port: rule.input_port,
                            interface: Arc::from(downstream_iface.as_str()),
                            ttl: learned_ttl,
                            source_ip: None,
                            dst_mac: None,
                        });
                    }
                }
            }

            static_rules.push(rule);
        }

        // 2. Add PIM (S,G) routes, merging IGMP interfaces
        // These are source-specific and don't conflict with static rules
        // (static rules typically don't have input_source set)
        for sg_route in self.sg_routes.values() {
            // Use the upstream interface as input, if set
            if let Some(ref upstream) = sg_route.upstream_interface {
                // Create a mutable copy to merge IGMP interfaces
                let mut route = sg_route.clone();

                // Add IGMP-learned interfaces for this group
                if let Some(igmp_interfaces) = igmp_interfaces_by_group.get(&route.group) {
                    for igmp_iface in igmp_interfaces {
                        // Don't add the upstream interface as downstream
                        if igmp_iface != upstream {
                            route.downstream_interfaces.insert(igmp_iface.clone());
                        }
                    }
                }

                // A received Join can make the upstream interface a
                // downstream. It is not an output: RFC 7761 §4.2 removes the
                // incoming interface from the outgoing interface list.
                route.downstream_interfaces.remove(upstream);

                // For now, use port 0 as placeholder - will be refined when
                // we integrate with actual PIM state machine
                let port = 0;
                let mut sg_rules = route.to_forwarding_rules(upstream, port);
                rules.append(&mut sg_rules);
            }
        }

        // 3. Add PIM (*,G) routes, merging IGMP interfaces
        // Note: (*,G) downstream interfaces are also merged into static rules above,
        // so protocol-learned receivers extend static rule forwarding (additive semantics).
        // The (*,G) route is still created here for its own upstream interface.
        for star_g_route in self.star_g_routes.values() {
            if let Some(ref upstream) = star_g_route.upstream_interface {
                // Create a mutable copy to merge IGMP interfaces
                let mut route = star_g_route.clone();

                // Add IGMP-learned interfaces for this group
                if let Some(igmp_interfaces) = igmp_interfaces_by_group.get(&route.group) {
                    for igmp_iface in igmp_interfaces {
                        // Don't add the upstream interface as downstream
                        if igmp_iface != upstream {
                            route.downstream_interfaces.insert(igmp_iface.clone());
                        }
                    }
                }

                let port = 0;

                // Check if this router is the RP for this (*,G) route.
                // When we ARE the RP, traffic can arrive from any PIM-enabled interface
                // and needs to be forwarded to downstream receivers.
                if is_local_rp(star_g_route) && !pim_interfaces.is_empty() {
                    // We are the RP - generate rules for each PIM interface as input
                    for pim_iface in pim_interfaces {
                        // Create rule with this PIM interface as input, but exclude it
                        // from outputs (no hairpin forwarding)
                        let outputs_without_input: HashSet<String> = route
                            .downstream_interfaces
                            .iter()
                            .filter(|&iface| iface != pim_iface)
                            .cloned()
                            .collect();

                        if outputs_without_input.is_empty() {
                            continue;
                        }

                        // Create a temporary route with filtered outputs
                        let mut route_for_iface = route.clone();
                        route_for_iface.downstream_interfaces = outputs_without_input;

                        let mut iface_rules = route_for_iface.to_forwarding_rules(pim_iface, port);
                        rules.append(&mut iface_rules);
                    }
                } else {
                    // Not the RP - use the upstream interface directly. It is
                    // not an output (RFC 7761 §4.2).
                    route.downstream_interfaces.remove(upstream);
                    let mut star_g_rules = route.to_forwarding_rules(upstream, port);
                    rules.append(&mut star_g_rules);
                }
            }
        }

        // Note: IGMP membership without a matching static rule or PIM route is not
        // converted to forwarding rules here. Such "orphan" IGMP state would require
        // upstream routing configuration (e.g., PIM join towards RP) to be useful,
        // which is handled separately by the PIM state machine when it observes
        // new IGMP memberships.

        for rule in &mut rules {
            let ttl = copy_ttl(&rule.input_group);
            for output in &mut rule.outputs {
                output.ttl = Some(ttl);
            }
        }

        static_rules.extend(merge_learned_rules(rules));
        static_rules
    }

    /// Compile forwarding rules without PIM interface expansion.
    ///
    /// This is a convenience method for backward compatibility. For proper RP behavior,
    /// use `compile_forwarding_rules_with_pim_interfaces` instead.
    pub fn compile_forwarding_rules(&self) -> Vec<ForwardingRule> {
        self.compile_forwarding_rules_with_pim_interfaces(&HashSet::new(), None)
    }

    /// Filter forwarding rules to only those relevant for a specific interface.
    ///
    /// This is used when distributing rules to workers - each worker only needs
    /// rules where `input_interface` matches its bound interface.
    pub fn filter_rules_for_interface(&self, interface: &str) -> Vec<ForwardingRule> {
        self.compile_forwarding_rules()
            .into_iter()
            .filter(|r| r.input_interface == interface)
            .collect()
    }

    /// Get all unique input interfaces from the routing table
    pub fn get_input_interfaces(&self) -> HashSet<String> {
        let mut interfaces = HashSet::new();

        for rule in self.static_rules.values() {
            interfaces.insert(rule.input_interface.clone());
        }

        for star_g in self.star_g_routes.values() {
            if let Some(ref upstream) = star_g.upstream_interface {
                interfaces.insert(upstream.clone());
            }
        }

        for sg in self.sg_routes.values() {
            if let Some(ref upstream) = sg.upstream_interface {
                interfaces.insert(upstream.clone());
            }
        }

        interfaces
    }

    /// Clean up expired entries (IGMP memberships, PIM routes)
    pub fn cleanup_expired(&mut self, now: Instant) {
        // Clean up expired IGMP memberships
        for groups in self.igmp_membership.values_mut() {
            groups.retain(|_, membership| membership.expires_at > now);
        }
        // Remove interfaces with no memberships
        self.igmp_membership.retain(|_, groups| !groups.is_empty());

        // Clean up expired (*,G) routes
        self.star_g_routes
            .retain(|_, route| route.expires_at.is_none_or(|expires| expires > now));

        // Clean up expired (S,G) routes
        self.sg_routes
            .retain(|_, route| route.expires_at.is_none_or(|expires| expires > now));
    }

    /// Get summary statistics about the routing table
    pub fn stats(&self) -> MribStats {
        MribStats {
            static_rules: self.static_rules.len(),
            star_g_routes: self.star_g_routes.len(),
            sg_routes: self.sg_routes.len(),
            igmp_memberships: self.igmp_membership.values().map(|g| g.len()).sum(),
            igmp_interfaces: self.igmp_membership.len(),
        }
    }
}

/// Statistics about the MRIB
#[derive(Debug, Clone, Default)]
pub struct MribStats {
    /// Number of static forwarding rules
    pub static_rules: usize,
    /// Number of (*,G) PIM routes
    pub star_g_routes: usize,
    /// Number of (S,G) PIM routes
    pub sg_routes: usize,
    /// Total number of IGMP group memberships
    pub igmp_memberships: usize,
    /// Number of interfaces with IGMP memberships
    pub igmp_interfaces: usize,
}

/// The rules to send, from the rules of the (S,G) and (*,G) routes.
///
/// A worker uses one rule for a packet: the rule for its sender, or else the
/// rule for any sender. So an (S,G) rule also gets the outputs of the (*,G)
/// rule for the same input (as inherited_olist in RFC 7761, but only for one
/// input and without the (S,G,rpt) state). An (S,G) rule without an output of
/// its own does the same as the (*,G) rule and is left out, so an RP does not
/// need a rule for each sender.
fn merge_learned_rules(rules: Vec<ForwardingRule>) -> Vec<ForwardingRule> {
    let (mut one_sender, mut any_sender): (Vec<_>, Vec<_>) =
        rules.into_iter().partition(|r| r.input_source.is_some());

    // A route makes at most one rule for an input interface.
    let any_sender_on: HashMap<(&str, Ipv4Addr), &ForwardingRule> = any_sender
        .iter()
        .map(|r| ((r.input_interface.as_str(), r.input_group), r))
        .collect();
    one_sender.retain_mut(|rule| {
        let input = (rule.input_interface.as_str(), rule.input_group);
        let Some(any) = any_sender_on.get(&input) else {
            return true;
        };
        let missing_in = |outputs: &[OutputDestination], output: &OutputDestination| {
            !outputs.iter().any(|o| o.interface == output.interface)
        };
        let has_own_output = rule.outputs.iter().any(|o| missing_in(&any.outputs, o));
        let inherited = any.outputs.iter().filter(|o| missing_in(&rule.outputs, o));
        let inherited: Vec<_> = inherited.cloned().collect();
        rule.outputs.extend(inherited);
        has_own_output
    });

    any_sender.append(&mut one_sender);
    any_sender
}

#[cfg(test)]
mod tests {
    use super::*;

    fn create_test_static_rule(
        id: &str,
        interface: &str,
        group: &str,
        port: u16,
    ) -> ForwardingRule {
        ForwardingRule {
            rule_id: id.to_string(),
            name: Some(format!("Test rule {}", id)),
            input_interface: interface.to_string(),
            input_group: group.parse().unwrap(),
            input_port: port,
            input_protocol: 17,
            input_source: None,
            outputs: vec![OutputDestination {
                group: group.parse().unwrap(),
                port,
                interface: "eth1".into(),
                ttl: None,
                source_ip: None,
                dst_mac: None,
            }],
            egress: EgressMode::Republish,
            ttl_policy: TtlPolicy::Decrement,
            source: RuleSource::Static,
        }
    }

    #[test]
    fn test_mrib_new() {
        let mrib = MulticastRib::new();
        assert!(mrib.static_rules.is_empty());
        assert!(mrib.star_g_routes.is_empty());
        assert!(mrib.sg_routes.is_empty());
        assert!(mrib.igmp_membership.is_empty());
    }

    #[test]
    fn test_static_rule_crud() {
        let mut mrib = MulticastRib::new();

        let rule = create_test_static_rule("rule1", "eth0", "239.1.1.1", 5000);
        mrib.add_static_rule(rule.clone());

        assert_eq!(mrib.static_rules.len(), 1);
        assert!(mrib.get_static_rule("rule1").is_some());
        assert!(mrib.has_static_rule_for("eth0", "239.1.1.1".parse().unwrap(), 5000));
        assert!(mrib.has_static_rule_for_group("239.1.1.1".parse().unwrap()));

        let removed = mrib.remove_static_rule("rule1");
        assert!(removed.is_some());
        assert!(mrib.static_rules.is_empty());
    }

    #[test]
    fn test_star_g_route() {
        let mut mrib = MulticastRib::new();

        let mut route = StarGRoute::new("239.2.2.2".parse().unwrap(), "10.0.0.1".parse().unwrap());
        route.upstream_interface = Some("eth0".to_string());
        route.add_downstream("eth1");
        route.add_downstream("eth2");

        mrib.add_star_g_route(route);

        let retrieved = mrib.get_star_g_route("239.2.2.2".parse().unwrap());
        assert!(retrieved.is_some());
        let r = retrieved.unwrap();
        assert_eq!(r.downstream_interfaces.len(), 2);
        assert!(r.has_downstream());
    }

    #[test]
    fn test_sg_route() {
        let mut mrib = MulticastRib::new();

        let mut route = SGRoute::new("10.0.0.5".parse().unwrap(), "239.3.3.3".parse().unwrap());
        route.upstream_interface = Some("eth0".to_string());
        route.add_downstream("eth1");

        mrib.add_sg_route(route);

        let retrieved =
            mrib.get_sg_route("10.0.0.5".parse().unwrap(), "239.3.3.3".parse().unwrap());
        assert!(retrieved.is_some());
        let r = retrieved.unwrap();
        assert_eq!(r.source, "10.0.0.5".parse::<Ipv4Addr>().unwrap());
        assert!(r.has_downstream());
    }

    #[test]
    fn test_igmp_membership() {
        let mut mrib = MulticastRib::new();

        let membership = IgmpMembership {
            group: "239.4.4.4".parse().unwrap(),
            expires_at: Instant::now() + std::time::Duration::from_secs(260),
            last_reporter: Some("192.168.1.100".parse().unwrap()),
        };

        mrib.add_igmp_membership("eth1", "239.4.4.4".parse().unwrap(), membership);

        let interfaces = mrib.get_igmp_interfaces_for_group("239.4.4.4".parse().unwrap());
        assert_eq!(interfaces, vec!["eth1"]);

        // Add another interface
        let membership2 = IgmpMembership {
            group: "239.4.4.4".parse().unwrap(),
            expires_at: Instant::now() + std::time::Duration::from_secs(260),
            last_reporter: Some("192.168.2.100".parse().unwrap()),
        };
        mrib.add_igmp_membership("eth2", "239.4.4.4".parse().unwrap(), membership2);

        let interfaces = mrib.get_igmp_interfaces_for_group("239.4.4.4".parse().unwrap());
        assert_eq!(interfaces.len(), 2);
    }

    #[test]
    fn test_compile_forwarding_rules_static_only() {
        let mut mrib = MulticastRib::new();

        mrib.add_static_rule(create_test_static_rule("rule1", "eth0", "239.1.1.1", 5000));
        mrib.add_static_rule(create_test_static_rule("rule2", "eth0", "239.2.2.2", 5001));

        let rules = mrib.compile_forwarding_rules();
        assert_eq!(rules.len(), 2);
    }

    #[test]
    fn test_filter_rules_for_interface() {
        let mut mrib = MulticastRib::new();

        mrib.add_static_rule(create_test_static_rule("rule1", "eth0", "239.1.1.1", 5000));
        mrib.add_static_rule(create_test_static_rule("rule2", "eth1", "239.2.2.2", 5001));
        mrib.add_static_rule(create_test_static_rule("rule3", "eth0", "239.3.3.3", 5002));

        let eth0_rules = mrib.filter_rules_for_interface("eth0");
        assert_eq!(eth0_rules.len(), 2);
        assert!(eth0_rules.iter().all(|r| r.input_interface == "eth0"));

        let eth1_rules = mrib.filter_rules_for_interface("eth1");
        assert_eq!(eth1_rules.len(), 1);
    }

    #[test]
    fn test_get_input_interfaces() {
        let mut mrib = MulticastRib::new();

        mrib.add_static_rule(create_test_static_rule("rule1", "eth0", "239.1.1.1", 5000));
        mrib.add_static_rule(create_test_static_rule("rule2", "eth1", "239.2.2.2", 5001));

        let interfaces = mrib.get_input_interfaces();
        assert_eq!(interfaces.len(), 2);
        assert!(interfaces.contains("eth0"));
        assert!(interfaces.contains("eth1"));
    }

    #[test]
    fn test_star_g_to_forwarding_rules() {
        let mut route = StarGRoute::new("239.5.5.5".parse().unwrap(), "10.0.0.1".parse().unwrap());
        route.add_downstream("eth1");
        route.add_downstream("eth2");

        let rules = route.to_forwarding_rules("eth0", 5000);
        assert_eq!(rules.len(), 1);

        let rule = &rules[0];
        assert_eq!(rule.input_interface, "eth0");
        assert_eq!(rule.input_group, "239.5.5.5".parse::<Ipv4Addr>().unwrap());
        assert!(rule.input_source.is_none()); // (*,G) has no source filter
        assert_eq!(rule.outputs.len(), 2);
        assert!(matches!(
            rule.source,
            RuleSource::Pim {
                tree_type: PimTreeType::StarG,
                ..
            }
        ));
    }

    #[test]
    fn test_sg_to_forwarding_rules() {
        let mut route = SGRoute::new("10.0.0.5".parse().unwrap(), "239.6.6.6".parse().unwrap());
        route.add_downstream("eth1");

        let rules = route.to_forwarding_rules("eth0", 5000);
        assert_eq!(rules.len(), 1);

        let rule = &rules[0];
        assert_eq!(rule.input_interface, "eth0");
        assert_eq!(rule.input_group, "239.6.6.6".parse::<Ipv4Addr>().unwrap());
        assert_eq!(rule.input_source, Some("10.0.0.5".parse().unwrap())); // (S,G) has source filter
        assert!(matches!(
            rule.source,
            RuleSource::Pim {
                tree_type: PimTreeType::SG,
                ..
            }
        ));
    }

    #[test]
    fn test_mrib_stats() {
        let mut mrib = MulticastRib::new();

        mrib.add_static_rule(create_test_static_rule("rule1", "eth0", "239.1.1.1", 5000));
        mrib.add_star_g_route(StarGRoute::new(
            "239.2.2.2".parse().unwrap(),
            "10.0.0.1".parse().unwrap(),
        ));
        mrib.add_sg_route(SGRoute::new(
            "10.0.0.5".parse().unwrap(),
            "239.3.3.3".parse().unwrap(),
        ));

        let membership = IgmpMembership {
            group: "239.4.4.4".parse().unwrap(),
            expires_at: Instant::now() + std::time::Duration::from_secs(260),
            last_reporter: None,
        };
        mrib.add_igmp_membership("eth1", "239.4.4.4".parse().unwrap(), membership);

        let stats = mrib.stats();
        assert_eq!(stats.static_rules, 1);
        assert_eq!(stats.star_g_routes, 1);
        assert_eq!(stats.sg_routes, 1);
        assert_eq!(stats.igmp_memberships, 1);
        assert_eq!(stats.igmp_interfaces, 1);
    }

    #[test]
    fn test_cleanup_expired() {
        let mut mrib = MulticastRib::new();

        // Add an expired IGMP membership
        let expired_membership = IgmpMembership {
            group: "239.1.1.1".parse().unwrap(),
            expires_at: Instant::now() - std::time::Duration::from_secs(1),
            last_reporter: None,
        };
        mrib.add_igmp_membership("eth0", "239.1.1.1".parse().unwrap(), expired_membership);

        // Add a valid IGMP membership
        let valid_membership = IgmpMembership {
            group: "239.2.2.2".parse().unwrap(),
            expires_at: Instant::now() + std::time::Duration::from_secs(260),
            last_reporter: None,
        };
        mrib.add_igmp_membership("eth1", "239.2.2.2".parse().unwrap(), valid_membership);

        // Run cleanup
        mrib.cleanup_expired(Instant::now());

        // Expired should be gone, valid should remain
        assert!(!mrib.igmp_membership.contains_key("eth0"));
        assert!(mrib.igmp_membership.contains_key("eth1"));
    }

    #[test]
    fn test_igmp_merged_into_static_rule() {
        let mut mrib = MulticastRib::new();

        // Add a static rule for group 239.1.1.1 with output to eth1
        mrib.add_static_rule(create_test_static_rule("rule1", "eth0", "239.1.1.1", 5000));

        // Add IGMP membership for the same group on eth2
        let membership = IgmpMembership {
            group: "239.1.1.1".parse().unwrap(),
            expires_at: Instant::now() + std::time::Duration::from_secs(260),
            last_reporter: None,
        };
        mrib.add_igmp_membership("eth2", "239.1.1.1".parse().unwrap(), membership);

        // Compile rules - should include eth2 in outputs
        let rules = mrib.compile_forwarding_rules();
        assert_eq!(rules.len(), 1);

        let rule = &rules[0];
        assert_eq!(rule.outputs.len(), 2); // eth1 (static) + eth2 (IGMP)

        let output_interfaces: HashSet<&str> = rule.outputs.iter().map(|o| &*o.interface).collect();
        assert!(output_interfaces.contains("eth1"));
        assert!(output_interfaces.contains("eth2"));
    }

    #[test]
    fn test_igmp_not_added_as_output_on_input_interface() {
        let mut mrib = MulticastRib::new();

        // Add a static rule for group 239.1.1.1 on eth0 -> eth1
        mrib.add_static_rule(create_test_static_rule("rule1", "eth0", "239.1.1.1", 5000));

        // Add IGMP membership on the INPUT interface (eth0) - should NOT be added as output
        let membership = IgmpMembership {
            group: "239.1.1.1".parse().unwrap(),
            expires_at: Instant::now() + std::time::Duration::from_secs(260),
            last_reporter: None,
        };
        mrib.add_igmp_membership("eth0", "239.1.1.1".parse().unwrap(), membership);

        // Compile rules - eth0 should NOT be in outputs (would create loop)
        let rules = mrib.compile_forwarding_rules();
        assert_eq!(rules.len(), 1);

        let rule = &rules[0];
        assert_eq!(rule.outputs.len(), 1); // Only eth1, not eth0
        assert_eq!(&*rule.outputs[0].interface, "eth1");
    }

    #[test]
    fn test_igmp_not_duplicated_in_static_rule() {
        let mut mrib = MulticastRib::new();

        // Add a static rule that already outputs to eth1
        mrib.add_static_rule(create_test_static_rule("rule1", "eth0", "239.1.1.1", 5000));

        // Add IGMP membership on eth1 (same as existing output)
        let membership = IgmpMembership {
            group: "239.1.1.1".parse().unwrap(),
            expires_at: Instant::now() + std::time::Duration::from_secs(260),
            last_reporter: None,
        };
        mrib.add_igmp_membership("eth1", "239.1.1.1".parse().unwrap(), membership);

        // Compile rules - should NOT duplicate eth1
        let rules = mrib.compile_forwarding_rules();
        assert_eq!(rules.len(), 1);

        let rule = &rules[0];
        assert_eq!(rule.outputs.len(), 1); // Still just one output
        assert_eq!(&*rule.outputs[0].interface, "eth1");
    }

    #[test]
    fn test_igmp_merged_into_star_g_route() {
        let mut mrib = MulticastRib::new();

        // Add a (*,G) route with eth1 as downstream
        let mut route = StarGRoute::new("239.2.2.2".parse().unwrap(), "10.0.0.1".parse().unwrap());
        route.upstream_interface = Some("eth0".to_string());
        route.add_downstream("eth1");
        mrib.add_star_g_route(route);

        // Add IGMP membership on eth2
        let membership = IgmpMembership {
            group: "239.2.2.2".parse().unwrap(),
            expires_at: Instant::now() + std::time::Duration::from_secs(260),
            last_reporter: None,
        };
        mrib.add_igmp_membership("eth2", "239.2.2.2".parse().unwrap(), membership);

        // Compile rules - should include both eth1 and eth2 as outputs
        let rules = mrib.compile_forwarding_rules();
        assert_eq!(rules.len(), 1);

        let rule = &rules[0];
        assert_eq!(rule.outputs.len(), 2);

        let output_interfaces: HashSet<&str> = rule.outputs.iter().map(|o| &*o.interface).collect();
        assert!(output_interfaces.contains("eth1"));
        assert!(output_interfaces.contains("eth2"));
    }

    #[test]
    fn test_igmp_merged_into_sg_route() {
        let mut mrib = MulticastRib::new();

        // Add an (S,G) route with eth1 as downstream
        let mut route = SGRoute::new("10.0.0.5".parse().unwrap(), "239.3.3.3".parse().unwrap());
        route.upstream_interface = Some("eth0".to_string());
        route.add_downstream("eth1");
        mrib.add_sg_route(route);

        // Add IGMP membership on eth2
        let membership = IgmpMembership {
            group: "239.3.3.3".parse().unwrap(),
            expires_at: Instant::now() + std::time::Duration::from_secs(260),
            last_reporter: None,
        };
        mrib.add_igmp_membership("eth2", "239.3.3.3".parse().unwrap(), membership);

        // Compile rules - should include both eth1 and eth2 as outputs
        let rules = mrib.compile_forwarding_rules();
        assert_eq!(rules.len(), 1);

        let rule = &rules[0];
        assert_eq!(rule.outputs.len(), 2);

        let output_interfaces: HashSet<&str> = rule.outputs.iter().map(|o| &*o.interface).collect();
        assert!(output_interfaces.contains("eth1"));
        assert!(output_interfaces.contains("eth2"));
    }

    #[test]
    fn test_igmp_not_added_to_upstream_interface() {
        let mut mrib = MulticastRib::new();

        // Add a (*,G) route with eth0 as upstream
        let mut route = StarGRoute::new("239.2.2.2".parse().unwrap(), "10.0.0.1".parse().unwrap());
        route.upstream_interface = Some("eth0".to_string());
        route.add_downstream("eth1");
        mrib.add_star_g_route(route);

        // Add IGMP membership on upstream interface (eth0) - should NOT be added as downstream
        let membership = IgmpMembership {
            group: "239.2.2.2".parse().unwrap(),
            expires_at: Instant::now() + std::time::Duration::from_secs(260),
            last_reporter: None,
        };
        mrib.add_igmp_membership("eth0", "239.2.2.2".parse().unwrap(), membership);

        // Compile rules - eth0 should NOT be in outputs
        let rules = mrib.compile_forwarding_rules();
        assert_eq!(rules.len(), 1);

        let rule = &rules[0];
        assert_eq!(rule.outputs.len(), 1); // Only eth1
        assert_eq!(&*rule.outputs[0].interface, "eth1");
    }

    /// RFC 7761 §4.2: a Join received on the upstream interface makes it a
    /// downstream of the route, but not an output of the rule. A route
    /// whose only downstream is its upstream interface makes no rule.
    #[test]
    fn a_pim_downstream_on_the_upstream_interface_is_not_an_output() {
        let group: Ipv4Addr = "239.2.2.2".parse().unwrap();
        let source: Ipv4Addr = "10.9.0.7".parse().unwrap();
        let mut mrib = MulticastRib::new();
        let mut star_g = StarGRoute::new(group, "10.0.0.1".parse().unwrap());
        star_g.upstream_interface = Some("eth0".to_string());
        star_g.add_downstream("eth0");
        star_g.add_downstream("eth1");
        mrib.add_star_g_route(star_g);
        let mut sg = SGRoute::new(source, group);
        sg.upstream_interface = Some("eth2".to_string());
        sg.add_downstream("eth2");
        mrib.add_sg_route(sg);

        let rules = mrib.compile_forwarding_rules();
        assert_eq!(rules.len(), 1);
        assert_eq!(rules[0].input_interface, "eth0");
        let outputs: Vec<&str> = rules[0].outputs.iter().map(|o| &*o.interface).collect();
        assert_eq!(outputs, vec!["eth1"]);
    }

    #[test]
    fn test_igmp_multiple_interfaces_merged() {
        let mut mrib = MulticastRib::new();

        // Add a static rule
        mrib.add_static_rule(create_test_static_rule("rule1", "eth0", "239.1.1.1", 5000));

        // Add IGMP membership on multiple interfaces
        for iface in ["eth2", "eth3", "eth4"] {
            let membership = IgmpMembership {
                group: "239.1.1.1".parse().unwrap(),
                expires_at: Instant::now() + std::time::Duration::from_secs(260),
                last_reporter: None,
            };
            mrib.add_igmp_membership(iface, "239.1.1.1".parse().unwrap(), membership);
        }

        // Compile rules - should have 4 outputs (eth1 static + eth2,eth3,eth4 from IGMP)
        let rules = mrib.compile_forwarding_rules();
        assert_eq!(rules.len(), 1);

        let rule = &rules[0];
        assert_eq!(rule.outputs.len(), 4);

        let output_interfaces: HashSet<&str> = rule.outputs.iter().map(|o| &*o.interface).collect();
        assert!(output_interfaces.contains("eth1"));
        assert!(output_interfaces.contains("eth2"));
        assert!(output_interfaces.contains("eth3"));
        assert!(output_interfaces.contains("eth4"));
    }

    #[test]
    fn test_compile_rules_rp_case() {
        // Test that when this router is the RP for a (*,G) route,
        // forwarding rules are generated for each PIM interface as input
        let mut mrib = MulticastRib::new();

        // Create a (*,G) route where RP = 10.1.0.1
        let rp_addr: Ipv4Addr = "10.1.0.1".parse().unwrap();
        let mut route = StarGRoute::new("239.1.1.1".parse().unwrap(), rp_addr);
        // Set upstream to something (in real code this would be set by RPF lookup)
        route.upstream_interface = Some("veth_r".to_string());
        // Add downstream interface where receiver is
        route.add_downstream("veth_r");
        mrib.add_star_g_route(route);

        // PIM interfaces we're running on
        let mut pim_interfaces = HashSet::new();
        pim_interfaces.insert("veth_s_p".to_string());
        pim_interfaces.insert("veth_r".to_string());

        // Case 1: We ARE the RP (local_rp_address matches route.rp)
        let rules =
            mrib.compile_forwarding_rules_with_pim_interfaces(&pim_interfaces, Some(rp_addr));

        // Should generate a rule with input=veth_s_p and output=veth_r
        // (traffic from source arrives on veth_s_p, forwards to receiver on veth_r)
        assert_eq!(
            rules.len(),
            1,
            "Expected 1 rule for RP case, got {}",
            rules.len()
        );
        let rule = &rules[0];
        assert_eq!(rule.input_interface, "veth_s_p");
        assert_eq!(rule.outputs.len(), 1);
        assert_eq!(&*rule.outputs[0].interface, "veth_r");

        // Case 2: We are NOT the RP (different local_rp_address)
        let other_rp: Ipv4Addr = "10.2.0.1".parse().unwrap();
        let rules_not_rp =
            mrib.compile_forwarding_rules_with_pim_interfaces(&pim_interfaces, Some(other_rp));

        // The only downstream is the upstream interface, which is not an
        // output (RFC 7761 §4.2): no rule.
        assert!(
            rules_not_rp.is_empty(),
            "Expected no rule for non-RP case, got {:?}",
            rules_not_rp
        );
    }

    #[test]
    fn test_compile_rules_rp_multiple_downstreams() {
        // Test RP case with multiple downstream interfaces
        let mut mrib = MulticastRib::new();

        let rp_addr: Ipv4Addr = "10.1.0.1".parse().unwrap();
        let mut route = StarGRoute::new("239.1.1.1".parse().unwrap(), rp_addr);
        route.upstream_interface = Some("veth_r".to_string());
        route.add_downstream("veth_r");
        route.add_downstream("veth_r2"); // Second receiver interface
        mrib.add_star_g_route(route);

        let mut pim_interfaces = HashSet::new();
        pim_interfaces.insert("veth_s_p".to_string());
        pim_interfaces.insert("veth_r".to_string());
        pim_interfaces.insert("veth_r2".to_string());

        let rules =
            mrib.compile_forwarding_rules_with_pim_interfaces(&pim_interfaces, Some(rp_addr));

        // Should generate rules for each PIM interface as input (except when outputs would be empty)
        // - veth_s_p as input -> outputs: veth_r, veth_r2 (2 outputs)
        // - veth_r as input -> outputs: veth_r2 (1 output, veth_r excluded)
        // - veth_r2 as input -> outputs: veth_r (1 output, veth_r2 excluded)
        assert_eq!(
            rules.len(),
            3,
            "Expected 3 rules for RP case with 3 PIM interfaces"
        );

        // Verify each rule has correct input/output relationships
        for rule in &rules {
            // Output should never contain the input interface
            for output in &rule.outputs {
                assert_ne!(
                    &*output.interface,
                    rule.input_interface.as_str(),
                    "Output {} should not equal input {}",
                    output.interface,
                    rule.input_interface
                );
            }
        }
    }

    #[test]
    fn test_compile_rules_rp_fallback_loopback() {
        // Test that RP is detected when upstream=lo (fallback case)
        // This happens when config has static_rp but NOT rp_address
        let mut mrib = MulticastRib::new();

        let rp_addr: Ipv4Addr = "10.1.0.1".parse().unwrap();
        let mut route = StarGRoute::new("239.1.1.1".parse().unwrap(), rp_addr);
        // When the RP is a local address, RPF lookup returns "lo"
        route.upstream_interface = Some("lo".to_string());
        route.add_downstream("veth_r");
        mrib.add_star_g_route(route);

        let mut pim_interfaces = HashSet::new();
        pim_interfaces.insert("veth_s".to_string());
        pim_interfaces.insert("veth_r".to_string());

        // Case: local_rp_address is None (user didn't set rp_address in config)
        // but upstream=lo should trigger RP expansion
        let rules = mrib.compile_forwarding_rules_with_pim_interfaces(&pim_interfaces, None);

        // Should still generate rules for PIM interfaces (fallback detection via upstream=lo)
        // - veth_s as input -> outputs: veth_r (1 rule)
        // - veth_r as input -> outputs: [] (skipped, only downstream is veth_r itself)
        assert_eq!(
            rules.len(),
            1,
            "Expected 1 rule for RP fallback case (veth_r as input is skipped)"
        );

        // Verify the rule has input=veth_s and output=veth_r
        let rule = &rules[0];
        assert_eq!(rule.input_interface, "veth_s");
        assert_eq!(rule.outputs.len(), 1);
        assert_eq!(&*rule.outputs[0].interface, "veth_r");
    }

    #[test]
    fn test_dedup_star_g_and_sg_routes_same_group() {
        // Test that when both (*,G) and (S,G) routes exist for the same group,
        // and the router is the RP, duplicate rules are deduplicated.
        // Both routes generate a rule for the same input interface. The (S,G) rule
        // has no output of its own, so only the (*,G) rule is necessary.
        let mut mrib = MulticastRib::new();

        let rp_addr: Ipv4Addr = "10.1.0.1".parse().unwrap();
        let source_addr: Ipv4Addr = "10.0.0.1".parse().unwrap();
        let group: Ipv4Addr = "239.1.1.1".parse().unwrap();

        // Add (*,G) route - when we're RP, this generates rules for each PIM interface
        let mut star_g = StarGRoute::new(group, rp_addr);
        star_g.upstream_interface = Some("veth_s".to_string());
        star_g.add_downstream("veth_r");
        mrib.add_star_g_route(star_g);

        // Add (S,G) route - this also generates a rule for upstream interface
        let mut sg = SGRoute::new(source_addr, group);
        sg.upstream_interface = Some("veth_s".to_string());
        sg.add_downstream("veth_r");
        mrib.add_sg_route(sg);

        // PIM interfaces
        let mut pim_interfaces = HashSet::new();
        pim_interfaces.insert("veth_s".to_string());
        pim_interfaces.insert("veth_r".to_string());

        // Compile with RP expansion - both routes would generate rules for veth_s
        let rules =
            mrib.compile_forwarding_rules_with_pim_interfaces(&pim_interfaces, Some(rp_addr));

        // Should be deduplicated: only one rule per (interface, group, port) tuple
        // veth_s -> veth_r (deduplicated from both (*,G) and (S,G))
        // veth_r -> [] (skipped, output would be empty after excluding input)
        assert_eq!(
            rules.len(),
            1,
            "Expected 1 deduplicated rule, got {}: {:?}",
            rules.len(),
            rules
                .iter()
                .map(|r| format!("{}:{}", r.input_interface, r.input_group))
                .collect::<Vec<_>>()
        );

        let rule = &rules[0];
        assert_eq!(rule.input_interface, "veth_s");
        assert_eq!(rule.input_group, group);
        assert_eq!(rule.outputs.len(), 1);
        assert_eq!(&*rule.outputs[0].interface, "veth_r");

        // The rule is for any sender: the (*,G) route relays them all
        assert_eq!(rule.input_source, None);
    }

    /// The sender and the sorted output interfaces of each rule, sorted.
    fn senders_and_outputs(rules: &[ForwardingRule]) -> Vec<(Option<Ipv4Addr>, Vec<&str>)> {
        let mut all: Vec<_> = rules
            .iter()
            .map(|r| {
                let mut outputs: Vec<&str> = r.outputs.iter().map(|o| &*o.interface).collect();
                outputs.sort_unstable();
                (r.input_source, outputs)
            })
            .collect();
        all.sort();
        all
    }

    /// Two (S,G) routes with one input interface make two rules. One rule
    /// with the sender of only one of them would lose the other sender.
    #[test]
    fn two_senders_of_a_group_on_one_interface_have_their_own_rules() {
        let group = Ipv4Addr::new(239, 1, 1, 1);
        let senders = [Ipv4Addr::new(10, 0, 0, 1), Ipv4Addr::new(10, 0, 0, 3)];
        let mut mrib = MulticastRib::new();
        for (sender, output) in senders.into_iter().zip(["eth1", "eth2"]) {
            let mut sg = SGRoute::new(sender, group);
            sg.upstream_interface = Some("eth0".to_string());
            sg.add_downstream(output);
            mrib.add_sg_route(sg);
        }

        assert_eq!(
            senders_and_outputs(&mrib.compile_forwarding_rules()),
            [
                (Some(senders[0]), vec!["eth1"]),
                (Some(senders[1]), vec!["eth2"])
            ]
        );
    }

    /// With a (*,G) route for the same input, a sender that has an output of
    /// its own keeps its rule, which also has the outputs of the (*,G) rule.
    /// A sender without one needs no rule: the (*,G) rule relays it.
    #[test]
    fn a_sender_has_its_own_rule_only_for_an_output_of_its_own() {
        let group = Ipv4Addr::new(239, 1, 1, 1);
        let with_own_output = Ipv4Addr::new(10, 0, 0, 1);
        let without = Ipv4Addr::new(10, 0, 0, 3);
        let mut mrib = MulticastRib::new();
        let mut star_g = StarGRoute::new(group, Ipv4Addr::new(10, 1, 0, 1));
        star_g.upstream_interface = Some("eth0".to_string());
        star_g.add_downstream("eth1");
        mrib.add_star_g_route(star_g);
        for (sender, output) in [(with_own_output, "eth2"), (without, "eth1")] {
            let mut sg = SGRoute::new(sender, group);
            sg.upstream_interface = Some("eth0".to_string());
            sg.add_downstream(output);
            mrib.add_sg_route(sg);
        }

        assert_eq!(
            senders_and_outputs(&mrib.compile_forwarding_rules()),
            [
                (None, vec!["eth1"]),
                (Some(with_own_output), vec!["eth1", "eth2"])
            ]
        );
    }

    /// As at an RP: the (S,G) route has an output of the (*,G) route, and one
    /// of its own from an (S,G) Join. Its rule has each of them one time, and
    /// no output of another group.
    #[test]
    fn a_shared_output_is_in_the_rule_of_a_sender_one_time() {
        let sender = Ipv4Addr::new(10, 0, 0, 1);
        let groups = [1, 2].map(|last| Ipv4Addr::new(239, 1, 1, last));
        let mut mrib = MulticastRib::new();
        for (group, shared) in groups.into_iter().zip(["eth1", "eth3"]) {
            let mut star_g = StarGRoute::new(group, Ipv4Addr::new(10, 1, 0, 1));
            star_g.upstream_interface = Some("eth0".to_string());
            star_g.add_downstream(shared);
            mrib.add_star_g_route(star_g);
            let mut sg = SGRoute::new(sender, group);
            sg.upstream_interface = Some("eth0".to_string());
            sg.add_downstream(shared);
            sg.add_downstream("eth2");
            mrib.add_sg_route(sg);
        }

        let (first, second): (Vec<_>, Vec<_>) = mrib
            .compile_forwarding_rules()
            .into_iter()
            .partition(|r| r.input_group == groups[0]);
        assert_eq!(
            senders_and_outputs(&first),
            [(None, vec!["eth1"]), (Some(sender), vec!["eth1", "eth2"])]
        );
        assert_eq!(
            senders_and_outputs(&second),
            [(None, vec!["eth3"]), (Some(sender), vec!["eth2", "eth3"])]
        );
    }

    /// The TTL of each output, for each input interface. Here `hosts` has IGMP
    /// members of the group, and `joined` has a PIM Join.
    fn ttls_of_outputs(
        mrib: &MulticastRib,
        local_rp: Option<Ipv4Addr>,
    ) -> Vec<(String, String, Option<u8>)> {
        let pim = HashSet::from(["hosts", "up"].map(String::from));
        let rules = mrib.compile_forwarding_rules_with_pim_interfaces(&pim, local_rp);
        let mut ttls: Vec<_> = rules
            .iter()
            .flat_map(|r| r.outputs.iter().map(move |o| (r, o)))
            .map(|(r, o)| (r.input_interface.clone(), o.interface.to_string(), o.ttl))
            .collect();
        ttls.sort();
        ttls
    }

    /// The outputs that PIM makes or IGMP adds count the relays of a copy, for
    /// a group that PIM routes. The outputs of an operator do not. The RP
    /// relays no copy.
    #[test]
    fn the_outputs_of_a_group_that_pim_routes_count_relays() {
        let group: Ipv4Addr = "239.1.1.1".parse().unwrap();
        let rp: Ipv4Addr = "10.0.0.1".parse().unwrap();
        let other_rp: Ipv4Addr = "10.0.0.2".parse().unwrap();
        let owned = |outputs: &[(&str, &str, Option<u8>)]| {
            let owned = outputs
                .iter()
                .map(|(i, o, t)| (i.to_string(), o.to_string(), *t));
            owned.collect::<Vec<_>>()
        };

        let mut mrib = MulticastRib::new();
        mrib.add_static_rule(create_test_static_rule("1", "in", "239.1.1.1", 5000));
        mrib.add_static_rule(create_test_static_rule("2", "joined", "239.1.1.1", 5000));
        let membership = IgmpMembership {
            group,
            expires_at: Instant::now() + std::time::Duration::from_secs(260),
            last_reporter: None,
        };
        mrib.add_igmp_membership("hosts", group, membership);
        let without_pim = [
            ("in", "eth1", None),
            ("in", "hosts", None),
            ("joined", "eth1", None),
            ("joined", "hosts", None),
        ];
        assert_eq!(ttls_of_outputs(&mrib, Some(rp)), owned(&without_pim));

        let mut route = StarGRoute::new(group, rp);
        route.upstream_interface = Some("up".to_string());
        route.add_downstream("joined");
        mrib.add_star_g_route(route.clone());
        for (sender, upstream) in [("10.0.0.5", "source"), ("10.0.0.6", "joined")] {
            let mut route = SGRoute::new(sender.parse().unwrap(), group);
            route.upstream_interface = Some(upstream.to_string());
            route.add_downstream("joined");
            mrib.add_sg_route(route);
        }
        let (count, no_copy) = (Some(FIRST_COPY_TTL), Some(NO_COPY_TTL));
        let as_other_router = owned(&[
            ("in", "eth1", None),
            ("in", "hosts", count),
            ("in", "joined", count),
            ("joined", "eth1", None),
            ("joined", "hosts", count), // the static rule
            ("joined", "hosts", count), // the (S,G) route
            ("source", "hosts", count),
            ("source", "joined", count),
            ("up", "hosts", count),
            ("up", "joined", count),
        ]);
        // The RP of a different group is not the RP of this one.
        for local_rp in [None, Some(other_rp)] {
            assert_eq!(ttls_of_outputs(&mrib, local_rp), as_other_router);
        }
        let as_rp = owned(&[
            ("hosts", "joined", no_copy),
            ("in", "eth1", None),
            ("in", "hosts", no_copy),
            ("in", "joined", no_copy),
            ("joined", "eth1", None),
            ("joined", "hosts", no_copy),
            ("joined", "hosts", no_copy),
            ("source", "hosts", no_copy),
            ("source", "joined", no_copy),
            ("up", "hosts", no_copy),
            ("up", "joined", no_copy),
        ]);
        assert_eq!(ttls_of_outputs(&mrib, Some(rp)), as_rp);
        // The route to the RP goes to this host.
        route.upstream_interface = Some("lo".to_string());
        mrib.add_star_g_route(route);
        assert_eq!(ttls_of_outputs(&mrib, None), as_rp);
    }

    #[test]
    fn test_star_g_merged_into_static_rule() {
        // Test that PIM (*,G) downstream interfaces are merged into static rule outputs.
        // This is the "additive static" behavior - static rules serve as a base,
        // and protocol-learned receivers extend the forwarding.
        let mut mrib = MulticastRib::new();

        let rp_addr: Ipv4Addr = "10.1.0.1".parse().unwrap();
        let group: Ipv4Addr = "239.1.1.1".parse().unwrap();

        // Add a static rule for group 239.1.1.1: eth0 -> eth1
        mrib.add_static_rule(create_test_static_rule("rule1", "eth0", "239.1.1.1", 5000));

        // Add (*,G) route with different downstream interfaces
        let mut star_g = StarGRoute::new(group, rp_addr);
        star_g.upstream_interface = Some("eth2".to_string());
        star_g.add_downstream("eth3"); // New interface from PIM
        star_g.add_downstream("eth4"); // Another new interface
        mrib.add_star_g_route(star_g);

        // Compile rules
        let rules = mrib.compile_forwarding_rules();

        // Should have 2 rules:
        // 1. Static rule (eth0 -> [eth1, eth3, eth4]) - with (*,G) downstreams merged
        // 2. (*,G) rule (eth2 -> [eth3, eth4]) - for traffic arriving on upstream
        assert_eq!(rules.len(), 2, "Expected 2 rules, got {:?}", rules);

        // Find the static rule (input interface eth0)
        let static_rule = rules.iter().find(|r| r.input_interface == "eth0").unwrap();
        assert_eq!(static_rule.input_port, 5000);

        // Static rule should have outputs: eth1 (original) + eth3, eth4 (from *,G)
        let static_outputs: HashSet<&str> =
            static_rule.outputs.iter().map(|o| &*o.interface).collect();
        assert!(
            static_outputs.contains("eth1"),
            "Static rule missing original output eth1"
        );
        assert!(
            static_outputs.contains("eth3"),
            "Static rule missing merged output eth3"
        );
        assert!(
            static_outputs.contains("eth4"),
            "Static rule missing merged output eth4"
        );
        assert_eq!(static_outputs.len(), 3);

        // Find the (*,G) rule (input interface eth2)
        let star_g_rule = rules.iter().find(|r| r.input_interface == "eth2").unwrap();
        assert_eq!(star_g_rule.input_port, 0); // Protocol-learned uses port=0

        // (*,G) rule should have its own downstream outputs
        let star_g_outputs: HashSet<&str> =
            star_g_rule.outputs.iter().map(|o| &*o.interface).collect();
        assert!(star_g_outputs.contains("eth3"));
        assert!(star_g_outputs.contains("eth4"));
    }

    #[test]
    fn test_star_g_not_merged_when_would_create_loop() {
        // Test that (*,G) downstream interfaces are NOT merged into static rule
        // when it would create a loop (output == input interface)
        let mut mrib = MulticastRib::new();

        let rp_addr: Ipv4Addr = "10.1.0.1".parse().unwrap();
        let group: Ipv4Addr = "239.1.1.1".parse().unwrap();

        // Static rule: eth0 -> eth1
        mrib.add_static_rule(create_test_static_rule("rule1", "eth0", "239.1.1.1", 5000));

        // (*,G) route with eth0 as downstream (same as static rule input!)
        let mut star_g = StarGRoute::new(group, rp_addr);
        star_g.upstream_interface = Some("eth2".to_string());
        star_g.add_downstream("eth0"); // Would create loop in static rule
        star_g.add_downstream("eth3"); // Safe to add
        mrib.add_star_g_route(star_g);

        let rules = mrib.compile_forwarding_rules();

        // Find the static rule
        let static_rule = rules.iter().find(|r| r.input_interface == "eth0").unwrap();

        // eth0 should NOT be in outputs (would be loop)
        let static_outputs: HashSet<&str> =
            static_rule.outputs.iter().map(|o| &*o.interface).collect();
        assert!(
            !static_outputs.contains("eth0"),
            "Static rule should not have input interface as output"
        );
        assert!(static_outputs.contains("eth1")); // Original
        assert!(static_outputs.contains("eth3")); // Merged from (*,G)
        assert_eq!(static_outputs.len(), 2);
    }

    #[test]
    fn test_static_and_star_g_same_input_interface_dedup() {
        // Test that when static rule and (*,G) route have the SAME input interface,
        // they are deduplicated correctly with outputs merged.
        let mut mrib = MulticastRib::new();

        let rp_addr: Ipv4Addr = "10.1.0.1".parse().unwrap();
        let group: Ipv4Addr = "239.1.1.1".parse().unwrap();

        // Static rule: eth0 -> eth1
        mrib.add_static_rule(create_test_static_rule("rule1", "eth0", "239.1.1.1", 5000));

        // (*,G) route with same upstream as static rule input
        let mut star_g = StarGRoute::new(group, rp_addr);
        star_g.upstream_interface = Some("eth0".to_string()); // Same as static input!
        star_g.add_downstream("eth2");
        mrib.add_star_g_route(star_g);

        let rules = mrib.compile_forwarding_rules();

        // With deduplication, rules with same (interface, group, port) are merged.
        // Static has port=5000, (*,G) has port=0, so these are different keys.
        // Both rules should exist.
        assert_eq!(rules.len(), 2);

        // Find the static rule (port 5000)
        let static_rule = rules
            .iter()
            .find(|r| r.input_interface == "eth0" && r.input_port == 5000)
            .unwrap();
        let static_outputs: HashSet<&str> =
            static_rule.outputs.iter().map(|o| &*o.interface).collect();
        // Static rule gets (*,G) downstream merged
        assert!(static_outputs.contains("eth1")); // Original
        assert!(static_outputs.contains("eth2")); // From (*,G)

        // Find the (*,G) rule (port 0)
        let star_g_rule = rules
            .iter()
            .find(|r| r.input_interface == "eth0" && r.input_port == 0)
            .unwrap();
        let star_g_outputs: HashSet<&str> =
            star_g_rule.outputs.iter().map(|o| &*o.interface).collect();
        assert!(star_g_outputs.contains("eth2")); // (*,G) downstream
    }

    /// Two static rules that differ only by input source stay two rules.
    #[test]
    fn per_source_static_rules_are_not_deduplicated() {
        let mut mrib = MulticastRib::new();
        for (id, source) in [("a", "10.0.0.1"), ("b", "10.0.0.2")] {
            let mut rule = create_test_static_rule(id, "eth0", "239.1.1.1", 5000);
            rule.input_source = Some(source.parse().unwrap());
            mrib.add_static_rule(rule);
        }
        mrib.add_igmp_membership(
            "eth2",
            "239.1.1.1".parse().unwrap(),
            IgmpMembership {
                group: "239.1.1.1".parse().unwrap(),
                expires_at: Instant::now() + std::time::Duration::from_secs(260),
                last_reporter: None,
            },
        );

        let rules = mrib.compile_forwarding_rules();

        assert_eq!(rules.len(), 2);
        for rule in &rules {
            assert!(rule.outputs.iter().any(|o| &*o.interface == "eth2"));
        }
    }

    /// An Encap rule's outputs are tunnel endpoints; an IGMP interface is not
    /// added to them.
    #[test]
    fn igmp_is_not_merged_into_an_encap_rule() {
        let mut mrib = MulticastRib::new();
        let mut rule = create_test_static_rule("enc", "eth0", "239.1.1.1", 5000);
        rule.egress = EgressMode::Encap { vni: 7 };
        mrib.add_static_rule(rule.clone());
        mrib.add_igmp_membership(
            "eth2",
            "239.1.1.1".parse().unwrap(),
            IgmpMembership {
                group: "239.1.1.1".parse().unwrap(),
                expires_at: Instant::now() + std::time::Duration::from_secs(260),
                last_reporter: None,
            },
        );

        assert_eq!(mrib.compile_forwarding_rules(), vec![rule]);
    }
}
