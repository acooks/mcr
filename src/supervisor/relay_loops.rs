// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Copies that come back to the RP.
//!
//! An RP takes a group from every PIM interface. A copy that a relay sends
//! has the address of the relay and a new TTL, so an RP that gets it back
//! cannot tell it from the packet of one more sender, and would relay it
//! again without end. So the rules of an RP name the senders of copies, and a
//! worker drops what they send. See ADR 006.

use std::collections::{BTreeSet, HashMap};
use std::net::Ipv4Addr;

use super::protocol_state::ProtocolState;
use crate::{EgressMode, ForwardingRule, OutputDestination, RuleSource};

/// The outputs of the static rules that send from an address of MCR, by the
/// group that they send to.
type StaticOutputs<'a> = HashMap<Ipv4Addr, Vec<&'a OutputDestination>>;

impl ProtocolState {
    /// Name the senders of copies in the rules for the groups that MCR is the
    /// RP of.
    pub(super) fn name_copy_senders(&self, rules: &mut Vec<ForwardingRule>) {
        let static_outputs = self.static_outputs();
        rules.retain_mut(|rule| {
            let RuleSource::Pim { created_at, .. } = rule.source else {
                return true;
            };
            if !self.is_own_rp(rule.input_group) {
                return true;
            }
            let (group, interface) = (rule.input_group, rule.input_interface.as_str());
            let senders = self.copy_senders(group, interface, &static_outputs);
            if let Some(sender) = rule.input_source {
                // The rule for all senders of the group drops the packets.
                return !senders.contains(&sender);
            }
            if !senders.is_empty() {
                rule.source = RuleSource::PimRp {
                    created_at,
                    copy_senders: senders.into_iter().collect(),
                };
            }
            true
        });
    }

    /// Whether `sender` is a relay, and what arrives from it on `interface`
    /// is a copy. Only for a group that MCR is the RP of.
    pub(super) fn sends_copies(&self, sender: Ipv4Addr, group: Ipv4Addr, interface: &str) -> bool {
        self.copy_senders(group, interface, &self.static_outputs())
            .contains(&sender)
    }

    fn static_outputs(&self) -> StaticOutputs<'_> {
        let mut outputs = StaticOutputs::new();
        let republished = |r: &&ForwardingRule| r.egress == EgressMode::Republish;
        for rule in self.mrib.static_rules.values().filter(republished) {
            for output in &rule.outputs {
                outputs.entry(output.group).or_default().push(output);
            }
        }
        outputs
    }

    fn is_own_rp(&self, group: Ipv4Addr) -> bool {
        let config = &self.pim_state.config;
        let route = self.mrib.star_g_routes.get(&group);
        // The kernel has an address of this machine on `lo`.
        route.is_some_and(|r| r.upstream_interface.as_deref() == Some("lo"))
            || config.rp_address.is_some_and(|own| {
                Some(own) == route.map_or_else(|| config.get_rp_for_group(group), |r| Some(r.rp))
            })
    }

    /// The addresses whose packets for `group` on `interface` are copies:
    ///
    /// - The addresses of MCR on the interfaces where it sends the group. Two
    ///   of its interfaces can be in one network.
    /// - The PIM neighbors on an interface where MCR has hosts in the group,
    ///   if a Join came from a different interface only. A router behind that
    ///   Join hears the same hosts, and sends them what it got from MCR.
    ///   Not on the interface with the RP address: a neighbor there gets the
    ///   group from that interface, so it does not send copies to it.
    ///
    /// Other packets of a neighbor are not copies: the neighbor can be the
    /// relay that brings a sender to the RP with a static rule.
    fn copy_senders(
        &self,
        group: Ipv4Addr,
        interface: &str,
        static_outputs: &StaticOutputs,
    ) -> BTreeSet<Ipv4Addr> {
        let members = self.mrib.igmp_membership.iter();
        let members = members.filter(|(_, groups)| groups.contains_key(&group));
        let route = self.mrib.star_g_routes.get(&group);
        let downstream = route.iter().flat_map(|r| &r.downstream_interfaces);
        let to_static = static_outputs.get(&group).into_iter().flatten();

        let mut senders: BTreeSet<Ipv4Addr> = to_static
            .clone()
            .map(|output| &*output.interface)
            .chain(members.map(|(name, _)| name.as_str()))
            .chain(downstream.map(String::as_str))
            .flat_map(|name| self.protocol_interfaces.addresses_of(name))
            .copied()
            .collect();
        senders.extend(to_static.filter_map(|output| output.source_ip));

        let has_hosts = self
            .mrib
            .igmp_membership
            .get(interface)
            .is_some_and(|groups| groups.contains_key(&group));
        let joined = self.pim_state.star_g.get(&group).map(|s| &s.pim_joined);
        let joined_elsewhere_only =
            joined.is_some_and(|j| !j.is_empty() && !j.contains_key(interface));
        let has_rp_address = route.is_some_and(|r| {
            let addresses = self.protocol_interfaces.addresses_of(interface);
            addresses.contains(&r.rp)
        });
        if has_hosts && joined_elsewhere_only && !has_rp_address {
            let state = self.pim_state.get_interface(interface);
            senders.extend(state.iter().flat_map(|s| s.neighbors.keys()));
        }
        senders
    }
}

#[cfg(test)]
mod tests {
    use std::collections::HashSet;
    use std::sync::atomic::AtomicU8;
    use std::sync::{Arc, RwLock};
    use std::time::{Duration, Instant};

    use super::*;
    use crate::logging::{Logger, MPSCRingBuffer, Severity};
    use crate::mroute::{IgmpMembership, SGRoute, StarGRoute};
    use crate::protocols::pim::{PimEvent, PimInterfaceConfig, StarGState};
    use crate::protocols::ProtocolEvent;

    const G: Ipv4Addr = Ipv4Addr::new(239, 1, 1, 1);
    /// The addresses of MCR: the RP address on eth0, and one on `lan`.
    const RP: Ipv4Addr = Ipv4Addr::new(10, 0, 0, 1);
    const LAN: Ipv4Addr = Ipv4Addr::new(10, 0, 1, 1);
    const NEIGHBOR_ON_LAN: Ipv4Addr = Ipv4Addr::new(10, 0, 1, 2);
    const NEIGHBOR_ON_ETH0: Ipv4Addr = Ipv4Addr::new(10, 0, 0, 2);

    /// The RP of G, with a PIM neighbor on eth0 and on `lan`.
    fn rp() -> ProtocolState {
        let levels = Arc::new(RwLock::new(HashMap::new()));
        let level = Arc::new(AtomicU8::new(Severity::Info as u8));
        let logger = Logger::from_mpsc(Arc::new(MPSCRingBuffer::new(16)), level, levels);
        let mut state = ProtocolState::new(logger);
        state.pim_state.config.rp_address = Some(RP);
        state.pim_state.config.set_static_rp(G, 32, RP);
        for (name, own, neighbor) in [
            ("eth0", RP, NEIGHBOR_ON_ETH0),
            ("lan", LAN, NEIGHBOR_ON_LAN),
        ] {
            state.protocol_interfaces.set_addresses(name, &[own]);
            let config = PimInterfaceConfig::default();
            let _ = state.pim_state.enable_interface(name, own, config);
            let interface = state.pim_state.get_interface_mut(name).unwrap();
            let _ =
                interface.received_hello(neighbor, Duration::from_secs(105), 0, 1, Instant::now());
        }
        let mut route = StarGRoute::new(G, RP);
        route.upstream_interface = Some("eth0".to_string());
        state.mrib.add_star_g_route(route);
        state.pim_state.star_g.insert(G, StarGState::new(G, RP));
        state
    }

    fn join(state: &mut ProtocolState, interface: &str) {
        let expiry = Instant::now() + Duration::from_secs(210);
        let star_g = state.pim_state.star_g.get_mut(&G).unwrap();
        star_g.pim_joined.insert(interface.to_string(), expiry);
        let route = state.mrib.get_star_g_route_mut(G).unwrap();
        route.add_downstream(interface);
    }

    fn hosts(state: &mut ProtocolState, interface: &str) {
        let membership = IgmpMembership {
            group: G,
            expires_at: Instant::now() + Duration::from_secs(260),
            last_reporter: None,
        };
        state.mrib.add_igmp_membership(interface, G, membership);
        let route = state.mrib.get_star_g_route_mut(G).unwrap();
        route.add_downstream(interface);
    }

    fn static_rule(
        egress: EgressMode,
        interface: &str,
        source_ip: Option<Ipv4Addr>,
    ) -> ForwardingRule {
        let mut rule = StarGRoute::new(G, RP);
        rule.add_downstream(interface);
        let mut rule = rule.to_forwarding_rules("other", 5001).remove(0);
        rule.outputs[0].source_ip = source_ip;
        rule.egress = egress;
        rule.source = RuleSource::Static;
        rule
    }

    /// The senders of copies in the (*,G) rule for `interface`.
    fn named(state: &ProtocolState, interface: &str) -> Vec<Ipv4Addr> {
        let rules = state.compile_forwarding_rules();
        let mut rules = rules.iter().filter(|r| {
            r.input_interface == interface && r.input_group == G && r.input_source.is_none()
        });
        let rule = rules.next().expect("no (*,G) rule");
        assert!(rules.next().is_none());
        match &rule.source {
            RuleSource::PimRp { copy_senders, .. } => copy_senders.clone(),
            _ => Vec::new(),
        }
    }

    /// Two interfaces of the RP can be in one network.
    #[test]
    fn what_the_rp_sent_itself_is_a_copy() {
        let mut state = rp();
        hosts(&mut state, "lan");
        assert_eq!(named(&state, "eth0"), [LAN]);

        // An interface with members is an output, also without the route.
        let route = state.mrib.get_star_g_route_mut(G).unwrap();
        route.remove_downstream("lan");
        assert_eq!(named(&state, "eth0"), [LAN]);

        join(&mut state, "eth0");
        assert_eq!(named(&state, "eth0"), [RP, LAN]);
    }

    #[test]
    fn what_a_static_rule_sent_to_the_group_is_a_copy() {
        let mut state = rp();
        hosts(&mut state, "lan");
        let out = Ipv4Addr::new(10, 0, 2, 1);
        let chosen = Ipv4Addr::new(10, 0, 2, 9);
        state.protocol_interfaces.set_addresses("out", &[out]);

        let rule = static_rule(EgressMode::Republish, "out", Some(chosen));
        state.mrib.add_static_rule(rule);
        assert_eq!(named(&state, "eth0"), [LAN, out, chosen]);

        // Forward keeps the address of the sender.
        let rule = static_rule(EgressMode::Forward, "out", None);
        state.mrib.add_static_rule(rule);
        assert_eq!(named(&state, "eth0"), [LAN]);
    }

    /// A router that joined through eth0 hears the hosts on `lan` too.
    #[test]
    fn a_neighbor_that_sends_to_the_same_hosts_sends_copies() {
        let mut state = rp();
        join(&mut state, "eth0");
        hosts(&mut state, "lan");
        assert_eq!(named(&state, "lan"), [RP, LAN, NEIGHBOR_ON_LAN]);
    }

    /// A neighbor can be the relay that brings a sender to the RP.
    #[test]
    fn other_packets_of_a_neighbor_are_not_copies() {
        // No other router joined.
        let mut state = rp();
        hosts(&mut state, "lan");
        hosts(&mut state, "eth0");
        assert!(!named(&state, "lan").contains(&NEIGHBOR_ON_LAN));

        // The neighbor itself joined here.
        join(&mut state, "eth0");
        join(&mut state, "lan");
        assert!(!named(&state, "lan").contains(&NEIGHBOR_ON_LAN));

        // No hosts here.
        let mut state = rp();
        join(&mut state, "eth0");
        assert!(!named(&state, "lan").contains(&NEIGHBOR_ON_LAN));

        // The RP address is here, so the neighbor gets the group from here.
        let mut state = rp();
        join(&mut state, "lan");
        hosts(&mut state, "eth0");
        assert!(!named(&state, "eth0").contains(&NEIGHBOR_ON_ETH0));
    }

    /// A route for the sender of copies, from before it was known as one.
    #[test]
    fn a_sender_of_copies_has_no_rule_of_its_own() {
        let mut state = rp();
        hosts(&mut state, "lan");
        let sender = Ipv4Addr::new(10, 0, 0, 9);
        for source in [LAN, sender] {
            let mut route = SGRoute::new(source, G);
            route.upstream_interface = Some("eth0".to_string());
            route.add_downstream("own0");
            state.mrib.add_sg_route(route);
        }
        let rules = state.compile_forwarding_rules();
        let sources: HashSet<_> = rules.iter().filter_map(|r| r.input_source).collect();
        assert_eq!(sources, HashSet::from([sender]));
    }

    #[test]
    fn a_copy_makes_no_route() {
        let mut state = rp();
        hosts(&mut state, "lan");
        state
            .pim_state
            .get_interface_mut("eth0")
            .unwrap()
            .elect_dr();
        let sender = Ipv4Addr::new(10, 0, 0, 9);
        for source in [LAN, sender] {
            state.process_event(ProtocolEvent::Pim(PimEvent::DirectSourceDetected {
                interface: "eth0".to_string(),
                source,
                group: G,
            }));
        }
        let sources: Vec<_> = state
            .pim_state
            .sg
            .keys()
            .map(|(source, _)| *source)
            .collect();
        assert_eq!(sources, [sender]);
    }

    /// Only the RP takes a group from more than its upstream interface.
    #[test]
    fn a_router_that_is_not_the_rp_names_no_senders() {
        let mut state = rp();
        state.pim_state.config.rp_address = None;
        hosts(&mut state, "lan");
        assert!(named(&state, "eth0").is_empty());
    }
}
