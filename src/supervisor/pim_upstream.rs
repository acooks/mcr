// SPDX-License-Identifier: Apache-2.0 OR MIT
//! The upstream (*,G) and (S,G) state machines of PIM-SM (RFC 7761 §4.5.4
//! and §4.5.5).
//!
//! Each (*,G) and (S,G) entry has an upstream state machine with two
//! states, NotJoined and Joined. `PimState::upstream_joins` holds the
//! entries in the Joined state.
//!
//! - JoinDesired becomes true: send a Join to RPF'(*,G) or RPF'(S,G) and
//!   set the Join Timer to t_periodic (60 s).
//! - The Join Timer expires: send the Join again and set the timer again.
//! - JoinDesired becomes false: send a Prune and cancel the Join Timer. A
//!   timer that fires for an entry that is not Joined does nothing.
//! - RPF' changes: send a Prune to the old neighbor and a Join to the new
//!   one. MCR finds this change when the entry changes, when a new PIM
//!   neighbor appears, or when the Join Timer expires.
//!
//! Not implemented: Join suppression and Prune override on a shared upstream
//! LAN (t_joinsuppress, t_override), the GenID change and Assert events,
//! (S,G,rpt) state and the Keepalive Timer term of JoinDesired(S,G).

use std::net::Ipv4Addr;
use std::time::Instant;

use crate::logging::Facility;
use crate::protocols::pim::{
    JoinPruneGroup, PimJoinPruneBuilder, UpstreamJoin, ALL_PIM_ROUTERS,
    DEFAULT_JOIN_PRUNE_HOLDTIME, DEFAULT_JOIN_PRUNE_PERIOD,
};
use crate::protocols::{PacketBuilder, TimerRequest, TimerType};
use crate::{log_debug, log_info};

use super::actions::{OutgoingPacket, ProtocolHandlerResult, ProtocolType};
use super::protocol_state::ProtocolState;

/// RPF'(*,G) or RPF'(S,G), as `upstream_rpf` finds it
enum UpstreamRpf {
    /// The upstream interface and neighbor for the Join
    Neighbor(UpstreamJoin),
    /// RPF' is NULL, or PIM cannot send on the upstream interface
    None,
    /// The kernel route to `target` has no gateway, and `target` is not a
    /// PIM neighbor on `interface`
    NoNeighbor { interface: String, target: Ipv4Addr },
}

/// "(*,G)" or "(S,G)" with the addresses, for log text
fn entry_name(source: Option<Ipv4Addr>, group: Ipv4Addr) -> String {
    match source {
        None => format!("(*,{})", group),
        Some(src) => format!("({},{})", src, group),
    }
}

impl ProtocolState {
    /// JoinDesired(*,G) (no `source`) or JoinDesired(S,G), RFC 7761 §4.5.4
    /// and §4.5.5: true when the entry has an output. The outputs are the
    /// downstream interfaces (received Joins and IGMP members), without the
    /// upstream interface: MCR does not send a packet back to the interface
    /// it came from (§4.2, "oiflist = oiflist (-) iif").
    fn join_desired(&self, source: Option<Ipv4Addr>, group: Ipv4Addr) -> bool {
        let (upstream, downstream) = match source {
            None => match self.pim_state.star_g.get(&group) {
                Some(s) => (&s.upstream_interface, &s.downstream_interfaces),
                None => return false,
            },
            Some(src) => match self.pim_state.sg.get(&(src, group)) {
                Some(s) => (&s.upstream_interface, &s.downstream_interfaces),
                None => return false,
            },
        };
        downstream.iter().any(|i| Some(i) != upstream.as_ref())
    }

    /// RPF'(*,G) or RPF'(S,G) (RFC 7761 §4.1.6): the interface and the
    /// neighbor for the Join, "NBR( RPF_interface(RP(G)), MRIB.next_hop(
    /// RP(G) ) )" and "NBR( RPF_interface(S), MRIB.next_hop( S ) )".
    ///
    /// The neighbor is the gateway of the kernel route to the RP or the
    /// source. If the route has no gateway, the neighbor is the RP or the
    /// source itself, if it is a PIM neighbor on the upstream interface.
    ///
    /// There is no upstream neighbor in these cases:
    /// - The entry has no upstream interface, or PIM is off on it.
    /// - (*,G) at the RP: "At the RP for G, MRIB.next_hop( RP(G)) returns
    ///   NULL."
    /// - (S,G) for a source on the subnet of the upstream interface: "If S
    ///   is directly adjacent, then MRIB.next_hop( S ) returns NULL."
    fn upstream_rpf(&self, source: Option<Ipv4Addr>, group: Ipv4Addr) -> UpstreamRpf {
        let (interface, target, gateway) = match source {
            None => {
                let Some(star_g) = self.pim_state.star_g.get(&group) else {
                    return UpstreamRpf::None;
                };
                if self.pim_state.config.rp_address == Some(star_g.rp) {
                    return UpstreamRpf::None;
                }
                let Some(interface) = star_g.upstream_interface.clone() else {
                    return UpstreamRpf::None;
                };
                (interface, star_g.rp, star_g.rpf_gateway)
            }
            Some(src) => {
                let Some(sg) = self.pim_state.sg.get(&(src, group)) else {
                    return UpstreamRpf::None;
                };
                let Some(interface) = sg.upstream_interface.clone() else {
                    return UpstreamRpf::None;
                };
                if self.pim_state.find_interface_for_neighbor(src).as_ref() == Some(&interface) {
                    return UpstreamRpf::None;
                }
                (interface, src, sg.rpf_gateway)
            }
        };
        let Some(upstream) = self.pim_state.get_interface(&interface) else {
            return UpstreamRpf::None;
        };
        let neighbor = match gateway {
            Some(gateway) => gateway,
            None if upstream.neighbors.contains_key(&target) => target,
            None => return UpstreamRpf::NoNeighbor { interface, target },
        };
        UpstreamRpf::Neighbor(UpstreamJoin {
            interface,
            neighbor,
            target,
        })
    }

    /// Run the upstream state machine of the (*,G) (no `source`) or (S,G)
    /// entry after a change to the entry or its outputs. The entry can be
    /// gone; then JoinDesired is false.
    pub(super) fn update_upstream(
        &mut self,
        source: Option<Ipv4Addr>,
        group: Ipv4Addr,
        now: Instant,
        result: &mut ProtocolHandlerResult,
    ) {
        self.step_upstream(source, group, now, false, result);
    }

    /// Run the upstream state machine of each entry of `group`: the (*,G)
    /// entry, each (S,G) entry, and each Joined state machine of the group
    /// whose entry is gone.
    pub(super) fn update_upstream_group(
        &mut self,
        group: Ipv4Addr,
        now: Instant,
        result: &mut ProtocolHandlerResult,
    ) {
        let mut keys: Vec<(Option<Ipv4Addr>, Ipv4Addr)> = vec![(None, group)];
        keys.extend(
            self.pim_state
                .sg
                .keys()
                .filter(|(_, g)| *g == group)
                .map(|(s, g)| (Some(*s), *g)),
        );
        keys.extend(
            self.pim_state
                .upstream_joins
                .keys()
                .filter(|(_, g)| *g == group),
        );
        keys.sort();
        keys.dedup();
        for (source, group) in keys {
            self.update_upstream(source, group, now, result);
        }
    }

    /// Run the upstream state machine of each entry, after a change that
    /// can touch all of them (an interface goes, the RP address changes).
    pub(super) fn update_upstream_all(&mut self, now: Instant, result: &mut ProtocolHandlerResult) {
        let mut keys: Vec<(Option<Ipv4Addr>, Ipv4Addr)> = Vec::new();
        keys.extend(self.pim_state.star_g.keys().map(|g| (None, *g)));
        keys.extend(self.pim_state.sg.keys().map(|(s, g)| (Some(*s), *g)));
        keys.extend(self.pim_state.upstream_joins.keys());
        keys.sort();
        keys.dedup();
        for (source, group) in keys {
            self.update_upstream(source, group, now, result);
        }
    }

    /// The Join Timer of the (*,G) or (S,G) state machine expires: send the
    /// Join again to RPF' and set the timer to t_periodic. A Prune cancels
    /// the timer, so a timer for a state machine that is not Joined does
    /// nothing.
    pub(super) fn handle_pim_join_timer(
        &mut self,
        source: Option<Ipv4Addr>,
        group: Ipv4Addr,
        now: Instant,
        result: &mut ProtocolHandlerResult,
    ) {
        if !self.pim_state.upstream_joins.contains_key(&(source, group)) {
            return;
        }
        self.step_upstream(source, group, now, true, result);
    }

    /// One step of the upstream state machine. `timer_expired` is true for
    /// the Join Timer event, which sends the Join again in the Joined state.
    fn step_upstream(
        &mut self,
        source: Option<Ipv4Addr>,
        group: Ipv4Addr,
        now: Instant,
        timer_expired: bool,
        result: &mut ProtocolHandlerResult,
    ) {
        let key = (source, group);
        let old = self.pim_state.upstream_joins.get(&key).cloned();
        let rpf = if self.join_desired(source, group) {
            self.upstream_rpf(source, group)
        } else {
            UpstreamRpf::None
        };
        let new = match rpf {
            UpstreamRpf::Neighbor(join) => {
                self.pim_state.upstream_unresolved.remove(&key);
                Some(join)
            }
            UpstreamRpf::None => {
                self.pim_state.upstream_unresolved.remove(&key);
                None
            }
            UpstreamRpf::NoNeighbor { interface, target } => {
                if self.pim_state.upstream_unresolved.insert(key) {
                    log_debug!(
                        self.logger,
                        Facility::Supervisor,
                        &format!(
                            "PIM: No {} Join sent: the route to {} has no gateway, and {} is not a PIM neighbor on {}",
                            entry_name(source, group),
                            target,
                            target,
                            interface
                        )
                    );
                }
                None
            }
        };

        // Joined, and JoinDesired becomes false or RPF' changes: Prune to
        // the old upstream neighbor.
        if let Some(ref old) = old {
            if new.as_ref() != Some(old) {
                self.send_join_prune(source, group, old, false, false, result);
            }
        }

        let Some(new) = new else {
            self.pim_state.upstream_joins.remove(&key);
            return;
        };
        let changed = old.as_ref() != Some(&new);
        if changed || timer_expired {
            self.send_join_prune(source, group, &new, true, !changed, result);
            result.add_timer(TimerRequest {
                timer_type: TimerType::PimJoinPrune { source, group },
                fire_at: now + DEFAULT_JOIN_PRUNE_PERIOD,
                replace_existing: true,
            });
        }
        self.pim_state.upstream_joins.insert(key, new);
    }

    /// Send a Join (`join`) or a Prune for the (*,G) or (S,G) entry to the
    /// upstream neighbor in `to`. `refresh` marks a periodic Join, which is
    /// logged at debug level.
    fn send_join_prune(
        &self,
        source: Option<Ipv4Addr>,
        group: Ipv4Addr,
        to: &UpstreamJoin,
        join: bool,
        refresh: bool,
        result: &mut ProtocolHandlerResult,
    ) {
        let what = if join { "Join" } else { "Prune" };
        let Some(upstream) = self.pim_state.get_interface(&to.interface) else {
            log_debug!(
                self.logger,
                Facility::Supervisor,
                &format!(
                    "PIM: No {} {} sent: PIM is off on {}",
                    entry_name(source, group),
                    what,
                    to.interface
                )
            );
            return;
        };

        let entry = match (source, join) {
            (None, true) => JoinPruneGroup::star_g_join(group, to.target),
            (None, false) => JoinPruneGroup::star_g_prune(group, to.target),
            (Some(src), true) => JoinPruneGroup::sg_join(group, src),
            (Some(src), false) => JoinPruneGroup::sg_prune(group, src),
        };
        let mut builder =
            PimJoinPruneBuilder::new(to.neighbor, DEFAULT_JOIN_PRUNE_HOLDTIME.as_secs() as u16);
        builder.add_group(entry);
        result.send_packet(OutgoingPacket {
            protocol: ProtocolType::Pim,
            interface: to.interface.clone(),
            destination: ALL_PIM_ROUTERS,
            source: Some(upstream.address),
            data: builder.build(),
        });

        let text = format!(
            "PIM: Sending {} {} to {} on {}",
            entry_name(source, group),
            what,
            to.neighbor,
            to.interface
        );
        if refresh {
            log_debug!(self.logger, Facility::Supervisor, &text);
        } else {
            log_info!(self.logger, Facility::Supervisor, &text);
        }
    }
}
