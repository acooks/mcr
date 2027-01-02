// SPDX-License-Identifier: Apache-2.0 OR MIT

//! The interfaces that must run PIM or an IGMP querier, and what each protocol
//! is bound to now. An interface can be absent or without an address, can be
//! made again with a new ifindex, and can get another address. See ADR 003.

use std::collections::BTreeMap;
use std::net::{IpAddr, Ipv4Addr};
use std::time::Instant;

use super::actions::ProtocolType;
use super::protocol_state::ProtocolState;
use super::socket_helpers::{self, NetworkInterface};
use crate::logging::Facility;
use crate::protocols::igmp::{IgmpConfig, InterfaceIgmpState};
use crate::protocols::pim::PimInterfaceConfig;
use crate::protocols::{TimerRequest, TimerType};
use crate::{log_info, log_warning};

/// What a protocol uses of an interface.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Binding {
    ifindex: u32,
    address: Ipv4Addr,
}

struct Wanted<C> {
    config: C,
    /// `None` while the interface is absent or has no IPv4 address.
    bound: Option<Binding>,
    /// The ifindex where the socket has the groups of the protocol. They stay
    /// when the address changes.
    joined: Option<u32>,
    /// The log has the reason why the protocol does not run.
    reported: bool,
}

impl<C> Wanted<C> {
    fn new(config: C) -> Self {
        Wanted {
            config,
            bound: None,
            joined: None,
            reported: false,
        }
    }

    /// Compare with the interface as it is now, and say what to do.
    fn step(&mut self, now: Option<&NetworkInterface>) -> Step {
        let target = binding(self.bound, now);
        if target == self.bound && (target.is_some() || self.reported) {
            return Step::Nothing;
        }
        self.bound = target;
        self.reported = target.is_none();
        match target {
            None if now.is_none() => Step::Wait("the interface does not exist"),
            None => Step::Wait("the interface has no IPv4 address"),
            Some(Binding { ifindex, address }) => {
                let join = self.joined.replace(ifindex) != Some(ifindex);
                Step::Start { address, join }
            }
        }
    }

    fn interface_removed(&mut self, ifindex: u32) {
        if self.joined == Some(ifindex) {
            self.joined = None;
            self.bound = None;
        }
    }
}

#[derive(Debug, PartialEq, Eq)]
enum Step {
    Nothing,
    /// The protocol cannot run, for this reason.
    Wait(&'static str),
    /// Start, or start again. `join`: the socket does not have the groups.
    Start {
        address: Ipv4Addr,
        join: bool,
    },
}

fn ipv4_addresses(interface: &NetworkInterface) -> impl Iterator<Item = Ipv4Addr> + '_ {
    interface.ips.iter().filter_map(|net| match net.ip() {
        IpAddr::V4(ip) if !ip.is_loopback() => Some(ip),
        _ => None,
    })
}

/// What to bind to on the interface as it is `now`. The address in use stays
/// for as long as the interface has it, so that another address changes nothing.
fn binding(bound: Option<Binding>, now: Option<&NetworkInterface>) -> Option<Binding> {
    let now = now?;
    let addresses = || ipv4_addresses(now);
    let kept = bound.filter(|b| b.ifindex == now.index && addresses().any(|a| a == b.address));
    kept.or_else(|| {
        Some(Binding {
            ifindex: now.index,
            address: addresses().next()?,
        })
    })
}

#[derive(Default)]
pub struct ProtocolInterfaces {
    pim: BTreeMap<String, Wanted<PimInterfaceConfig>>,
    igmp: BTreeMap<String, Wanted<IgmpConfig>>,
    /// The IPv4 addresses of each interface at the last update.
    addresses: BTreeMap<String, Vec<Ipv4Addr>>,
}

impl ProtocolInterfaces {
    /// The interface with this index is gone, and its group memberships too. A
    /// new interface can have the same index.
    pub fn interface_removed(&mut self, ifindex: i32) {
        let ifindex = ifindex as u32;
        self.pim
            .values_mut()
            .for_each(|w| w.interface_removed(ifindex));
        self.igmp
            .values_mut()
            .for_each(|w| w.interface_removed(ifindex));
    }

    pub fn addresses_of(&self, interface: &str) -> &[Ipv4Addr] {
        self.addresses.get(interface).map_or(&[], Vec::as_slice)
    }

    #[cfg(test)]
    pub fn set_addresses(&mut self, interface: &str, addresses: &[Ipv4Addr]) {
        self.addresses
            .insert(interface.to_string(), addresses.to_vec());
    }

    /// Whether the protocol must run on the interface, but cannot now. A
    /// packet has no valid source address then.
    pub fn is_waiting(&self, protocol: ProtocolType, interface: &str) -> bool {
        match protocol {
            ProtocolType::Pim => self.pim.get(interface).is_some_and(|w| w.bound.is_none()),
            ProtocolType::Igmp => self.igmp.get(interface).is_some_and(|w| w.bound.is_none()),
        }
    }
}

/// Add an interface, or replace its settings. A second start is then
/// necessary, but the socket keeps the groups.
fn want<C>(map: &mut BTreeMap<String, Wanted<C>>, interface: &str, config: C) {
    let joined = map.get(interface).and_then(|old| old.joined);
    let wanted = Wanted {
        joined,
        ..Wanted::new(config)
    };
    map.insert(interface.to_string(), wanted);
}

impl ProtocolState {
    /// Run PIM on an interface from the next `update_protocol_interfaces`.
    pub fn want_pim(&mut self, interface: &str, config: PimInterfaceConfig) {
        self.pim_enabled = true;
        want(&mut self.protocol_interfaces.pim, interface, config);
    }

    /// Run an IGMP querier on an interface from the next
    /// `update_protocol_interfaces`.
    pub fn want_igmp_querier(&mut self, interface: &str, config: IgmpConfig) {
        self.igmp_enabled = true;
        want(&mut self.protocol_interfaces.igmp, interface, config);
    }

    pub fn stop_pim(&mut self, interface: &str) {
        let wanted = self.protocol_interfaces.pim.remove(interface);
        if let Some(ifindex) = wanted.and_then(|w| w.joined) {
            self.leave_protocol_group(ProtocolType::Pim, interface, ifindex);
        }
        self.pim_state.disable_interface(interface);
    }

    pub fn stop_igmp_querier(&mut self, interface: &str) {
        let wanted = self.protocol_interfaces.igmp.remove(interface);
        if let Some(ifindex) = wanted.and_then(|w| w.joined) {
            self.leave_protocol_group(ProtocolType::Igmp, interface, ifindex);
        }
        self.igmp_state.remove(interface);
    }

    /// Start each protocol where it can run and does not, and start it again
    /// where the interface or its address changed. Call it after each change
    /// of the links or addresses, when the sockets exist.
    ///
    /// The neighbors and groups that a protocol learned stay, also while the
    /// interface is absent. Their own timers remove them.
    pub fn update_protocol_interfaces(&mut self) {
        let wanted = &self.protocol_interfaces;
        if wanted.pim.is_empty() && wanted.igmp.is_empty() {
            return;
        }
        let present = socket_helpers::get_interfaces();
        let find = |name: &String| present.iter().find(|i| i.name == *name);
        self.protocol_interfaces.addresses = present
            .iter()
            .map(|i| (i.name.clone(), ipv4_addresses(i).collect()))
            .collect();

        let mut steps = Vec::new();
        for (name, wanted) in &mut self.protocol_interfaces.pim {
            steps.push((ProtocolType::Pim, name.clone(), wanted.step(find(name))));
        }
        for (name, wanted) in &mut self.protocol_interfaces.igmp {
            steps.push((ProtocolType::Igmp, name.clone(), wanted.step(find(name))));
        }
        for (protocol, name, step) in steps {
            match step {
                Step::Nothing => {}
                Step::Wait(reason) => log_warning!(
                    self.logger,
                    Facility::Supervisor,
                    &format!(
                        "{} does not run on {}: {}. It starts when the interface has an IPv4 address",
                        label(protocol),
                        name,
                        reason
                    )
                ),
                Step::Start { address, join } => self.start(protocol, &name, address, join),
            }
        }
    }

    fn start(&mut self, protocol: ProtocolType, name: &str, address: Ipv4Addr, join: bool) {
        if let Err(e) = socket_helpers::check_multicast_capability(name) {
            log_warning!(
                self.logger,
                Facility::Supervisor,
                &format!("{} on {}: {}", label(protocol), name, e)
            );
        }
        if join {
            self.join_protocol_groups(protocol, name);
        }
        let (timer_type, detail) = match protocol {
            ProtocolType::Pim => self.start_pim(name, address),
            ProtocolType::Igmp => self.start_igmp_querier(name, address),
        };
        // The first Hello or General Query, now.
        let timer = TimerRequest {
            timer_type,
            fire_at: Instant::now(),
            replace_existing: true,
        };
        if let Some(Err(e)) = self.timer_tx.as_ref().map(|tx| tx.try_send(timer)) {
            log_warning!(
                self.logger,
                Facility::Supervisor,
                &format!("Failed to schedule {} timer: {}", label(protocol), e)
            );
        }
        log_info!(
            self.logger,
            Facility::Supervisor,
            &format!(
                "{} enabled on interface {} (IP: {}{})",
                label(protocol),
                name,
                address,
                detail
            )
        );
    }

    fn start_pim(&mut self, name: &str, address: Ipv4Addr) -> (TimerType, String) {
        let config = self.protocol_interfaces.pim[name].config.clone();
        let detail = format!(", DR priority: {}", config.dr_priority);
        match self.pim_state.get_interface_mut(name) {
            Some(state) => state.restart(address, config),
            None => {
                self.pim_state.enable_interface(name, address, config);
            }
        }
        let interface = name.to_string();
        (TimerType::PimHello { interface }, detail)
    }

    fn start_igmp_querier(&mut self, name: &str, address: Ipv4Addr) -> (TimerType, String) {
        let config = self.protocol_interfaces.igmp[name].config.clone();
        let mut state = InterfaceIgmpState::new(name.to_string(), address, config);
        if let Some(old) = self.igmp_state.remove(name) {
            state.groups = old.groups;
        }
        self.igmp_state.insert(name.to_string(), state);
        let interface = name.to_string();
        (TimerType::IgmpGeneralQuery { interface }, String::new())
    }
}

pub(super) fn label(protocol: ProtocolType) -> &'static str {
    match protocol {
        ProtocolType::Pim => "PIM",
        ProtocolType::Igmp => "IGMP",
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const A: Ipv4Addr = Ipv4Addr::new(10, 0, 0, 1);
    const B: Ipv4Addr = Ipv4Addr::new(10, 0, 0, 2);

    fn eth0(index: u32, addresses: &[Ipv4Addr]) -> NetworkInterface {
        NetworkInterface {
            name: "eth0".to_string(),
            index,
            flags: 0,
            ips: addresses
                .iter()
                .map(|a| socket_helpers::IpNetwork {
                    addr: IpAddr::V4(*a),
                    prefix: 24,
                })
                .collect(),
        }
    }

    fn start(address: Ipv4Addr, join: bool) -> Step {
        Step::Start { address, join }
    }

    /// One log line for the wait, whatever the reason becomes, then a start.
    #[test]
    fn an_absent_interface_starts_when_it_has_an_address() {
        let mut wanted = Wanted::new(());
        assert!(matches!(wanted.step(None), Step::Wait(_)));
        assert_eq!(wanted.step(None), Step::Nothing);
        assert_eq!(wanted.step(Some(&eth0(5, &[]))), Step::Nothing);
        assert_eq!(wanted.step(Some(&eth0(5, &[A]))), start(A, true));
        assert_eq!(wanted.step(Some(&eth0(5, &[A]))), Step::Nothing);
    }

    #[test]
    fn a_loopback_address_is_not_used() {
        let mut wanted = Wanted::new(());
        let lo = eth0(1, &[Ipv4Addr::LOCALHOST]);
        assert!(matches!(wanted.step(Some(&lo)), Step::Wait(_)));
    }

    #[test]
    fn a_second_address_changes_nothing_until_the_first_goes() {
        let mut wanted = Wanted::new(());
        assert_eq!(wanted.step(Some(&eth0(5, &[A]))), start(A, true));
        assert_eq!(wanted.step(Some(&eth0(5, &[B, A]))), Step::Nothing);
        // The memberships do not depend on the address.
        assert_eq!(wanted.step(Some(&eth0(5, &[B]))), start(B, false));
        assert!(matches!(wanted.step(Some(&eth0(5, &[]))), Step::Wait(_)));
        assert_eq!(wanted.step(Some(&eth0(5, &[A]))), start(A, false));
    }

    #[test]
    fn a_new_interface_needs_the_groups_again() {
        let mut wanted = Wanted::new(());
        assert_eq!(wanted.step(Some(&eth0(5, &[A]))), start(A, true));
        // Gone and back between two updates, with a new index.
        assert_eq!(wanted.step(Some(&eth0(6, &[A]))), start(A, true));
        // The same, with the old index: only the link event shows it.
        wanted.interface_removed(6);
        assert_eq!(wanted.step(Some(&eth0(6, &[A]))), start(A, true));
        // The removal of another interface changes nothing.
        wanted.interface_removed(5);
        assert_eq!(wanted.step(Some(&eth0(6, &[A]))), Step::Nothing);
    }

    #[test]
    fn new_settings_start_the_protocol_again() {
        let mut map = BTreeMap::new();
        want(&mut map, "eth0", 1);
        let now = eth0(5, &[A]);
        assert_eq!(
            map.get_mut("eth0").unwrap().step(Some(&now)),
            start(A, true)
        );
        want(&mut map, "eth0", 2);
        assert_eq!(
            map.get_mut("eth0").unwrap().step(Some(&now)),
            start(A, false)
        );
    }
}
