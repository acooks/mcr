// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Joins the input groups of the static rules, so that switches with IGMP
//! snooping, multicast routers and the address filter of the interface pass
//! their packets. The kernel speaks IGMP; the sockets here only hold the
//! memberships and are never read or bound. See ADR 005.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::net::Ipv4Addr;
use std::os::fd::{AsRawFd, OwnedFd};

use anyhow::Result;

use super::socket_helpers;
use crate::ForwardingRule;

/// The kernel's default `igmp_max_memberships`. A socket that reaches a lower
/// limit refuses the join, and a new socket is tried.
const GROUPS_PER_SOCKET: usize = 20;

/// A group with rules for more sources than this is joined for all sources.
/// Each source of a group needs a socket of its own.
const MAX_SOURCES: usize = 10;

/// One membership. `source` is `None` for all sources.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
struct Membership {
    ifindex: i32,
    group: Ipv4Addr,
    source: Option<Ipv4Addr>,
}

/// The memberships that `rules` need. `ifindex` gives the index of an
/// interface to join on, or `None`.
fn wanted<'a>(
    rules: impl Iterator<Item = &'a ForwardingRule>,
    ifindex: impl Fn(&str) -> Option<i32>,
) -> BTreeSet<Membership> {
    let mut indexes: HashMap<&str, Option<i32>> = HashMap::new();
    let mut groups: BTreeMap<(i32, Ipv4Addr), BTreeSet<Option<Ipv4Addr>>> = BTreeMap::new();
    for rule in rules.filter(|r| r.input_group.is_multicast()) {
        let name = rule.input_interface.as_str();
        if let Some(index) = *indexes.entry(name).or_insert_with(|| ifindex(name)) {
            groups
                .entry((index, rule.input_group))
                .or_default()
                .insert(rule.input_source);
        }
    }
    groups
        .into_iter()
        .flat_map(|((ifindex, group), mut sources)| {
            if sources.contains(&None) || sources.len() > MAX_SOURCES {
                sources = BTreeSet::from([None]);
            }
            sources.into_iter().map(move |source| Membership {
                ifindex,
                group,
                source,
            })
        })
        .collect()
}

/// The index of a present interface that can bring packets from a network.
fn joinable_ifindex(name: &str) -> Option<i32> {
    let index = socket_helpers::get_interface_index(name).ok()?;
    let loopback = socket_helpers::get_interfaces().iter().any(|i| {
        i.index == index as u32 && i.flags & socket_helpers::interface_flags::IFF_LOOPBACK != 0
    });
    (!loopback).then_some(index)
}

#[derive(Default)]
struct Holder {
    socket: Option<OwnedFd>,
    /// At most one membership for each interface and group, so that a leave
    /// by group ends exactly that one.
    held: Vec<Membership>,
}

impl Holder {
    fn has_room_for(&self, m: &Membership) -> bool {
        self.held.len() < GROUPS_PER_SOCKET
            && !self
                .held
                .iter()
                .any(|h| (h.ifindex, h.group) == (m.ifindex, m.group))
    }

    fn join(&mut self, m: Membership) -> Result<()> {
        let socket = match &self.socket {
            Some(socket) => socket,
            None => self.socket.insert(socket_helpers::create_ioctl_socket()?),
        };
        socket_helpers::join_group(socket.as_raw_fd(), m.group, m.source, m.ifindex)?;
        self.held.push(m);
        Ok(())
    }
}

/// What one `GroupJoins::update` did.
#[derive(Debug, Default, PartialEq)]
pub struct JoinChanges {
    pub joined: usize,
    pub left: usize,
    /// How many joins failed, and the first error
    pub failed: Option<(usize, String)>,
}

/// The memberships that the supervisor holds. Dropping it leaves all groups.
#[derive(Default)]
pub struct GroupJoins {
    holders: Vec<Holder>,
}

impl GroupJoins {
    /// Hold the memberships that `rules` need, and no others.
    pub fn update<'a>(&mut self, rules: impl Iterator<Item = &'a ForwardingRule>) -> JoinChanges {
        self.hold(&wanted(rules, joinable_ifindex))
    }

    fn hold(&mut self, want: &BTreeSet<Membership>) -> JoinChanges {
        let have: BTreeSet<_> = self.holders.iter().flat_map(|h| &h.held).copied().collect();
        let mut changes = JoinChanges::default();
        // Join first: a group whose sources change stays joined throughout.
        // The holders before `from` are full.
        let mut from = 0;
        for m in want.difference(&have) {
            while from < self.holders.len() && self.holders[from].held.len() >= GROUPS_PER_SOCKET {
                from += 1;
            }
            let room = (from..self.holders.len()).find(|&n| self.holders[n].has_room_for(m));
            let joined = match room.map(|n| self.holders[n].join(*m)) {
                Some(Ok(())) => Ok(()),
                // No socket has room, or the kernel's limit is lower.
                _ => {
                    let mut holder = Holder::default();
                    holder.join(*m).map(|()| self.holders.push(holder))
                }
            };
            match joined {
                Ok(()) => changes.joined += 1,
                Err(e) => {
                    let failed = changes.failed.get_or_insert((0, format!("{e:#}")));
                    failed.0 += 1;
                }
            }
        }
        changes.left = self.leave(|m| !want.contains(m));
        changes
    }

    /// Forget a removed interface. Its index can come back on a new device,
    /// on which these memberships do not exist.
    pub fn interface_removed(&mut self, ifindex: i32) {
        self.leave(|m| m.ifindex == ifindex);
    }

    fn leave(&mut self, gone: impl Fn(&Membership) -> bool) -> usize {
        let mut left = 0;
        for holder in &mut self.holders {
            let Some(socket) = &holder.socket else {
                continue;
            };
            holder.held.retain(|m| {
                if !gone(m) {
                    return true;
                }
                // The kernel ends the memberships of a removed device itself.
                let _ =
                    socket_helpers::leave_multicast_group(socket.as_raw_fd(), m.group, m.ifindex);
                left += 1;
                false
            });
        }
        self.holders.retain(|h| !h.held.is_empty());
        left
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rule(interface: &str, group: &str, source: Option<&str>) -> ForwardingRule {
        ForwardingRule {
            rule_id: String::new(),
            name: None,
            input_interface: interface.to_string(),
            input_group: group.parse().unwrap(),
            input_port: 5000,
            input_protocol: 17,
            input_source: source.map(|s| s.parse().unwrap()),
            outputs: vec![],
            source: Default::default(),
            egress: Default::default(),
            ttl_policy: Default::default(),
        }
    }

    fn wants(rules: &[ForwardingRule]) -> Vec<(i32, String)> {
        let index = |name: &str| match name {
            "eth0" => Some(2),
            "eth1" => Some(3),
            _ => None,
        };
        wanted(rules.iter(), index)
            .into_iter()
            .map(|m| match m.source {
                Some(s) => (m.ifindex, format!("{} from {s}", m.group)),
                None => (m.ifindex, m.group.to_string()),
            })
            .collect()
    }

    #[test]
    fn each_interface_and_group_is_wanted_once() {
        let mut other_port = rule("eth0", "239.1.1.1", None);
        other_port.input_port = 6000;
        let rules = [
            rule("eth0", "239.1.1.1", None),
            other_port,
            rule("eth1", "239.1.1.1", None),
            rule("absent", "239.1.1.1", None),
            rule("eth0", "0.0.0.0", None),
            rule("eth0", "10.0.0.1", None),
        ];
        assert_eq!(
            wants(&rules),
            [(2, "239.1.1.1".to_string()), (3, "239.1.1.1".to_string())]
        );
    }

    #[test]
    fn sources_are_named_unless_a_rule_takes_all_or_there_are_too_many() {
        let mut rules = vec![
            rule("eth0", "232.1.1.1", Some("10.0.0.1")),
            rule("eth0", "232.1.1.1", Some("10.0.0.2")),
        ];
        assert_eq!(
            wants(&rules),
            [
                (2, "232.1.1.1 from 10.0.0.1".to_string()),
                (2, "232.1.1.1 from 10.0.0.2".to_string())
            ]
        );
        rules.push(rule("eth0", "232.1.1.1", None));
        assert_eq!(wants(&rules), [(2, "232.1.1.1".to_string())]);

        let many: Vec<_> = (0..=MAX_SOURCES)
            .map(|n| rule("eth0", "232.1.1.1", Some(&format!("10.0.0.{n}"))))
            .collect();
        assert_eq!(wants(&many), [(2, "232.1.1.1".to_string())]);
    }

    fn on_lo(groups: std::ops::Range<u8>, source: Option<Ipv4Addr>) -> BTreeSet<Membership> {
        groups
            .map(|n| Membership {
                ifindex: 1,
                group: Ipv4Addr::new(239, 77, 0, n),
                source,
            })
            .collect()
    }

    /// 50 groups use three sockets, a change of source is a new membership,
    /// and nothing is held once nothing is wanted.
    #[test]
    fn the_kernel_takes_the_joins_and_the_leaves() {
        let mut joins = GroupJoins::default();
        let done = |joined, left| JoinChanges {
            joined,
            left,
            failed: None,
        };
        assert_eq!(joins.hold(&on_lo(0..50, None)), done(50, 0));
        assert_eq!(joins.holders.len(), 3);
        assert_eq!(joins.hold(&on_lo(0..50, None)), done(0, 0));

        let source = Some(Ipv4Addr::new(10, 0, 0, 1));
        assert_eq!(joins.hold(&on_lo(0..50, source)), done(50, 50));
        assert_eq!(joins.hold(&on_lo(0..10, source)), done(0, 40));
        joins.interface_removed(1);
        assert!(joins.holders.is_empty());
    }

    #[test]
    fn a_failed_join_is_counted_and_tried_again() {
        let mut joins = GroupJoins::default();
        let absent = BTreeSet::from([Membership {
            ifindex: i32::MAX,
            group: Ipv4Addr::new(239, 77, 0, 1),
            source: None,
        }]);
        for _ in 0..2 {
            let changes = joins.hold(&absent);
            assert_eq!(changes.joined, 0);
            assert_eq!(changes.failed.unwrap().0, 1);
        }
    }
}
