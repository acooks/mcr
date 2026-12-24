// SPDX-License-Identifier: Apache-2.0 OR MIT

//! The log's record of link failures.
//!
//! While an interface of a rule is down, its packets are lost, and nothing
//! else in the log says so. The supervisor logs one line when such an
//! interface goes down and one when it returns.

use std::collections::{BTreeMap, HashSet};
use std::time::{Duration, Instant};

use super::netlink_monitor::LinkState;

/// What to log about one interface, by the name its rules use.
#[derive(Debug, PartialEq)]
pub(super) enum LinkChange {
    Down(String),
    Up(String, Duration),
}

impl std::fmt::Display for LinkChange {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            LinkChange::Down(name) => write!(
                f,
                "Interface '{name}' is down: no packets are relayed from it or to it"
            ),
            LinkChange::Up(name, down_for) => write!(
                f,
                "Interface '{name}' is up again after {:.2} s",
                down_for.as_secs_f64()
            ),
        }
    }
}

/// The interfaces that were logged as down, and since when.
#[derive(Default)]
pub(super) struct LinkLog {
    down: BTreeMap<String, Instant>,
}

impl LinkLog {
    /// Take in the state of one link. `used` gives the interface names in the
    /// rules; it is called only when the state can lead to a log line, as a
    /// host can have many links that no rule uses.
    pub(super) fn update(
        &mut self,
        link: &LinkState,
        now: Instant,
        used: impl FnOnce() -> HashSet<String>,
    ) -> Vec<LinkChange> {
        // The names whose record this state changes
        let changed: Vec<&String> = link
            .names
            .iter()
            .filter(|name| self.down.contains_key(*name) == link.up)
            .collect();
        if changed.is_empty() {
            return Vec::new();
        }
        let used = used();
        let mut changes = Vec::new();
        for name in changed {
            if link.up {
                let since = self.down.remove(name);
                if let Some(since) = since.filter(|_| used.contains(name)) {
                    changes.push(LinkChange::Up(name.clone(), now - since));
                }
            } else if used.contains(name) {
                self.down.insert(name.clone(), now);
                changes.push(LinkChange::Down(name.clone()));
            }
        }
        changes
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn link(names: &[&str], up: bool) -> LinkState {
        LinkState {
            names: names.iter().map(|n| n.to_string()).collect(),
            up,
        }
    }

    fn used(names: &[&str]) -> HashSet<String> {
        names.iter().map(|n| n.to_string()).collect()
    }

    /// The kernel reports a link several times while it is down or up. Each
    /// failure still gives one line, and its end one line with the duration.
    #[test]
    fn each_failure_is_logged_once() {
        let mut log = LinkLog::default();
        let t0 = Instant::now();
        let at = |ms| t0 + Duration::from_millis(ms);
        let rules = || used(&["eth0"]);
        let (up, down) = (link(&["eth0"], true), link(&["eth0"], false));

        assert_eq!(log.update(&up, at(0), rules), []);
        assert_eq!(
            log.update(&down, at(100), rules),
            [LinkChange::Down("eth0".into())]
        );
        assert_eq!(log.update(&down, at(200), rules), []);
        assert_eq!(
            log.update(&up, at(5100), rules),
            [LinkChange::Up("eth0".into(), Duration::from_secs(5))]
        );
        assert_eq!(log.update(&up, at(5200), rules), []);
        assert_eq!(
            log.update(&down, at(6000), rules),
            [LinkChange::Down("eth0".into())]
        );
    }

    /// An interface that no rule uses gives no line, also when its rule was
    /// removed while it was down.
    #[test]
    fn an_interface_without_a_rule_is_not_logged() {
        let mut log = LinkLog::default();
        let now = Instant::now();
        let rules = || used(&["eth0"]);
        assert_eq!(log.update(&link(&["eth1"], false), now, rules), []);
        assert_eq!(log.update(&link(&["eth1"], true), now, rules), []);

        assert_eq!(log.update(&link(&["eth0"], false), now, rules).len(), 1);
        assert_eq!(log.update(&link(&["eth0"], true), now, HashSet::new), []);
        assert!(log.down.is_empty());
    }

    /// The line has the name that the rule has, which can be an altname.
    #[test]
    fn a_rule_with_an_altname_is_logged_by_it() {
        let mut log = LinkLog::default();
        let down = link(&["eth0", "enx020000000001"], false);
        assert_eq!(
            log.update(&down, Instant::now(), || used(&["enx020000000001"])),
            [LinkChange::Down("enx020000000001".into())]
        );
    }
}
