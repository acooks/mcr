// SPDX-License-Identifier: Apache-2.0 OR MIT

//! The running configuration: what `mcrctl config show` prints and
//! `mcrctl config save` writes.
//!
//! It starts as the startup file, and each successful command changes it. It
//! is not made from the state of the protocols: an interface that is absent
//! has no state, and a save would then remove it from the file. See ADR 004.

use std::collections::BTreeSet;
use std::io::Write;
use std::net::Ipv4Addr;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};

use anyhow::{bail, ensure, Context, Result};

use super::parse_group_prefix;
use crate::config::{
    ConfigRule, IgmpConfig, MsdpConfig, MsdpPeerConfig, PimConfig, PimInterfaceConfig,
    StaticRpConfig,
};
use crate::protocols::pim::mask_prefix;
use crate::{Config, EgressMode, ForwardingRule, SupervisorCommand};

/// The running configuration, without the rules: the supervisor keeps those.
pub struct RunningConfig {
    config: Config,
    /// The sources of the static RPF routes. A file cannot hold these routes.
    rpf_routes: BTreeSet<Ipv4Addr>,
}

impl RunningConfig {
    pub fn new(startup: Option<Config>) -> Self {
        let mut config = startup.unwrap_or_else(|| Config::from_forwarding_rules(&[]));
        config.rules.clear();
        RunningConfig {
            config,
            rpf_routes: BTreeSet::new(),
        }
    }

    /// Record a command that succeeded.
    pub fn apply(&mut self, command: &SupervisorCommand) {
        match command {
            SupervisorCommand::EnablePim {
                interface,
                dr_priority,
            } => {
                // The command replaces all settings of the interface.
                let entry = PimInterfaceConfig {
                    name: interface.clone(),
                    dr_priority: dr_priority.unwrap_or(crate::config::default_dr_priority()),
                    hello_period: crate::config::default_hello_period(),
                };
                put(&mut self.pim().interfaces, entry, |a, b| a.name == b.name);
            }
            SupervisorCommand::DisablePim { interface } => {
                if let Some(pim) = self.config.pim.as_mut().filter(|pim| pim.enabled) {
                    pim.interfaces.retain(|entry| entry.name != *interface);
                }
            }
            SupervisorCommand::SetRpAddress { address } => {
                self.pim().rp_address = Some(*address);
            }
            SupervisorCommand::SetStaticRp {
                group_prefix,
                rp_address,
            } => {
                let entry = StaticRpConfig {
                    group: group_prefix.clone(),
                    rp: *rp_address,
                };
                let network = |entry: &StaticRpConfig| {
                    parse_group_prefix(&entry.group)
                        .ok()
                        .map(|(group, len)| (mask_prefix(group, len), len))
                };
                put(&mut self.pim().static_rp, entry, |a, b| {
                    network(a) == network(b)
                });
            }
            SupervisorCommand::EnableIgmpQuerier { interface } => {
                let igmp = self.config.igmp.get_or_insert_with(IgmpConfig::default);
                put(&mut igmp.querier_interfaces, interface.clone(), |a, b| {
                    a == b
                });
            }
            SupervisorCommand::DisableIgmpQuerier { interface } => {
                if let Some(igmp) = &mut self.config.igmp {
                    igmp.querier_interfaces.retain(|name| name != interface);
                }
            }
            SupervisorCommand::AddMsdpPeer {
                address,
                description,
                mesh_group,
                default_peer,
            } => {
                let entry = MsdpPeerConfig {
                    address: *address,
                    description: description.clone(),
                    mesh_group: mesh_group.clone(),
                    default_peer: *default_peer,
                };
                put(&mut self.msdp().peers, entry, |a, b| a.address == b.address);
            }
            SupervisorCommand::RemoveMsdpPeer { address } => {
                if let Some(msdp) = self.config.msdp.as_mut().filter(|msdp| msdp.enabled) {
                    msdp.peers.retain(|peer| peer.address != *address);
                }
            }
            SupervisorCommand::SetRpfProvider { provider } => {
                self.config
                    .control_plane
                    .get_or_insert_with(Default::default)
                    .rpf_provider = provider.to_string();
            }
            SupervisorCommand::AddRpfRoute { source, .. } => {
                self.rpf_routes.insert(*source);
            }
            SupervisorCommand::RemoveRpfRoute { source } => {
                self.rpf_routes.remove(source);
            }
            SupervisorCommand::ClearRpfRoutes => self.rpf_routes.clear(),
            _ => {}
        }
    }

    /// The PIM section, enabled. The settings of a disabled section are not
    /// in use, so the first command starts a new section.
    fn pim(&mut self) -> &mut PimConfig {
        let active = self.config.pim.take().filter(|pim| pim.enabled);
        self.config.pim.insert(active.unwrap_or(PimConfig {
            enabled: true,
            router_id: None,
            interfaces: Vec::new(),
            static_rp: Vec::new(),
            rp_address: None,
        }))
    }

    /// The MSDP section, enabled. See `pim`.
    fn msdp(&mut self) -> &mut MsdpConfig {
        let active = self.config.msdp.take().filter(|msdp| msdp.enabled);
        self.config.msdp.insert(active.unwrap_or(MsdpConfig {
            enabled: true,
            ..MsdpConfig::default()
        }))
    }

    /// The full configuration, with `rules` in a fixed order.
    pub fn with_rules(&self, mut rules: Vec<ForwardingRule>) -> Config {
        rules.sort_by(|a, b| {
            let key = |r: &ForwardingRule| (r.input_group, r.input_port, r.input_source);
            (&a.input_interface, key(a), &a.rule_id).cmp(&(&b.input_interface, key(b), &b.rule_id))
        });
        Config {
            rules: rules.iter().map(ConfigRule::from_forwarding_rule).collect(),
            ..self.config.clone()
        }
    }

    /// Write the running configuration to `path`. If a file cannot hold all
    /// of it, change nothing and name what does not fit. Returns the path of
    /// the copy of the previous file, if there was one.
    pub fn save(&self, rules: Vec<ForwardingRule>, path: &Path) -> Result<Option<PathBuf>> {
        let mut problems: Vec<String> = rules.iter().filter_map(rule_problem).collect();
        problems.sort();
        if !self.rpf_routes.is_empty() {
            let sources: Vec<String> = self.rpf_routes.iter().map(|s| s.to_string()).collect();
            problems.push(format!("the static RPF routes for {}", sources.join(", ")));
        }
        ensure!(
            problems.is_empty(),
            "a configuration file cannot hold: {}",
            problems.join("; ")
        );

        let content = self.with_rules(rules).to_json5();
        Config::parse(&content)
            .and_then(|config| config.validate())
            .context("mcrd would not start with this configuration")?;
        replace_file(path, content.as_bytes())
    }
}

/// Replace the item that is the `same` as `item`, or add `item` at the end.
fn put<T>(items: &mut Vec<T>, item: T, same: impl Fn(&T, &T) -> bool) {
    match items.iter_mut().find(|old| same(old, &item)) {
        Some(old) => *old = item,
        None => items.push(item),
    }
}

/// Why a configuration file cannot hold `rule`, if it cannot.
fn rule_problem(rule: &ForwardingRule) -> Option<String> {
    let reason = match rule.egress {
        EgressMode::Encap { .. } => "it is an encapsulation rule",
        EgressMode::Decap => "it is a decapsulation rule",
        _ if rule.outputs.iter().any(|o| o.source_ip.is_some()) => "an output has source_ip",
        _ if rule.outputs.iter().any(|o| o.dst_mac.is_some()) => "an output has dst_mac",
        _ if rule.outputs.iter().any(|o| o.port == 0) => "an output has port 0",
        _ => {
            // Any other difference between the rule and the loaded rule. The
            // file has no rule ID, and ESP has no port.
            let mut loaded = ConfigRule::from_forwarding_rule(rule).to_forwarding_rule();
            loaded.rule_id.clone_from(&rule.rule_id);
            loaded.source = rule.source.clone();
            if rule.input_protocol == 50 {
                loaded.input_port = rule.input_port;
            }
            if loaded == *rule {
                return None;
            }
            "it has a setting that the file format does not have"
        }
    };
    let name = rule.name.as_ref().unwrap_or(&rule.rule_id);
    Some(format!("rule '{name}' ({reason})"))
}

/// Replace the file at `path`, and keep the previous one as `<path>.bak`.
/// At each moment `path` is the complete old file or the complete new file.
fn replace_file(path: &Path, content: &[u8]) -> Result<Option<PathBuf>> {
    // Follow a symbolic link: replace the file, not the link.
    let path = &path.canonicalize().unwrap_or_else(|_| path.to_path_buf());
    let old = match std::fs::metadata(path) {
        Ok(meta) if meta.is_file() => meta,
        Ok(_) => bail!("{} is not a regular file", path.display()),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            write_and_rename(path, content, None)?;
            return Ok(None);
        }
        Err(e) => return Err(e).with_context(|| path.display().to_string()),
    };
    let previous = std::fs::read(path).with_context(|| path.display().to_string())?;
    let mut backup = path.clone().into_os_string();
    backup.push(".bak");
    let backup = PathBuf::from(backup);
    // Saving twice must not replace the copy with the file just saved.
    if previous != content {
        write_and_rename(&backup, &previous, Some(&old))?;
        write_and_rename(path, content, Some(&old))?;
    }
    Ok(backup.exists().then_some(backup))
}

/// Write `content` to a new file next to `path`, then rename it to `path`.
/// The file gets the mode and, if permitted, the owner of `like`.
fn write_and_rename(path: &Path, content: &[u8], like: Option<&std::fs::Metadata>) -> Result<()> {
    let mut temporary = path.as_os_str().to_owned();
    temporary.push(format!(".{}.tmp", std::process::id()));
    let temporary = PathBuf::from(temporary);
    // `create_new` does not follow a link that someone put there.
    let mut file = std::fs::File::create_new(&temporary)
        .with_context(|| format!("cannot create {}", temporary.display()))?;
    let written = (|| -> std::io::Result<()> {
        if let Some(like) = like {
            // Only root can give a file away. Otherwise the owner is mcrd.
            let _ = std::os::unix::fs::fchown(&file, Some(like.uid()), Some(like.gid()));
            file.set_permissions(like.permissions())?;
        }
        file.write_all(content)?;
        file.sync_all()?;
        std::fs::rename(&temporary, path)
    })();
    if written.is_err() {
        let _ = std::fs::remove_file(&temporary);
    }
    written.with_context(|| format!("cannot write {}", path.display()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{OutputDestination, RpfInfo, RpfProvider};
    use std::os::unix::fs::PermissionsExt;

    const STARTUP: &str = r#"{
        pinning: { eth0: [1] },
        multicast_ttl: 5,
        rules: [{ input: { interface: "eth0", group: "239.1.1.1", port: 5000 },
                  outputs: [{ group: "239.2.2.2", port: 6000, interface: "eth1" }] }],
        pim: { enabled: true, router_id: "10.0.0.1",
               interfaces: [{ name: "eth0", dr_priority: 7, hello_period: 9 }, { name: "absent0" }],
               static_rp: [{ group: "239.0.0.0/8", rp: "10.0.0.9" }] },
        igmp: { querier_interfaces: ["eth0"], query_interval: 60 },
        msdp: { enabled: true, peers: [{ address: "10.0.0.2" }], hold_time: 90 },
    }"#;

    fn ip(s: &str) -> Ipv4Addr {
        s.parse().unwrap()
    }

    fn enable_pim(interface: &str) -> SupervisorCommand {
        SupervisorCommand::EnablePim {
            interface: interface.to_string(),
            dr_priority: None,
        }
    }

    fn static_rp(group: &str, rp: &str) -> SupervisorCommand {
        SupervisorCommand::SetStaticRp {
            group_prefix: group.to_string(),
            rp_address: ip(rp),
        }
    }

    fn msdp_peer(address: &str) -> SupervisorCommand {
        SupervisorCommand::AddMsdpPeer {
            address: ip(address),
            description: None,
            mesh_group: None,
            default_peer: false,
        }
    }

    /// If no one changes anything, the saved configuration is the startup
    /// configuration: each section, and the interface that is absent.
    #[test]
    fn an_unchanged_configuration_is_saved_complete() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("mcr.json5");
        let startup = Config::parse(STARTUP).unwrap();
        let running = RunningConfig::new(Some(startup.clone()));

        assert_eq!(
            running.save(startup.to_forwarding_rules(), &path).unwrap(),
            None
        );
        assert_eq!(Config::load_from_file(&path).unwrap(), startup);
    }

    #[test]
    fn each_command_changes_the_running_configuration() {
        let mut running = RunningConfig::new(Some(Config::parse(STARTUP).unwrap()));
        for command in [
            enable_pim("eth0"),
            enable_pim("eth1"),
            SupervisorCommand::DisablePim {
                interface: "absent0".to_string(),
            },
            SupervisorCommand::SetRpAddress {
                address: ip("10.0.0.1"),
            },
            // The same prefix with host bits, then a new one
            static_rp("239.9.9.9/8", "10.0.0.8"),
            static_rp("232.1.1.1", "10.0.0.7"),
            SupervisorCommand::EnableIgmpQuerier {
                interface: "eth1".to_string(),
            },
            SupervisorCommand::DisableIgmpQuerier {
                interface: "eth0".to_string(),
            },
            msdp_peer("10.0.0.3"),
            SupervisorCommand::RemoveMsdpPeer {
                address: ip("10.0.0.2"),
            },
            SupervisorCommand::SetRpfProvider {
                provider: RpfProvider::Static,
            },
        ] {
            running.apply(&command);
        }
        let expected = Config::parse(
            r#"{
            pinning: { eth0: [1] },
            multicast_ttl: 5,
            pim: { enabled: true, router_id: "10.0.0.1", rp_address: "10.0.0.1",
                   interfaces: [{ name: "eth0" }, { name: "eth1" }],
                   static_rp: [{ group: "239.9.9.9/8", rp: "10.0.0.8" },
                               { group: "232.1.1.1", rp: "10.0.0.7" }] },
            igmp: { querier_interfaces: ["eth1"], query_interval: 60 },
            msdp: { enabled: true, peers: [{ address: "10.0.0.3" }], hold_time: 90 },
            control_plane: { rpf_provider: "static" },
        }"#,
        )
        .unwrap();
        assert_eq!(running.with_rules(Vec::new()), expected);
        expected.validate().unwrap();
    }

    /// The settings of a disabled section are not in use. A command that
    /// enables the protocol must not turn them on in the saved file.
    #[test]
    fn a_disabled_section_does_not_come_back() {
        let startup = r#"{
            pim: { enabled: false, interfaces: [{ name: "eth0" }] },
            msdp: { enabled: false, peers: [{ address: "10.0.0.2" }] } }"#;
        let mut running = RunningConfig::new(Some(Config::parse(startup).unwrap()));
        running.apply(&enable_pim("eth1"));
        running.apply(&msdp_peer("10.0.0.3"));
        let expected = r#"{
            pim: { enabled: true, interfaces: [{ name: "eth1" }] },
            msdp: { enabled: true, peers: [{ address: "10.0.0.3" }] } }"#;
        assert_eq!(
            running.with_rules(Vec::new()),
            Config::parse(expected).unwrap()
        );
    }

    /// Without a startup file, the sections that commands make are valid.
    #[test]
    fn commands_alone_make_a_valid_configuration() {
        let mut running = RunningConfig::new(None);
        running.apply(&enable_pim("eth0"));
        running.apply(&msdp_peer("10.0.0.3"));
        running.apply(&SupervisorCommand::EnableIgmpQuerier {
            interface: "eth0".to_string(),
        });
        running.with_rules(Vec::new()).validate().unwrap();
    }

    #[test]
    fn a_save_refuses_what_a_file_cannot_hold() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("mcr.json5");
        std::fs::write(&path, STARTUP).unwrap();
        let mut running = RunningConfig::new(None);
        let plain = Config::parse(STARTUP).unwrap().to_forwarding_rules()[0].clone();

        let with = |change: &dyn Fn(&mut ForwardingRule)| {
            let mut rule = plain.clone();
            rule.name = Some("feed".to_string());
            change(&mut rule);
            rule
        };
        let output =
            |change: &dyn Fn(&mut OutputDestination)| with(&|rule| change(&mut rule.outputs[0]));
        for (rule, reason) in [
            (output(&|o| o.source_ip = Some(ip("10.0.0.1"))), "source_ip"),
            (output(&|o| o.dst_mac = Some([2, 0, 0, 0, 0, 1])), "dst_mac"),
            (output(&|o| o.port = 0), "port 0"),
            (with(&|r| r.egress = EgressMode::Encap { vni: 7 }), "encap"),
            (with(&|r| r.egress = EgressMode::Decap), "decapsulation"),
            (with(&|r| r.input_protocol = 47), "file format"),
        ] {
            let error = running.save(vec![plain.clone(), rule], &path).unwrap_err();
            let error = format!("{error:#}");
            assert!(error.contains("feed") && error.contains(reason), "{error}");
        }

        let source = ip("10.0.0.7");
        running.apply(&SupervisorCommand::AddRpfRoute {
            source,
            rpf: RpfInfo {
                upstream_interface: "eth0".to_string(),
                upstream_neighbor: None,
                metric: None,
            },
        });
        let error = running.save(vec![plain.clone()], &path).unwrap_err();
        assert!(error.to_string().contains("10.0.0.7"), "{error}");
        assert_eq!(std::fs::read_to_string(&path).unwrap(), STARTUP);
        assert_eq!(dir.path().read_dir().unwrap().count(), 1, "no other file");

        running.apply(&SupervisorCommand::RemoveRpfRoute { source });
        running.save(vec![plain], &path).unwrap();
    }

    #[test]
    fn a_save_keeps_the_previous_file_and_its_mode() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("mcr.json5");
        let link = dir.path().join("link.json5");
        let mode = |path: &Path| std::fs::metadata(path).unwrap().permissions().mode() & 0o777;
        std::fs::write(&file, STARTUP).unwrap();
        std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o640)).unwrap();
        std::os::unix::fs::symlink(&file, &link).unwrap();
        let running = RunningConfig::new(None);

        // The second save has nothing to change, so the copy stays.
        for _ in 0..2 {
            let backup = running.save(Vec::new(), &link).unwrap().unwrap();
            assert_eq!(std::fs::read_to_string(&backup).unwrap(), STARTUP);
            assert_eq!((mode(&file), mode(&backup)), (0o640, 0o640));
        }
        assert!(link.is_symlink());
        assert!(Config::load_from_file(&file).unwrap().rules.is_empty());
        assert_eq!(dir.path().read_dir().unwrap().count(), 3, "no other file");

        // A device or a directory is not replaced.
        running.save(Vec::new(), dir.path()).unwrap_err();
    }
}
