// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Supervisor command handling logic.
//!
//! This module contains the pure (no I/O) command handler function and related types.
//! The handler processes supervisor commands and returns responses along with actions
//! that may need async I/O (like broadcasting to workers).

use std::collections::HashMap;
use std::net::Ipv4Addr;
use std::path::PathBuf;
use std::sync::Mutex;

use super::{ForwardingRule, RelayCommand, RunningConfig};
use crate::validation;

/// Action that may need to be taken after handling a supervisor command
#[derive(Debug, Clone, PartialEq)]
pub enum CommandAction {
    /// No further action needed
    None,
    /// Broadcast a relay command to all data plane workers
    BroadcastToDataPlane(RelayCommand),
    /// Start workers for the input interface of the rule if it has none, then
    /// send them the rule. The client gets its reply when they have it.
    EnsureWorkersAndAddRule {
        rule: ForwardingRule,
        is_pinned: bool,
        replaced: Replaced,
    },
    /// Start workers for each input interface of the full rule set (static
    /// and protocol-learned rules), then send each worker its part of that
    /// set as `SyncRules`
    EnsureWorkersAndSyncAll,
    /// Add an MSDP peer
    AddMsdpPeer {
        address: Ipv4Addr,
        description: Option<String>,
        mesh_group: Option<String>,
        default_peer: bool,
    },
    /// Remove an MSDP peer
    RemoveMsdpPeer { address: Ipv4Addr },
    /// Clear MSDP SA cache
    ClearMsdpSaCache,
    /// Add an external PIM neighbor
    AddExternalNeighbor { neighbor: crate::ExternalNeighbor },
    /// Remove an external PIM neighbor
    RemoveExternalNeighbor {
        address: Ipv4Addr,
        interface: String,
    },
    /// Clear all external PIM neighbors
    ClearExternalNeighbors { interface: Option<String> },
    /// Set the RPF provider
    SetRpfProvider { provider: crate::RpfProvider },
    /// Add a static RPF route
    AddRpfRoute {
        source: Ipv4Addr,
        rpf: crate::RpfInfo,
    },
    /// Remove a static RPF route
    RemoveRpfRoute { source: Ipv4Addr },
    /// Clear all static RPF routes
    ClearRpfRoutes,
}

/// Validate an interface name using shared validation logic.
fn validate_interface_name(name: &str) -> Result<(), String> {
    validation::validate_interface_name(name)
}

/// Validate a port number using shared validation logic.
fn validate_port(port: u16, context: &str) -> Result<(), String> {
    validation::validate_port(port, context)
}

/// What a new rule replaces
#[derive(Debug, Clone, PartialEq, Default)]
pub struct Replaced {
    /// The end of the reply: the rule that had the same input, or nothing
    pub note: String,
    /// The input interface of the rule before, if the new one has another
    pub left_interface: Option<String>,
}

/// Add `rule` to the rules. It replaces the rule with its ID and the rule with
/// its input, as in the workers. Changes nothing and returns the reason if the
/// workers cannot take the result.
fn store_rule(
    master_rules: &Mutex<HashMap<String, ForwardingRule>>,
    rule: &ForwardingRule,
) -> Result<Replaced, String> {
    let mut rules = master_rules.lock().unwrap();
    let stays = |r: &ForwardingRule| r.rule_id != rule.rule_id && !r.has_input_of(rule);
    let others = rules
        .values()
        .filter(|r| stays(r) && r.input_interface == rule.input_interface);
    crate::validation::check_rule_set(others.chain([rule]))
        .map_err(|e| format!("Rule {} not added: {e}", rule.rule_id))?;
    let note = rules
        .values()
        .find(|r| r.rule_id != rule.rule_id && r.has_input_of(rule))
        .map(|r| format!(". It replaces rule {}, which had the same input", r.rule_id))
        .unwrap_or_default();
    let left_interface = rules
        .get(&rule.rule_id)
        .map(|former| former.input_interface.clone())
        .filter(|name| *name != rule.input_interface);
    rules.retain(|_, r| stays(r));
    rules.insert(rule.rule_id.clone(), rule.clone());
    Ok(Replaced {
        note,
        left_interface,
    })
}

/// Handle a supervisor command by updating state and returning a response + action.
///
/// This function is pure (no I/O) and unit-testable. It handles state updates
/// and returns what async actions need to be taken (like broadcasting to workers).
///
/// # Arguments
/// * `command` - The supervisor command to process
/// * `master_rules` - Shared state of all forwarding rules
/// * `worker_map` - Map of active workers (pid -> WorkerInfo)
/// * `global_min_level` - Global minimum log level
/// * `facility_min_levels` - Per-facility log level overrides
/// * `worker_stats` - Latest stats from all data plane workers (keyed by PID)
/// * `startup_config_path` - Path to startup config file (if mcrd started with --config)
/// * `running_config` - The running configuration without the rules, for GetConfig and SaveConfig
///
/// # Returns
/// A tuple of (Response to send to client, Action to take)
#[allow(clippy::too_many_arguments)]
pub fn handle_supervisor_command(
    command: crate::SupervisorCommand,
    master_rules: &Mutex<HashMap<String, ForwardingRule>>,
    worker_map: &Mutex<HashMap<u32, crate::WorkerInfo>>,
    global_min_level: &std::sync::atomic::AtomicU8,
    facility_min_levels: &std::sync::RwLock<
        HashMap<crate::logging::Facility, crate::logging::Severity>,
    >,
    worker_stats: &Mutex<HashMap<u32, crate::WorkerReport>>,
    startup_config_path: Option<&PathBuf>,
    running_config: Option<&RunningConfig>,
) -> (crate::Response, CommandAction) {
    use crate::{Response, SupervisorCommand};
    use std::sync::atomic::Ordering;

    match command {
        SupervisorCommand::ListWorkers => {
            let workers = worker_map.lock().unwrap().values().cloned().collect();
            (Response::Workers(workers), CommandAction::None)
        }

        SupervisorCommand::GetWorkerStats => {
            // A worker that has not reported yet has no row.
            let workers = worker_map.lock().unwrap();
            let mut rows: Vec<crate::WorkerStats> = worker_stats
                .lock()
                .unwrap()
                .iter()
                .map(|(pid, report)| crate::WorkerStats {
                    pid: *pid,
                    interface: workers.get(pid).and_then(|w| w.interface.clone()),
                    counters: report.counters.clone(),
                })
                .collect();
            rows.sort_by_key(|r| r.pid);
            (Response::WorkerStats(rows), CommandAction::None)
        }

        SupervisorCommand::AddRule {
            rule_id,
            name,
            input_interface,
            input_group,
            input_port,
            input_protocol,
            input_source,
            outputs,
            egress,
            ttl_policy,
        } => {
            // Validate input interface name
            if let Err(e) = validate_interface_name(&input_interface) {
                return (
                    Response::Error(format!("Invalid input_interface: {}", e)),
                    CommandAction::None,
                );
            }

            // Validate all output interface names
            for (i, output) in outputs.iter().enumerate() {
                if let Err(e) = validate_interface_name(&output.interface) {
                    return (
                        Response::Error(format!(
                            "Invalid output_interface in output[{}]: {}",
                            i, e
                        )),
                        CommandAction::None,
                    );
                }
            }

            // Validate port numbers (reject port 0)
            // ESP (protocol 50) has no port — it uses SPI instead, so port=0 is valid
            if input_protocol != crate::IP_PROTO_ESP {
                if let Err(e) = validate_port(input_port, "input_port") {
                    return (Response::Error(e), CommandAction::None);
                }
            }
            for (i, output) in outputs.iter().enumerate() {
                if input_protocol != crate::IP_PROTO_ESP {
                    if let Err(e) = validate_port(output.port, &format!("output[{}].port", i)) {
                        return (Response::Error(e), CommandAction::None);
                    }
                }
            }

            let ttls = outputs.iter().filter_map(|output| output.ttl);
            for ttl in ttls.chain(match ttl_policy {
                crate::TtlPolicy::Reset(ttl) => Some(ttl),
                _ => None,
            }) {
                if let Err(e) = validation::validate_ttl(ttl, "the rule") {
                    return (Response::Error(e), CommandAction::None);
                }
            }

            // RFC 5771 §4: refuse to relay the 224.0.0.0/24 Local Network Control
            // Block. Link-local protocols use that block (OSPF 224.0.0.5, PIM
            // 224.0.0.13, mDNS 224.0.0.251) and it must never leave the local
            // segment. Enforcing it here — the authoritative rule-accept path, not
            // the mcrctl client — makes a control-block relay rule unrepresentable.
            if let Err(e) = validation::validate_forwardable_group(input_group, "input_group") {
                return (
                    Response::Error(format!("Rule rejected: {e}")),
                    CommandAction::None,
                );
            }
            for (i, output) in outputs.iter().enumerate() {
                if let Err(e) = validation::validate_forwardable_group(
                    output.group,
                    &format!("output[{}].group", i),
                ) {
                    return (
                        Response::Error(format!("Rule rejected: {e}")),
                        CommandAction::None,
                    );
                }
            }

            // Generate stable rule ID if not provided
            let rule_id = if rule_id.is_empty() {
                crate::generate_rule_id(
                    &input_interface,
                    input_group,
                    input_port,
                    input_protocol,
                    input_source,
                )
            } else {
                rule_id
            };

            let rule = ForwardingRule {
                rule_id,
                name,
                input_interface,
                input_group,
                input_port,
                input_protocol,
                input_source,
                outputs,
                egress,
                ttl_policy,
                source: crate::RuleSource::Dynamic, // Rules added via CLI are dynamic
            };

            // Validate Forward mode constraints
            if rule.egress == crate::EgressMode::Forward {
                // Forward mode preserves the original IP header — source_ip override is meaningless
                for (i, output) in rule.outputs.iter().enumerate() {
                    if output.source_ip.is_some() {
                        return (
                            Response::Error(format!(
                                "Rule rejected: output[{}].source_ip cannot be set when egress is \"forward\". \
                                Forward mode preserves the original IP header including source IP.",
                                i
                            )),
                            CommandAction::None,
                        );
                    }
                }
            }

            // Validate interface configuration to prevent packet loops and reflection
            for output in &rule.outputs {
                // Reject self-loops: input and output on same interface creates packet feedback loops
                if rule.input_interface == *output.interface {
                    return (
                        Response::Error(format!(
                            "Rule rejected: input_interface '{}' and output_interface '{}' cannot be the same. \
                            This creates packet loops where transmitted packets are received again by the same interface, \
                            causing exponential packet multiplication and invalid statistics. \
                            Use different interfaces (e.g., eth0 → eth1) for proper forwarding.",
                            rule.input_interface, output.interface
                        )),
                        CommandAction::None,
                    );
                }
            }

            // Warn about loopback interface usage (allowed but not recommended)
            if rule.input_interface == "lo" || rule.outputs.iter().any(|o| &*o.interface == "lo") {
                eprintln!(
                    "[Supervisor] WARNING: Rule '{}' uses loopback interface. \
                    This can cause packet reflection artifacts where transmitted packets are \
                    received again by AF_PACKET sockets, leading to inflated statistics and \
                    unexpected behavior. Loopback is suitable for local testing only. \
                    For production use, configure rules with real network interfaces (e.g., eth0, eth1) \
                    or use veth pairs for virtual topologies.",
                    rule.rule_id
                );
            }

            let replaced = match store_rule(master_rules, &rule) {
                Ok(replaced) => replaced,
                Err(e) => return (Response::Error(e), CommandAction::None),
            };

            let response =
                Response::Success(format!("Rule {} added{}", rule.rule_id, replaced.note));
            // Use EnsureWorkersAndAddRule to dynamically spawn workers for new interfaces
            let action = CommandAction::EnsureWorkersAndAddRule {
                rule,
                is_pinned: false, // Runtime rules create dynamic (non-pinned) workers
                replaced,
            };
            (response, action)
        }

        SupervisorCommand::AddEncapRule {
            rule_id,
            name,
            input_interface,
            input_group,
            input_protocol,
            input_source,
            vni,
            outputs,
        } => {
            // Wrap: capture the group ESP like a relay rule,
            // but emit one shim-wrapped unicast UDP copy per output.
            if let Err(e) = validate_interface_name(&input_interface) {
                return (
                    Response::Error(format!("Invalid input_interface: {}", e)),
                    CommandAction::None,
                );
            }
            for (i, output) in outputs.iter().enumerate() {
                if let Err(e) = validate_interface_name(&output.interface) {
                    return (
                        Response::Error(format!(
                            "Invalid output_interface in output[{}]: {}",
                            i, e
                        )),
                        CommandAction::None,
                    );
                }
                if let Err(e) = validate_port(output.port, &format!("output[{}].port", i)) {
                    return (Response::Error(e), CommandAction::None);
                }
                // Outputs are unicast tunnel endpoints — a multicast dst here
                // is a misconfiguration (the group path is the normal rule).
                if output.dst.is_multicast() {
                    return (
                        Response::Error(format!(
                            "Rule rejected: output[{}].dst {} is multicast; encap outputs \
                             are unicast neighbour endpoints",
                            i, output.dst
                        )),
                        CommandAction::None,
                    );
                }
            }
            // Only the encrypted group frame is wrapped; plaintext never
            // crosses an NBMA link.
            if input_protocol != crate::IP_PROTO_ESP {
                return (
                    Response::Error(format!(
                        "Rule rejected: AddEncapRule requires input_protocol 50 (ESP), got {}",
                        input_protocol
                    )),
                    CommandAction::None,
                );
            }
            if let Err(e) = validation::validate_forwardable_group(input_group, "input_group") {
                return (
                    Response::Error(format!("Rule rejected: {e}")),
                    CommandAction::None,
                );
            }
            if outputs.is_empty() {
                return (
                    Response::Error(
                        "Rule rejected: AddEncapRule requires at least one output \
                         (withdraw with RemoveRuleByName instead)"
                            .to_string(),
                    ),
                    CommandAction::None,
                );
            }
            for output in &outputs {
                if input_interface == output.interface {
                    return (
                        Response::Error(format!(
                            "Rule rejected: input_interface '{}' and output interface '{}' \
                             cannot be the same (packet loop)",
                            input_interface, output.interface
                        )),
                        CommandAction::None,
                    );
                }
            }

            // "-encap" discriminator: generate_rule_id hashes only the input
            // tuple, which an encap rule shares with the normal ESP relay
            // rule for the same flow — without the suffix they would clobber
            // each other in master_rules.
            let rule_id = if rule_id.is_empty() {
                format!(
                    "{}-encap",
                    crate::generate_rule_id(
                        &input_interface,
                        input_group,
                        0,
                        input_protocol,
                        input_source,
                    )
                )
            } else {
                rule_id
            };

            let rule = ForwardingRule {
                rule_id,
                name,
                input_interface,
                input_group,
                input_port: 0,
                input_protocol,
                input_source,
                outputs: outputs
                    .into_iter()
                    .map(|o| crate::OutputDestination {
                        group: o.dst,
                        port: o.port,
                        interface: std::sync::Arc::from(o.interface.as_str()),
                        ttl: None,
                        source_ip: o.source_ip,
                        dst_mac: None,
                    })
                    .collect(),
                egress: crate::EgressMode::Encap { vni },
                // The wrapped inner frame is carried verbatim; TTL handling
                // does not apply to the outer UDP send.
                ttl_policy: crate::TtlPolicy::Preserve,
                source: crate::RuleSource::Dynamic,
            };

            let replaced = match store_rule(master_rules, &rule) {
                Ok(replaced) => replaced,
                Err(e) => return (Response::Error(e), CommandAction::None),
            };
            let response = Response::Success(format!(
                "Encap rule {} added{}",
                rule.rule_id, replaced.note
            ));
            let action = CommandAction::EnsureWorkersAndAddRule {
                rule,
                is_pinned: false,
                replaced,
            };
            (response, action)
        }

        SupervisorCommand::AddDecapRule {
            rule_id,
            name,
            input_interface,
            port,
            outputs,
        } => {
            // Unwrap: the worker for input_interface binds a UDP listener on
            // the port, receives the shim datagrams addressed to this host,
            // strips the shim and re-emits the inner frame at L2 on each
            // output interface.
            if let Err(e) = validate_interface_name(&input_interface) {
                return (
                    Response::Error(format!("Invalid input_interface: {}", e)),
                    CommandAction::None,
                );
            }
            if let Err(e) = validate_port(port, "port") {
                return (Response::Error(e), CommandAction::None);
            }
            if outputs.is_empty() {
                return (
                    Response::Error(
                        "Rule rejected: AddDecapRule requires at least one output interface"
                            .to_string(),
                    ),
                    CommandAction::None,
                );
            }
            for (i, iface) in outputs.iter().enumerate() {
                if let Err(e) = validate_interface_name(iface) {
                    return (
                        Response::Error(format!(
                            "Invalid output_interface in output[{}]: {}",
                            i, e
                        )),
                        CommandAction::None,
                    );
                }
                if *iface == input_interface {
                    return (
                        Response::Error(format!(
                            "Rule rejected: input_interface '{}' and output interface '{}' \
                             cannot be the same (packet loop)",
                            input_interface, iface
                        )),
                        CommandAction::None,
                    );
                }
            }

            let rule_id = if rule_id.is_empty() {
                format!(
                    "{}-decap",
                    crate::generate_rule_id(
                        &input_interface,
                        Ipv4Addr::UNSPECIFIED,
                        port,
                        17,
                        None
                    )
                )
            } else {
                rule_id
            };

            let rule = ForwardingRule {
                rule_id,
                name,
                input_interface,
                // Wildcard destination: the shim is addressed to whichever
                // local address the sender used.
                input_group: Ipv4Addr::UNSPECIFIED,
                input_port: port,
                input_protocol: 17,
                input_source: None,
                outputs: outputs
                    .into_iter()
                    .map(|iface| crate::OutputDestination {
                        group: Ipv4Addr::UNSPECIFIED,
                        port: 0,
                        interface: std::sync::Arc::from(iface.as_str()),
                        ttl: None,
                        source_ip: None,
                        dst_mac: None,
                    })
                    .collect(),
                egress: crate::EgressMode::Decap,
                // The inner frame is re-emitted verbatim; its TTL already
                // reflects the sender's emission.
                ttl_policy: crate::TtlPolicy::Preserve,
                source: crate::RuleSource::Dynamic,
            };

            let replaced = match store_rule(master_rules, &rule) {
                Ok(replaced) => replaced,
                Err(e) => return (Response::Error(e), CommandAction::None),
            };
            let response = Response::Success(format!(
                "Decap rule {} added{}",
                rule.rule_id, replaced.note
            ));
            let action = CommandAction::EnsureWorkersAndAddRule {
                rule,
                is_pinned: false,
                replaced,
            };
            (response, action)
        }

        SupervisorCommand::RemoveRule { rule_id } => {
            // Idempotent remove: the goal state is
            // "rule absent", and a caller re-requesting an absent rule has its
            // goal met — answering Error made every well-behaved retrier and
            // reconciler log an mcrd error for a no-op. Absent still BROADCASTS:
            // the supervisor's map and a worker's can drift (a worker that
            // missed a remove, or holds an orphan from a dead supervisor), so
            // the remove is propagated regardless of what the master map says.
            // Workers treat an absent id as Ok(false)/debug, so the broadcast
            // is quiet everywhere the rule is already gone.
            let removed = master_rules.lock().unwrap().remove(&rule_id).is_some();
            let response = if removed {
                Response::Success(format!("Rule {} removed", rule_id.clone()))
            } else {
                Response::Success(format!(
                    "Rule {} already absent (idempotent remove)",
                    rule_id.clone()
                ))
            };
            let action = CommandAction::BroadcastToDataPlane(RelayCommand::RemoveRule { rule_id });
            (response, action)
        }

        SupervisorCommand::ListRules => {
            let rules = master_rules.lock().unwrap().values().cloned().collect();
            (Response::Rules(rules), CommandAction::None)
        }

        SupervisorCommand::GetStats => {
            // Aggregate stats from all data plane workers
            // Multiple workers may report stats for the same flow (same input_group:port)
            // With PACKET_FANOUT, each worker handles a subset of packets, so we sum
            // both counters and rates to get the total system throughput
            use std::collections::HashMap as StdHashMap;

            let worker_stats_locked = worker_stats.lock().unwrap();
            type FlowKey = (
                Option<String>,
                Option<std::net::Ipv4Addr>,
                std::net::Ipv4Addr,
                u16,
            );
            let mut aggregated: StdHashMap<FlowKey, crate::FlowStats> = StdHashMap::new();

            // Aggregate stats from all workers
            for report in worker_stats_locked.values() {
                for stat in &report.flows {
                    let key = (
                        stat.input_interface.clone(),
                        stat.input_source,
                        stat.input_group,
                        stat.input_port,
                    );
                    aggregated
                        .entry(key)
                        .and_modify(|existing| {
                            // Sum counters
                            existing.packets_relayed += stat.packets_relayed;
                            existing.bytes_relayed += stat.bytes_relayed;
                            // Sum rates (each worker handles distinct packets via fanout)
                            existing.packets_per_second += stat.packets_per_second;
                            existing.bits_per_second += stat.bits_per_second;
                        })
                        .or_insert_with(|| stat.clone());
                }
            }

            let stats: Vec<crate::FlowStats> = aggregated.into_values().collect();
            (Response::Stats(stats), CommandAction::None)
        }

        SupervisorCommand::SetGlobalLogLevel { level } => {
            global_min_level.store(level as u8, Ordering::Relaxed);
            (
                Response::Success(format!("Global log level set to {}", level)),
                CommandAction::BroadcastToDataPlane(RelayCommand::SetLogLevel {
                    facility: None,
                    level,
                }),
            )
        }

        SupervisorCommand::SetFacilityLogLevel { facility, level } => {
            facility_min_levels.write().unwrap().insert(facility, level);
            (
                Response::Success(format!("Log level for {} set to {}", facility, level)),
                CommandAction::BroadcastToDataPlane(RelayCommand::SetLogLevel {
                    facility: Some(facility),
                    level,
                }),
            )
        }

        SupervisorCommand::GetLogLevels => {
            let global =
                crate::logging::Severity::from_u8(global_min_level.load(Ordering::Relaxed))
                    .unwrap_or(crate::logging::Severity::Info);
            let facility_overrides = facility_min_levels.read().unwrap().clone();
            (
                Response::LogLevels {
                    global,
                    facility_overrides,
                },
                CommandAction::None,
            )
        }

        SupervisorCommand::GetVersion => (
            Response::Version {
                protocol_version: crate::PROTOCOL_VERSION,
                version: Some(env!("CARGO_PKG_VERSION").to_string()),
            },
            CommandAction::None,
        ),

        SupervisorCommand::Ping => {
            // Health check - broadcast ping to all data plane workers
            // If they can receive and process this command, they're ready
            eprintln!("[PING] Supervisor received ping, broadcasting to workers");
            (
                Response::Success("pong".to_string()),
                CommandAction::BroadcastToDataPlane(RelayCommand::Ping),
            )
        }

        SupervisorCommand::RemoveRuleByName { name } => {
            // Find rule by name and remove it
            let mut rules = master_rules.lock().unwrap();

            // Find the rule ID by matching the name
            let rule_id = rules
                .values()
                .find(|r| r.name.as_ref() == Some(&name))
                .map(|r| r.rule_id.clone());

            match rule_id {
                Some(id) => {
                    // Remove the rule
                    rules.remove(&id);
                    (
                        Response::Success(format!("Removed rule '{}' (id: {})", name, id)),
                        CommandAction::BroadcastToDataPlane(RelayCommand::RemoveRule {
                            rule_id: id,
                        }),
                    )
                }
                // Idempotent remove: same contract
                // as RemoveRule above. No broadcast here — with no id there is
                // nothing to address a worker-side removal to. The message
                // keeps the 'mcrctl list' hint for the interactive-typo case,
                // inside a Success.
                None => (
                    Response::Success(format!(
                        "No rule named '{}' — already absent (idempotent remove). Use 'mcrctl list' to see active rules.",
                        name
                    )),
                    CommandAction::None,
                ),
            }
        }

        SupervisorCommand::GetConfig => {
            let rules = master_rules.lock().unwrap().values().cloned().collect();
            let config = match running_config {
                Some(running) => running.with_rules(rules),
                None => RunningConfig::new(None).with_rules(rules),
            };
            (Response::Config(config), CommandAction::None)
        }

        SupervisorCommand::GetControlPlaneConfig => {
            // Handled in protocol_response section (requires ProtocolCoordinator access)
            (
                Response::ControlPlaneConfig {
                    rpf_provider: "disabled".to_string(),
                    external_neighbors_enabled: true,
                    event_buffer_size: 256,
                },
                CommandAction::None,
            )
        }

        SupervisorCommand::LoadConfig { config, replace } => {
            // Validate the config first
            if let Err(e) = config.validate() {
                return (
                    Response::Error(format!("Invalid configuration: {}", e)),
                    CommandAction::None,
                );
            }

            let new_rules = config.to_forwarding_rules();

            if replace {
                // Replace all existing rules
                let mut rules = master_rules.lock().unwrap();
                rules.clear();
                for rule in new_rules {
                    rules.insert(rule.rule_id.clone(), rule);
                }
                let rule_count = rules.len();
                drop(rules);
                (
                    Response::Success(format!(
                        "Configuration loaded ({} rules, replaced existing)",
                        rule_count
                    )),
                    CommandAction::EnsureWorkersAndSyncAll,
                )
            } else {
                // Merge: add new rules that don't conflict
                let mut rules = master_rules.lock().unwrap();
                let mut merged = rules.clone();
                let mut added = 0;
                let mut skipped = 0;
                for new_rule in new_rules {
                    let exists = merged.values().any(|r| r.has_input_of(&new_rule));
                    if exists {
                        skipped += 1;
                    } else {
                        merged.insert(new_rule.rule_id.clone(), new_rule);
                        added += 1;
                    }
                }
                if let Err(e) = crate::validation::check_rule_set(merged.values()) {
                    return (
                        Response::Error(format!("Configuration not merged: {e}")),
                        CommandAction::None,
                    );
                }
                *rules = merged;
                drop(rules);
                (
                    Response::Success(format!(
                        "Configuration merged ({} rules added, {} skipped as duplicates)",
                        added, skipped
                    )),
                    CommandAction::EnsureWorkersAndSyncAll,
                )
            }
        }

        SupervisorCommand::SaveConfig { path } => {
            // Use explicit path, or fall back to startup config path
            let (Some(path), Some(running)) =
                (path.as_ref().or(startup_config_path), running_config)
            else {
                return (
                    Response::Error(
                        "No path specified and mcrd was not started with --config".to_string(),
                    ),
                    CommandAction::None,
                );
            };
            let rules = master_rules.lock().unwrap().values().cloned().collect();
            let response = match running.save(rules, path) {
                Ok(None) => Response::Success(format!("Configuration saved to {}", path.display())),
                Ok(Some(backup)) => Response::Success(format!(
                    "Configuration saved to {}. The previous file is {}",
                    path.display(),
                    backup.display()
                )),
                Err(e) => Response::Error(format!(
                    "Configuration not saved, {} is unchanged: {e:#}",
                    path.display()
                )),
            };
            (response, CommandAction::None)
        }

        SupervisorCommand::CheckConfig { config } => {
            // Validate configuration without loading
            match config.validate() {
                Ok(()) => (
                    Response::ConfigValidation {
                        valid: true,
                        errors: vec![],
                    },
                    CommandAction::None,
                ),
                Err(e) => (
                    Response::ConfigValidation {
                        valid: false,
                        errors: vec![e.to_string()],
                    },
                    CommandAction::None,
                ),
            }
        }

        // --- PIM Commands ---
        // Note: These commands require protocol state integration.
        // Full implementation requires passing ProtocolCoordinator to this function.
        SupervisorCommand::GetPimNeighbors => {
            // Return empty list until protocol integration is complete
            (Response::PimNeighbors(Vec::new()), CommandAction::None)
        }

        // EnablePim, DisablePim, SetRpAddress, and SetStaticRp are handled in mod.rs protocol_response section
        // They need access to ProtocolCoordinator state (timer_tx, pim_socket, etc.)
        SupervisorCommand::EnablePim { .. }
        | SupervisorCommand::DisablePim { .. }
        | SupervisorCommand::SetRpAddress { .. }
        | SupervisorCommand::SetStaticRp { .. } => {
            // This should never be reached - handled earlier in mod.rs
            (
                Response::Error(
                    "Internal error: PIM commands should be handled by protocol coordinator"
                        .to_string(),
                ),
                CommandAction::None,
            )
        }

        // --- IGMP Commands ---
        SupervisorCommand::GetIgmpGroups => {
            // Return empty list until protocol integration is complete
            (Response::IgmpGroups(Vec::new()), CommandAction::None)
        }

        SupervisorCommand::EnableIgmpQuerier { interface } => {
            if let Err(e) = validate_interface_name(&interface) {
                return (
                    Response::Error(format!("Invalid interface: {}", e)),
                    CommandAction::None,
                );
            }
            (
                Response::Success(format!(
                    "IGMP querier enable requested for interface {}. Note: Full protocol integration pending.",
                    interface
                )),
                CommandAction::None,
            )
        }

        SupervisorCommand::DisableIgmpQuerier { interface } => {
            if let Err(e) = validate_interface_name(&interface) {
                return (
                    Response::Error(format!("Invalid interface: {}", e)),
                    CommandAction::None,
                );
            }
            (
                Response::Success(format!(
                    "IGMP querier disable requested for interface {}. Note: Full protocol integration pending.",
                    interface
                )),
                CommandAction::None,
            )
        }

        // --- Multicast Routing Table ---
        SupervisorCommand::GetMroute => {
            // Return empty list until protocol integration is complete
            (Response::Mroute(Vec::new()), CommandAction::None)
        }

        // --- MSDP Commands ---
        SupervisorCommand::GetMsdpPeers => {
            // Return empty list until protocol integration is complete
            (Response::MsdpPeers(Vec::new()), CommandAction::None)
        }
        SupervisorCommand::GetMsdpSaCache => {
            // Return empty list until protocol integration is complete
            (Response::MsdpSaCache(Vec::new()), CommandAction::None)
        }
        SupervisorCommand::AddMsdpPeer {
            address,
            description,
            mesh_group,
            default_peer,
        } => (
            Response::Success(format!(
                "MSDP peer {} added{}",
                address,
                description
                    .as_ref()
                    .map(|d| format!(" ({})", d))
                    .unwrap_or_default()
            )),
            CommandAction::AddMsdpPeer {
                address,
                description,
                mesh_group,
                default_peer,
            },
        ),
        SupervisorCommand::RemoveMsdpPeer { address } => (
            Response::Success(format!("MSDP peer {} removed", address)),
            CommandAction::RemoveMsdpPeer { address },
        ),
        SupervisorCommand::ClearMsdpSaCache => (
            Response::Success("MSDP SA cache cleared".to_string()),
            CommandAction::ClearMsdpSaCache,
        ),

        // --- External Neighbor Commands ---
        SupervisorCommand::AddExternalNeighbor { neighbor } => (
            Response::Success(format!(
                "External neighbor {} added on {}",
                neighbor.address, neighbor.interface
            )),
            CommandAction::AddExternalNeighbor { neighbor },
        ),
        SupervisorCommand::RemoveExternalNeighbor { address, interface } => (
            Response::Success(format!(
                "External neighbor {} removed from {}",
                address, interface
            )),
            CommandAction::RemoveExternalNeighbor { address, interface },
        ),
        SupervisorCommand::ListExternalNeighbors => {
            // This is handled via protocol coordinator, return empty here
            (Response::ExternalNeighbors(Vec::new()), CommandAction::None)
        }
        SupervisorCommand::ClearExternalNeighbors { interface } => (
            Response::Success(match &interface {
                Some(iface) => format!("External neighbors cleared from {}", iface),
                None => "All external neighbors cleared".to_string(),
            }),
            CommandAction::ClearExternalNeighbors { interface },
        ),

        // --- RPF Commands ---
        SupervisorCommand::SetRpfProvider { provider } => (
            Response::Success(format!("RPF provider set to {}", provider)),
            CommandAction::SetRpfProvider { provider },
        ),
        SupervisorCommand::GetRpfProvider => {
            // Handled via protocol coordinator, return placeholder here
            (
                Response::RpfProvider(crate::RpfProviderInfo {
                    provider: crate::RpfProvider::Disabled,
                    static_entries: 0,
                    cached_entries: 0,
                }),
                CommandAction::None,
            )
        }
        SupervisorCommand::QueryRpf { source } => {
            // Handled via protocol coordinator, return placeholder here
            let _ = source;
            (Response::RpfResult(None), CommandAction::None)
        }
        SupervisorCommand::AddRpfRoute { source, rpf } => (
            Response::Success(format!(
                "Static RPF route added for {} via {}",
                source, rpf.upstream_interface
            )),
            CommandAction::AddRpfRoute { source, rpf },
        ),
        SupervisorCommand::RemoveRpfRoute { source } => (
            Response::Success(format!("Static RPF route removed for {}", source)),
            CommandAction::RemoveRpfRoute { source },
        ),
        SupervisorCommand::ListRpfRoutes => {
            // Handled via protocol coordinator, return placeholder here
            (Response::RpfRoutes(Vec::new()), CommandAction::None)
        }
        SupervisorCommand::ClearRpfRoutes => (
            Response::Success("All static RPF routes cleared".to_string()),
            CommandAction::ClearRpfRoutes,
        ),

        // --- Event Subscription Commands ---
        // These are handled by the control socket handler since subscriptions
        // are per-connection state. Return placeholder responses here.
        SupervisorCommand::Subscribe { events } => {
            let subscription_id = crate::SubscriptionId::new();
            (
                Response::Subscribed {
                    subscription_id,
                    events,
                },
                CommandAction::None,
            )
        }
        SupervisorCommand::Unsubscribe { subscription_id } => (
            Response::Success(format!("Unsubscribed from {}", subscription_id)),
            CommandAction::None,
        ),
        SupervisorCommand::ListSubscriptions => {
            // Return empty list - actual subscriptions tracked per-connection
            (Response::Subscriptions(Vec::new()), CommandAction::None)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // --- Unit Tests for handle_supervisor_command ---

    #[test]
    fn test_handle_list_workers() {
        let master_rules = Mutex::new(HashMap::new());
        let worker_map = Mutex::new(HashMap::new());
        worker_map.lock().unwrap().insert(
            1234,
            crate::WorkerInfo {
                pid: 1234,
                worker_type: "DataPlane".to_string(),
                core_id: None,
                interface: Some("lo".to_string()),
                status: crate::WorkerStatus::Running,
            },
        );
        let global_min_level =
            std::sync::atomic::AtomicU8::new(crate::logging::Severity::Info as u8);
        let facility_min_levels = std::sync::RwLock::new(HashMap::new());

        let worker_stats = Mutex::new(HashMap::new());

        let (response, action) = handle_supervisor_command(
            crate::SupervisorCommand::ListWorkers,
            &master_rules,
            &worker_map,
            &global_min_level,
            &facility_min_levels,
            &worker_stats,
            None,
            None,
        );

        assert!(matches!(response, crate::Response::Workers(workers) if workers.len() == 1));
        assert_eq!(action, CommandAction::None);
    }

    #[test]
    fn test_handle_add_rule() {
        let master_rules = Mutex::new(HashMap::new());
        let worker_map = Mutex::new(HashMap::new());
        let global_min_level =
            std::sync::atomic::AtomicU8::new(crate::logging::Severity::Info as u8);
        let facility_min_levels = std::sync::RwLock::new(HashMap::new());

        let worker_stats = Mutex::new(HashMap::new());

        let (response, action) = handle_supervisor_command(
            crate::SupervisorCommand::AddRule {
                rule_id: "test-rule".to_string(),
                name: None,
                input_interface: "lo".to_string(),
                // A routable 239.x group — forwardable (not the control block).
                input_group: "239.1.1.1".parse().unwrap(),
                input_port: 5000,
                input_protocol: 17,
                input_source: None,
                outputs: vec![],
                egress: crate::EgressMode::Republish,
                ttl_policy: crate::TtlPolicy::Decrement,
            },
            &master_rules,
            &worker_map,
            &global_min_level,
            &facility_min_levels,
            &worker_stats,
            None,
            None,
        );

        assert!(matches!(response, crate::Response::Success(_)));
        assert!(matches!(
            action,
            CommandAction::EnsureWorkersAndAddRule { .. }
        ));
        assert_eq!(master_rules.lock().unwrap().len(), 1);
    }

    /// RFC 5771 §4: an AddRule naming a 224.0.0.0/24 control-block group — as
    /// input or output — is rejected at the accept path and installs nothing.
    #[test]
    fn test_handle_add_rule_rejects_control_block() {
        let run = |input_group: &str, outputs: Vec<crate::OutputDestination>| {
            let master_rules = Mutex::new(HashMap::new());
            let worker_map = Mutex::new(HashMap::new());
            let global_min_level =
                std::sync::atomic::AtomicU8::new(crate::logging::Severity::Info as u8);
            let facility_min_levels = std::sync::RwLock::new(HashMap::new());
            let worker_stats = Mutex::new(HashMap::new());
            let (response, action) = handle_supervisor_command(
                crate::SupervisorCommand::AddRule {
                    rule_id: "cb-rule".to_string(),
                    name: None,
                    input_interface: "lo".to_string(),
                    input_group: input_group.parse().unwrap(),
                    input_port: 5000,
                    input_protocol: 17,
                    input_source: None,
                    outputs,
                    egress: crate::EgressMode::Republish,
                    ttl_policy: crate::TtlPolicy::Decrement,
                },
                &master_rules,
                &worker_map,
                &global_min_level,
                &facility_min_levels,
                &worker_stats,
                None,
                None,
            );
            assert!(
                matches!(response, crate::Response::Error(_)),
                "control-block rule must be rejected"
            );
            assert_eq!(action, CommandAction::None);
            assert_eq!(master_rules.lock().unwrap().len(), 0, "nothing installed");
        };

        let out = |group: &str| crate::OutputDestination {
            group: group.parse().unwrap(),
            port: 5000,
            interface: "eth1".to_string().into(),
            source_ip: None,
            ttl: None,
            dst_mac: None,
        };

        // Control block as the input group (OSPF).
        run("224.0.0.5", vec![out("239.1.1.1")]);
        // Control block as an output group (PIM) — a legit input.
        run("239.1.1.1", vec![out("224.0.0.13")]);
    }

    #[test]
    fn test_handle_remove_rule_exists() {
        let master_rules = Mutex::new(HashMap::new());
        master_rules.lock().unwrap().insert(
            "test-rule".to_string(),
            ForwardingRule {
                rule_id: "test-rule".to_string(),
                name: None,
                input_interface: "lo".to_string(),
                input_group: "224.0.0.1".parse().unwrap(),
                input_port: 5000,
                input_protocol: 17,
                input_source: None,
                outputs: vec![],
                egress: crate::EgressMode::Republish,
                ttl_policy: crate::TtlPolicy::Decrement,
                source: crate::RuleSource::Static,
            },
        );
        let worker_map = Mutex::new(HashMap::new());
        let global_min_level =
            std::sync::atomic::AtomicU8::new(crate::logging::Severity::Info as u8);
        let facility_min_levels = std::sync::RwLock::new(HashMap::new());

        let worker_stats = Mutex::new(HashMap::new());

        let (response, action) = handle_supervisor_command(
            crate::SupervisorCommand::RemoveRule {
                rule_id: "test-rule".to_string(),
            },
            &master_rules,
            &worker_map,
            &global_min_level,
            &facility_min_levels,
            &worker_stats,
            None,
            None,
        );

        assert!(matches!(response, crate::Response::Success(_)));
        assert!(matches!(
            action,
            CommandAction::BroadcastToDataPlane(RelayCommand::RemoveRule { .. })
        ));
        assert!(master_rules.lock().unwrap().is_empty());
    }

    /// `config load` skips a rule whose input is in a current rule. A rule
    /// for another sender has another input, so it is added.
    #[test]
    fn a_loaded_rule_for_another_sender_is_added() {
        let config = |source: &str| {
            crate::Config::parse(&format!(
                r#"{{ rules: [{{ input: {{ interface: "lo", group: "232.1.1.1", port: 5000,
                    source: "{source}" }}, outputs: [] }}] }}"#
            ))
            .unwrap()
        };
        let master_rules = Mutex::new(HashMap::new());
        let load = |source: &str| {
            handle_supervisor_command(
                crate::SupervisorCommand::LoadConfig {
                    config: config(source),
                    replace: false,
                },
                &master_rules,
                &Mutex::new(HashMap::new()),
                &std::sync::atomic::AtomicU8::new(crate::logging::Severity::Info as u8),
                &std::sync::RwLock::new(HashMap::new()),
                &Mutex::new(HashMap::new()),
                None,
                None,
            );
            master_rules.lock().unwrap().len()
        };
        assert_eq!(load("10.0.0.8"), 1);
        assert_eq!(load("10.0.0.9"), 2, "another sender");
        assert_eq!(load("10.0.0.9"), 2, "the same sender again");
    }

    /// Run `command` on `master_rules`. Returns the text of the reply.
    fn succeed(
        command: crate::SupervisorCommand,
        master_rules: &Mutex<HashMap<String, ForwardingRule>>,
    ) -> String {
        let (response, _) = handle_supervisor_command(
            command,
            master_rules,
            &Mutex::new(HashMap::new()),
            &std::sync::atomic::AtomicU8::new(0),
            &std::sync::RwLock::new(HashMap::new()),
            &Mutex::new(HashMap::new()),
            None,
            None,
        );
        match response {
            crate::Response::Success(text) => text,
            other => panic!("{other:?}"),
        }
    }

    fn relay(
        id: &str,
        interface: &str,
        protocol: u8,
        port: u16,
        source: Option<&str>,
    ) -> crate::SupervisorCommand {
        crate::SupervisorCommand::AddRule {
            rule_id: id.to_string(),
            name: None,
            input_interface: interface.to_string(),
            input_group: "239.1.1.1".parse().unwrap(),
            input_port: port,
            input_protocol: protocol,
            input_source: source.map(|s| s.parse().unwrap()),
            outputs: vec![],
            egress: crate::EgressMode::Forward,
            ttl_policy: crate::TtlPolicy::Decrement,
        }
    }

    fn ids(master_rules: &Mutex<HashMap<String, ForwardingRule>>) -> Vec<String> {
        let mut ids: Vec<_> = master_rules.lock().unwrap().keys().cloned().collect();
        ids.sort();
        ids
    }

    /// The supervisor has one rule for each input, as the workers do. A rule
    /// replaces the rule with its input, and only that one, whatever the IDs.
    #[test]
    fn an_added_rule_replaces_the_rule_with_its_input() {
        let rules = Mutex::new(HashMap::new());
        let add = |id, interface, protocol, port, source| {
            succeed(relay(id, interface, protocol, port, source), &rules)
        };
        assert_eq!(add("one", "in0", 17, 5001, None), "Rule one added");
        // Each differs from `one` in one part of the input.
        add("interface", "in1", 17, 5001, None);
        add("protocol", "in0", 50, 5001, None);
        add("port", "in0", 17, 5002, None);
        add("source", "in0", 17, 5001, Some("10.0.0.1"));
        assert_eq!(
            ids(&rules),
            ["interface", "one", "port", "protocol", "source"]
        );

        assert_eq!(
            add("two", "in0", 17, 5001, None),
            "Rule two added. It replaces rule one, which had the same input"
        );
        assert_eq!(
            ids(&rules),
            ["interface", "port", "protocol", "source", "two"]
        );
        assert_eq!(add("two", "in0", 17, 5001, None), "Rule two added");

        // A calculated ID, as without `--rule-id`
        let reply = add("", "in0", 17, 5001, None);
        assert!(
            reply.ends_with("It replaces rule two, which had the same input"),
            "{reply}"
        );
        assert_eq!(rules.lock().unwrap().len(), 5);
    }

    /// Several encap rules can have one input, and a relay rule can share it.
    #[test]
    fn an_encap_rule_shares_its_input() {
        let rules = Mutex::new(HashMap::new());
        let encap = |id: &str| crate::SupervisorCommand::AddEncapRule {
            rule_id: id.to_string(),
            name: None,
            input_interface: "in0".to_string(),
            input_group: "239.1.1.1".parse().unwrap(),
            input_protocol: 50,
            input_source: None,
            vni: 42,
            outputs: vec![crate::EncapOutput {
                dst: "10.9.0.9".parse().unwrap(),
                port: 45000,
                interface: "wg0".to_string(),
                source_ip: None,
            }],
        };
        succeed(encap("e1"), &rules);
        succeed(relay("relay", "in0", 50, 0, None), &rules);
        succeed(encap("e2"), &rules);
        assert_eq!(ids(&rules), ["e1", "e2", "relay"]);
    }

    /// `config load` adds a UDP rule although an ESP rule has its group and
    /// port, and keeps the current rule of an input that is in use.
    #[test]
    fn a_loaded_rule_for_another_protocol_is_added() {
        let rules = Mutex::new(HashMap::new());
        succeed(relay("esp", "in0", 50, 5001, None), &rules);
        let load = || {
            let config = crate::Config::parse(
                r#"{ rules: [{ input: { interface: "in0", group: "239.1.1.1", port: 5001 }, outputs: [] }] }"#,
            );
            succeed(
                crate::SupervisorCommand::LoadConfig {
                    config: config.unwrap(),
                    replace: false,
                },
                &rules,
            )
        };
        assert_eq!(
            load(),
            "Configuration merged (1 rules added, 0 skipped as duplicates)"
        );
        assert_eq!(
            load(),
            "Configuration merged (0 rules added, 1 skipped as duplicates)"
        );
        assert_eq!(rules.lock().unwrap().len(), 2);
    }

    #[test]
    fn test_handle_remove_rule_not_found() {
        let master_rules = Mutex::new(HashMap::new());
        let worker_map = Mutex::new(HashMap::new());
        let global_min_level =
            std::sync::atomic::AtomicU8::new(crate::logging::Severity::Info as u8);
        let facility_min_levels = std::sync::RwLock::new(HashMap::new());

        let worker_stats = Mutex::new(HashMap::new());

        let (response, action) = handle_supervisor_command(
            crate::SupervisorCommand::RemoveRule {
                rule_id: "nonexistent".to_string(),
            },
            &master_rules,
            &worker_map,
            &global_min_level,
            &facility_min_levels,
            &worker_stats,
            None,
            None,
        );

        // DCQK idempotent contract: absent is Success naming the absence, and
        // the remove is still broadcast so drifted workers get cleaned.
        assert!(
            matches!(&response, crate::Response::Success(msg) if msg.contains("already absent")),
            "absent remove answers Success/already-absent, got {response:?}"
        );
        assert!(matches!(
            action,
            CommandAction::BroadcastToDataPlane(crate::RelayCommand::RemoveRule { .. })
        ));
    }

    #[test]
    fn test_handle_get_stats_empty() {
        let master_rules = Mutex::new(HashMap::new());
        let worker_map = Mutex::new(HashMap::new());
        let global_min_level =
            std::sync::atomic::AtomicU8::new(crate::logging::Severity::Info as u8);
        let facility_min_levels = std::sync::RwLock::new(HashMap::new());

        let worker_stats = Mutex::new(HashMap::new());

        let (response, action) = handle_supervisor_command(
            crate::SupervisorCommand::GetStats,
            &master_rules,
            &worker_map,
            &global_min_level,
            &facility_min_levels,
            &worker_stats,
            None,
            None,
        );

        assert!(matches!(response, crate::Response::Stats(stats) if stats.is_empty()));
        assert_eq!(action, CommandAction::None);
    }

    #[test]
    fn test_handle_get_stats_aggregation() {
        let master_rules = Mutex::new(HashMap::new());
        let worker_map = Mutex::new(HashMap::new());
        let global_min_level =
            std::sync::atomic::AtomicU8::new(crate::logging::Severity::Info as u8);
        let facility_min_levels = std::sync::RwLock::new(HashMap::new());

        let worker_stats = Mutex::new(HashMap::new());

        // Simulate two workers reporting stats for the same flow
        let flow_stats_1 = crate::FlowStats {
            input_group: "224.0.0.1".parse().unwrap(),
            input_port: 5000,
            input_source: None,
            input_interface: None,
            input_protocol: 17,
            packets_relayed: 1000,
            bytes_relayed: 1500000,
            packets_per_second: 100.0,
            bits_per_second: 1200000.0,
        };
        let flow_stats_2 = crate::FlowStats {
            input_group: "224.0.0.1".parse().unwrap(),
            input_port: 5000,
            input_source: None,
            input_interface: None,
            input_protocol: 17,
            packets_relayed: 2000,
            bytes_relayed: 3000000,
            packets_per_second: 200.0,
            bits_per_second: 2400000.0,
        };

        worker_stats.lock().unwrap().insert(
            1,
            crate::WorkerReport {
                flows: vec![flow_stats_1.clone()],
                ..Default::default()
            },
        );
        worker_stats.lock().unwrap().insert(
            2,
            crate::WorkerReport {
                flows: vec![flow_stats_2.clone()],
                ..Default::default()
            },
        );

        let (response, _action) = handle_supervisor_command(
            crate::SupervisorCommand::GetStats,
            &master_rules,
            &worker_map,
            &global_min_level,
            &facility_min_levels,
            &worker_stats,
            None,
            None,
        );

        if let crate::Response::Stats(stats) = response {
            assert_eq!(stats.len(), 1);
            let aggregated = &stats[0];
            assert_eq!(aggregated.packets_relayed, 3000); // 1000 + 2000
            assert_eq!(aggregated.bytes_relayed, 4500000); // 1500000 + 3000000
            assert_eq!(aggregated.packets_per_second, 300.0); // 100 + 200
            assert_eq!(aggregated.bits_per_second, 3600000.0); // 1200000 + 2400000
        } else {
            panic!("Expected Stats response");
        }
    }

    #[test]
    fn test_handle_set_global_log_level() {
        let master_rules = Mutex::new(HashMap::new());
        let worker_map = Mutex::new(HashMap::new());
        let global_min_level =
            std::sync::atomic::AtomicU8::new(crate::logging::Severity::Info as u8);
        let facility_min_levels = std::sync::RwLock::new(HashMap::new());

        let worker_stats = Mutex::new(HashMap::new());

        let (response, action) = handle_supervisor_command(
            crate::SupervisorCommand::SetGlobalLogLevel {
                level: crate::logging::Severity::Debug,
            },
            &master_rules,
            &worker_map,
            &global_min_level,
            &facility_min_levels,
            &worker_stats,
            None,
            None,
        );

        assert!(matches!(response, crate::Response::Success(_)));
        assert!(matches!(
            action,
            CommandAction::BroadcastToDataPlane(RelayCommand::SetLogLevel { .. })
        ));
        assert_eq!(
            global_min_level.load(std::sync::atomic::Ordering::Relaxed),
            crate::logging::Severity::Debug as u8
        );
    }

    #[test]
    fn test_handle_set_facility_log_level() {
        let master_rules = Mutex::new(HashMap::new());
        let worker_map = Mutex::new(HashMap::new());
        let global_min_level =
            std::sync::atomic::AtomicU8::new(crate::logging::Severity::Info as u8);
        let facility_min_levels = std::sync::RwLock::new(HashMap::new());

        let worker_stats = Mutex::new(HashMap::new());

        let (response, action) = handle_supervisor_command(
            crate::SupervisorCommand::SetFacilityLogLevel {
                facility: crate::logging::Facility::Supervisor,
                level: crate::logging::Severity::Debug,
            },
            &master_rules,
            &worker_map,
            &global_min_level,
            &facility_min_levels,
            &worker_stats,
            None,
            None,
        );

        assert!(matches!(response, crate::Response::Success(_)));
        assert!(matches!(
            action,
            CommandAction::BroadcastToDataPlane(RelayCommand::SetLogLevel { .. })
        ));
        assert_eq!(
            *facility_min_levels
                .read()
                .unwrap()
                .get(&crate::logging::Facility::Supervisor)
                .unwrap(),
            crate::logging::Severity::Debug
        );
    }

    #[test]
    fn test_handle_get_log_levels() {
        let master_rules = Mutex::new(HashMap::new());
        let worker_map = Mutex::new(HashMap::new());
        let global_min_level =
            std::sync::atomic::AtomicU8::new(crate::logging::Severity::Warning as u8);
        let facility_min_levels = std::sync::RwLock::new(HashMap::new());
        facility_min_levels.write().unwrap().insert(
            crate::logging::Facility::Supervisor,
            crate::logging::Severity::Debug,
        );

        let worker_stats = Mutex::new(HashMap::new());

        let (response, action) = handle_supervisor_command(
            crate::SupervisorCommand::GetLogLevels,
            &master_rules,
            &worker_map,
            &global_min_level,
            &facility_min_levels,
            &worker_stats,
            None,
            None,
        );

        if let crate::Response::LogLevels {
            global,
            facility_overrides,
        } = response
        {
            assert_eq!(global, crate::logging::Severity::Warning);
            assert_eq!(
                facility_overrides.get(&crate::logging::Facility::Supervisor),
                Some(&crate::logging::Severity::Debug)
            );
        } else {
            panic!("Expected LogLevels response");
        }
        assert_eq!(action, CommandAction::None);
    }

    #[test]
    fn test_handle_ping() {
        let master_rules = Mutex::new(HashMap::new());
        let worker_map = Mutex::new(HashMap::new());
        let global_min_level =
            std::sync::atomic::AtomicU8::new(crate::logging::Severity::Info as u8);
        let facility_min_levels = std::sync::RwLock::new(HashMap::new());

        let worker_stats = Mutex::new(HashMap::new());

        let (response, action) = handle_supervisor_command(
            crate::SupervisorCommand::Ping,
            &master_rules,
            &worker_map,
            &global_min_level,
            &facility_min_levels,
            &worker_stats,
            None,
            None,
        );

        if let crate::Response::Success(msg) = response {
            assert_eq!(msg, "pong");
        } else {
            panic!("Expected Success response with 'pong'");
        }
        assert!(matches!(
            action,
            CommandAction::BroadcastToDataPlane(RelayCommand::Ping)
        ));
    }

    #[test]
    fn test_handle_get_version() {
        let master_rules = Mutex::new(HashMap::new());
        let worker_map = Mutex::new(HashMap::new());
        let global_min_level =
            std::sync::atomic::AtomicU8::new(crate::logging::Severity::Info as u8);
        let facility_min_levels = std::sync::RwLock::new(HashMap::new());

        let worker_stats = Mutex::new(HashMap::new());

        let (response, action) = handle_supervisor_command(
            crate::SupervisorCommand::GetVersion,
            &master_rules,
            &worker_map,
            &global_min_level,
            &facility_min_levels,
            &worker_stats,
            None,
            None,
        );

        if let crate::Response::Version {
            protocol_version,
            version,
        } = response
        {
            assert_eq!(protocol_version, crate::PROTOCOL_VERSION);
            assert_eq!(version.as_deref(), Some(env!("CARGO_PKG_VERSION")));
        } else {
            panic!("Expected Version response");
        }
        assert_eq!(action, CommandAction::None);
    }

    /// Given rules without an id that differ only in their input source,
    /// each keeps its own entry. The workers key rules by source, so the
    /// supervisor must too: a shared derived id let each add evict the one
    /// before it while answering Success.
    #[test]
    fn unnamed_rules_for_different_sources_coexist() {
        let sources = ["10.0.0.1", "10.0.0.2", "10.0.0.3"];
        let add = |command: crate::SupervisorCommand, master_rules: &Mutex<_>| {
            let (response, _) = handle_supervisor_command(
                command,
                master_rules,
                &Mutex::new(HashMap::new()),
                &std::sync::atomic::AtomicU8::new(0),
                &std::sync::RwLock::new(HashMap::new()),
                &Mutex::new(HashMap::new()),
                None,
                None,
            );
            assert!(
                matches!(response, crate::Response::Success(_)),
                "{response:?}"
            );
        };

        let master_rules = Mutex::new(HashMap::new());
        for source in sources {
            add(
                crate::SupervisorCommand::AddEncapRule {
                    rule_id: String::new(),
                    name: None,
                    input_interface: "eth0".to_string(),
                    input_group: "239.0.0.42".parse().unwrap(),
                    input_protocol: 50,
                    input_source: Some(source.parse().unwrap()),
                    vni: 42,
                    outputs: vec![crate::EncapOutput {
                        dst: "10.9.0.9".parse().unwrap(),
                        port: 45000,
                        interface: "wg0".to_string(),
                        source_ip: None,
                    }],
                },
                &master_rules,
            );
        }
        assert_eq!(master_rules.lock().unwrap().len(), 3, "encap rules");

        let master_rules = Mutex::new(HashMap::new());
        for source in sources {
            add(
                crate::SupervisorCommand::AddRule {
                    rule_id: String::new(),
                    name: None,
                    input_interface: "eth0".to_string(),
                    input_group: "239.0.0.42".parse().unwrap(),
                    input_port: 5000,
                    input_protocol: 17,
                    input_source: Some(source.parse().unwrap()),
                    outputs: vec![crate::OutputDestination {
                        group: "239.0.0.43".parse().unwrap(),
                        port: 5000,
                        interface: "eth1".into(),
                        ttl: None,
                        source_ip: None,
                        dst_mac: None,
                    }],
                    egress: crate::EgressMode::default(),
                    ttl_policy: crate::TtlPolicy::default(),
                },
                &master_rules,
            );
        }
        assert_eq!(master_rules.lock().unwrap().len(), 3, "relay rules");
    }

    #[test]
    fn add_encap_rule_maps_to_encap_mode() {
        let master_rules = Mutex::new(HashMap::new());
        let worker_map = Mutex::new(HashMap::new());
        let global_min_level = std::sync::atomic::AtomicU8::new(0);
        let facility_min_levels = std::sync::RwLock::new(HashMap::new());
        let worker_stats = Mutex::new(HashMap::new());

        let (response, action) = handle_supervisor_command(
            crate::SupervisorCommand::AddEncapRule {
                rule_id: String::new(),
                name: Some("esp-encap-test".to_string()),
                input_interface: "eth0".to_string(),
                input_group: "239.0.0.42".parse().unwrap(),
                input_protocol: 50,
                input_source: Some("10.0.0.1".parse().unwrap()),
                vni: 42,
                outputs: vec![crate::EncapOutput {
                    dst: "10.9.0.9".parse().unwrap(),
                    port: 45000,
                    interface: "wg0".to_string(),
                    source_ip: Some("100.64.0.2".parse().unwrap()),
                }],
            },
            &master_rules,
            &worker_map,
            &global_min_level,
            &facility_min_levels,
            &worker_stats,
            None,
            None,
        );
        assert!(
            matches!(response, crate::Response::Success(_)),
            "{response:?}"
        );
        assert!(matches!(
            action,
            CommandAction::EnsureWorkersAndAddRule { .. }
        ));
        let rules = master_rules.lock().unwrap();
        let rule = rules.values().next().unwrap();
        assert!(rule.rule_id.ends_with("-encap"), "discriminator suffix");
        assert_eq!(rule.egress, crate::EgressMode::Encap { vni: 42 });
        assert_eq!(rule.input_protocol, 50);
        assert_eq!(rule.input_port, 0);
        assert_eq!(rule.outputs.len(), 1);
        assert_eq!(
            rule.outputs[0].group,
            "10.9.0.9".parse::<std::net::Ipv4Addr>().unwrap()
        );
        assert_eq!(rule.outputs[0].port, 45000);
    }

    #[test]
    fn add_encap_rule_rejects_non_esp_and_multicast_dst() {
        let master_rules = Mutex::new(HashMap::new());
        let worker_map = Mutex::new(HashMap::new());
        let global_min_level = std::sync::atomic::AtomicU8::new(0);
        let facility_min_levels = std::sync::RwLock::new(HashMap::new());
        let worker_stats = Mutex::new(HashMap::new());

        let (response, _) = handle_supervisor_command(
            crate::SupervisorCommand::AddEncapRule {
                rule_id: String::new(),
                name: None,
                input_interface: "eth0".to_string(),
                input_group: "239.0.0.42".parse().unwrap(),
                input_protocol: 17,
                input_source: None,
                vni: 42,
                outputs: vec![crate::EncapOutput {
                    dst: "10.9.0.9".parse().unwrap(),
                    port: 45000,
                    interface: "wg0".to_string(),
                    source_ip: Some("100.64.0.2".parse().unwrap()),
                }],
            },
            &master_rules,
            &worker_map,
            &global_min_level,
            &facility_min_levels,
            &worker_stats,
            None,
            None,
        );
        assert!(
            matches!(response, crate::Response::Error(_)),
            "non-ESP must be rejected"
        );

        let (response, _) = handle_supervisor_command(
            crate::SupervisorCommand::AddEncapRule {
                rule_id: String::new(),
                name: None,
                input_interface: "eth0".to_string(),
                input_group: "239.0.0.42".parse().unwrap(),
                input_protocol: 50,
                input_source: None,
                vni: 42,
                outputs: vec![crate::EncapOutput {
                    dst: "239.0.0.7".parse().unwrap(),
                    port: 45000,
                    interface: "wg0".to_string(),
                    source_ip: None,
                }],
            },
            &master_rules,
            &worker_map,
            &global_min_level,
            &facility_min_levels,
            &worker_stats,
            None,
            None,
        );
        assert!(
            matches!(response, crate::Response::Error(_)),
            "multicast encap dst must be rejected"
        );
        assert!(master_rules.lock().unwrap().is_empty());
    }

    #[test]
    fn add_decap_rule_wildcard_group() {
        let master_rules = Mutex::new(HashMap::new());
        let worker_map = Mutex::new(HashMap::new());
        let global_min_level = std::sync::atomic::AtomicU8::new(0);
        let facility_min_levels = std::sync::RwLock::new(HashMap::new());
        let worker_stats = Mutex::new(HashMap::new());

        let (response, _) = handle_supervisor_command(
            crate::SupervisorCommand::AddDecapRule {
                rule_id: String::new(),
                name: Some("decap-wg0".to_string()),
                input_interface: "wg0".to_string(),
                port: 45000,
                outputs: vec!["veth-out".to_string()],
            },
            &master_rules,
            &worker_map,
            &global_min_level,
            &facility_min_levels,
            &worker_stats,
            None,
            None,
        );
        assert!(
            matches!(response, crate::Response::Success(_)),
            "{response:?}"
        );
        let rules = master_rules.lock().unwrap();
        let rule = rules.values().next().unwrap();
        assert!(rule.rule_id.ends_with("-decap"));
        assert_eq!(rule.egress, crate::EgressMode::Decap);
        assert_eq!(rule.input_group, std::net::Ipv4Addr::UNSPECIFIED);
        assert_eq!(rule.input_port, 45000);
        assert_eq!(rule.input_protocol, 17);
    }

    #[test]
    fn test_handle_remove_rule_by_name() {
        let master_rules = Mutex::new(HashMap::new());
        master_rules.lock().unwrap().insert(
            "test-rule-id".to_string(),
            ForwardingRule {
                rule_id: "test-rule-id".to_string(),
                name: Some("my-rule".to_string()),
                input_interface: "lo".to_string(),
                input_group: "224.0.0.1".parse().unwrap(),
                input_port: 5000,
                input_protocol: 17,
                input_source: None,
                outputs: vec![],
                egress: crate::EgressMode::Republish,
                ttl_policy: crate::TtlPolicy::Decrement,
                source: crate::RuleSource::Static,
            },
        );
        let worker_map = Mutex::new(HashMap::new());
        let global_min_level =
            std::sync::atomic::AtomicU8::new(crate::logging::Severity::Info as u8);
        let facility_min_levels = std::sync::RwLock::new(HashMap::new());

        let worker_stats = Mutex::new(HashMap::new());

        let (response, action) = handle_supervisor_command(
            crate::SupervisorCommand::RemoveRuleByName {
                name: "my-rule".to_string(),
            },
            &master_rules,
            &worker_map,
            &global_min_level,
            &facility_min_levels,
            &worker_stats,
            None,
            None,
        );

        assert!(matches!(response, crate::Response::Success(msg) if msg.contains("my-rule")));
        assert!(matches!(
            action,
            CommandAction::BroadcastToDataPlane(RelayCommand::RemoveRule { rule_id }) if rule_id == "test-rule-id"
        ));
        assert!(master_rules.lock().unwrap().is_empty());
    }

    #[test]
    fn test_handle_remove_rule_by_name_not_found() {
        let master_rules = Mutex::new(HashMap::new());
        let worker_map = Mutex::new(HashMap::new());
        let global_min_level =
            std::sync::atomic::AtomicU8::new(crate::logging::Severity::Info as u8);
        let facility_min_levels = std::sync::RwLock::new(HashMap::new());

        let worker_stats = Mutex::new(HashMap::new());

        let (response, action) = handle_supervisor_command(
            crate::SupervisorCommand::RemoveRuleByName {
                name: "nonexistent".to_string(),
            },
            &master_rules,
            &worker_map,
            &global_min_level,
            &facility_min_levels,
            &worker_stats,
            None,
            None,
        );

        // DCQK idempotent contract: Success naming both the rule and the
        // absence; no broadcast, since without an id there is nothing to
        // address a worker-side removal to.
        assert!(
            matches!(&response, crate::Response::Success(msg)
                if msg.contains("nonexistent") && msg.contains("already absent")),
            "absent by-name remove answers Success/already-absent, got {response:?}"
        );
        assert_eq!(action, CommandAction::None);
    }

    #[test]
    fn test_add_rule_rejects_same_interface() {
        let master_rules = Mutex::new(HashMap::new());
        let worker_map = Mutex::new(HashMap::new());
        let global_min_level =
            std::sync::atomic::AtomicU8::new(crate::logging::Severity::Info as u8);
        let facility_min_levels = std::sync::RwLock::new(HashMap::new());
        let worker_stats = Mutex::new(HashMap::new());

        let (response, action) = handle_supervisor_command(
            crate::SupervisorCommand::AddRule {
                rule_id: "test-rule".to_string(),
                name: None,
                input_interface: "eth0".to_string(),
                input_group: "239.1.1.1".parse().unwrap(),
                input_port: 5000,
                input_protocol: 17,
                input_source: None,
                outputs: vec![crate::OutputDestination {
                    group: "239.2.2.2".parse().unwrap(),
                    port: 5001,
                    interface: "eth0".into(), // Same as input!
                    ttl: None,
                    source_ip: None,
                    dst_mac: None,
                }],
                egress: crate::EgressMode::Republish,
                ttl_policy: crate::TtlPolicy::Decrement,
            },
            &master_rules,
            &worker_map,
            &global_min_level,
            &facility_min_levels,
            &worker_stats,
            None,
            None,
        );

        // Should be rejected
        match response {
            crate::Response::Error(msg) => {
                assert!(msg.contains("cannot be the same"));
                assert!(msg.contains("packet loops"));
            }
            _ => panic!("Expected Error response, got {:?}", response),
        }
        assert_eq!(action, CommandAction::None);
        assert!(master_rules.lock().unwrap().is_empty());
    }

    #[test]
    fn test_add_rule_allows_loopback_with_warning() {
        let master_rules = Mutex::new(HashMap::new());
        let worker_map = Mutex::new(HashMap::new());
        let global_min_level =
            std::sync::atomic::AtomicU8::new(crate::logging::Severity::Info as u8);
        let facility_min_levels = std::sync::RwLock::new(HashMap::new());
        let worker_stats = Mutex::new(HashMap::new());

        // Loopback as input (with different output) should be allowed (though warned)
        let (response, _action) = handle_supervisor_command(
            crate::SupervisorCommand::AddRule {
                rule_id: "test-rule".to_string(),
                name: None,
                input_interface: "lo".to_string(),
                input_group: "239.1.1.1".parse().unwrap(),
                input_port: 5000,
                input_protocol: 17,
                input_source: None,
                outputs: vec![crate::OutputDestination {
                    group: "239.2.2.2".parse().unwrap(),
                    port: 5001,
                    interface: "eth0".into(), // Different from input - OK
                    ttl: None,
                    source_ip: None,
                    dst_mac: None,
                }],
                egress: crate::EgressMode::Republish,
                ttl_policy: crate::TtlPolicy::Decrement,
            },
            &master_rules,
            &worker_map,
            &global_min_level,
            &facility_min_levels,
            &worker_stats,
            None,
            None,
        );

        // Should succeed (warning is just printed to stderr)
        assert!(matches!(response, crate::Response::Success(_)));

        // Rule should be added despite loopback warning
        assert_eq!(master_rules.lock().unwrap().len(), 1);
    }

    // --- Interface Name Validation Tests ---

    #[test]
    fn test_validate_interface_name_valid() {
        // Standard interface names
        assert!(validate_interface_name("lo").is_ok());
        assert!(validate_interface_name("eth0").is_ok());
        assert!(validate_interface_name("eth1").is_ok());
        assert!(validate_interface_name("enp0s3").is_ok());
        assert!(validate_interface_name("wlan0").is_ok());
        assert!(validate_interface_name("br0").is_ok());
        assert!(validate_interface_name("docker0").is_ok());
        assert!(validate_interface_name("veth123abc").is_ok());

        // Names with underscores and dashes
        assert!(validate_interface_name("my_bridge").is_ok());
        assert!(validate_interface_name("veth-peer").is_ok());
        assert!(validate_interface_name("tap_vm1").is_ok());

        // Names with dots
        assert!(validate_interface_name("eth0.100").is_ok()); // VLAN interface

        // Maximum length (15 chars)
        assert!(validate_interface_name("abcdefghij12345").is_ok());
    }

    #[test]
    fn test_validate_interface_name_empty() {
        let result = validate_interface_name("");
        assert!(result.is_err());
        assert!(result.unwrap_err().contains("cannot be empty"));
    }

    #[test]
    fn test_validate_interface_name_too_long() {
        // 16 characters - too long
        let result = validate_interface_name("1234567890123456");
        assert!(result.is_err());
        assert!(result.unwrap_err().contains("exceeds maximum length"));

        // 20 characters - definitely too long
        let result = validate_interface_name("12345678901234567890");
        assert!(result.is_err());
    }

    #[test]
    fn test_validate_interface_name_invalid_chars() {
        // Space
        let result = validate_interface_name("eth 0");
        assert!(result.is_err());
        assert!(result.unwrap_err().contains("invalid character"));

        // Slash
        let result = validate_interface_name("eth/0");
        assert!(result.is_err());

        // Colon
        let result = validate_interface_name("eth:0");
        assert!(result.is_err());

        // At sign
        let result = validate_interface_name("eth@0");
        assert!(result.is_err());

        // Unicode
        let result = validate_interface_name("ethö0");
        assert!(result.is_err());
    }

    #[test]
    fn test_validate_interface_name_invalid_start() {
        // Cannot start with dash
        let result = validate_interface_name("-eth0");
        assert!(result.is_err());
        assert!(result.unwrap_err().contains("cannot start with"));

        // Cannot start with dot
        let result = validate_interface_name(".eth0");
        assert!(result.is_err());
        assert!(result.unwrap_err().contains("cannot start with"));
    }

    #[test]
    fn test_add_rule_rejects_invalid_input_interface() {
        let master_rules = Mutex::new(HashMap::new());
        let worker_map = Mutex::new(HashMap::new());
        let global_min_level =
            std::sync::atomic::AtomicU8::new(crate::logging::Severity::Info as u8);
        let facility_min_levels = std::sync::RwLock::new(HashMap::new());
        let worker_stats = Mutex::new(HashMap::new());

        let (response, _) = handle_supervisor_command(
            crate::SupervisorCommand::AddRule {
                rule_id: "test-rule".to_string(),
                name: None,
                input_interface: "this_interface_name_is_way_too_long".to_string(),
                input_group: "224.0.0.1".parse().unwrap(),
                input_port: 5000,
                input_protocol: 17,
                input_source: None,
                outputs: vec![crate::OutputDestination {
                    group: "224.0.0.2".parse().unwrap(),
                    port: 5001,
                    interface: "eth1".into(),
                    ttl: None,
                    source_ip: None,
                    dst_mac: None,
                }],
                egress: crate::EgressMode::Republish,
                ttl_policy: crate::TtlPolicy::Decrement,
            },
            &master_rules,
            &worker_map,
            &global_min_level,
            &facility_min_levels,
            &worker_stats,
            None,
            None,
        );

        match response {
            crate::Response::Error(msg) => {
                assert!(msg.contains("Invalid input_interface"));
                assert!(msg.contains("exceeds maximum length"));
            }
            _ => panic!("Expected Error response, got {:?}", response),
        }
    }

    #[test]
    fn test_add_rule_rejects_invalid_output_interface() {
        let master_rules = Mutex::new(HashMap::new());
        let worker_map = Mutex::new(HashMap::new());
        let global_min_level =
            std::sync::atomic::AtomicU8::new(crate::logging::Severity::Info as u8);
        let facility_min_levels = std::sync::RwLock::new(HashMap::new());
        let worker_stats = Mutex::new(HashMap::new());

        let (response, _) = handle_supervisor_command(
            crate::SupervisorCommand::AddRule {
                rule_id: "test-rule".to_string(),
                name: None,
                input_interface: "eth0".to_string(),
                input_group: "224.0.0.1".parse().unwrap(),
                input_port: 5000,
                input_protocol: 17,
                input_source: None,
                outputs: vec![crate::OutputDestination {
                    group: "224.0.0.2".parse().unwrap(),
                    port: 5001,
                    interface: "invalid/name".into(),
                    ttl: None,
                    source_ip: None,
                    dst_mac: None,
                }],
                egress: crate::EgressMode::Republish,
                ttl_policy: crate::TtlPolicy::Decrement,
            },
            &master_rules,
            &worker_map,
            &global_min_level,
            &facility_min_levels,
            &worker_stats,
            None,
            None,
        );

        match response {
            crate::Response::Error(msg) => {
                assert!(msg.contains("Invalid output_interface"));
                assert!(msg.contains("output[0]"));
            }
            _ => panic!("Expected Error response, got {:?}", response),
        }
    }

    /// The next MCR would not relay these packets, see ADR 006.
    #[test]
    fn the_ttls_of_pim_copies_are_refused() {
        let add = |ttl: Option<u8>, ttl_policy| {
            let command = crate::SupervisorCommand::AddRule {
                rule_id: "test-rule".to_string(),
                name: None,
                input_interface: "eth0".to_string(),
                input_group: "239.1.1.1".parse().unwrap(),
                input_port: 5000,
                input_protocol: 17,
                input_source: None,
                outputs: vec![crate::OutputDestination {
                    group: "239.1.1.2".parse().unwrap(),
                    port: 5001,
                    interface: "eth1".into(),
                    ttl,
                    source_ip: None,
                    dst_mac: None,
                }],
                egress: crate::EgressMode::Republish,
                ttl_policy,
            };
            let (response, _) = handle_supervisor_command(
                command,
                &Mutex::new(HashMap::new()),
                &Mutex::new(HashMap::new()),
                &std::sync::atomic::AtomicU8::new(crate::logging::Severity::Info as u8),
                &std::sync::RwLock::new(HashMap::new()),
                &Mutex::new(HashMap::new()),
                None,
                None,
            );
            response
        };
        use crate::TtlPolicy::{Decrement, Reset};
        for response in [add(Some(200), Decrement), add(None, Reset(200))] {
            let crate::Response::Error(msg) = response else {
                panic!("expected an error, got {response:?}");
            };
            assert!(msg.contains("invalid TTL 200"), "{msg}");
        }
        for response in [add(Some(192), Decrement), add(None, Reset(209))] {
            assert!(
                !matches!(response, crate::Response::Error(_)),
                "{response:?}"
            );
        }
    }

    // --- Port Number Validation Tests ---

    #[test]
    fn test_validate_port_valid() {
        assert!(validate_port(1, "test").is_ok());
        assert!(validate_port(80, "test").is_ok());
        assert!(validate_port(5000, "test").is_ok());
        assert!(validate_port(65535, "test").is_ok());
    }

    #[test]
    fn test_validate_port_zero() {
        let result = validate_port(0, "input_port");
        assert!(result.is_err());
        let err = result.unwrap_err();
        assert!(err.contains("input_port"));
        assert!(err.contains("cannot be 0"));
        assert!(err.contains("1-65535"));
    }

    #[test]
    fn test_add_rule_rejects_zero_input_port() {
        let master_rules = Mutex::new(HashMap::new());
        let worker_map = Mutex::new(HashMap::new());
        let global_min_level =
            std::sync::atomic::AtomicU8::new(crate::logging::Severity::Info as u8);
        let facility_min_levels = std::sync::RwLock::new(HashMap::new());
        let worker_stats = Mutex::new(HashMap::new());

        let (response, _) = handle_supervisor_command(
            crate::SupervisorCommand::AddRule {
                rule_id: "test-rule".to_string(),
                name: None,
                input_interface: "eth0".to_string(),
                input_group: "224.0.0.1".parse().unwrap(),
                input_port: 0, // Invalid for UDP
                input_protocol: 17,
                input_source: None,
                outputs: vec![crate::OutputDestination {
                    group: "224.0.0.2".parse().unwrap(),
                    port: 5001,
                    interface: "eth1".into(),
                    ttl: None,
                    source_ip: None,
                    dst_mac: None,
                }],
                egress: crate::EgressMode::Republish,
                ttl_policy: crate::TtlPolicy::Decrement,
            },
            &master_rules,
            &worker_map,
            &global_min_level,
            &facility_min_levels,
            &worker_stats,
            None,
            None,
        );

        match response {
            crate::Response::Error(msg) => {
                assert!(msg.contains("input_port"));
                assert!(msg.contains("cannot be 0"));
            }
            _ => panic!("Expected Error response, got {:?}", response),
        }
    }

    #[test]
    fn test_add_rule_rejects_zero_output_port() {
        let master_rules = Mutex::new(HashMap::new());
        let worker_map = Mutex::new(HashMap::new());
        let global_min_level =
            std::sync::atomic::AtomicU8::new(crate::logging::Severity::Info as u8);
        let facility_min_levels = std::sync::RwLock::new(HashMap::new());
        let worker_stats = Mutex::new(HashMap::new());

        let (response, _) = handle_supervisor_command(
            crate::SupervisorCommand::AddRule {
                rule_id: "test-rule".to_string(),
                name: None,
                input_interface: "eth0".to_string(),
                input_group: "224.0.0.1".parse().unwrap(),
                input_port: 5000,
                input_protocol: 17,
                input_source: None,
                outputs: vec![crate::OutputDestination {
                    group: "224.0.0.2".parse().unwrap(),
                    port: 0, // Invalid for UDP
                    interface: "eth1".into(),
                    ttl: None,
                    source_ip: None,
                    dst_mac: None,
                }],
                egress: crate::EgressMode::Republish,
                ttl_policy: crate::TtlPolicy::Decrement,
            },
            &master_rules,
            &worker_map,
            &global_min_level,
            &facility_min_levels,
            &worker_stats,
            None,
            None,
        );

        match response {
            crate::Response::Error(msg) => {
                assert!(msg.contains("output[0].port"));
                assert!(msg.contains("cannot be 0"));
            }
            _ => panic!("Expected Error response, got {:?}", response),
        }
    }

    #[test]
    fn test_add_esp_rule_accepts_port_zero() {
        let master_rules = Mutex::new(HashMap::new());
        let worker_map = Mutex::new(HashMap::new());
        let global_min_level =
            std::sync::atomic::AtomicU8::new(crate::logging::Severity::Info as u8);
        let facility_min_levels = std::sync::RwLock::new(HashMap::new());
        let worker_stats = Mutex::new(HashMap::new());

        let (response, action) = handle_supervisor_command(
            crate::SupervisorCommand::AddRule {
                rule_id: "esp-rule".to_string(),
                name: Some("ESP test".to_string()),
                input_interface: "eth0".to_string(),
                input_group: "239.255.0.100".parse().unwrap(),
                input_port: 0,      // Valid for ESP
                input_protocol: 50, // ESP
                input_source: None,
                outputs: vec![crate::OutputDestination {
                    group: "239.255.0.100".parse().unwrap(),
                    port: 0, // No port for ESP
                    interface: "eth1".into(),
                    ttl: None,
                    source_ip: None,
                    dst_mac: None,
                }],
                egress: crate::EgressMode::Republish,
                ttl_policy: crate::TtlPolicy::Decrement,
            },
            &master_rules,
            &worker_map,
            &global_min_level,
            &facility_min_levels,
            &worker_stats,
            None,
            None,
        );

        assert!(
            matches!(response, crate::Response::Success(_)),
            "ESP rule with port=0 should succeed, got: {:?}",
            response
        );
        assert!(matches!(
            action,
            CommandAction::EnsureWorkersAndAddRule { .. }
        ));

        let rules = master_rules.lock().unwrap();
        assert_eq!(rules.len(), 1);
        let rule = rules.values().next().unwrap();
        assert_eq!(rule.input_protocol, 50);
        assert_eq!(rule.input_port, 0);
    }

    #[test]
    fn test_add_esp_and_udp_rules_coexist() {
        let master_rules = Mutex::new(HashMap::new());
        let worker_map = Mutex::new(HashMap::new());
        let global_min_level =
            std::sync::atomic::AtomicU8::new(crate::logging::Severity::Info as u8);
        let facility_min_levels = std::sync::RwLock::new(HashMap::new());
        let worker_stats = Mutex::new(HashMap::new());

        // Add ESP rule
        let (response, _) = handle_supervisor_command(
            crate::SupervisorCommand::AddRule {
                rule_id: "esp-rule".to_string(),
                name: None,
                input_interface: "eth0".to_string(),
                input_group: "239.1.1.1".parse().unwrap(),
                input_port: 0,
                input_protocol: 50,
                input_source: None,
                outputs: vec![crate::OutputDestination {
                    group: "239.1.1.1".parse().unwrap(),
                    port: 0,
                    interface: "eth1".into(),
                    ttl: None,
                    source_ip: None,
                    dst_mac: None,
                }],
                egress: crate::EgressMode::Republish,
                ttl_policy: crate::TtlPolicy::Decrement,
            },
            &master_rules,
            &worker_map,
            &global_min_level,
            &facility_min_levels,
            &worker_stats,
            None,
            None,
        );
        assert!(matches!(response, crate::Response::Success(_)));

        // Add UDP rule for same group
        let (response, _) = handle_supervisor_command(
            crate::SupervisorCommand::AddRule {
                rule_id: "udp-rule".to_string(),
                name: None,
                input_interface: "eth0".to_string(),
                input_group: "239.1.1.1".parse().unwrap(),
                input_port: 5000,
                input_protocol: 17,
                input_source: None,
                outputs: vec![crate::OutputDestination {
                    group: "239.1.1.1".parse().unwrap(),
                    port: 5000,
                    interface: "eth1".into(),
                    ttl: None,
                    source_ip: None,
                    dst_mac: None,
                }],
                egress: crate::EgressMode::Republish,
                ttl_policy: crate::TtlPolicy::Decrement,
            },
            &master_rules,
            &worker_map,
            &global_min_level,
            &facility_min_levels,
            &worker_stats,
            None,
            None,
        );
        assert!(
            matches!(response, crate::Response::Success(_)),
            "UDP and ESP rules for same group should coexist, got: {:?}",
            response
        );

        let rules = master_rules.lock().unwrap();
        assert_eq!(rules.len(), 2, "Both ESP and UDP rules should exist");
    }

    #[test]
    fn test_forward_mode_rejects_output_source_ip() {
        let master_rules = Mutex::new(HashMap::new());
        let worker_map = Mutex::new(HashMap::new());
        let global_min_level =
            std::sync::atomic::AtomicU8::new(crate::logging::Severity::Info as u8);
        let facility_min_levels = std::sync::RwLock::new(HashMap::new());
        let worker_stats = Mutex::new(HashMap::new());

        let (response, _action) = handle_supervisor_command(
            crate::SupervisorCommand::AddRule {
                rule_id: "forward-with-source-ip".to_string(),
                name: None,
                input_interface: "eth0".to_string(),
                input_group: "239.1.1.1".parse().unwrap(),
                input_port: 5000,
                input_protocol: 17,
                input_source: None,
                outputs: vec![crate::OutputDestination {
                    group: "239.2.2.2".parse().unwrap(),
                    port: 5001,
                    interface: "eth1".into(),
                    ttl: None,
                    source_ip: Some("10.0.0.1".parse().unwrap()), // Conflicts with Forward mode
                    dst_mac: None,
                }],
                egress: crate::EgressMode::Forward,
                ttl_policy: crate::TtlPolicy::Decrement,
            },
            &master_rules,
            &worker_map,
            &global_min_level,
            &facility_min_levels,
            &worker_stats,
            None,
            None,
        );

        match response {
            crate::Response::Error(msg) => {
                assert!(
                    msg.contains("source_ip") && msg.contains("forward"),
                    "Error should mention source_ip and forward mode: {msg}"
                );
            }
            other => panic!("Expected error for Forward + source_ip, got: {:?}", other),
        }

        // Verify rule was NOT added
        let rules = master_rules.lock().unwrap();
        assert!(
            rules.is_empty(),
            "Rule should not be added when validation fails"
        );
    }

    #[test]
    fn test_forward_mode_allows_without_source_ip() {
        let master_rules = Mutex::new(HashMap::new());
        let worker_map = Mutex::new(HashMap::new());
        let global_min_level =
            std::sync::atomic::AtomicU8::new(crate::logging::Severity::Info as u8);
        let facility_min_levels = std::sync::RwLock::new(HashMap::new());
        let worker_stats = Mutex::new(HashMap::new());

        let (response, _action) = handle_supervisor_command(
            crate::SupervisorCommand::AddRule {
                rule_id: "forward-ok".to_string(),
                name: None,
                input_interface: "eth0".to_string(),
                input_group: "239.1.1.1".parse().unwrap(),
                input_port: 5000,
                input_protocol: 17,
                input_source: None,
                outputs: vec![crate::OutputDestination {
                    group: "239.2.2.2".parse().unwrap(),
                    port: 5001,
                    interface: "eth1".into(),
                    ttl: None,
                    source_ip: None, // No conflict
                    dst_mac: None,
                }],
                egress: crate::EgressMode::Forward,
                ttl_policy: crate::TtlPolicy::Decrement,
            },
            &master_rules,
            &worker_map,
            &global_min_level,
            &facility_min_levels,
            &worker_stats,
            None,
            None,
        );

        assert!(
            matches!(response, crate::Response::Success(_)),
            "Forward mode without source_ip should succeed: {:?}",
            response
        );
    }
}
