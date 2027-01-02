// SPDX-License-Identifier: Apache-2.0 OR MIT
//! Integration Tests
//!
//! This file makes the integration test modules in `integration/` directory
//! discoverable by cargo and tarpaulin. Without this file, tests in subdirectories
//! are not compiled or run.

// Include common utilities for integration tests
// The require_root! macro is exported from this module and available crate-wide
#[macro_use]
#[path = "integration/common/mod.rs"]
mod common;

// Include integration test modules
#[path = "integration/cli.rs"]
mod cli; // 3 tests: CLI smoke tests for supervisor and worker modes

#[path = "integration/log_level_control.rs"]
mod log_level_control; // 2 tests: IPC communication for log level control (command logic in unit tests)

#[path = "integration/worker_cpu.rs"]
mod worker_cpu; // Only a pinning entry pins a worker to a core (requires root)

#[path = "integration/version_warning.rs"]
mod version_warning; // mcrctl warns about an mcrd of another version (one test requires root)

#[path = "integration/subscribe.rs"]
mod subscribe; // A subscription never blocks the control socket (requires root)

#[path = "integration/partial_checksum.rs"]
mod partial_checksum; // Relayed copies carry finished checksums when the sender offloads (requires root)

#[path = "integration/malformed_ipv4.rs"]
mod malformed_ipv4; // A malformed IPv4 total length leaves a live worker running (requires root)

#[path = "integration/decap_paths.rs"]
mod decap_paths; // Which wrapped datagrams a decap rule unwraps (requires root)

#[path = "integration/sync_ack.rs"]
mod sync_ack; // Every SyncRules reply is read, so the worker's reply socket never fills (requires root)

#[path = "integration/on_the_wire.rs"]
mod on_the_wire; // What a neighbour of a running mcrd sees: removal, marking, TTL, 50 outputs, MSDP, PIM (requires root)

#[path = "integration/tunnel.rs"]
mod tunnel; // A feed through a real WireGuard tunnel between two mcrd (requires root, wg)

#[path = "integration/group_join.rs"]
mod group_join; // Rules join their input groups, so a snooping switch sends them (requires root)

#[path = "integration/rule_management.rs"]
mod rule_management; // 1 test: E2E rule propagation from supervisor to data plane workers

#[path = "integration/rule_replacement.rs"]
mod rule_replacement; // One rule per input: a rule replaces the rule with its input (requires root)

#[path = "integration/rule_lookup.rs"]
mod rule_lookup; // (S,G) and (*,G) rules on one input: one rule per packet (requires root)

#[path = "integration/test_basic.rs"]
mod test_basic; // Network integration tests with veth pairs and namespaces (requires root)

#[path = "integration/test_scaling.rs"]
mod test_scaling; // Scaling tests at different packet counts (requires root)

#[path = "integration/test_topologies.rs"]
mod test_topologies; // Multi-hop and fanout topology tests (requires root)

#[path = "integration/multi_interface.rs"]
mod multi_interface; // Multi-interface architecture tests (requires root)

#[path = "integration/layerless_capture.rs"]
mod layerless_capture; // ARPHRD_NONE (WireGuard-style) ingress capture/offset tests (requires root)

#[path = "integration/cli_functional.rs"]
mod cli_functional; // CLI functional tests: mcrctl commands against running supervisor (requires root)

#[path = "integration/supervisor_resilience.rs"]
mod supervisor_resilience; // 3 tests: Worker restart, rule persistence, multi-failure handling

#[path = "integration/supervisor_death.rs"]
mod supervisor_death; // 2 tests: workers exit on supervisor SIGKILL; no inherited sibling pipes

#[path = "integration/control_socket_responsiveness.rs"]
mod control_socket_responsiveness; // 2 tests: Control socket latency during worker restarts

// Protocol integration tests
#[path = "integration/protocol_igmp.rs"]
mod protocol_igmp; // IGMP querier control and configuration tests (requires root)

#[path = "integration/protocol_interfaces.rs"]
mod protocol_interfaces; // PIM and IGMP on interfaces that appear late or change (requires root)

#[path = "integration/relay_loops.rs"]
mod relay_loops; // A copy that comes back to the RP is not relayed again (requires root)

#[path = "integration/protocol_pim.rs"]
mod protocol_pim; // PIM neighbor management and configuration tests (requires root)

#[path = "integration/protocol_msdp.rs"]
mod protocol_msdp; // MSDP peer management and SA cache tests (requires root)

#[path = "integration/protocol_cli.rs"]
mod protocol_cli; // Protocol enable via CLI without config file (requires root)

// Topology tests - multi-node protocol validation
#[path = "integration/topology.rs"]
mod topology; // PIM Hello exchange, IGMP querier election, MSDP TCP session (requires root)

// REMOVED: supervisor.rs - redundant with unit tests in src/supervisor.rs
// REMOVED: ipc.rs - broken code, redundant with rule_management.rs
// REMOVED: 4 tests from log_level_control.rs - redundant with supervisor unit tests (kept 2 IPC tests)
