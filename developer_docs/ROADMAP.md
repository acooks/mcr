# MCR Roadmap

This document lists the work that is still open. Each group starts with the most important item. An item marked **Defect** is a known bug. A review in December 2026 found most of the defects. Each item gives the code location when there is one.

For the protocol features that MCR has and does not have, see [Protocol Capabilities](../user_docs/PROTOCOL_CAPABILITIES.md).

## Data Plane

- **Defect: one fanout group can be 0.** With `--num-workers 1`, or when the PID low 16 bits are 0, the first interface gets PACKET_FANOUT group 0. Group 0 means "no fanout". If a `pinning` entry gives that interface 2 or more cores, each of its workers receives every frame, and MCR relays each packet more than once. See `src/supervisor/mod.rs:1828` and `get_or_create_interface` in `src/supervisor/worker_manager.rs:338`.
- **Defect: fanout group IDs can collide.** A group ID is the PID low 16 bits plus n. It is unique in one supervisor only. Two supervisors in one network namespace can use the same ID, and then they share frames for that interface.
- **Defect: Forward egress logs and counts incorrectly.** `send_forward` (`src/worker/unified_loop.rs:2582`) records every Forward packet in `forward_esp_counts`, not only ESP. Thus each stats interval logs a `[FWD_ESP]` line at INFO for UDP flows too, with a false SPI. Three failures do not increment `send_errors`: the interface lookup, a unicast destination with no `dst_mac`, and the AF_PACKET socket setup.
- **Jumbo frames.** A receive ring slot is 2048 bytes (`FRAME_SIZE`, `src/worker/rx_ring.rs:27`). The worker drops a longer frame and counts it in `oversize_dropped`. Thus MCR cannot relay jumbo frames.
- **Flow counter eviction scans all flows.** At `max_flow_counters`, each new flow scans the full map to find the entry to evict (`src/worker/unified_loop.rs:346`). With many flows this costs time on the packet path.
- **Split `unified_loop.rs`.** The file has 6,800 lines. Move egress, Forward mode, encap and decap, and statistics into their own modules.

## Protocols

- **Defect: an IGMP leave does not stop the relay.** When a group expires after a leave, the supervisor removes the IGMP membership only (`apply_mrib_actions`, `src/supervisor/protocol_state.rs:160`). The interface stays a downstream of the (\*,G) route that the join made, so the rule continues to send to it. Also, nothing calls `Mrib::cleanup_expired` (`src/mroute.rs:657`).
- **Defect: the (\*,G) Join flags are wrong.** `encode_source` (`src/protocols/pim.rs:1211`) sets 0x06 (S and W). RFC 7761 §4.9.5 requires S, W and R for a (\*,G) Join, which is 0x07. The unit test at `pim.rs:1482` asserts the wrong value. Other routers can reject the entry.
- **Defect: the MSDP connect direction is inverted.** In `src/protocols/msdp_tcp.rs:316` and `:688` the peer with the higher address connects. RFC 3618 §5 says the peer with the higher address listens. MCR can fail to make a session with other MSDP implementations.
- **PIM Register is not complete.** A first-hop DR does not send Register. At the RP, a Register makes (S,G) state and informs MSDP (`protocol_state.rs:995`, `pim.rs:684`). The RP does not relay the packet in the Register, does not send Register-Stop, and does not join toward the source.
- **PIM does not propagate Joins.** A received Join changes local state and rules (`protocol_state.rs:1104`) but MCR sends no Join upstream. MCR sends a (\*,G) Join only for groups with local IGMP members. It sends no Prunes and no (S,G) Join/Prune. Thus MCR can be an RP or a last-hop router, but not a transit router.
- **MSDP does not change forwarding.** An SA for a group with local members makes an (S,G) route with no upstream interface and no (S,G) Join toward the source (`protocol_state.rs:1632`). There is no peer-RPF check (`src/protocols/msdp.rs:590`). The config accepts `mesh_group` (`src/config.rs:181`), but MSDP ignores it. The RP does not send SAs again each SA-Advertisement-Period.
- **Received IGMP and PIM checksums are not checked.** `parse_igmp_packet` (`protocol_state.rs:3454`) and `parse_pim_packet` (`protocol_state.rs:3634`) do not verify the checksum. The worker parser has a `validate_checksum` argument that it does not use (`src/worker/packet_parser.rs:584`, `:608`).
- **The external RPF provider is never queried.** `RpfProvider::External` accepts a socket path, but `lookup_rpf` (`pim.rs:834`) reads only the static entries. `check_rpf` accepts all sources that have no entry. Either implement the socket protocol or remove the variant.
- **Remove the duplicate IGMP-to-PIM code.** The active and passive IGMP paths in `protocol_state.rs` (about lines 407 to 560 and 620 to 760) make the (\*,G) route and send the first Join with almost the same code, nested 7 levels deep. Extract one helper.
- **IGMPv3 source lists are ignored.** MCR keeps per-group state only. A host that blocks a source keeps the group until the Group Membership Interval expires.
- **Not planned now:** Assert, SPT switchover, BSR, SSM, (S,G,rpt) entries, and an RPF check on data packets. Add an item here before work starts on one.

## Control Plane and CLI

- **Defect: full syncs drop protocol rules.** Three paths send only the static rules (`master_rules`) as a `SyncRules` that replaces the worker's rule set: the periodic sync every 300 s (`src/supervisor/mod.rs:2414`), the sync to a restarted worker (`mod.rs:2191`), and `config load` (`src/supervisor/command_handler.rs:740`). Protocol-learned rules stop until the next protocol event sets the dirty flag. All paths must send the merged set that the protocol path builds (`mod.rs:2511`).
- **Defect: static rules are not in the MRIB.** Nothing calls `Mrib::add_static_rule` (`src/mroute.rs:284`) outside tests. Thus `compile_forwarding_rules_with_pim_interfaces` never merges IGMP or PIM outputs into a static rule. The supervisor merges the two sets by rule ID only.
- **Defect: `mcrctl config load` does not start workers.** It returns `BroadcastToDataPlane`, not `EnsureWorkersAndBroadcast` (`command_handler.rs:762`, `:790`). A rule for a new input interface has no worker until a protocol event starts one.
- **Address changes are not tracked.** The netlink monitor listens to link events only (`RTMGRP_LINK`, `src/supervisor/netlink_monitor.rs:137`). A worker keeps the source address it found first, and PIM keeps the interface address. Listen to address events and update both.
- **Workers with no rules stay.** When the last rule for an interface goes, its workers continue to run. Stop them after a configurable idle time.
- **`--num-workers` has an old comment.** The comment at `src/supervisor/mod.rs:1766` says the option is temporary until lazy socket creation exists. Workers already start per interface when a rule arrives. Decide what the option means now, then update the comment and the help text.
- **Logging needs its own review.** Do this as a separate task, not as part of other work. Known points: the `BufferPool` facility remains but the buffer pool is gone (`src/logging/facility.rs:26`), and `mcrctl` cannot stream or dump logs.
- **Interactive monitor.** The runtime log-level commands exist. The open part is a terminal monitor that shows logs, statistics and protocol state, and accepts commands. The design choice is a separate binary (`mcr-monitor`, Ratatui) so that `mcrctl` stays simple for scripts. It uses the control socket and the event subscription. Open questions:
  - Log streaming: a per-client tap in the log consumer, or a new path from the logging review.
  - What a slow client does: drop entries and count them, or block.
  - A terminal interface first, or a web interface for remote monitoring.

### Head-End Replication

Head-end replication sends a copy of a multicast flow as unicast to each receiver. It extends multicast over links that cannot carry it, such as point-to-point tunnels. MCR already has two forms:

- A Republish output can have a unicast address. The receiver is a plain UDP receiver.
- Encap mode wraps an ESP frame in the shim and sends it to unicast neighbours. Decap mode removes the shim.

Open work:

- **Automatic replication for protocol outputs.** When IGMP or PIM adds an interface without `IFF_MULTICAST`, MCR sends to the multicast group. It only logs a warning. The design choice is to read the tunnel remote address from netlink and use it as the unicast destination, with an opt-in per PIM interface.
- **Encap for other protocols.** Encap accepts ESP input only (`command_handler.rs:338`).
- Open questions:
  - What TTL to use on the unicast copy.
  - How often to read the tunnel remote address again.
  - Whether to add remote registration of unicast receivers. AMT (RFC 7450) is the standard way.

## Testing and CI

- **Defect: `just unsafe-check` fails.** `scripts/check_unsafe.sh:8` allows 36 unsafe blocks. The code has about 145. Set a limit that matches the code and the unsafe code policy, then run the check in CI.
- **Defect: 21 ignored unit tests never run.** They are in `src/supervisor/socket_helpers.rs` (12), `src/worker/unified_loop.rs` (7), `src/worker/rx_ring.rs` (1) and `src/worker/tap_filter.rs` (1). CI does not pass `--ignored`. Some need only a network namespace: `unshare -Urn <test binary> --ignored <name>`. The others need root. Run both kinds in CI.
- **Defect: `require_root!` panics.** The macro (`tests/integration/common/mod.rs:23`) fails a test when the user is not root. It must skip the test. Also let it accept the needed capabilities in place of root.
- **Defect: stale test helpers.** `tests/integration/common/stats.rs:99` has a fallback for a periodic `[STATS:Ingress]` line that the worker no longer writes. `tests/capabilities_test.sh` checks a relay socket and CAP_CHOWN that the code no longer uses.
- **Defect: topology script errors.** The header of `tests/topologies/tunnel_multicast.sh` says it tests forwarding over GRE, but it checks interface flags only. `pim_join.sh` and `msdp_sa.sh` add the receiver namespace without first removing one that a killed run left, so the next run fails.
- **Defect: unused files.** Nothing runs `scripts/run-tests-in-netns.sh`, `scripts/build_strategy_doc.sh` (its `strategy/` directory is gone), `.config/nextest.toml`, `tests/performance/compare_socat_bridge.sh` or `tests/performance/multi_stream_scaling.sh`. `tests/performance/compare_socat_chain.sh` and `tests/reference/socat_chain_test.sh` are used only by those scripts. Delete them or connect them to a recipe.
- **Defect: `just test-integration` and `just coverage` can run an old binary.** They take the first `target/release/deps/integration-*` that `find` lists, and old builds leave more than one there. Use the path that `cargo test --no-run --message-format=json` gives.
- **The `integration_test` feature enables nothing.** It gated an experiment binary that is gone. Remove it from `Cargo.toml`, the justfile, `scripts/pre-commit`, `tarpaulin.toml` and CI.

## Documentation

- **Troubleshooting has no protocol section.** `user_docs/TROUBLESHOOTING.md` does not tell how to find why a PIM neighbor, an IGMP group or an MSDP session is missing. Add one section per protocol.
- **Update the protocol documents with the protocol work.** Each protocol item above changes a row in [Protocol Capabilities](../user_docs/PROTOCOL_CAPABILITIES.md). Change the row in the same commit.

## Packaging

- **Defect: workers probably cannot start without root.** Each worker asks to keep CAP_NET_RAW and CAP_NET_BIND_SERVICE when it drops privileges (`src/worker/mod.rs:287`). The systemd unit (`packaging/systemd/mcrd.service`) and `just set-caps` (`justfile:332`) do not give CAP_NET_BIND_SERVICE. Thus setting the Permitted set fails when mcrd does not run as root. Remove the capability from the list if no worker needs it, or give it in both places. Then add a test that starts mcrd as a non-root user.
- **Defect: `systemctl reload` stops mcrd.** The unit has `ExecReload=/bin/kill -HUP $MAINPID`, but mcrd handles SIGTERM and SIGINT only (`src/main.rs:122`). The default action for SIGHUP ends the supervisor. `user_docs/NAMESPACE_DEPLOYMENT.md` shows the same line. Remove `ExecReload`, or make SIGHUP load the startup config again.
