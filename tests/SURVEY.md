# Survey of the tests of MCR

This is a record of one day. It is not kept up to date. No test was changed because of it.

Date: 2026-12-22. Code: `origin/main` at d085185. Open pull requests are not in the inventory (section 11).

How each claim is known: **observed** = I ran it or read it in a CI log; **injected** = I put a fault in the code and ran the tests; all other statements are **read from code**; guesses are marked "inferred". Local results came from a shared, busy machine, so no local rate is quoted as a measurement.

## 1. Counts, and what runs where

| Target | `cargo test -- --list` | Same as source |
|---|---|---|
| Library unit tests | 654 (28 ignored) | Yes |
| mcrctl, mcrd, mcrgen unit tests | 29 + 1 + 36 = 66 | Yes |
| tests/integration.rs | 157 (154 tests + 3 of the helper code) | Yes. One more `#[tokio::test]` is an example inside a comment (common/mod.rs:23) |
| tests/proptests | 3 | Yes |
| Doc tests | 12, all `ignore`: never run | Yes |
| **Total listed** | **892** | |
| Topology scripts | 20 (+ common.sh) | |
| Other test scripts | data_plane_e2e.sh, capabilities_test.sh, packaging/rpm/test_install.sh | |
| Benches | None | |
| Measurement harness | tests/performance/relay_cost | |

The counts agree with the CI logs: 28 + 626 + 29 + 1 + 36 + 157 passed.

| Tests | Each PR and push | Push to main only | Nightly | Never automatic |
|---|---|---|---|---|
| Unit tests (all 720, with the ignored ones) | Yes | | 2 property tests | |
| Integration tests | Yes | | Yes | |
| 20 topology scripts | Yes | chain_3hop (never reached, section 6) | 9 of them | |
| data_plane_e2e.sh | | Yes (fails) | | |
| tests/proptests | | | Yes | |
| test_install.sh | PRs that touch packaging | | Yes | |
| capabilities_test.sh, relay_cost, doc tests | | | | Yes |

nightly.yml also filters for tests named `framing_panic` and `any_split`. No such test is on main, so those filters match nothing. The 11 scripts for protocols and payload do not run at night.

### Integration tests and scripts by kind

Each has one main kind. The judgement is mine.

| Kind | Integration (154) | Topology scripts (20) |
|---|---|---|
| Behaviour | 80 | 11 |
| Minimum rate or delivery floor | 4 | 6 |
| Robustness / fault | 35 | 1 |
| Smoke: checks only that something answers, or has no useful assertion | 33 | 2 |
| Never tests anything: always skips itself, or has no assertion and no querier | 2 | 0 |
| Measurement | 0 | 0 (relay_cost, by hand) |

Six integration tests have no assertion that can fail on a wrong result: cli.rs:11 and :27, protocol_igmp.rs:116, protocol_cli.rs:126, topology.rs:680 and supervisor_resilience.rs:243.

## 2. Unit tests, by module (654 in the library, 66 in the three binaries)

"Ignored" tests carry `#[ignore]` because they need root or a network namespace. rust.yml runs all 28 as root in a new namespace, on each PR and push. The others run in `just test-unit`, `just dev`, `just test` and the pre-commit hook.

| Module | Tests | Ignored | Properties covered (read from names and, for the data plane and those named below, the bodies) |
|---|---|---|---|
| lib.rs | 27 | 0 | JSON form of commands, responses, events and rules; compatibility with older clients; stable rule IDs |
| config.rs | 64 | 0 | Parse, round trip and validation of rules, pinning, ESP, PIM, IGMP, MSDP, control plane; interface names; ports; 224.0.0.0/24 refused |
| validation.rs | 17 | 0 | Address, port and interface-name checks |
| logging/* | 44 | 0 | Entry layout, truncation, levels and filtering, ring buffer, time stamps. 10 have no assertion (below) |
| mroute.rs | 29 | 0 | Compiling routes and IGMP members into rules; merge with static rules; no output on the upstream interface; de-duplication; loop avoidance |
| protocols/igmp.rs | 23 | 0 | Parsing, builders, querier election, start-up queries, leave timing |
| protocols/pim.rs | 41 | 0 | Hello and Join/Prune building and parsing, DR election, neighbour expiry, static RP longest prefix, RPF store |
| protocols/msdp.rs + msdp_tcp.rs + protocols/mod.rs | 23 + 9 + 1 | 0 | Peer state, SA cache, flood lists, who connects, unknown peers refused, disconnect |
| supervisor/mod.rs | 44 | 1 | Rule compilation, routes from Joins and Prunes, sync frames, late acks, oversized frames, retry of a failed spawn |
| supervisor/command_handler.rs | 35 | 0 | Each command: accept, refuse, resulting action. The action is checked, not its delivery |
| supervisor/protocol_state.rs | 45 | 1 | IGMP v1/v2/v3 and PIM on real datagrams: checksums, joins, leaves, prunes, expiry, upstream Join; 2 property tests that no IGMP or PIM message panics the parser |
| supervisor/socket_helpers.rs | 44 | 11 | Socket options, interface cache, multicast flags |
| supervisor/netlink_monitor.rs | 15 | 0 | Parsing of link messages |
| supervisor/worker_manager.rs | 15 | 1 | Restart back-off, pending spawns, decap listeners, one fan-out group per supervisor |
| supervisor/actions.rs | 4 | 0 | Merge of handler results |
| worker/packet_parser.rs | 42 | 0 | UDP, ESP, IGMP and PIM parsing; every length error; padding; checksums; offloaded checksums |
| worker/esp_reassembly.rs | 7 | 0 | Order, overlap, missing fragment, bound on memory |
| worker/tap_filter.rs | 7 | 1 | What the BPF program keeps; the kernel accepts it |
| worker/rx_ring.rs, stats_writer.rs, command_reader.rs, worker/mod.rs | 1, 2, 6, 3 | 1, 0, 0, 1 | Receive ring; a full pipe never blocks; command framing; privilege drop |
| worker/unified_loop.rs | 57 | 2 | Rule lookup and priority, add/remove/sync, command stream errors, device loss, **TOS byte kept (3 tests)**, padding, oversize, counters |
| worker/unified_loop/egress.rs | 8 | 4 | **A full output does not stop the others**, each copy to its own output, failed sends counted, **TOS on the wire** |
| worker/unified_loop/forward.rs | 19 | 2 | **TTL decrement / preserve / reset / drop at 0 and 1**, IP options, header, every copy built from the original packet, failures counted |
| worker/unified_loop/encap.rs | 14 | 1 | Wrap and unwrap, bad shims, decap listener life cycle |
| worker/unified_loop/stats.rs | 8 | 1 | Flow counts per source, eviction, final report, capture drops |
| bin mcrctl (control_client.rs) | 29 | 0 | Arguments to commands |
| bin mcrd (main.rs) | 1 | 0 | Argument parsing |
| bin mcrgen (traffic_generator.rs) | 36 | 0 | Validation, statistics, payload padding, packets received on loopback, rate accuracy within 20% |

Notable for mixed and marked traffic:

- egress.rs:537 `a_full_send_buffer_on_one_output_does_not_stop_the_others`: 2000 packets to a slow and a fast interface. The fast one gets all 2000, `sent + egress_full = 4000`, and it takes < 2 s. This is the only test of "many outputs, one failing". It covers a full buffer with 2 outputs.
- egress.rs:716 `republish_sends_put_their_own_tos_byte_on_the_wire`, unified_loop.rs:3864, :3894, :3909: DSCP and ECN for ESP, UDP, encap and decap.
- stats.rs:605 `frames_dropped_from_a_full_capture_queue_are_counted`: fails at random in CI (section 6).

**Unit tests that cannot fail on a wrong result** (a script searched for tests with no assertion; each hit was read): logging/consumer.rs:258, :268, :278; logging/logger.rs:440, :447, :458, :467, :478 (log calls that only must not panic); logging/macros.rs:128, :143; supervisor/mod.rs:2975 (link-local source address, result discarded). supervisor/mod.rs:2967 asserts only if the host has a route. Tests that call a helper which asserts, or a property test ("no panic"), are not in this list.

### Property tests

| Test | Cases | Property | Runs |
|---|---|---|---|
| tests/proptests/packet_parser.rs, 3 tests | 256; nightly 100 000 | `parse_packet` and the MSDP SA parser do not panic on random bytes; ESP reassembly keeps its bounds | Nightly only |
| protocol_state.rs, 2 tests | 256; nightly 100 000 | No IGMP or PIM message panics the parser | Each PR, and nightly |

Random bytes seldom form a valid IPv4 header, so `test_parse_packet_does_not_panic` mostly exercises the first checks (inferred).

### Doc tests

12 are listed by `cargo test -- --list` (9 log macros, 3 supervisor). All are marked ` ```ignore `, so they are never compiled or run, by anybody.

## 3. Integration tests, one by one

All of them are in `tests/integration/`. All need root; without root each prints `SKIPPED` and is reported as **ok** (observed: a run as a normal user gave "157 passed; 0 failed" with 154 `SKIPPED` lines; the other 3 are the parser tests in `common/stats.rs`). In CI they run as root (no `SKIPPED` line in the logs read).

**Where they run:** every one runs in `rust.yml` job `test` (each PR and push to main) and in `nightly.yml` job `integration-stress`. This is not repeated per row.

**Kinds:** B behaviour, R minimum rate or delivery floor, F robustness/fault, M measurement, S smoke.

**Abbreviations:** "matched", "egr_sent", "sent", "ch_recv" are MCR's own FINAL log counters, not a receiver. "Self-counted" means that no independent receiver looked at the output. The column "Can be broken and still pass" is read from code (inferred) unless it says *injected* (then see section 7).

### cli.rs, log_level_control.rs, worker_cpu.rs, subscribe.rs

| Test | Sets up | Pass condition | Kind | Can be broken and still pass |
|---|---|---|---|---|
| cli.rs:11 `test_main_supervisor_command` | Starts `mcrd supervisor`, waits 500 ms, kills it | None on output or exit code | S | Everything: `mcrd` may exit at once |
| cli.rs:27 `test_main_worker_data_plane_command` | Starts `mcrd worker`, waits 500 ms, kills it | None on output or exit code | S | Everything |
| log_level_control.rs:20 | Sets the global level over the control socket | Read-back Info, then Warning | B | The level has no effect on what is logged |
| log_level_control.rs:94 | Sets a facility override | Read-back of Ingress = Debug | B | Same |
| worker_cpu.rs:54 | Rule added at run time | Worker's `Cpus_allowed_list` equals the supervisor's | B | - |
| worker_cpu.rs:85 | Config rule, no pinning | Same | B | - |
| worker_cpu.rs:102 | Config pinning to core 1 | List is exactly `1` | B | Pinning of several cores |
| subscribe.rs:57 | Subscriber keeps its write side open | `Subscribed` within 2 s, ping within 1 s | F | Event content |
| subscribe.rs:69 | Streaming subscription open | Same | F | Same |

### test_basic.rs, test_scaling.rs

| Test | Sets up | Pass condition | Kind | Can be broken and still pass |
|---|---|---|---|---|
| test_basic.rs:13 `test_single_hop_1000_packets` | 1 relay, output `lo`, 1000 packets | matched >= 900; matched = egr_sent = ch_recv = sent; oversize 0; errors 0 | B/R | Self-counted: payload, address, port, TTL, TOS of the copy; up to 10% loss |
| test_basic.rs:120 `test_single_packet_forwarding` | 1 packet | Counters exactly 1 | B | Self-counted |
| test_basic.rs:187 `test_large_packet_forwarding` | 100 packets of 1400 B | matched >= 95; bytes >= 90% of sent x 1400 | B | Self-counted; content |
| test_basic.rs:261 `test_dropped_fragments_are_counted_as_fragments` | 15 raw fragments | fragments = 15, matched = 0 | B | - |
| test_basic.rs:308 `test_worker_stats_report_after_traffic_stops` | 7 packets with no rule | A report shows 7 unmatched after the traffic stops | B | - |
| test_basic.rs:368 `..._separate_matched_unmatched_and_fragments` | 20 + 7 + 6 packets | Exactly 20 / 7 / 6 | B | - |
| test_basic.rs:423 `test_forward_frame_mac_follows_its_ip_destination` | Forward rule, capture on the peer | Destination MAC follows the IP destination, with a control case | B | Other header fields; >= 1 frame is enough |
| test_basic.rs:522 `test_tap_does_not_copy_unicast_no_rule_names` | 1000 unicast + 20 multicast | matched = 20, received < 100 | B | - |
| test_basic.rs:568 `test_tap_keeps_unicast_group_agnostic_rules_match` | Group-agnostic rules | matched = 20, unmatched < 50 | B | - |
| test_scaling.rs:114 | 1000 packets at 1k pps | matched > 0; counters equal to each other; oversize 0; errors 0 | S | 99.9% loss. "Perfect 1:1" is only MCR's counters against each other |
| test_scaling.rs:126 | 10 000 at 10k pps | Same | S | Same |
| test_scaling.rs:138 | 1 000 000 at 50k pps, 25 s wait | Same | S | Same: 1 packet of 1 000 000 is enough |

### test_topologies.rs

| Test | Sets up | Pass condition | Kind | Can be broken and still pass |
|---|---|---|---|---|
| :33 `test_baseline_2hop_100k_packets` | 2 relays, 100k at 50k pps | At each hop: matched > 0, counters equal, filtered < 100, errors 0 | S/B | Almost total loss; hop 1 output is not compared with hop 2 input |
| :184 `test_chain_3hop` | 3 relays, 10k at 10k pps | Same at each hop | S/B | Same |
| :340 `test_tree_fanout_1_to_3` | 1 relay to 3 leaf relays | egr_sent = 3 x matched; sent = ch_recv; errors 0; each leaf matched > 0 | B | A partial loss to one leaf (a fully missing leaf is caught) |
| :512 `test_convergence_3_to_1` | 3 sources, 1000 each, **one after the other** | Sink >= 80% of all sent; counters equal | R | Interference between concurrent sources |
| :680 `test_forward_mode_preserves_source_ip` | Forward to a second relay | matched > 0, sent > 0, second relay > 50% | R | **The source address**: the test never reads it, its own comment says so (*injected*, F08) |
| :797 `test_forward_mode_ttl_decrement_drops_ttl1` | TTL 1, decrement | matched > 0, sent 0, second relay 0 | B | The `ttl_dropped` counter (named in the doc comment, not read); the size of the decrement (*injected*, F05) |
| :864 `test_forward_mode_ttl_preserve_passes_ttl1` | TTL 1, preserve | Second relay > 50% | R | The TTL value that arrives |

### rule_lookup.rs, malformed_ipv4.rs, sync_ack.rs, partial_checksum.rs, decap_paths.rs

These are the strongest data-plane tests: an independent capture reads the output.

| Test | Sets up | Pass condition | Kind | Can be broken and still pass |
|---|---|---|---|---|
| rule_lookup.rs:164 `test_sg_rule_wins_over_star_g_and_fires_once` | (S,G) and (*,G) rules, two sources | Exact sequence numbers, 5 each, each once, at the right output | B | - |
| rule_lookup.rs:200 `test_empty_output_sg_rule_drops_only_that_source` | (S,G) rule with no outputs | Only that source is dropped | B | - |
| malformed_ipv4.rs:42 | A frame with a wrong total length, then a good one | The good one arrives byte for byte; same worker PID; nothing else relayed | F | - |
| sync_ack.rs:25 | 2000 `config load` syncs | 0 log lines "Failed to send SyncRulesAck" | F | The fault, if the text of the log line changes |
| partial_checksum.rs:88 (Forward), :132 (Republish of a VXLAN inner) | 5 packets from a sender with checksum offload | All 5 arrive and the checksum verifies; positive control and precondition | B | - |
| decap_paths.rs:138 | 5 wrapped datagrams to this host | 5 of 5 unwrapped | B | - |
| decap_paths.rs:155 | The same in transit | 0; control 5 | B | - |
| decap_paths.rs:180 | rp_filter off, then on | 5, then 0 | B | - |
| decap_paths.rs:225 | Burst of 500 while the worker is stopped (SIGSTOP) | RcvbufErrors 0; decap = 500; listener uid 0 | F | - |
| decap_paths.rs:305 | Two inputs with a decap rule each | Each wrapper comes out only at the output of its own input, 5 each | B | - |
| decap_paths.rs:405 | Rule removed; port 639 | The listener closes; 5 of 5 on port 639 | B | - |

### rule_management.rs

| Test | Sets up | Pass condition | Kind | Can be broken and still pass |
|---|---|---|---|---|
| :18 `test_add_and_remove_rule_e2e` | Add, then remove | The **supervisor's** list shows it, then does not | B (control plane) | The worker never gets the add or the remove (*injected*, F04) |
| :89 `test_get_stats_e2e` | 15 000 packets at 10k pps | `GetStats` flow has packets_relayed >= 10 000 | R | 33% loss |
| :236 `test_max_workers_spawning` | Rule at run time | >= 1 worker; rule listed | S | The name and comment promise one worker per core; a run-time rule always starts one |
| :326 `test_rule_removal_during_traffic` | Remove while `mcrgen` sends; the rule has **no outputs** | List empty; generator exit 0; >= 1 worker; a new rule can be listed | F | Relaying goes on after the removal (*injected*, F04) |
| :451 `test_concurrent_rule_modifications` | 5 parallel adds and removes | Supervisor list only | F | Workers and supervisor disagree |

### multi_interface.rs (no test here sends a packet)

| Test | Pass condition | Kind | Can be broken and still pass |
|---|---|---|---|
| :24 config starts workers | Worker listed for the interface | B | Relaying |
| :68 second rule, same interface | Number of workers does not change | B | Relaying |
| :137 several rules, one interface | Rules listed | B | Relaying |
| :186 remove by name | Gone from the supervisor's list | B | Removal in the worker (*injected*, F04) |
| :233 names in config | Names in `GetConfig` | B | - |
| :285 two input interfaces | >= 2 workers | B | Relaying |
| :359 rule for a new interface | More workers than before | B | Relaying |

### layerless_capture.rs

| Test | Sets up | Pass condition | Kind | Can be broken and still pass |
|---|---|---|---|---|
| :256 | Test's own AF_PACKET socket on a TUN | Datagram at offset 0 | B | All of `mcrd`: it tests the kernel and the parser |
| :438 | ESP into `mcrd` on a TUN | rx = 6, matched = 6 | B | The egress |
| :486 | Fragmented ESP | rx = 12, matched = 6 | B | The content of the reassembled copy (a unit test covers it) |
| :519 | Device replaced with the same ifindex | matched grows within 5 s | F | - |
| :632 | 2000 dummy links to overflow netlink, then a removal | Worker gone within 3 s; a new worker captures | F | - |
| :745 | Nobody reads stderr | Peer's kernel rx counter >= 90% of 400 | F | - |
| :839 | Supervisor stopped | >= 90% of 400 | F | - |
| :944 | Worker with no output | Reports rx = 6 | B | - |

### supervisor_resilience.rs, supervisor_death.rs, control_socket_responsiveness.rs

| Test | Sets up | Pass condition | Kind | Can be broken and still pass |
|---|---|---|---|---|
| supervisor_resilience.rs:38 | Kill a worker | New running PID within 10 s | F | Relaying after the restart |
| :134 | SIGHUP | Alive; log says "Received SIGHUP" | F | - |
| :161 `test_rules_persist_after_worker_restart` | Kill a worker | Rule still in the **supervisor's** list | S | The new worker gets no rules (*injected*, F14: this test still passes) |
| :243 `test_supervisor_handles_multiple_worker_failures` | Wants >= 2 workers | **Nothing: it always returns early.** Observed: "Skipping multi-failure test: need at least 2 workers" (:287) | - | Everything. A run-time rule always starts one worker |
| :347 | Interface appears after the rule | Restarting, then Running within 10 s; rule listed | F | Relaying |
| :912, :927 input re-created, without and with a re-add | Before and after: 50 packets | Fresh >= 49/50; after >= 49/50; new PID; exactly 1 respawn (log text) | F | - |
| :943 Forward output, :959 encap output re-created | Same | Same | F | - |
| :1043 renamed away, :1066 down then deleted | Same | Same | F | - |
| :1094, :1169 input named by altname | Same | Same; re-adds stop no worker | F | - |
| :1136 worker path alone (supervisor stopped) | Same | Same | F | - |
| :1025, :1033 input / output admin down, up | 50 packets after | >= 49/50; same PID | F | - |
| :1084 output by altname, down, up | Stream | 0 respawns; >= 90% of the window from up + 0.5 s; >= 49/50 | F | - |
| :1205 | 5 worker restarts | Supervisor sockets < before + 5 | F | A leak of < 1 per restart |
| supervisor_death.rs:174, :183 | SIGKILL the supervisor (unread acks; EOF) | Every worker exits with code 0 within 5 s | F | - |
| supervisor_death.rs:229 | Several workers | No worker holds a sibling's pipe | F | - |
| control_socket_responsiveness.rs:85, :186, :286 | Restart; 4 kills; 2 s periodic sync | 0 failed queries; slowest `ListRules` < 100 ms | F | The limit is wall-clock time, so a loaded host could fail it. None did in the logs read |

### cli_functional.rs (30 tests, `mcrctl` against a running supervisor; no traffic)

| Test | Pass condition | Note |
|---|---|---|
| :81 ping | Success text | |
| :105 version | Output contains "version" | Weak: any answer with the word |
| :129 list-workers | Contains "Workers" | Weak: an empty list passes |
| :154 list, empty | Empty list | |
| :184 add and list | Added rule is listed | Supervisor state only |
| :237 stats | Contains "Stats" or "flows" | Weak: passes with no statistics |
| :262 log-level get | Contains "LogLevels" | Weak |
| :287 set global | Contains "Debug" | Weak: anywhere in the text |
| :328 set facility | Contains "Success" | Weak: no read-back |
| :363 config show | Contains "Config" | Weak |
| :388 config check | Valid file accepted | |
| :430 remove an absent rule | "already absent" | |
| :466 config save | File holds the rule | |
| :562 add with several outputs | Outputs listed | |
| :673 invalid JSON, :746 duplicate rules, :796 long interface name, :842 port 0, :930 empty pinning, :974 absent file | Each rejected with a specific text | |
| :704 unicast input, :888 unicast output | Accepted | |
| :1007 load, :1079 load --replace, :1188 merge | Supervisor list is as expected | Does not check that the workers got the rules |
| :1278 load an invalid file | Rejected | |
| :1328 remove an existing rule | Gone from the list | Worker removal (*injected*, F04) |
| :1403 save to the startup path, :1473 save with no path | File written; error text | |
| :1509 ping | "1/1 worker streams ready" | |

### protocol_igmp.rs

| Test | Pass condition | Kind | Can be broken and still pass |
|---|---|---|---|
| :33 querier control | Enable/disable accepted; no user groups | S | The querier sends nothing |
| :116 config file | Only prints | S | IGMP from a config file |
| :182 v3 report, 3 groups | All 3 registered | B | - |
| :310 ALLOW, :398 v1 report | Counted as a join | B | - |
| :347 TO_IN leave | Present at 0.5 s, gone by 2.5 s | B | - |
| :422 leave with a v1 host | Ignored | B | - |
| :454 | < 200 log lines for 200 packets | F | - |
| :481 | 0 rule-sync lines in 3 s idle | F | - |
| :541 | Join and Leave events delivered | B | - |
| :599 querier election | >= 1 query against a higher address; 0 in 3 s against a lower one | B | - |
| :642 interface not enabled | No query, with a control | B | - |
| :708 v3 query | >= 12 octets; host stays in v3 | B | - |

### protocol_pim.rs, protocol_msdp.rs, protocol_cli.rs

| Test | Pass condition | Kind | Can be broken and still pass |
|---|---|---|---|
| protocol_pim.rs:28 | Neighbour list empty | S | PIM |
| protocol_pim.rs:87 | Enable and disable calls succeed | S | PIM |
| protocol_pim.rs:145 external neighbour | Asserts only if it is visible; else prints a note and passes | S | External neighbours |
| protocol_pim.rs:238 static RP | Call succeeds | S | RP selection |
| protocol_pim.rs:290 config file | Assertion only inside `if let Some(pim)` | S | PIM from a config file |
| protocol_msdp.rs:27, :158 | Peer listed / removed | B | Sessions |
| protocol_msdp.rs:107 | SA cache empty; clear succeeds | S | SA |
| protocol_msdp.rs:224 | `mesh1` shown for 2 peers | B | - |
| protocol_msdp.rs:290 | State is one of a list that includes "disabled" | S | MSDP |
| protocol_cli.rs:29 | Log strings, inside `if let Ok(log)` | S | - |
| protocol_cli.rs:126 `test_pim_cli_sends_hello` | **None**: prints a note | S | Sending a Hello |
| protocol_cli.rs:202 | Calls succeed | S | IGMP |
| protocol_cli.rs:270 neighbour discovery | Waits 35 s; asserts only if both lists are non-empty | S | Discovery: two empty lists pass |
| protocol_cli.rs:386 | State is not "disabled" and is a known one | S | Connecting |
| protocol_cli.rs:486 IGMP after PIM | Log contains "restart" or similar | S | Reception after the restart (its subject) |

### topology.rs

| Test | Pass condition | Kind | Can be broken and still pass |
|---|---|---|---|
| :563 Hello exchange | Both see each other; DR by priority | B | - |
| :626 | DR tie broken by address | B | - |
| :680 `test_igmp_querier_election` | **None.** Sleeps 15 s and prints. The config uses `igmp.enabled` and `igmp.interfaces`, which `IgmpConfig` (src/config.rs:115) does not have and MCR ignores, so **no querier runs at all** | - | Everything |
| :725 | MSDP session up on both sides within 60 s; `is_active` true / false | B | SA |
| :802 | 1, 2 and 1 neighbours on three nodes | B | - |
| :892 PIM + IGMP | PIM neighbour only | B | IGMP |
| :959 | `mroute` call succeeds | S | Routes |
| :997 | 1 neighbour each; `mroute` call succeeds | B/S | Routes |
| :1083 IGMP to MRIB to rules | IGMP group seen; route and rules only printed | B | The route and the rule (its subject) |
| :1268 `test_protocol_learned_forwarding` | (*,G) route exists. **Forwarding is not asserted.** Observed: "Total packets relayed: 0", then "PASSED" | B | Forwarding (its subject) |
| :1433 `test_msdp_keepalives` | Session up after 15 s with hold_time 20 s | B | Keepalives (*injected*, F10) |

### common/stats.rs

:116, :137, :153: three unit tests of the log parser of the test helpers.

## 4. Scripts, one by one

Line numbers are those of the script on main. **Where they run:** "P" = `rust.yml` through `just test`, on each PR and push; "N" = nightly.yml; "Perf" = performance.yml, on push to main only. All need root.

**The `CI=true` limits are not used on GitHub (observed).** The scripts have lower rates and limits when `CI=true`. `just test` and nightly start them with `sudo -E`, and the runners answer `sudo: preserving the entire environment is not supported, '-E' is ignored` (21 times in run 51001111587, 10 times in nightly 51012211648). So `CI` and `MCR_STATS_INTERVAL_MS` do not reach the script. Proof: nightly `chain_3hop` printed limits `>= 125000 / 100000`, which are those of 500k packets at 250k pps. Only performance.yml passes it (`sudo -E CI=true ...`), and that job has not run lately (section 6).

All counts below are read from MCR's own FINAL log lines unless "receiver" is written. `extract_stat` in common.sh reads the last worker's line only.

### Data plane

| Script | Sets up | Exact pass condition | Kind | Runs | Can be broken and still pass |
|---|---|---|---|---|---|
| baseline_test.sh | 2 relays. Default 100k at 100k pps; nightly 50k at 50k and 3M at 50k | Each relay matched >= 80% (70% above 100k pps; 60% with `CI=true`); relay 1 egress within 5% of ingress | R (intentional floor) | P, N, N 60 s | 20% loss; content |
| chain_3hop.sh | 3 relays, 500k at 250k pps | Relay 1 matched and sent >= 25%; relay 2 >= 20% both; relay 3 matched >= 20% | R (intentional floor) | P, N, Perf | 75% to 80% loss. Header claims "no packet corruption" and "stats accuracy"; neither is checked |
| tree_fanout.sh | 1 relay to 3 leaves, 500k at 300k pps | Relay 1 matched >= 10%; egress = 3 x ingress within 10%; each leaf matched >= 8% | R (intentional floor) + B | P, N | 90% loss. Per-output statistics (in the header) are not checked |
| high_fanout_50.sh | 50 outputs on `lo`, 10k at 10k pps | matched >= 60%; sent >= 300 000 of 500 000; oversize 0 | R (intentional floor) | P, N | Up to 20 of the 50 outputs get nothing (*injected*, F02b) |
| tree_converge.sh | 3 sources at once, 30k at 30k pps each | matched >= 80% of 90k; egress >= 95% of ingress | R (intentional floor) | P, N | Groups swapped or mixed. The header claims isolation and no cross-talk; they are not checked. Sender failure is ignored (`\|\| true`), but would lower the count |
| multi_worker.sh | 2 workers, 100k at 100k pps from CPUs 0 and 1 | 90% to 100% in total; each worker >= 25 000 | B/R | P, N | 10% loss |
| edge_cases.sh | 64, 1472 and 46 byte packets; then 100k at 150k pps | >= 90% matched for the sizes; >= 80% and oversize 0 for the burst | R/B | P, N | The egress is never read |
| dynamic_rules.sh | Rules added in phases | no_match >= 8000 of 10k; matched >= 24 000 of 30k; list shows 239.1.1.1 | B/R | P, N | Rule removal: the header claims it, but no rule is ever removed. The egress |
| fault_tolerance.sh | SIGTERM in traffic; three SIGTERMs at once | Exit within 20 s; a statistics line exists; no "panic", "segfault" or "abort" in the log | F | P, N | The exit code (not read); left-over interfaces (only logged) |
| payload_integrity.sh | 75 000 x 1396 B from a Python sender to a Python receiver | SHA-256 of the received stream equals the sent one: needs no loss and no change | B | P | Duplicates; TOS, TTL, source; several outputs; Forward. `EXPECTED_SHA256` is never used |
| tests/data_plane_e2e.sh | `socat` receiver on the host side, 100 packets | Exactly 100 payloads arrive | B | Perf | Content except the marker text. Fails on each main push (section 6) |

### Protocols

| Script | Exact pass condition | Kind | Runs | Can be broken and still pass |
|---|---|---|---|---|
| pim_neighbor.sh | Each side lists the other within 15 s | B | P | DR election and neighbour expiry: named in the header, only logged (*injected*, F12) |
| pim_join.sh | Neighbours, IGMP group and route at the last-hop router; receiver >= 80% of 20 000 | B/R | P | The route at the RP (only logged) |
| pim_transit.sh | Neighbours; (S,G) Join and Prune pass the transit router and make / remove state; (*,G) at all 3 routers; receiver >= 80% of 20 000; all state gone after the leave | B | P | 20% loss. **The strongest protocol script** |
| msdp_peer.sh | "Peer Active or Established" within 60 s, and again after 15 s | **S** | P | **MSDP sessions.** See below |
| msdp_sa.sh | The same MSDP check; PIM neighbours; receiver >= 80% of 1000 | B/R | P | SA: the cache is only logged, and the packets come through a PIM Join, not the SA |
| protocol_e2e.sh | PIM neighbours; the same MSDP check; IGMP group and route at DR2 | B | P | **Delivery**: it sends 100 packets and does not check that any arrive |
| igmp_passive.sh | IGMP group within 15 s; route within 15 s | B | P | The forwarding rule and the forwarding: only logged. It looks for `matched=` in `mcrctl stats`, which prints JSON without that text |
| protocol_forward.sh | IGMP group; route; receiver >= 80% of the packets | B/R | P | 20% loss |
| multi_downstream.sh | Both interfaces in the route; each receiver >= 80% of 5000 | B/R | P | 20% loss. It prints that it verified IGMP timers; it does not |
| tunnel_multicast.sh | `veth` has MULTICAST; the log warns about the IPIP device; `mcrd` alive | S | P | Any relaying to a tunnel |

**The MSDP check in the scripts is empty (observed by running it).** `wait_for_msdp_peer_active` (common.sh:803) searches `mcrctl msdp peers` for `active|established`, ignoring case. The JSON always has the key `"is_active"`. With a peer 10.0.0.9 that does not exist, state `"connecting"`, `"is_active": false`, the function said "MSDP peer 10.0.0.9 is Active/Established" and returned 0. So msdp_peer.sh passes as soon as the peer is configured; msdp_sa.sh and protocol_e2e.sh have the same check. The integration tests topology.rs:725 and :1433 do read the state.

### Other scripts

| Script | What it checks | Runs |
|---|---|---|
| tests/capabilities_test.sh | Without root, with file capabilities: workers run as uid 65534 with only CAP_NET_RAW, PIDs stable for 2 s, ping answered. Good assertions | **Nothing runs it** (`just test-caps` by hand). package.yml checks the same privileges on an installed RPM |
| packaging/rpm/test_install.sh | Install, start, relay >= 1000 of 1000 (kernel rx counter), privileges, SIGHUP, two namespace instances, upgrade restarts and keeps the configuration, relay again, remove | package.yml: PRs that touch packaging, and daily 02:30 UTC |
| tests/performance/relay_cost/* | Measurement harness: CPU cost, highest loss-free rate, delay, comparison of two builds. No pass mark | Nothing (by hand) |
| scripts/check_unsafe.sh | At most 158 lines with `unsafe {` in src/ and 0.5% of lines | rust.yml `lint` |
| scripts/pre-commit | fmt, clippy, `cargo test --lib`, Markdown | By hand, if installed |

## 5. Weak assertions, collected

| Weakness | Where |
|---|---|
| Passes when skipped: not root | 154 integration tests (visible only as a `SKIPPED` line) |
| Always skips itself | supervisor_resilience.rs:243 |
| No assertion | cli.rs:11, :27; protocol_igmp.rs:116; protocol_cli.rs:126; topology.rs:680; 11 unit tests (section 2) |
| Assertion only if a condition holds, else pass | protocol_pim.rs:145, :290; protocol_cli.rs:29, :270; supervisor/mod.rs:2967 |
| Check that is true in any state | `wait_for_msdp_peer_active`, common.sh:803: msdp_peer.sh, msdp_sa.sh, protocol_e2e.sh |
| `matched > 0` as the only check on delivery | test_scaling.rs (3 tests), test_topologies.rs:33, :184 |
| MCR's counters compared with each other, no receiver | test_basic.rs:13, :120, :187; test_scaling.rs; most topology scripts |
| Main subject only logged | topology.rs:1083, :1268; igmp_passive.sh, pim_neighbor.sh, msdp_sa.sh, protocol_e2e.sh |
| Reads the supervisor's list, not the workers | rule_management.rs:18, :326, :451; multi_interface.rs; cli_functional.rs load and remove; supervisor_resilience.rs:161 |
| Matches one common word | cli_functional.rs:105, :129, :237, :262, :287, :328, :363 |
| Depends on the text of a log line | sync_ack.rs:25, protocol_cli.rs:29 and :486, supervisor_resilience.rs respawn counts |
| Fixed waits of 200 ms to 35 s instead of a condition | Most integration tests. No failure in the logs read is due to one |
| Wall-clock limit | control_socket_responsiveness.rs (100 ms) |

The low minimum rates in section 4 are intentional floors and are not listed here.

## 6. How well they work: CI history

Read from `gh run list` and logs on 2026-12-22. GitHub no longer has logs older than about 90 days, so older failures cannot be explained.

| Workflow | Runs listed | Failed |
|---|---|---|
| Rust CI | 26 (2026-04-14 to 12-22) | 7 |
| Performance Tests | 5 (12-18 to 12-22) | **5** |
| Nightly | 136 (04-02 to 12-22) | 1 |
| Package | 1 | 0 |

### Each failure

| Run | Where | Actual line | Verdict |
|---|---|---|---|
| Performance 50282464391, 50442227060, 51001111328, 51001189021, 51001260870 (main) | quick-perf, data_plane_e2e.sh | `FAILURE: Expected 100 packets, but received 96` (then 98, 98, 98, 95) | **A real behaviour, not noise**: the script sends right after `mcrctl add` answers, and the worker does not have the rule yet. The log shows the worker opening its receive ring after the generator starts. PR #101 states the same cause. Because quick-perf fails, `full-perf` (chain_3hop with the tuned kernel) was **skipped in all 5 runs** |
| Rust CI 51001188958, 51001260926 (main), 51009835812, 51015514823 (PRs #102, #104) | Ignored unit tests | `frames_dropped_from_a_full_capture_queue_are_counted ... FAILED`, stats.rs:684, `left: 201, right: 200` (once 202) | **Flaky**: the same code passes in other runs. A frame reaches the capture socket before its filter is attached. PR #100 states the same cause, and says it is a fault in MCR, not only in the test |
| Rust CI 51001967639 (PR #96) | lint | `Too many unsafe blocks! Found: 159, Maximum allowed: 158` | Correct failure |
| Rust CI 50991112352 (PR #95), 50249959691 (PR #92) | lint | `rumdl` MD076, 4 and 3 issues | Markdown. The version of rumdl is not pinned |
| 50249959691 (PR #92) | test | `find: 'target/release/deps': No such file or directory` | Fault in the `coverage` recipe, since fixed |
| Nightly 24817488644 (04-23) | high_fanout_50 | Log expired (HTTP 410) | Cannot tell. PR #102 says CI runs of this script gave 58% to 100%, against a limit of 60% |

**Rate of the flaky unit test:** since 12-19 it ran in 22 Rust CI runs and failed in 4 (18%). It is the first test step, so when it fails, **no other test runs**: the last two merges to main (#97, #98) have no unit, integration or script result from their push.

**high_fanout_50 is close to its limit.** Matched of 10 000 (limit 6000), all 18 Rust CI runs with a log and 2 nightlies: 10000 x 7, 7340, 7298, 7283, 7237, 7224, 7215, 7206, 7160, 6948, 6851, 6244, 6117, **6092**. The smallest margin is 1.5%. Here the result measures the runner, and sometimes nearly fails with no change in MCR. It is recorded as an intentional floor.

No integration test and no other script failed in any log that could be read. That includes the tests with wall-clock limits.

### Reporting faults in the workflows (observed in nightly 51012211648)

- The step "Test Outcome" writes `Test failed or incomplete` for **every** topology script, also the ones that passed, and `No metrics found`.
- The job "Analyze Performance Baselines" then shows all of them as failed and succeeds. On 04-23 high_fanout_50 did fail, and the job also succeeded. TESTING.md section 9 says it "fails if a topology test failed". The failure is still visible, because the matrix job itself is red.
- `sudo -E` is ignored (section 4), so the `CI=true` limits are not used in rust.yml and nightly.yml.
- `just test` stops at the first script that fails, so one failure hides the later ones.

## 7. Fault injection

One fault at a time was put into the worktree. For each: release build, all 720 unit tests (the ignored ones as root), and the integration tests and scripts whose subject is near the fault. All of these passed first without a fault. Six faults that passed were then put in together, and the **whole** integration suite and all 20 scripts were run once (last part of this section).

| # | Fault | Unit tests | Integration tests and scripts |
|---|---|---|---|
| F01 | Last payload byte of each Republish or encap copy flipped | Caught: `every_copy_of_a_packet_leaves_as_built...` | Caught: payload_integrity.sh, partial_checksum.rs:132. Not by the others run |
| F02 | Last output of each rule with 2 or more is skipped | Caught (10 tests) | Caught: test_topologies.rs:340, multi_downstream.sh |
| **F02b** | **Only the first 35 outputs get a copy** | **Not caught** | **Not caught**: high_fanout_50.sh passes with 15 of 50 outputs dead |
| F03 | A send error on one output stops the later outputs of that packet | Caught, by accident: 7 encap/TOS tests run without root, where each send fails. No test has this as its subject | Not caught in the set run |
| F04 | The supervisor never sends `RemoveRule` to the workers | Not caught | Caught only for decap: decap_paths.rs:405. **Not** by rule_management.rs:18, :326, multi_interface.rs:186 or cli_functional.rs:1328 (by reading: they look at the supervisor's list) |
| **F04b** | **The worker ignores the removal of an ordinary rule: relaying goes on after `mcrctl remove`** | **Not caught** | **Not caught**: rule_management, cli_functional, multi_interface, decap_paths, dynamic_rules.sh |
| F05 | Forward "decrement" does not decrease the TTL | Caught (3 tests) | Not caught, including test_topologies.rs:797 |
| **F05b** | **The configured TTL of a Republish output is ignored** | **Not caught** | **Not caught** |
| F06 | TOS byte (DSCP) lost on Republish and encap | Caught: the on-the-wire test, egress.rs:716 | Not caught |
| **F06b** | **TOS byte (DSCP) set to 0 in Forward mode** | **Not caught**: the Forward unit tests use packets with TOS 0 | **Not caught** |
| F07 | Capture drops not counted | Caught, by the test that is flaky in CI | Not caught |
| F07b | Drops at a full send buffer not counted | Caught (2 tests) | Not caught |
| F08 | Forward changes the source address | Caught | Caught by malformed_ipv4.rs and partial_checksum.rs. **Not** by `test_forward_mode_preserves_source_ip` |
| F09 | Only the first group of an IGMPv3 report is used | Caught | Caught: protocol_igmp.rs:182 |
| **F10** | **MSDP keepalives are never sent** | **Not caught** | **Not caught**, including `test_msdp_keepalives` and msdp_peer.sh |
| **F12** | **PIM neighbours never expire** (timer handler) | **Not caught**: the unit test calls the state object directly | **Not caught**, including pim_neighbor.sh |
| F13 | The worker does not notice that its input device was deleted | Caught (2) | Caught: supervisor_resilience.rs:1136, layerless_capture.rs:519. The other re-creation tests pass, because the supervisor also notices |
| F14 | A restarted worker gets no rules | Not caught | Caught by 9 re-creation tests. **Not** by `test_rules_persist_after_worker_restart` |

### Whole suite against the faults that nothing caught

F02b, F04b, F05b, F06b, F10 and F12 were put in together. Result: 156 of 157 integration tests passed, and 20 of 20 scripts passed. The one failure was decap_paths.rs:405, because the first form of F04b also stopped the removal of decap rules. F04b was then limited to ordinary rules and run alone with the tests in the table: all passed.

A packet check outside the test suite showed that three of the faults change what leaves the relay: with F04b, packets of a removed rule still came out 1 s after `mcrctl remove` said "removed"; with F05b, TTL 1 instead of 9; with F06b, TOS 0x00 instead of 0xb8. Without a fault all three were right. For F10 and F12 the effect is read from code, not measured.

Limits: the whole suite was not run for each single fault, so "not caught" for F01 to F09, F13 and F14 means "not by the tests run". The nightly property tests were not run on the faults; they test parsers only.

## 8. Coverage: documented features and failure modes against the tests

Read from README.md, user_docs/ and ARCHITECTURE.md, compared with the tests. "Covered" = a test fails when it breaks. "Partly" = a part, or only below the level of a running `mcrd`. UT = unit test.

### Relaying

| Feature | State | Evidence |
|---|---|---|
| Republish: payload unchanged | Covered | payload_integrity.sh; rule_lookup, malformed_ipv4 |
| Republish: group and port rewritten | Covered | rule_lookup.rs, partial_checksum.rs (independent capture) |
| Fan-out to many outputs | Partly | 3 outputs: test_topologies.rs:340, tree_fanout.sh. 50 outputs: 15 can be dead unnoticed (F02b) |
| Input or output with a unicast address | Partly | Accepted by config checks. The capture filter passes such packets (test_basic.rs:568). ESP encap to unicast is tested end to end; plain UDP to a unicast output is not |
| Forward: source address, IP options, TTL, MAC | Covered | UT for all; end to end MAC, source address (by malformed_ipv4.rs), checksum, TTL 1 cases |
| Forward: DSCP and ECN | **Not covered** | F06b |
| TTL policy decrement / preserve / reset | Covered by UT only | reset has no end-to-end test |
| `outputs[].ttl`, `multicast_ttl`, `MCR_MULTICAST_TTL` on the wire | **Not covered** | Only parsing; see F05b in section 7 |
| `outputs[].source_ip` (interface without IPv4 address) | Partly | The command is parsed and refused with Forward; no test sends with it |
| Source filter, (S,G) before (*,G) | Covered | rule_lookup.rs, UT |
| ESP, fragments of ESP, encap, decap | Covered | layerless_capture, decap_paths, supervisor_resilience:959, UT |
| UDP fragments joined for a rule (#125), others dropped and counted | Covered | `tunnel::`, test_basic.rs, UT |
| TUN / layerless input | Covered | layerless_capture.rs |
| Output on WireGuard | Covered since #123 and #125 | `tunnel::` |
| Output on GRE or IPIP | **Not covered** | tunnel_multicast.sh sends no packet |
| DSCP and ECN kept (Republish), DSCP on encap | Covered by UT, one of them on the wire | No integration test or script sets or reads a TOS byte |

### Control

| Feature | State | Evidence |
|---|---|---|
| Add a rule at run time | Covered | Most integration tests |
| Rule active when `add` answers | **Not covered**, and not true on main | data_plane_e2e.sh fails for this reason; PR #101 |
| Remove a rule while running | Partly | Worker's `remove_rule` (UT); the supervisor's list; the decap listener (decap_paths.rs:405). **That relaying of an ordinary rule stops after `mcrctl remove` is not covered** (F04b) |
| `config load`, `--replace` | Partly | Supervisor list; UT that a load syncs the full set. No packet after a load |
| `config save`, `config check`, startup file | Covered | cli_functional.rs, multi_worker.sh |
| Pinning, `--num-workers` | Covered | worker_cpu.rs, multi_worker.sh |
| Log levels | Partly | Set and read back; UT for filtering; not the effect in `mcrd` |
| Events (subscribe) | Partly | IGMP Join and Leave events; no PIM or MSDP event end to end |
| Limits: 10 000 rules, `rules_rejected` | **Not covered** | Only the default value |

### Failure modes

| Failure mode | State | Evidence |
|---|---|---|
| Worker dies: restart | Covered | supervisor_resilience.rs:38 |
| Worker dies: it gets its rules again and relays | Covered indirectly | 9 interface re-creation tests (F14) |
| Several workers die together | **Not covered** | supervisor_resilience.rs:243 always skips itself |
| Supervisor dies | Covered | supervisor_death.rs |
| Interface deleted, re-created, renamed, down/up | Covered | supervisor_resilience.rs, 13 cases |
| Interface absent when the rule is added | Partly | Worker reaches Running; no traffic |
| Drop counters: fragments, oversize, no_match, TTL, encap MTU, bad shim | Covered | test_basic.rs, UT |
| Drop counters: capture, egress_full | UT only | The capture one is the flaky test |
| One output of many is slow (full buffer) | Covered by UT | egress.rs:537: 2 outputs |
| One output of many **fails** (no address, interface missing, error) while others work | By accident only | F03: caught only because some unit tests run without root |
| Nobody reads stderr or statistics; supervisor stopped | Covered | layerless_capture.rs:745, :839 |
| Malformed packets | Covered | UT, property tests, malformed_ipv4.rs |
| Malformed MSDP from a peer | **Not covered** on main | PR #99 fixes a crash here |
| SIGTERM in traffic, SIGHUP | Covered | fault_tolerance.sh, supervisor_resilience.rs:134 |
| Link events lost (netlink overrun) | Covered | layerless_capture.rs:632 |

### Protocols

| Feature | State | Evidence |
|---|---|---|
| IGMP v1/v2/v3 joins and leaves, querier election, passive reports | Covered | protocol_igmp.rs, UT |
| IGMP from a configuration file | Partly | The scripts depend on it; protocol_igmp.rs:116 asserts nothing |
| Relaying of IGMP / PIM learned groups | Covered | protocol_forward, multi_downstream, pim_join, pim_transit |
| PIM Hello, DR election | Covered | topology.rs:563, :626 |
| PIM Join/Prune send, receive, expiry | Covered | UT, pim_transit.sh |
| PIM neighbour expiry | **Not covered** in a running `mcrd` | UT on the state object only (F12) |
| MSDP session set-up | Covered | topology.rs:725, UT |
| MSDP keepalive and hold time | **Not covered** | F10 |
| MSDP SA sent, received, flooded, expired | UT only | msdp_sa.sh only logs the cache |
| A PIM or MSDP router that is not MCR | **Not covered** | PROTOCOL_CAPABILITIES.md says so |

### Security

| Feature | State | Evidence |
|---|---|---|
| Workers run as nobody with CAP_NET_RAW only | Covered | UT (root), test_install.sh; capabilities_test.sh is not run |
| Access to the control socket | **Not covered** | No test connects as another user |

### Combinations you asked for

| Combination | State |
|---|---|
| Many outputs, one slow | 2 outputs, UT only. Not with 3 or more, not with a running `mcrd` |
| Many outputs, one failing | No test has it as its subject (F03) |
| DSCP-marked traffic through a running `mcrd` | Not covered. Also not under load or loss: no test asks whether EF or AF4x packets are treated any differently from others |
| Several flows at once on one worker | Partly: tree_converge.sh (3 groups, same size and rate) and dynamic_rules.sh. Only the total is checked, and only at the input |
| Mixed traffic on one worker (small voice packets with large video bursts, different sizes, rates or marks) | **Not covered** |
| Delay or jitter of a relayed flow, in any mix | **Not covered** by a test. `relay_cost` measures delay by hand, for one flow |
| UDP and ESP together on one worker | UT for rule lookup only (`test_esp_udp_coexistence`) |
| Rule change while other flows run | Not covered: no test checks that the other flows lose nothing |

## 9. Where names, comments and documents disagree with the code

| Place | Says | Code |
|---|---|---|
| TESTING.md section 2 | Property tests: CI "No" | Nightly runs them |
| TESTING.md section 4 | "nightly uses 100000" and, in the next line, "no CI job runs these tests" | Nightly runs them; rust.yml does not |
| TESTING.md section 9 | `baseline-analysis` "fails if a topology test failed" | It did not on 04-23 (section 6) |
| nightly.yml comment | "each pull request uses 256" | True for the 2 in src/, false for tests/proptests |
| topologies/README.md, multi_worker | "One worker or more ran. Only logs the fan-out state" | Each of the 2 workers needs >= 25% |
| topologies/README.md, CI | GitHub sets `CI=true` | It does not reach the scripts in rust.yml and nightly.yml |
| integration/README.md, topology | "IGMP querier election" | topology.rs:680 asserts nothing and starts no querier. The real test is protocol_igmp.rs:599 |
| integration/README.md, rule_management | "from the control socket to the workers" | Removal is only checked in the supervisor's list |
| integration/README.md, test_topologies | "Forward mode source address" | The address is not read |
| tests/integration.rs comments | Test counts 3, 1, 3, 2, 2 for cli, rule_management, supervisor_resilience, supervisor_death, control_socket | 2, 5, 18, 3, 3 |
| dynamic_rules.sh header | Removes rules in traffic | Never removes one |
| chain_3hop.sh, tree_fanout.sh, tree_converge.sh headers | Corruption, statistics per output, isolation | Not checked |
| pim_neighbor.sh, msdp_sa.sh, multi_downstream.sh | DR election and expiry; SA cached; IGMP timers "VERIFIED" | Only logged |
| msdp_peer.sh | "Peer state reached Active/Established", "Keepalive exchange maintained peer state" | Section 4: true for any state |
| control_socket_responsiveness.rs:16-29 | Limit is above 260 ms, to be lowered to 100 later | It is 100 ms already |
| rule_lookup.rs:5, :9; protocol_igmp.rs:635 | Line numbers in src/ | They point to other code now |
| ARCHITECTURE.md section 6, diagram | MSDP SA feeds the route table | PROTOCOL_CAPABILITIES.md: a received SA makes no rule |

## 10. Questions for the maintainer

These are choices, not recommendations. No existing test was changed.

1. The minimum-rate limits (baseline, chain, fan-out, converge, high_fanout_50) are recorded as intentional floors. Were the `CI=true` limits meant to apply in rust.yml and nightly, where they do not today?
2. What is high_fanout_50 for: a floor on speed, or a check that every output gets its copies? Today it does the first. PR #102 changes it to the second.
3. For test_scaling and the first two test_topologies tests, is `matched > 0` the intended limit, or should they have a floor too?
4. What should `test_forward_mode_preserves_source_ip`, `test_rule_removal_during_traffic`, `test_rules_persist_after_worker_restart` and `test_protocol_learned_forwarding` prove? Each stops short of what its name says.
5. Is `test_supervisor_handles_multiple_worker_failures` still wanted? It never runs.
6. Should the MSDP scripts test the session state, now that the check is known to accept any state?
7. The tests with no assertion (cli.rs, protocol_cli.rs:126, protocol_igmp.rs:116, topology.rs:680): smoke tests by intent, or unfinished?
8. Is a skipped test meant to count as passed when it is not root?
9. Should capabilities_test.sh run in CI, or does package.yml replace it?
10. For the planned scenarios (voice with teleoperation video): which properties must hold for marked traffic: no loss, a delay limit, or only that the mark is kept? MCR has no priority between flows that I could find in the send path, and no test states what is expected.

## 11. What the open pull requests add or change (not part of the inventory)

| PR | Tests and CI |
|---|---|
| #99 msdp-length | 6 tests in msdp_tcp.rs: a length below the header is an error; 2 property tests of the framing; a bad message closes the connection; a closed connection can be made again; the late end of an old session keeps the new one. The nightly filter for `framing_panic` and `any_split` already names tests of this kind |
| #100 filter-before-bind | 1 ignored unit test: 100 new capture sockets under a flood never hold an unfiltered frame. Aims at the cause of the flaky unit test |
| #101 add-waits | 6 tests in sync_ack.rs: first packet after `add` and after `config load` is relayed; both commands fail when a worker does not answer; both name an interface that does not exist. Aims at the cause of the failing Performance Tests |
| #102 fanout-test | Changes high_fanout_50.sh from 60% floors to exact accounting (matched + capture drops = sent; copies + egress drops = 50 x matched), and the README row |
| #103 ci-checks | Runs tests/proptests on each PR, clippy with and without `testing`, pins rumdl; documents |
| #104 ci-noise | A workflow and a script that measure the noise of the runners. No pass mark |

## 12. Not checked

- Why nightly high_fanout_50 failed on 04-23, and all failures before that: the logs have expired.
- capabilities_test.sh, test_install.sh and relay_cost were read, not run.
- The full suite without a fault was not run in one go here. All unit tests, about 122 integration tests and 13 scripts were run without a fault and passed; the others passed with the six faults of section 7 in place, and in CI.
- Unit tests of the parsers, protocols and configuration were judged mostly by name. Those of the data plane that matter here were read.
