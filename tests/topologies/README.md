# Topology Tests

Each script in this directory is an end-to-end test of `mcrd`.
A script makes network namespaces and veth pairs, starts one or more `mcrd` instances, and sends packets with `mcrgen`.
Then it examines the counters in the `mcrd` logs, or the packets that a receiver gets.
The header of each script tells what it tests.
The functions in [common.sh](common.sh) have usage comments.

## Running

```bash
cargo build --release --bins             # cargo is often not in root's PATH
sudo -E tests/topologies/chain_3hop.sh   # one script
just test-topologies                     # all scripts
```

The `just` recipes are in [the testing guide](../../developer_docs/TESTING.md).
They set `MCR_STATS_INTERVAL_MS=100`. Use `sudo -E` to keep such variables.

Run one script at a time.
The scripts use fixed namespace names and fixed socket and log paths in `/tmp`, so two scripts can collide.

### Requirements

- Root. Each script stops if it does not run as root.
- `ip` and `bridge` from `iproute2`, and `taskset`.
- `python3` for `msdp_peer`, `msdp_sa`, `multi_downstream`, `payload_integrity`, `pim_join`, `pim_transit`, `protocol_e2e` and `protocol_forward`.
- `socat` for `igmp_passive`, `pim_join` and `protocol_e2e`.
- `perf` for `baseline_test.sh --profiling`.

### Variables

| Variable | Default | Effect |
| --- | --- | --- |
| `RELAY_BINARY`, `CONTROL_CLIENT_BINARY`, `TRAFFIC_GENERATOR_BINARY` | `target/release/mcrd`, `mcrctl`, `mcrgen` | The binaries. If one is missing, the script runs `cargo build --release`. |
| `CI=true` | unset | Lower rates or pass thresholds in `baseline_test`, `chain_3hop` and `tree_fanout`. Fewer packets in `msdp_sa`, `multi_downstream` and `protocol_forward`. |
| `TIMEOUT_SOCKET_READY` | 30 s | How long to wait for the control socket of an `mcrd`. |
| `TIMEOUT_BRIDGE_FORWARD` | 10 s | How long to wait for bridge ports to forward. |
| `TIMEOUT_GRACEFUL_SHUTDOWN` | 2 s | How long cleanup waits after SIGTERM before it uses SIGKILL. |

## Namespaces and cleanup

The scripts use three methods:

| Method | Scripts | Cleanup |
| --- | --- | --- |
| `init_test` makes one namespace, `mcr_<script name>`. | `baseline_test`, `dynamic_rules`, `edge_cases`, `fault_tolerance`, `multi_worker`, `payload_integrity`, `tree_converge` | An EXIT trap sends SIGTERM to each `mcrd`, then kills what is left and deletes the namespace. |
| `unshare --net` runs the test in an unnamed namespace. | `chain_3hop`, `high_fanout_50`, `tree_fanout`, `multi_downstream`, `protocol_forward`, `tunnel_multicast` | The namespace goes when the inner shell exits. Receiver namespaces that a script adds are deleted by its trap. |
| `init_multi_ns_test` makes one namespace for each `mcrd`. | `msdp_peer`, `msdp_sa`, `pim_join`, `pim_neighbor`, `pim_transit`, `protocol_e2e` | A trap calls `cleanup_multi_ns`. |

`igmp_passive` makes its namespace, `mcr_igmp_passive`, itself.
A named namespace stays if the script gets SIGKILL.
`init_test`, `init_multi_ns_test` and `igmp_passive` delete an old namespace of the same name before they start.
`pim_join`, `pim_transit` and `msdp_sa` also do this for their receiver namespaces, `mcr_pim_recv`, `mcr_pt_recv` and `mcr_msdp_recv`.
Use `ip netns list` to find a namespace that stays, and `sudo ip netns del <name>` to delete it.

## Topologies

`start_mcr` starts `mcrd supervisor --num-workers 1` on one input interface, pinned to one CPU core.
The data plane scripts then add rules with `mcrctl add`.
The protocol scripts give `mcrd` a configuration file instead (`start_mcr_with_config`).

### Single relay

`setup_bridge_topology` connects the generator and `mcrd` through a bridge.
Each has its own veth pair. All of it is in one namespace.

```mermaid
flowchart LR
    gen["mcrgen<br>veth-gen 10.0.0.1"] -->|"239.1.1.1:5001"| br0["br0<br>veth-gen-p, veth-mcr-p"]
    br0 --> mcrd["mcrd<br>veth-mcr 10.0.0.2"]
    mcrd -->|"239.2.2.2:5002"| lo["lo"]
```

Most of these scripts use the groups in the diagram.
`high_fanout_50` has the same shape without the bridge: one veth pair, `veth0` (10.0.0.1) to `veth0p` (10.0.0.2).

### Relay chain

`baseline_test` connects two relays through two bridges:

```mermaid
flowchart LR
    gen["mcrgen<br>veth-gen0 10.0.0.1"] -->|"239.1.1.1:5001"| br0["br0"]
    br0 --> m1["mcrd 1<br>in: veth-mcr0 10.0.0.2<br>out: veth-mcr1a 10.0.1.1"]
    m1 -->|"239.2.2.2:5002"| br1["br1"]
    br1 --> m2["mcrd 2<br>in: veth-mcr1b 10.0.1.2"]
    m2 -->|"239.9.9.9:5099"| lo["lo"]
```

`chain_3hop` has three relays and no bridges.
The veth pairs are `veth0`/`veth0p`, `veth1a`/`veth1b` and `veth2a`/`veth2b` (10.0.0.0/24, 10.0.1.0/24, 10.0.2.0/24).
The groups are 239.1.1.1:5001, 239.2.2.2:5002, 239.3.3.3:5003, then 239.9.9.9:5099 on `lo`.

### Fan-out tree

In `tree_fanout`, one rule on relay 1 has three outputs. Each output goes on its own veth pair to a relay that counts the packets.

```mermaid
flowchart LR
    gen["mcrgen<br>veth0 10.0.0.1"] -->|"239.1.1.1:5001"| m1["mcrd 1<br>veth0p 10.0.0.2"]
    m1 -->|"239.2.2.2:5002<br>veth1a to veth1b"| m2["mcrd 2"]
    m1 -->|"239.3.3.3:5003<br>veth2a to veth2b"| m3["mcrd 3"]
    m1 -->|"239.4.4.4:5004<br>veth3a to veth3b"| m4["mcrd 4"]
    m2 & m3 & m4 -->|"239.9.9.9:5099"| lo["lo"]
```

### Protocol chain

`protocol_e2e` puts each `mcrd` in its own namespace.
The source and the receiver are in the namespace of the nearest `mcrd`.

```mermaid
flowchart LR
    subgraph dr1ns [mcr_e2e_dr1]
        src["source<br>veth_s 10.0.0.1"] --> dr1["mcrd DR1<br>veth_s_p 10.0.0.2"]
    end
    subgraph rp1ns [mcr_e2e_rp1]
        rp1["mcrd RP1"]
    end
    subgraph rp2ns [mcr_e2e_rp2]
        rp2["mcrd RP2"]
    end
    subgraph dr2ns [mcr_e2e_dr2]
        dr2["mcrd DR2<br>veth_r 10.3.0.1"] --> rcv["receiver<br>veth_r_p 10.3.0.2"]
    end
    dr1 ---|"10.1.0.2 to 10.1.0.1"| rp1
    rp1 ---|"MSDP<br>10.5.0.1 to 10.5.0.2"| rp2
    rp2 ---|"10.2.0.1 to 10.2.0.2"| dr2
```

The links are the veth pairs `veth_d1r1`/`veth_r1d1`, `veth_r1r2`/`veth_r2r1` and `veth_r2d2`/`veth_d2r2`.
The other protocol scripts use parts of this chain:

| Script | Chain | Namespaces |
| --- | --- | --- |
| `pim_neighbor` | `mcrd` to `mcrd`, 10.1.0.0/24 | `mcr_pim_n1`, `mcr_pim_n2` |
| `msdp_peer` | `mcrd` to `mcrd`, 10.3.0.0/24 | `mcr_msdp_p1`, `mcr_msdp_p2` |
| `pim_join` | source, RP, LHR, receiver | `mcr_pim_rp` (with the source), `mcr_pim_lhr`, `mcr_pim_recv` |
| `pim_transit` | source, RP, transit router, LHR, receiver | `mcr_pt_rp` (with the source), `mcr_pt_tr`, `mcr_pt_lhr`, `mcr_pt_recv` |
| `msdp_sa` | source, RP1, RP2, receiver | `mcr_msdp_rp1` (with the source), `mcr_msdp_rp2`, `mcr_msdp_recv` |
| `igmp_passive` | source, `mcrd`, receiver | `mcr_igmp_passive` (all) |
| `protocol_forward` | source, `mcrd`, receiver | unnamed (source, `mcrd`), `ns_recv_<pid>` |
| `multi_downstream` | source, `mcrd`, two receivers | unnamed (source, `mcrd`), one for each receiver |

## What each script checks

A script exits 0 when all its checks pass, and 1 when one fails.
Each percentage is a minimum.
"Matched" is the `matched` count in the `STATS:Ingress FINAL` line of the `mcrd` log. "Sent" is the `sent` count in the `STATS:Egress FINAL` line.

### Data plane

| Script | Shape | Traffic | Pass conditions |
| --- | --- | --- | --- |
| `baseline_test` | Chain, 2 relays | Options below | Each relay matches 80% of the packets (70% above 100k pps, 60% with `CI=true`). Relay 1 sends within 5% of what it matches. |
| `chain_3hop` | Chain, 3 relays | 500k packets at 250k pps (`CI=true`: 50k at 50k pps) | Relay 1 matches and sends 25% of the packets. Relay 2 matches and sends 20%. Relay 3 matches 20%. |
| `tree_fanout` | Fan-out 1:3 | 500k packets at 300k pps (`CI=true`: 50k at 50k pps) | Relay 1 matches 10% and sends 3 times its matched count, within 10%. Each leaf matches 8%. |
| `high_fanout_50` | Single relay, 50 outputs on `lo` | 10k packets at 4k pps, which is 200k copies/s | Matched is all 10k. Sent is all 500k. No oversize drops. |
| `tree_converge` | Single relay, 3 generators (10.0.0.11 to .13), 3 rules | 30k packets at 30k pps from each | The total matched is 80% of 90k. The script does not check each rule. |
| `multi_worker` | Single relay, `--num-workers 2` | Two feeds, each 50k packets | The sum of matched over the workers is 90% of 100k. Two workers ran, and each relayed a quarter of the packets or more: the addresses of a feed select its worker, and these two feeds go to different workers. |
| `edge_cases` | Single relay | Four runs, a new `mcrd` for each | 90% matched for 64-byte and 1472-byte packets (10k at 10k pps) and for 46-byte packets (5k at 5k pps). 80% of 100k 1400-byte packets at 150k pps, with no oversize drops. |
| `dynamic_rules` | Single relay | 10k-packet phases | Traffic before its rule counts in `no_match` (80%). Rules added during the run match 80% of the later traffic. `mcrctl list` shows the rule for 239.1.1.1. |
| `fault_tolerance` | Single relay | Traffic during shutdown | `mcrd` exits within 20 s of SIGTERM and logs its stats. A second `mcrd` exits within 20 s of three quick SIGTERMs, with no panic in its log. |
| `payload_integrity` | Single relay, Python receiver on `lo` | 75k packets, about 105 MB, from seed 12345 | The SHA-256 of the received data is equal to that of the sent data. |

`baseline_test.sh` options:

| Option | Default | Effect |
| --- | --- | --- |
| `--rate RATE` | 100000 | Packets per second. Environment: `SEND_RATE`. |
| `--packets COUNT` | 100000 | Packets to send. Environment: `PACKET_COUNT`. |
| `--profiling` | off | Records a system-wide `perf` profile in `/tmp/mcr.perf.data`. |
| `PACKET_SIZE` (environment) | 1400 | Bytes in each packet. |

[compare.sh](../performance/relay_cost/compare.sh) runs `baseline_test.sh` of each build that it compares.

### Protocols

| Script | Pass conditions |
| --- | --- |
| `pim_neighbor` | Each `mcrd` finds the other as a PIM neighbour. The script only logs DR election and neighbour expiry. |
| `msdp_peer` | Each peer becomes Active or Established, and stays after a keepalive interval. |
| `pim_join` | The RP and LHR are PIM neighbours. The LHR finds the IGMP group and makes a route. The receiver gets 80% of the packets. |
| `pim_transit` | All PIM neighbours come up. A Join(S,G) that the script sends to the transit router makes (S,G) state on the transit router and the RP, and a Prune(S,G) removes it on both. The IGMP report makes (\*,G) state on the LHR, the transit router and the RP. The receiver gets 80% of the packets. After the receiver leaves, the (\*,G) state goes on all three routers. |
| `msdp_sa` | The MSDP peers become Active and the RPs are PIM neighbours. The receiver gets 80% of the packets. The script only logs the SA cache. |
| `protocol_e2e` | All PIM neighbours and MSDP peers come up. DR2 finds the IGMP group and makes a route. The script sends traffic but does not check that the receiver gets it. |
| `igmp_passive` | An IGMP report enables IGMP on `veth_r`, which has no IGMP configuration. A (\*,G) route and a forwarding rule appear. The script only logs the forwarded count. |
| `protocol_forward` | `mcrd` finds the IGMP group and makes a route without static rules. The receiver gets 80% of the packets. |
| `multi_downstream` | The second receiver joins a group that has a route already. The route then has both downstream interfaces, and each receiver gets 80% of the packets. |
| `tunnel_multicast` | `veth` has `IFF_MULTICAST`. `mcrd` warns about the IPIP interface, which has no `IFF_MULTICAST`, and does not stop. |

## CI

[nightly.yml](../../.github/workflows/nightly.yml) runs the data plane scripts except `payload_integrity`.
It also runs `baseline_test.sh --rate 50000 --packets 3000000`, which takes 60 s.
GitHub Actions sets `CI=true`.
[performance.yml](../../.github/workflows/performance.yml) runs `chain_3hop` with `CI=true`.

## Debugging

- The `mcrd` logs stay in `/tmp` after the run. Each script names its own, for example `/tmp/mcr1.log`.
- If a control socket does not come up, `wait_for_sockets` prints the last 20 lines of the log.
