# MCR Roadmap

This document lists the work that is still open. Each group starts with the most important item. An item marked **Defect** is a known bug. A review in December 2026 found most of the defects. Each item gives the code location when there is one.

For the protocol features that MCR has and does not have, see [Protocol Capabilities](../user_docs/PROTOCOL_CAPABILITIES.md).

## Data Plane

- **Defect: `[FWD_ESP]` counts packets that Forward then drops.** `send_forward` (`src/worker/unified_loop.rs`) counts an ESP packet before `forward_header`. A packet that the TTL policy drops, or that has a bad header, is still in the `[FWD_ESP]` count.
- **Jumbo frames.** A receive ring slot is 2048 bytes (`FRAME_SIZE`, `src/worker/rx_ring.rs:27`). The worker drops a longer frame and counts it in `oversize_dropped`. Thus MCR cannot relay jumbo frames.
- **Flow counter eviction scans all flows.** At `max_flow_counters`, each new flow scans the full map to find the entry to evict (`src/worker/unified_loop.rs:346`). With many flows this costs time on the packet path.
- **Split `unified_loop.rs`.** The file has 6,800 lines. Move egress, Forward mode, encap and decap, and statistics into their own modules.
- **A crashed worker loses frames for up to 250 ms.** The supervisor keeps each capture socket until it reaps the worker, so that the fanout group stays open. Until the next health tick, the kernel gives a share of the frames to the dead socket.

## Protocols

- **Defect: MSDP accepts unknown peers.** A TCP connection to port 639 from a lower address that is not a configured peer is accepted (`src/protocols/msdp_tcp.rs`). Accept only configured peers.
- **Defect: received (S,G,rpt) entries are read as (S,G).** `parse_pim_join_prune` (`src/supervisor/mod.rs`) decides on the WC bit only. An (S,G,rpt) Prune (W=0, R=1) can remove (S,G) state, and an (S,G,rpt) Join can make it. Ignore entries with W=0 and R=1 until MCR supports (S,G,rpt).
- **Defect: a PIM Join on one interface does not expire.** Only a Prune removes an interface from `pim_joined` (`src/protocols/pim.rs`). A neighbor that stops without a Prune keeps the interface an output until the whole route expires. Also, a Prune that leaves other outputs makes no MRIB update, so the compiled rule keeps the pruned interface until the next Join for the group.
- **PIM state cleanup.** `PimStarGExpiry` leaves the entry in `pim_state`. `IgmpEvent::GroupQueryExpired` means "send a query", not "expired", and nothing sends it.
- **Mixed MCR versions cannot peer with MSDP.** MCR now connects from the lower address (RFC 3618 §11). Earlier MCR connected from the higher address. Upgrade both peers together.
- **PIM Register is not complete.** A first-hop DR does not send Register. At the RP, a Register makes (S,G) state and informs MSDP (`protocol_state.rs:995`, `pim.rs:684`). The RP does not relay the packet in the Register, does not send Register-Stop, and does not join toward the source.
- **PIM does not propagate Joins.** A received Join changes local state and rules (`protocol_state.rs:1104`) but MCR sends no Join upstream. MCR sends a (\*,G) Join only for groups with local IGMP members. It sends no Prunes and no (S,G) Join/Prune. Thus MCR can be an RP or a last-hop router, but not a transit router.
- **MSDP does not change forwarding.** An SA for a group with local members makes an (S,G) route with no upstream interface and no (S,G) Join toward the source (`protocol_state.rs:1632`). There is no peer-RPF check (`src/protocols/msdp.rs:590`). The config accepts `mesh_group` (`src/config.rs:181`), but MSDP ignores it. The RP does not send SAs again each SA-Advertisement-Period.
- **The external RPF provider is never queried.** `RpfProvider::External` accepts a socket path, but `lookup_rpf` (`pim.rs:834`) reads only the static entries. `check_rpf` accepts all sources that have no entry. Either implement the socket protocol or remove the variant.
- **Remove the duplicate IGMP-to-PIM code.** The active and passive IGMP paths in `protocol_state.rs` (about lines 407 to 560 and 620 to 760) make the (\*,G) route and send the first Join with almost the same code, nested 7 levels deep. Extract one helper.
- **IGMPv3 source lists are ignored.** MCR keeps per-group state only. A host that blocks a source keeps the group until the Group Membership Interval expires.
- **Not planned now:** Assert, SPT switchover, BSR, SSM, (S,G,rpt) entries, and an RPF check on data packets. Add an item here before work starts on one.

## Control Plane and CLI

- **A failed spawn in the protocol tick is not retried.** A worker that the protocol tick starts in the background and that fails is not tracked for a retry (`src/supervisor/mod.rs`).
- **Address changes are not tracked.** The netlink monitor listens to link events only (`RTMGRP_LINK`, `src/supervisor/netlink_monitor.rs:137`). A worker keeps the source address it found first, and PIM keeps the interface address. Listen to address events and update both.
- **Workers with no rules stay.** When the last rule for an interface goes, its workers continue to run. Stop them after a configurable idle time.
- **`--num-workers` has an old comment.** The comment at `src/supervisor/mod.rs:1766` says the option is temporary until lazy socket creation exists. Workers already start per interface when a rule arrives. Decide what the option means now, then update the comment and the help text.
- **Logging needs its own review.** Do this as a separate task, not as part of other work. Known points: the `BufferPool` facility remains but the buffer pool is gone (`src/logging/facility.rs:26`), and `mcrctl` cannot stream or dump logs. A received IGMP or PIM message with a bad checksum writes a warning, with no rate limit.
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

- **`require_root!` does not accept capabilities.** Integration tests skip without root. To run them with capabilities, the child `ip` and `mcrd` processes need ambient capabilities.
- **Three namespace tests need root.** `a_privileged_recv_buffer_is_sized_past_rmem_max`, `an_idle_wait_is_not_counted_as_blocked_on_io` and `test_set_multicast_if_by_addr` fail under `unshare -Urn`. CI runs them as root.
- **Unused test parts.** `mcr-test-macros` is an empty dev-dependency. Nothing runs `tests/data_plane_performance.sh`. `tests/topologies/README.md` names `STATS:Ingress` and `STATS:Egress` lines; the worker writes only their `FINAL` forms.
- **`validate_checksum` is ignored.** `parse_igmp` and `parse_pim` in `src/worker/packet_parser.rs` ignore the argument. All callers pass `false`.

## Documentation

- **Troubleshooting has no protocol section.** `user_docs/TROUBLESHOOTING.md` does not tell how to find why a PIM neighbor, an IGMP group or an MSDP session is missing. Add one section per protocol.
- **Update the protocol documents with the protocol work.** Each protocol item above changes a row in [Protocol Capabilities](../user_docs/PROTOCOL_CAPABILITIES.md). Change the row in the same commit.

## Packaging

- **Decap ports below 1024 do not bind.** Workers keep CAP_NET_RAW only. A decap listener on a port below 1024 needs CAP_NET_BIND_SERVICE, which the worker drops (`user_docs/REFERENCE.md`).
- **The systemd unit is not tested on a real host.** The checks run in user namespaces and with `setcap`. Check on a host with systemd that the workers start, that `systemctl reload` is refused, and that SIGHUP does not stop `mcrd`.
