# MCR Roadmap

This document lists the work that is still open. Each group starts with the most important item. An item marked **Defect** is a known bug. A review in December 2026 found most of the defects. Each item gives the code location when there is one.

For the protocol features that MCR has and does not have, see [Protocol Capabilities](../user_docs/PROTOCOL_CAPABILITIES.md).

## Data Plane

- **Jumbo frames.** A receive ring slot is 2048 bytes (`FRAME_SIZE`, `src/worker/rx_ring.rs:27`). The worker drops a longer frame and counts it in `oversize_dropped`. Thus MCR cannot relay jumbo frames.
- **A crashed worker with many Forward outputs exits slowly.** The kernel closes the Forward sockets one after the other, at about 8 ms each. The supervisor starts the replacement only after the last one, about 0.5 s with 50 outputs. Until then, the kernel gives a share of the frames to the dead capture socket.

## Protocols

- **IGMP-made (\*,G) routes have gaps.** A (\*,G) route that IGMP makes gets no `PimStarGExpiry` timer. The passive IGMP path adds a membership without the "new group" check of the querier path (`add_igmp_downstream_to_pim`, `src/supervisor/protocol_state.rs`). A route with no RPF interface is tried again only when another Join or report for it arrives.
- **PIM downstream state is partial.** A Prune takes effect at once: there is no Prune-Pending state (RFC 7761 §4.5.1), so a downstream router cannot override a Prune. A Holdtime of 0xFFFF expires after 65535 s; RFC 7761 §4.9.5 says to hold the state until a Prune cancels it. `disable_interface` does not clear the interface from `pim_joined`. `process_join_prune` in `src/protocols/pim.rs` still has prune code that the supervisor no longer calls.
- **Unused MSDP code.** `start_msdp_listener` in `src/protocols/msdp_tcp.rs` has no caller.
- **Mixed MCR versions cannot peer with MSDP.** MCR now connects from the lower address (RFC 3618 §11). Earlier MCR connected from the higher address. Upgrade both peers together.
- **PIM Register is not complete.** A first-hop DR does not send Register. At the RP, a Register makes (S,G) state and informs MSDP (`protocol_state.rs:995`, `pim.rs:684`). The RP does not relay the packet in the Register, does not send Register-Stop, and does not join toward the source.
- **PIM upstream state is partial.** MCR sends (\*,G) and (S,G) Joins and Prunes upstream (RFC 7761 §4.5.4, §4.5.5, `src/supervisor/pim_upstream.rs`). Not done: Join suppression and Prune override from Join/Prunes addressed to other routers, GenID changes, Assert, and the Keepalive Timer term of the (S,G) JoinDesired. MCR sees a change of the upstream neighbour only when the route changes or the Join Timer expires.
- **MSDP does not change forwarding.** An SA for a group with local members makes an (S,G) route with no upstream interface and no (S,G) Join toward the source (`protocol_state.rs:1632`). There is no peer-RPF check (`src/protocols/msdp.rs:590`). The config accepts `mesh_group` (`src/config.rs:181`), but MSDP ignores it. The RP does not send SAs again each SA-Advertisement-Period.
- **IGMPv3 source lists are ignored.** MCR keeps per-group state only. A host that blocks a source keeps the group until the Group Membership Interval expires.
- **Not planned now:** Assert, SPT switchover, BSR, SSM, (S,G,rpt) entries, and an RPF check on data packets. Add an item here before work starts on one.

## Control Plane and CLI

- **Address changes are not tracked.** The netlink monitor listens to link events only (`RTMGRP_LINK`, `src/supervisor/netlink_monitor.rs:137`). A worker keeps the source address it found first, and PIM keeps the interface address. Listen to address events and update both.
- **Workers with no rules stay.** When the last rule for an interface goes, its workers continue to run. Stop them after a configurable idle time.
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

- **Integration tests need real root.** `require_root!` skips without root. The tests call `unshare(CLONE_NEWNET)` themselves, so a user namespace (`unshare --map-auto --map-root-user`) is a possible way to run them without sudo. A trial run (December 2026): 32 tests passed, `test_cli_config_save_to_startup_path` and `test_cli_ping_worker_count_accuracy` failed, and `test_control_socket_responsive_during_repeated_failures` did not stop. Find the causes before this becomes a supported way to run them.

## Documentation

- **Troubleshooting has no protocol section.** `user_docs/TROUBLESHOOTING.md` does not tell how to find why a PIM neighbor, an IGMP group or an MSDP session is missing. Add one section per protocol.
- **Update the protocol documents with the protocol work.** Each protocol item above changes a row in [Protocol Capabilities](../user_docs/PROTOCOL_CAPABILITIES.md). Change the row in the same commit.

## Packaging

- **The systemd unit is tested only in a container.** `packaging/rpm/test_install.sh` installs, starts, upgrades and removes the package under systemd. No one has run it on a real host.
