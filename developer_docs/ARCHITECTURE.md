# Multicast Relay - Architecture

This document describes how the `mcrd` code works. For operation, see the [user guide](../user_docs/GUIDE.md) and the [reference manual](../user_docs/REFERENCE.md). For measurements, see [PERFORMANCE.md](PERFORMANCE.md).

## 1. Overview

MCR relays multicast packets between interfaces in userspace. A worker captures packets at layer 2, before the kernel IP stack sees them. Thus the kernel Reverse Path Forwarding (RPF) check cannot drop a packet from a source that the host has no route to. The worker sends each captured packet again on one or more outputs.

The design has three aims:

1. **Low cost for each packet.** The relay path has few system calls, no copy in userspace and no state that cores share.
2. **Change at runtime.** An operator adds, removes and monitors rules while MCR runs.
3. **Testability.** Tests can exercise each module separately.

The code does not assign rules to cores or trace packets for a rule. It does not detect a worker with old rules (see section 5) or a changed interface address.

## 2. Design Principles

- **One relay thread, one io_uring.** A worker relays on one thread. It uses its io_uring only to wait for a readable socket, a command or a timer. It reads packets from a receive ring in its memory and sends with direct non-blocking calls.
- **Kernel mechanisms.** The supervisor and the workers communicate only through pipes and Unix sockets. `PACKET_FANOUT` divides the packets of an interface among its workers.
- **No copy in userspace.** The kernel writes each received frame one time, into memory that the worker reads. The worker sends every copy from that memory.
- **Fail fast.** A worker that finds an error it cannot recover from exits with a non-zero status. The supervisor restarts it.
- **Slow work in the supervisor.** The supervisor runs its tasks, which are less time-critical, on `tokio`.

### Why One Worker for Each Interface

An interface has one worker by default. This keeps the order of the packets and uses the least CPU time ([ADR 002](./decisions/002_one_worker_per_interface.md)). An operator can give an interface more workers. They then share a `PACKET_FANOUT` group, and the source and destination address of a packet select its worker. This choice gives:

- **Order:** One worker relays all packets of a feed, so they leave in the order that they arrived.
- **No locks:** Each worker has its own copy of the rules.
- **Fault isolation:** A worker that exits stops no worker of another interface. If its interface has other workers, they receive its frames until its replacement joins. An interface with one worker relays nothing until the supervisor restarts it.

The cost is that one feed cannot use more than one worker, and that each worker holds all the rules of its interface.

The project did not use these alternatives. One worker for all interfaces uses only one core. A thread pool with a shared queue loses cache locality and adds lock contention. XDP or eBPF is less flexible and harder to debug. DPDK needs dedicated CPUs and bypasses the kernel.

## 3. Processes

MCR is one supervisor process and a set of worker processes. Separate processes give privilege separation and let MCR use more than one core.

```mermaid
flowchart LR
    CLI["mcrctl"] -- "JSON, control socket" --> SUP["Supervisor (mcrd)"]
    SUP -- "commands, Unix socket" --> W1["Worker 1"]
    SUP -- "commands, Unix socket" --> WN["Worker N"]
    W1 -. "log and stats pipes" .-> SUP
    WN -. "log and stats pipes" .-> SUP
    SUP <-.->|"IGMP, PIM, MSDP"| PEERS(["Network peers"])
    IN(["Input interface"]) -- "PACKET_FANOUT" --> W1
    IN -- "PACKET_FANOUT" --> WN
    W1 --> OUT(["Output interfaces"])
    WN --> OUT
```

- **`mcrctl`:** A command-line tool. It sends JSON commands to the supervisor through the control socket.
- **Supervisor:** The parent `mcrd` process. It has privileges and relays no packets. It starts and monitors the workers, opens their capture sockets, handles commands and runs the protocol state machines. It also collects logs and statistics.
- **Workers:** A worker captures on one interface and relays the packets that match its rules. It runs as `nobody` (see section 9).

## 4. The Data Plane

The entry point is `run_unified_data_plane()` in `src/worker/data_plane_integrated.rs`. The event loop is in `src/worker/unified_loop.rs`. Its submodules in `src/worker/unified_loop/` hold the egress sends (`egress.rs`), Forward mode (`forward.rs`), encap and decap (`encap.rs`) and the statistics (`stats.rs`). The receive ring is in `src/worker/rx_ring.rs`.

### Workers and Cores

A worker captures on one interface. The supervisor starts the workers of an interface at startup if the configuration file names the interface. If not, it starts them when an added rule first uses the interface as input.

| Interface | Number of workers | Pinned |
| --- | --- | --- |
| Has an entry in the `pinning` section of the configuration file | One for each core in the entry | Yes, to that core |
| Named in the startup configuration file, without a `pinning` entry | `--num-workers` (default: 1) | No |
| First named as input by a rule that is added at runtime | One | No |

A worker that is not pinned uses its core number only as an identity. The scheduler places it. If MCR pinned such workers to cores counted from 0, the first worker of every interface would use the same core.

### Event Loop

The io_uring of a worker holds only these requests: a single-shot poll on the capture socket, on the decap listener and on the command socket, and two `Timeout` requests. When the poll on the command socket completes, the worker reads it with `recvmsg`, because a `Read` drops the sockets that the supervisor sends with a command. One timeout starts the statistics report. The other starts the capture check (see section 8).

Each pass of the loop does these steps:

1. The worker handles all completions. A poll completion marks its socket as readable.
2. The worker relays one batch of up to 64 frames from each readable socket. It sends all copies of a frame before it reads the next frame.
3. A socket that still has frames stays marked as readable. The worker arms a new poll only on a socket whose batch came back short.
4. If a socket is still readable, the worker submits the queued requests without waiting and starts the next pass. If not, it waits.

The wait is the only blocking call. It is one `io_uring_enter` that submits the queued requests and waits for one completion. Where the kernel accepts `IORING_ENTER_NO_IOWAIT`, the worker sets it. Thus the kernel does not count an idle worker as waiting on I/O.

The poll is single-shot by design. A multishot poll stays armed while the worker reads, so under a flood each arrival would wake the worker again. Because each pass handles the completions first, a socket that never empties cannot delay commands or timers.

### Packet Path

```mermaid
flowchart LR
    IN(["Input interface"]) --> BPF["BPF filter"]
    BPF --> RX["Receive ring"]
    RX --> FRAG{"IPv4 fragment?"}
    FRAG -- "ESP, a rule matches" --> REASM["ESP reassembly"]
    FRAG -- "other fragment" --> DROP(["Drop and count"])
    FRAG -- "no" --> LOOK{"Rule lookup"}
    REASM -- "datagram complete" --> LOOK
    LOOK -- "no rule, or no outputs" --> DROP
    LOOK -- "Republish" --> DGRAM["UDP or raw ESP socket"]
    LOOK -- "Encap: shim and IP packet" --> DGRAM
    LOOK -- "Forward" --> PKT["AF_PACKET socket"]
    DEC(["Decap listener"]) --> UNSHIM["Remove shim"]
    UNSHIM -- "inner packet" --> LOOK
    UNSHIM -. "no rule matches" .-> PKT
    DGRAM --> OUT(["Output interfaces"])
    PKT --> OUT
```

### Capture

- **Capture socket:** The supervisor opens one `AF_PACKET` socket for each worker and binds it to the interface with `ETH_P_ALL`. It passes the socket to the worker (see section 9).
- **Receive ring:** The supervisor gives the capture socket a `TPACKET_V2` receive ring of 1024 slots of 2048 bytes (2 MB), and the worker maps it. The supervisor makes the ring before it binds the socket: the kernel does not start a bound socket whose interface comes up while it makes the ring, and that socket then receives nothing. The kernel writes each frame into a slot and gives the slot to the worker at once. The worker relays the frame in place and gives the slot back after its copies are sent.
- **Ring full:** When no slot is free, the kernel drops the frame. The worker reads the drops with `PACKET_STATISTICS` and counts them in `capture_dropped`.
- **Oversize frames:** A slot holds a frame of up to 1972 bytes. The kernel truncates a longer frame, and the worker drops it and counts it in `oversize_dropped`. The worker never relays a truncated frame. Generic Receive Offload (GRO) and Large Receive Offload (LRO) make such long frames.
- **Why not TPACKET_V3:** A `TPACKET_V3` ring gives frames to the worker in blocks. It holds a frame until its block is full or a timer of at least 1 ms expires.
- **Without a ring:** The worker reads with one non-blocking `recvmmsg` of up to 64 packets into fixed 2048-byte buffers. It does this for the decap listener and for a capture socket that cannot have a ring. For these reads, the supervisor requests a 1 MB receive queue.
- **Kernel filter:** A classic BPF filter selects the frames that the kernel gives to the worker (`src/worker/tap_filter.rs`). It accepts only IPv4. It never accepts a frame that the host sent (`PACKET_OUTGOING`), because such a frame would loop. It accepts every multicast destination, so that the worker counts packets for groups without a rule. It accepts a unicast destination only when a rule with outputs names it. For a rule with input group `0.0.0.0`, it accepts the protocol and UDP port of the rule. The worker builds the filter again each time its rules change.
- **Group membership:** The supervisor joins the input group of each static rule with ordinary kernel memberships (`src/supervisor/group_join.rs`, [ADR 005](./decisions/005_join_input_groups.md)). The sockets that hold them are never read. It does not join for rules that PIM makes. When an IGMP querier runs on an interface, the supervisor sets `IFF_ALLMULTI` on that interface.
- **Unfinished checksums:** A local sender with TX checksum offload leaves the L4 checksum for the interface to finish. A veth or tap interface passes such a frame on unfinished. The supervisor sets `PACKET_VNET_HDR` on the capture socket, so each frame comes after a `virtio_net_hdr`. When that header says so, the worker finishes the checksum before it relays the frame.
- **Layerless interfaces:** An interface of type `ARPHRD_NONE` gives frames without an Ethernet header. The worker reads the interface type from the bound capture socket and parses the IP header at offset 0.

### Rule Lookup

The worker parses the headers of each frame and looks for a rule in a hash map. The key is source, group, protocol and port. The lookup tries these keys in sequence:

1. The exact group and port.
2. The exact group and port 0.
3. Group `0.0.0.0` and the exact port.
4. Group `0.0.0.0` and port 0.

At each step, a rule for the packet source comes before a rule without a source. An ESP packet has port 0.

The worker counts a packet that is not UDP or ESP in `packets_filtered`. It counts a packet without a rule in `rules_not_matched`. A rule without outputs drops its packets and counts them in `rules_default_dropped`.

### Egress Modes

Each rule has an egress mode in its `egress` field.

| | Republish (default) | Forward |
| --- | --- | --- |
| Egress socket | `SOCK_DGRAM` for UDP, a raw protocol 50 socket for ESP | `AF_PACKET`, bound to the output interface |
| What the worker sends | The UDP payload, or the ESP packet from its ESP header | The original IP packet in a new Ethernet frame |
| IP header | New, from the kernel. The source is the `source_ip` of the output or an address of the output interface. | The original header. The source address does not change. |
| TTL | For a multicast destination, the `ttl` of the output or `multicast_ttl` (default 1). A copy for PIM counts its relays. | Set by `ttl_policy` |
| Kernel routing and fragmentation | Yes | No |

**Republish:** The worker connects each egress socket to its destination. It binds the socket to the output interface with `SO_BINDTODEVICE`. The kernel does routing, neighbour resolution and IP fragmentation. Thus Republish works on each interface type that the kernel can send IP on. The copy keeps the TOS byte of the packet. An output with port 0 keeps the destination port of the packet.

A Republish copy has nothing of the original IP header, so nothing stops a copy that comes back. For this reason, the TTL of a copy for PIM marks it and counts its relays. The supervisor sets the TTL of the output (`copy_ttl` in `src/mroute.rs`). The worker finds a copy by its TTL and sends the next lower one (`next_copy_ttl` in `src/worker/unified_loop.rs`). It sends nothing if the count is at its end, if it sent the copy itself, or if the output has TTL 208. The supervisor uses 208 on the RP, and 207 on other routers. Forward has the same limit (`forward_header`). See [ADR 006](./decisions/006_copies_that_come_back.md).

**Forward:** The worker builds the Ethernet header and sends the frame on the output interface. The send does not go through kernel routing, fragmentation or XFRM. The destination MAC address comes from the group address (RFC 1112). For a unicast destination, the output must give a `dst_mac`. Without one, the worker does not send the copy, logs a warning and counts it in `send_errors`.

Forward keeps the address of the original sender. Thus, in a chain of MCR nodes, a rule for one source (`input_source`) matches at every node. Republish changes the source address at each node.

The `ttl_policy` of a Forward rule sets the TTL. `decrement` (default) subtracts 1, which prevents loops. It drops a packet whose TTL is 1 or 0 and counts it in `ttl_expired_dropped`. `preserve` keeps the TTL, and `reset` sets a configured value.

The kernel does not fragment a Forward copy. A frame longer than the output MTU fails to send and counts in `send_errors`.

### Send Path

- **One buffer for all copies:** The worker sends every copy of a packet from the receive slot or buffer. An output that needs its own header builds it on the stack. The worker sends that header in front of the packet with `sendmsg`. This applies to the Ethernet and IP header of Forward and to the shim of Encap.
- **Drop and count:** Each copy is one non-blocking `send` or `sendmsg`. The worker does not retry a copy that fails to send. This keeps latency low and prevents head-of-line blocking. A full send buffer counts in `egress_full_dropped`. For Forward, a qdisc drop (`ENOBUFS`) also counts there. Other failures count in `send_errors`.
- **Send buffer:** Each egress socket requests a 212992-byte send buffer. A 64-bit kernel doubles this to 416 KB, about 185 copies of a 1300-byte packet. This is the burst that a slow output absorbs before the worker drops copies.
- **Socket lookup:** The worker keeps one egress socket for each output interface, destination, TTL, source and protocol. A packet can select part of this key, so the map uses SipHash with a random key. The worker searches a list of up to 16 entries before the map. This list prevents most SipHash calls.
- **Flow counters:** The flow counter map also uses SipHash. The worker holds the counts of consecutive packets of one flow aside. It adds them to the map when the flow changes or before a report.
- **Allocation:** The worker allocates its buffers at start. It allocates nothing to relay a packet, with two exceptions. It reassembles a fragmented datagram in heap buffers. On an Ethernet interface, it copies a decapsulated packet behind a new Ethernet header. For the table limits of a worker, see the [reference manual](../user_docs/REFERENCE.md).
- **Interface gone:** A send that finds its output interface deleted makes the worker drop the copies to that output until the interface is back (see section 8). The copies to the other outputs continue.

### Fragments

The worker reassembles UDP and ESP fragments (`src/worker/reassembly.rs`) and relays the complete datagram. It cannot relay a fragment as a fragment: only the first one has the UDP or ESP header, and Republish writes new headers.

- **Which fragments:** Only those with a source and destination that a rule with outputs names. The worker drops all others and counts them in `fragments_dropped`. A UDP fragment after the first has no port, so the worker matches the port when the datagram is complete.
- **Limits:** The table holds a maximum of 64 datagrams, each for a maximum of 2 s and with a maximum of 128 fragments. When the table is full, a new datagram replaces the oldest. The fragments of one datagram arrive together, so the oldest one has most likely lost a fragment.
- **Checks:** A fragment that overlaps or is not consistent discards its datagram. The worker ignores a second copy of a fragment. It also examines the UDP checksum of the complete datagram, because Republish writes a new one and would hide an error.
- **Several workers:** All fragments with the same source and destination go to one worker (see [WORKERS_AND_CPUS.md](./WORKERS_AND_CPUS.md#fanout-groups)).

The kernel can reassemble for a fanout group (`PACKET_FANOUT_FLAG_DEFRAG`). MCR does not use this. The kernel keeps an incomplete datagram for 30 s in a table of 4 MB that the full network namespace shares, and the result must fit in one slot of the receive ring.

MCR does not fragment packets. In Republish mode, the kernel fragments a datagram that is larger than the MTU of the output interface.

### Encapsulation and Decapsulation

A client adds Encap and Decap rules with the `AddEncapRule` and `AddDecapRule` commands.

**Encap:** An Encap rule matches ESP packets. The worker looks it up separately from the relay rules, so both can apply to one packet. For each output, the worker sends the captured IP packet as the payload of a unicast UDP datagram. An 8-byte shim goes in front of the packet: magic, version, a reserved byte and a 32-bit `vni`. The worker drops a copy that is larger than the MTU of the output interface and counts it in `encap_mtu_dropped`.

**Decap:** A Decap rule names a UDP port. The supervisor binds a UDP listener to that port on the input interface, one for each interface and port. Before the rules that name the port, it sends the listener to each worker of the interface as a `DecapListener` command, with the socket attached as `SCM_RIGHTS`. It sends the listener again with each `SyncRules`, so a restarted worker gets it. When no rule names the port, the worker and the supervisor close their copies. The listener receives only datagrams addressed to this host. These include datagrams that the kernel delivers after IPsec decryption, which the capture socket does not see. The worker removes the shim and matches the inner packet against its own rules. If no rule matches, it sends the inner packet as a Forward copy on each output of the Decap rule. A datagram with an incorrect shim or inner header counts in `decap_bad_shim`. A listener that fails to bind is logged by the supervisor and does not stop the worker. The next rule change tries again.

## 5. The Control Interface

The supervisor listens on the control socket, a Unix socket (default `/tmp/mcrd_control.sock`). A task for each connection reads the command. The main loop of the supervisor carries out the commands one by one, so two commands never change the rules at the same time. The main loop also restarts the workers, so it does not wait for a client or for the reply of a worker.

- **Protocol:** A client sends one JSON command and receives one JSON response. The `Subscribe` command keeps the connection open and streams protocol events.
- **Versioning:** `PROTOCOL_VERSION` is a constant in `src/lib.rs`. The `GetVersion` command returns it, with the release version of `mcrd`. `mcrctl` sends `GetVersion` before each command and warns if the release versions are different. It does not refuse, so an operator can still examine an `mcrd` of another version.
- **Rule IDs:** When a client gives no rule ID, the supervisor computes one. The ID is a hash of interface, group, port, protocol and, if the rule has one, source. Thus the ID does not change when the configuration loads again or MCR restarts.
- **One rule for each input:** A worker finds the relay rule or decapsulation rule of a packet by its input, thus it can hold one such rule for each input. The supervisor does the same: a new rule replaces the rule with the same input, whatever the IDs (`store_rule`), and `config load` without `--replace` skips it. Encapsulation rules are in a different table of the worker, which can hold more than one for each input. A rule with the ID of another rule replaces that rule also when its input is different: the worker drops the old input after it adds the new one, and if the input interface is different, the workers of the old interface get `SyncRules`.

For the commands and their options, see the [reference manual](../user_docs/REFERENCE.md).

### Commands to Workers

The `master_rules` map in the supervisor is the authoritative set of static rules. The supervisor sends each worker only the rules whose `input_interface` is the interface of that worker. It rejects a rule whose output interface is its input interface, because the copies would loop.

The supervisor has one Unix stream socket for each worker. It writes each command as a 4-byte length and a JSON payload. The commands are `AddRule`, `RemoveRule`, `SyncRules`, `Shutdown`, `Ping` and `SetLogLevel`. The worker reads the socket through its io_uring.

The supervisor does not wait for a worker to apply `AddRule` or `RemoveRule`. The worker does not answer these commands. The supervisor ignores a send error, so that it stays responsive. Thus a worker can have old rules for a time.

`SyncRules` replaces all the rules of a worker. The worker answers with its rule count and a hash of the rules. The supervisor waits a maximum of 5 s for the answer. It sends `SyncRules` when a worker starts, when a configuration loads, and after a protocol event (see section 6). It also sends `SyncRules` to every worker each 300 s (`MCR_PERIODIC_SYNC_SECS`).

**Drift detection:** The supervisor and each worker log a hash of their rules when the rules change (`Ruleset updated: hash=...`). The worker logs it at debug level. An operator compares the hashes to find a worker with old rules. The supervisor hashes all rules in `master_rules`. A worker hashes only its own rules, without Encap rules. Thus the hashes match only when all rules have one input interface, there are no Encap rules, and there are no protocol-learned rules or outputs.

## 6. Protocol Subsystem

MCR can learn routes from IGMP, PIM-SM and MSDP, in addition to its static rules. For the protocol functions, timers, configuration and commands, see [Protocol Capabilities](../user_docs/PROTOCOL_CAPABILITIES.md).

- **State machines in the supervisor:** The protocol state is in one process. The workers hold only rules.
- **Sockets:** The supervisor sends IGMP on a raw IP socket (protocol 2) and receives it on an `AF_PACKET` socket. PIM uses a raw IP socket (protocol 103). MSDP uses TCP port 639.
- **Multicast RIB:** `MulticastRib` (`src/mroute.rs`) holds the PIM routes, the IGMP membership and a copy of the static rules. It compiles them into rules.
- **Timing:** The supervisor processes protocol events each 100 ms. After a change, it compiles the rules again and sends `SyncRules` to the workers.

```mermaid
flowchart LR
    STATIC["mcrctl, configuration file"] --> MR["master_rules"]
    IGMP["IGMP querier"] -- "group members" --> RIB["MulticastRib"]
    PIM["PIM-SM"] -- "(*,G) and (S,G) routes" --> RIB
    MSDP["MSDP"] -- "SA for a group with members" --> RIB
    MR -- "copy of static rules" --> RIB
    RIB -- "full_rule_set" --> W["Workers"]
    MR -- "AddRule, RemoveRule" --> W
```

A PIM route makes a rule only when it has an upstream interface and one or more outputs. The upstream interface is the input of the rule. The outputs are the downstream interfaces of the route and the interfaces with IGMP members of the group. A worker uses one rule for a packet, so an (S,G) rule also gets the outputs of the (\*,G) rule for the same input. An (S,G) rule without an output of its own is left out. IGMP membership without a PIM route makes no rule. An (S,G) route from an MSDP SA has no upstream interface, so it makes no rule.

Static rules and protocol-learned rules stay separate rules. `full_rule_set` (`src/supervisor/mod.rs`) copies `master_rules` into the MRIB and compiles the MRIB. The result has each static rule with the IGMP interfaces and the (\*,G) downstream interfaces of its group added to its outputs (not for Encap and Decap rules), and the protocol-learned rules. Each `SyncRules` that replaces the rules of a worker uses this set: the sync after a protocol event, the periodic sync, the sync after `config load`, and the sync to a worker that starts or restarts. The only exception is the first sync at startup, which runs before the protocol subsystem exists. `AddRule` for a new static rule also carries the added outputs.

## 7. Statistics, Logging and Monitoring

MCR does not move load away from a saturated core. It makes the load visible, and the operator decides. Standard tools (`top`, `htop`) show the CPU use of each worker. A worker that cannot keep up shows a rising `capture_dropped`.

### Statistics

Statistics must not slow the relay path. The worker takes no locks, does not block when it reports, and does not allocate for each packet. It pushes reports to the supervisor and does not answer queries.

- **Flow counters:** A worker counts packets and bytes for each flow. The key is source, group, protocol and port. The table holds a maximum of 100000 flows. When it is full, the worker removes the flow with the fewest packets.
- **Report:** Each interval (default 10 s, `MCR_STATS_INTERVAL_MS`), the worker writes one JSON `WorkerReport` line to its stats pipe. The report has the flow statistics, with rates, and the worker counters.
- **Timer:** A `Timeout` on the io_uring starts the report. The worker arms it only while its counters changed since the last report. Thus a worker that becomes idle still sends its last counters.
- **Pipe:** The stats pipe is non-blocking. When the pipe does not accept a report, the worker keeps it and replaces it with the next one. It counts such reports in `stats_pipe_errors`. The counters are cumulative, so a replaced report loses no counts.
- **Log lines:** With each report, the worker also logs `[STATS]` lines (see the [Operational Guide](../user_docs/OPERATIONAL_GUIDE.md)).
- **Supervisor:** The supervisor keeps the latest report of each worker. `GetStats` sums the flow counters and rates across workers. `GetWorkerStats` returns the counters of each worker.

### Logging

A worker writes its log lines to standard error, which is a pipe to the supervisor. A second thread in the worker writes the lines from a bounded queue. When the queue is full, the worker drops the line and counts it, so logging never blocks the relay. The supervisor reads the pipes asynchronously and prints the lines to its standard error.

For the logging design, see the [Logging Design Document](../design/LOGGING_DESIGN.md).

## 8. Reliability

### Worker Restart

```mermaid
stateDiagram-v2
    [*] --> Starting
    Starting --> Running: workers started, SyncRules sent
    state Running {
        [*] --> Monitoring
        Monitoring --> Exited: worker exit found (SIGCHLD)
        Monitoring --> Stopping: stale worker found
        Stopping --> Exited: worker killed
        Exited --> Backoff: exit within 10 s of the start
        Exited --> Respawn: later exit, or stopped
        Backoff --> Respawn: delay expires
        Respawn --> Backoff: start fails
        Respawn --> Monitoring: started, SyncRules sent
    }
    Running --> ShuttingDown: SIGTERM or SIGINT
    ShuttingDown --> [*]: workers exited
```

- **Detection:** `SIGCHLD` wakes the supervisor when a worker exits. The supervisor also checks each 250 ms.
- **Backoff:** The supervisor restarts a worker without backoff if it ran for 10 s or more, or if the supervisor stopped it. If a worker exits sooner, with any status, the supervisor waits. The backoff starts at 250 ms and doubles for each such exit, to a maximum of 16 s.
- **First start fails:** The first start of a worker can fail, for example because its interface does not exist yet. This applies to a worker that the startup configuration file needs, to a worker for a rule that is added later, and to a worker that the protocol tick starts for a protocol-learned route. The supervisor keeps the start as pending, and the 250 ms check tries it again with the same backoff. When the start failed because the interface was absent, each netlink link event makes the supervisor look for the interface, and it tries again at once when the interface exists. A worker that fails on an interface that exists waits for its whole backoff. For the reasons, see [ADR 003](./decisions/003_absent_interfaces.md).
- **Rules after a restart:** The supervisor sends `SyncRules` with the rules from `master_rules` to the new worker.
- **Supervisor loss:** A worker exits with status 0 when its command socket closes or resets. Thus it learns that the supervisor is gone, also after a SIGKILL. Other errors on the command socket make the worker exit with a non-zero status. Each worker runs in its own process group, so a signal to the supervisor does not reach the workers.
- **Shutdown:** The supervisor sends `Shutdown` to each worker. It kills workers that still run after 10 s.

### Interface Re-create

The sockets of a worker are bound to an interface index (ifindex). The capture socket and Forward sockets are bound directly. Republish and Encap sockets are bound through `SO_BINDTODEVICE`. When an interface is deleted and created again with the same name, it gets a new ifindex, and those sockets are dead. Admin-down keeps the ifindex, and the capture socket receives again when the interface comes up.

A worker with a dead capture socket is stale. It goes through the usual restart path, and its replacement binds to the new interface. A dead egress socket does not restart the worker, because the worker also serves other outputs. These checks find a dead socket:

- **Capture socket:** When the interface goes down, the kernel reports `ENETDOWN` one time on the capture socket. With a ring, the worker reads it from `SO_ERROR` when a poll finds the ring empty. The worker then checks two things. The interface name must still resolve to the bound ifindex. The `sll_ifindex` that `getsockname` returns must also still be the bound ifindex. If a check fails, the worker exits with a non-zero status. If both pass, the worker does the checks again each second until it receives a frame.
- **Egress socket:** A send that fails with `ENXIO` (Forward) or `ENODEV` (Republish, Encap) shows that the output is gone. An admin-down Forward output returns `ENETDOWN`. On `ENETDOWN`, the output is gone only when the ifindex no longer belongs to the output name. The worker then closes the sockets of that output and forgets its address, MAC and MTU. It drops the copies to it and counts them in `send_errors`. When a packet for the output arrives, the worker looks for the interface again, at most every 250 ms. It logs one time when the output is gone and one time when it is back.
- **Supervisor:** The supervisor records the capture ifindex of each worker. A worker is stale when its interface name no longer resolves to that ifindex. The supervisor checks the workers of an interface when a rule for that interface is added. It checks the workers bound to an ifindex on a netlink `RTM_DELLINK` for that ifindex. When the netlink receive queue overruns, it checks every worker. It marks a stale worker as stopping, sends it no more commands, and kills it.

The checks use the ifindex, not the name, because a rule can name an interface by an altname. For the same reason, the worker does not use `if_indextoname`, which returns only the primary name.

The supervisor reaps the old worker before it starts the replacement. `PACKET_FANOUT` refuses a socket for a group whose members are bound to a different interface. The supervisor keeps a copy of each capture socket until it reaps the worker, so the old group closes when the supervisor has reaped all the old workers of the interface. The first replacement then makes a new group. While the interface is absent, the start of the new worker fails. The supervisor tries again with the backoff, and at once when netlink reports that the interface is back (`wait_before_restart` in `src/supervisor/worker_manager.rs`).

PIM and the IGMP querier also follow the changes of their interfaces and of the IPv4 addresses (`src/supervisor/protocol_interfaces.rs`). After a netlink event, the next protocol tick compares the interfaces that must run a protocol with those that exist. A new ifindex needs new group memberships, and a new address changes the source of the messages. See [ADR 003](./decisions/003_absent_interfaces.md).

The supervisor logs each failure of an interface that a rule uses (`src/supervisor/link_log.rs`). It takes the state from the flags in the netlink link messages, so a failure is in the log even if the link is up again when the supervisor reads the message. A link is up when it has `IFF_UP` and `IFF_RUNNING`. When the netlink receive queue overruns, the supervisor reads the current state of each interface instead.

## 9. Security and Privilege Model

The [security document](../user_docs/SECURITY.md) owns the privilege model. This section describes the mechanism in the code.

The supervisor runs with privileges. It needs `CAP_NET_RAW` to open capture sockets. Its workers need `CAP_SETUID` and `CAP_SETGID` to change user. The supervisor starts each worker with `tokio::process::Command`.

A worker starts in this sequence:

1. **The supervisor opens the capture socket.** It creates the `AF_PACKET` socket, attaches the first BPF filter, makes the receive ring, binds the socket and adds it to the fanout group.
2. **The worker drops privileges.** It changes to `nobody` (uid and gid 65534). It keeps only `CAP_NET_RAW`, to open Forward and ESP egress sockets. It reduces its Effective set before its Permitted set: when the supervisor does not run as root, the UID change does not clear the Effective set. It drops privileges before it makes its logger, because `capset` changes only the calling thread, and the logger starts a thread.
3. **The worker receives file descriptors.** The worker inherits a Unix socket as file descriptor 3. On it, the supervisor sends the command socket and the capture socket with `SCM_RIGHTS`.
4. **The worker relays.** It maps the receive ring of the capture socket and opens egress sockets as rules need them. The supervisor sends the decap listeners on the command socket (see Encapsulation and Decapsulation): a port below 1024 needs `CAP_NET_BIND_SERVICE`, and a receive queue larger than `net.core.rmem_max` needs `CAP_NET_ADMIN`, which the worker does not keep.

The worker parses packets from the network, which are not trusted. A fault in that code gives an attacker the rights of `nobody` with `CAP_NET_RAW`, not root.

MCR does not authenticate or rate-limit the packets that it relays. A rule relays every packet that matches it. Connect input interfaces only to trusted networks.
