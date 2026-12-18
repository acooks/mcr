# Multicast Relay - Architecture

This document describes how the `mcrd` code works. For operation, see the [user guide](../user_docs/GUIDE.md) and the [reference manual](../user_docs/REFERENCE.md).

## 1. System Overview

MCR relays multicast packets between interfaces in userspace. A worker captures packets at layer 2, before the kernel IP stack processes them. Thus the kernel's Reverse Path Forwarding (RPF) check cannot drop a packet from a source that the host has no route to. MCR sends each captured packet again on one or more outputs.

The design has three aims:

1. **Low cost for each packet.** The relay path has few system calls, no copy in userspace and no state that cores share.
2. **Change at runtime.** An operator adds, removes and monitors rules while MCR runs.
3. **Testability.** The code is in modules that tests can exercise separately.

### Limits

These functions are not in the code:

- Assignment of rules to cores. Each worker of an interface holds all the rules of that interface.
- Automatic comparison of ruleset hashes. The hashes are only in the logs (see section 5).
- Packet tracing for a rule.
- Detection of a changed interface address (see section 11).

## 2. Architectural Principles

### 1. Simplicity Through Unification

A worker has one thread and one `io_uring`. It waits on that ring for everything it serves: socket readiness, commands and timers. It reads captured packets from a receive ring mapped into its memory, and sends with direct non-blocking calls (`send`, `sendmsg`). The supervisor runs its tasks, which are less time-critical, on `tokio`.

### 2. Kernel-Managed State

MCR uses kernel mechanisms (pipes, Unix sockets, `PACKET_FANOUT`) and does not build its own synchronization in userspace. The supervisor and the workers communicate only through pipes and Unix sockets.

### 3. No Copy in Userspace

The kernel copies each received packet one time, into a buffer that the worker owns. The worker sends each copy from that buffer. It does not copy or allocate in userspace for a relayed packet.

### 4. Fail-Fast Error Handling

A worker is a separate process that the supervisor can restart. A worker that finds an error it cannot recover from exits with a non-zero status. The supervisor monitors the workers and restarts a worker that exits.

### 5. Why PACKET_FANOUT_CPU

The workers of one interface share a `PACKET_FANOUT_CPU` group. The reasons are:

- **Cache locality:** A worker that runs on the CPU that received a packet finds the packet in that CPU's cache.
- **No synchronization:** Each worker has its own copy of the rules. There are no locks between workers.
- **Parallelism:** Each worker relays independently of the others.
- **Fault isolation:** A worker that exits stops only its part of the traffic until the supervisor restarts it.

The design accepts two costs:

- Each worker of an interface holds all the rules of that interface.
- The kernel must spread received packets across CPUs (RSS or RPS). Without that, one worker receives all packets.

The project considered these alternatives and did not use them:

- One worker with one `io_uring`: simpler, but limited to one core.
- A thread pool with a shared queue: loses cache locality and adds lock contention.
- XDP or eBPF: faster, but less flexible and harder to debug.
- DPDK: fastest, but needs dedicated CPUs and bypasses the kernel.

## 3. High-Level Design

MCR is one supervisor process and a set of worker processes. Separate processes give privilege separation and let MCR use more than one core.

```mermaid
graph TD
    subgraph User Space
        A["User/Operator"] --> B{"mcrctl"};
    end

    subgraph MCR Application
        B -- JSON over Unix Socket --> C["Supervisor Process"];

        subgraph "Data Plane"
            C -- Commands --> D1["Worker 1"];
            C -- Commands --> D2["Worker 2"];
            C -- Commands --> DN["Worker N"];
        end
    end

    subgraph "Kernel Space / Network"
        NetIn["Inbound Multicast Traffic"] --> D1;
        NetIn --> D2;
        NetIn --> DN;

        D1 --> NetOut["Outbound Multicast Traffic"];
        D2 --> NetOut;
        DN --> NetOut;
    end

    style C fill:#f9f,stroke:#333,stroke-width:2px
    style D1 fill:#bbf,stroke:#333,stroke-width:2px
    style D2 fill:#bbf,stroke:#333,stroke-width:2px
    style DN fill:#bbf,stroke:#333,stroke-width:2px
```

- **`mcrctl`:** A command-line tool. It sends JSON commands to the supervisor through the control socket.
- **Supervisor:** The parent `mcrd` process. It starts and monitors the workers, handles commands, runs the protocol state machines, and collects logs and statistics. It has privileges and relays no packets.
- **Workers:** The data plane processes. A worker captures on one interface and relays the packets that match its rules. It runs without root.

## 4. The Data Plane

Each worker runs one single-threaded event loop. The entry point is `run_unified_data_plane()` in `src/worker/data_plane_integrated.rs`. The loop is in `src/worker/unified_loop.rs`.

### Workers and Cores

A worker captures on one interface. The supervisor starts the workers of an interface at startup, if the configuration file names the interface. If not, it starts them when an added rule first uses the interface as input.

| Interface | Number of workers | Pinned |
| --- | --- | --- |
| Has an entry in the `pinning` section of the configuration file | One for each core in the entry | Yes, to that core |
| Named in the startup configuration file, without a `pinning` entry | `--num-workers` (default: the number of CPU cores) | No |
| First named as input by a rule that is added at runtime | One | No |

A worker that is not pinned has a core number only as its identity, and the scheduler places it. If MCR pinned such workers to cores counted from 0, the first worker of every interface would share one core.

The workers of one interface share a `PACKET_FANOUT_CPU` group. The kernel gives each frame to the worker that the number of the receiving CPU selects.

### Event Loop

1. **Readiness:** A single-shot io_uring poll on the capture socket, and one on the decap listener, completes when the socket is readable. The worker arms the next poll only after a batch comes back short. A multishot poll stays armed while the worker reads. Under a flood, each arrival would then wake the worker and interrupt its CPU.
2. **Ingress:** The capture socket has a TPACKET_V2 receive ring of 1024 slots of 2048 bytes, which the worker maps (`rx_ring.rs`). The kernel writes each frame into a slot and gives the slot to the worker at once. In each pass the worker relays up to 64 frames where they lie, and gives each slot back when its copies are sent. A frame longer than 1972 bytes does not fit in a slot: it is truncated and counted in `oversize_dropped`. The decap listener, and a capture socket that cannot have a ring, are read with one non-blocking `recvmmsg` of up to 64 packets into fixed buffers. A full batch, or a ring with more frames, leaves the socket marked readable. The loop then handles its other completions without blocking and reads again. Thus a socket that never empties cannot delay commands or timers.
3. **Egress:** The worker sends each copy of a packet with a non-blocking `send` or `sendmsg` from the receive buffer. It sends all copies before it handles the next packet.
4. **Waiting:** When no socket is readable, the worker makes its one blocking call. This is an `io_uring_enter` that submits the queued requests and waits for one completion. Where the kernel accepts `IORING_ENTER_NO_IOWAIT`, the worker sets it, so the kernel does not count an idle worker as waiting on I/O.

Reading a frame from the ring costs no system call, and each copy costs one send. At fan-out, the kernel send path (about 1 µs for each copy) sets the cost. Sends batched through io_uring measured the same as direct calls.

### Capture

- **Capture socket:** The supervisor opens one `AF_PACKET` socket for each worker and binds it to the interface with `ETH_P_ALL`. The worker gives the socket a receive ring of 1024 frames (2 MB). When the ring is full, the kernel drops frames, and the worker counts them in `capture_dropped`. The 1 MB receive queue the supervisor requests is used only if the ring cannot be set up.
- **Group membership:** The supervisor does not join the group of a rule on the input interface. The interface must already receive the frames of the group. When an IGMP querier runs on an interface, the supervisor sets `IFF_ALLMULTI` on that interface.
- **Kernel filter:** A classic BPF filter on the capture socket selects the frames that the kernel copies to userspace (`src/worker/tap_filter.rs`). The filter accepts only IPv4. It never accepts a frame that the host sent (`PACKET_OUTGOING`), because such a frame would loop. It accepts every multicast destination, so the worker still counts fragments and packets for groups without a rule. It accepts a unicast destination only when a rule with outputs names it. For a rule with input group `0.0.0.0`, it accepts the protocol and UDP port of the rule. The worker builds the filter again each time its rules change. Without the filter, the kernel would copy every unicast frame on the interface to each worker.
- **Unfinished checksums:** A local sender with TX checksum offload leaves the L4 checksum for the interface to finish. A veth or tap interface passes the frame on unfinished. The worker opens the capture socket with `PACKET_VNET_HDR`, so each frame arrives after a `virtio_net_hdr`. When that header says the checksum is still necessary, the worker finishes it at `csum_start + csum_offset`. It does this before an egress mode uses the frame. For VXLAN from an interface with offload, the unfinished checksum is the inner one. Republish would otherwise send it unchanged.
- **Layerless interfaces:** An interface of type `ARPHRD_NONE` gives frames without an Ethernet header. The worker reads the interface type from the bound capture socket and parses the IP header at offset 0.
- **Rule lookup:** The worker parses the headers of each packet and looks for a rule in a hash map. The key is source, group, protocol and port. An exact match comes first, then a rule with port 0, then a rule with group `0.0.0.0`. At each step, a rule with a source comes before a rule without one. A packet without a rule counts in `rules_not_matched`. A packet that is not UDP or ESP counts in `packets_filtered`. A rule without outputs drops its packets, and they count in `rules_default_dropped`.

### Egress Modes

Each rule has an egress mode in its `egress` field.

| | Republish (default) | Forward |
| --- | --- | --- |
| Egress socket | `SOCK_DGRAM` for UDP, a raw protocol 50 socket for ESP | `AF_PACKET`, bound to the output interface |
| What the worker sends | The UDP payload, or the ESP packet from its ESP header | The original IP packet in a new Ethernet frame |
| IP header | New, from the kernel. The source address is the `source_ip` of the output or an address of the output interface. | The original header. The source address does not change. |
| TTL | For a multicast destination, the `ttl` of the output or `multicast_ttl` (default 1) | Set by `ttl_policy` |
| Kernel routing and fragmentation | Yes | No |

**Republish:** The worker connects each egress socket to its destination and binds it to the output interface with `SO_BINDTODEVICE`. The kernel does routing, neighbour resolution and IP fragmentation. Thus Republish works on each interface type that the kernel can send IP on, tunnel interfaces included. The copy keeps the TOS byte of the packet. An output with port 0 keeps the destination port of the packet.

**Forward:** The worker builds the Ethernet header and sends the frame directly on the output interface. The send does not go through kernel routing, fragmentation or XFRM. The destination MAC address comes from the group address (RFC 1112). For a unicast destination, the output must give a `dst_mac`. Without one, the worker does not send the copy and logs a warning.

**When to use Forward:** In a chain or ring of MCR nodes, the nodes after the first can have rules for one source (`input_source`). Republish changes the source address at each node, so those rules do not match. Forward keeps the address of the original sender through the chain.

**TTL in Forward:** The `ttl_policy` field of the rule controls the TTL. `decrement` (default) subtracts 1 and drops a packet whose TTL is 1 or 0, which protects against loops. Those drops count in `ttl_expired_dropped`. `preserve` does not change the TTL. `reset` sets the TTL to a configured value.

**Limits of Forward:** The kernel does not fragment a Forward copy, so the MTU must be the same along the path. A frame longer than the output MTU fails to send and counts in `send_errors`. A worker opens Forward and ESP egress sockets after it drops privileges, so it keeps `CAP_NET_RAW` (see section 12).

### Send Path and Drops

- **Fan-out:** The worker sends every copy of a packet from the one receive buffer and does not write to the buffer for a copy. An output that needs its own header builds it on the stack and sends it gathered in front of the packet. This applies to the Ethernet and IP header of Forward and to the shim of Encap. The kernel copies each send into its own buffer.
- **Drop and count:** The worker drops a copy that fails to send and does not try again. This keeps latency low and prevents head-of-line blocking. A full socket send buffer counts in `egress_full_dropped`. For Forward, a qdisc drop also counts there (an `AF_PACKET` send reports it as `ENOBUFS`). Other failures count in `send_errors`.
- **Send buffer:** Each egress socket requests a 212992-byte send buffer. A 64-bit kernel doubles this to 416 KB, about 185 copies of a 1300-byte packet. This is the burst that a slow output absorbs before the worker drops its copies. A 32-bit kernel before Linux 6.18 limits the request to its lower default `wmem_max`. Since Linux 6.18 the default `wmem_max` is 4 MB.
- **Interface gone:** A send that finds its output interface deleted makes the worker exit, so that its replacement binds again (see section 11).

### Fragments

The worker examines the IP header of each packet to find fragments. It reassembles only ESP (protocol 50), and only when an ESP rule matches the source and destination of the fragment. The worker holds such a fragment until the datagram is complete and then relays the complete datagram (`src/worker/esp_reassembly.rs`). The table holds a maximum of 64 datagrams, each for a maximum of 2 s. A fragment that overlaps or is not consistent discards its datagram.

ESP is the exception for two reasons. Republish sends ESP from its ESP header and the kernel writes a new IP header, so the worker cannot relay a fragment as a fragment. Also, a sender whose path MTU is too small fragments ESP after encryption (RFC 4303 §3.3.5).

The worker drops every other fragment (first, middle or last) and counts it in `fragments_dropped`. A UDP fragment after the first has no port for a rule to match.

MCR does not fragment packets. In Republish mode, the kernel fragments a datagram that is larger than the MTU of the output interface. Keep the MTU the same along the path to prevent fragmentation.

### Encapsulation and Decapsulation

A client adds Encap and Decap rules with the `AddEncapRule` and `AddDecapRule` commands on the control socket.

An Encap rule matches ESP packets as a relay rule does. For each output, the worker sends the captured IP packet, unchanged, as the payload of a unicast UDP datagram. An 8-byte shim (magic, version, a reserved byte and a 32-bit `vni`) goes in front of the packet. An Encap rule and a relay rule for the same flow both apply to a packet. When the datagram would be larger than the MTU of the output interface, the worker drops the copy and counts it in `encap_mtu_dropped`.

A Decap rule names a UDP port. The worker binds a UDP listener to that port on its interface. The listener receives only datagrams addressed to this host. This includes datagrams that the kernel delivers after IPsec decryption, which the capture socket does not see. The worker removes the shim and matches the inner packet against its own rules. If no rule matches, it sends the inner packet as a Forward copy on each output of the Decap rule. A datagram with an incorrect shim counts in `decap_bad_shim`. A listener that fails to bind is logged and does not stop the worker.

### Data Plane Packet Flow

```mermaid
flowchart LR
    subgraph "Worker (one thread, one io_uring)"
        BPF[BPF Filter] --> AF[AF_PACKET Capture Socket];
        AF --> RECV[Receive Ring];
        RECV --> PARSE[Parse Headers];
        PARSE --> LOOKUP{Rule Lookup};
        LOOKUP -- Match --> MODE{Egress Mode};
        LOOKUP -- No Match --> DROP([Drop and Count]);
        MODE -- Republish --> EXTRACT[Take Payload];
        MODE -- Forward --> HDR[Keep IP Header];
        EXTRACT --> UDP[SOCK_DGRAM or Raw ESP];
        HDR --> PKT[AF_PACKET];
        UDP --> OUT[Output Interface];
        PKT --> OUT;
    end
```

### Interface Management

- **Input interface:** Each rule has a mandatory `input_interface` field. Rules can use different input and output interfaces. A worker has one capture socket, on one interface, and the supervisor sends it only the rules of that interface.
- **Same interface:** The supervisor rejects a rule whose output interface is its input interface, because the copies would loop.
- **Frame size and receive offload:** A receive buffer holds a frame of a 1500-byte MTU. The worker drops a longer frame (see section 10). Generic Receive Offload (GRO) and Large Receive Offload (LRO) join packets into longer frames. Disable GRO and LRO on each input interface.

## 5. The Control Interface

The supervisor listens on the control socket, a Unix socket (default `/tmp/mcrd_control.sock`). It handles each connection in its `tokio` runtime.

- **Protocol:** A client sends one JSON command and receives one JSON response. JSON makes the interface easy to debug and to test. The `Subscribe` command keeps the connection open and streams protocol events.
- **Versioning:** `PROTOCOL_VERSION` is a constant in `src/lib.rs`. The `GetVersion` command returns it, so that a client can check compatibility.
- **Rule IDs:** When a client gives no rule ID, the supervisor computes one. The ID is a hash of the input: interface, group, port, protocol and, if the rule has one, source. Thus the ID does not change when the configuration loads again or MCR restarts. After a disconnect or a timeout, a client uses `ListRules` to learn the current rules.

For the commands and their options, see the [reference manual](../user_docs/REFERENCE.md).

### Rule Assignment

The `master_rules` map in the supervisor is the authoritative set of static rules. The supervisor sends each worker only the rules whose `input_interface` is the interface of that worker. All workers of one interface hold the same rules. The code does not assign rules to cores.

### Commands to Workers

The supervisor has one Unix stream socket pair for each worker.

- The supervisor writes each command (`AddRule`, `RemoveRule`, `SyncRules`, `Shutdown`, `Ping`, `SetLogLevel`) as a 4-byte length and a JSON payload.
- The worker reads its end of the socket through its `io_uring`. A command reader collects the bytes into complete commands.

The supervisor does not wait for a worker to apply `AddRule` or `RemoveRule`:

- **No acknowledgement:** A worker does not answer these commands.
- **No retry:** The supervisor ignores a send error, so that it stays responsive. If a worker does not read the command, the command is lost.
- **Eventual consistency:** A worker can have old rules for a time. `master_rules` stays authoritative.

`SyncRules` replaces all the rules of a worker and corrects it:

- The worker answers `SyncRules` with its rule count and a hash of the rules. The supervisor waits a maximum of 5 s for the answer.
- The supervisor sends `SyncRules` when a worker starts or restarts, when a configuration loads, and after a protocol event (see section 6).
- The supervisor also sends `SyncRules` to every worker each 300 s. The environment variable `MCR_PERIODIC_SYNC_SECS` changes this interval.

**Drift detection:** The supervisor and each worker log a hash of their rules when the rules change (`Ruleset updated: hash=...`). The worker logs it at debug level. An operator compares the hashes in the logs to find a worker with old rules. The supervisor hashes all rules, and a worker hashes only the relay rules of its interface. Thus the hashes are equal only when all rules have the same input interface.

## 6. Protocol Subsystem (IGMP, PIM-SM, and MSDP)

MCR can learn routes from multicast routing protocols, in addition to its static rules. This section describes the structure. For the protocol functions that work, the configuration and the commands, see [Protocol Capabilities](../user_docs/PROTOCOL_CAPABILITIES.md).

### Design Principles

- **State machines in the supervisor:** The IGMP, PIM and MSDP state machines run in the supervisor. Protocol state (neighbours, group membership, routes) is in one process, and the workers hold only rules.
- **Sockets:** The supervisor sends IGMP on a raw IP socket (protocol 2) and receives IGMP on an `AF_PACKET` socket. It sends and receives PIM on a raw IP socket (protocol 103). MSDP uses TCP port 639.
- **One multicast RIB:** `MulticastRib` (`src/mroute.rs`) holds the PIM routes and the IGMP membership and compiles them into rules.
- **Timing:** The supervisor processes protocol events each 100 ms. After an event, it compiles the rules again and sends `SyncRules` to the workers.

### Architecture

```text
┌─────────────────────────────────────────────────────────────────┐
│                         Supervisor                               │
│  ┌─────────────┐  ┌─────────────┐  ┌─────────────┐              │
│  │ IGMP FSM    │  │ PIM-SM FSM  │  │ MSDP FSM    │              │
│  │ (per-iface) │  │ (global)    │  │ (global)    │              │
│  └──────┬──────┘  └──────┬──────┘  └──────┬──────┘              │
│         └────────────────┼────────────────┘                      │
│              ┌───────────▼───────────┐                           │
│              │ Multicast RIB         │                           │
│              │ (*,G) and (S,G)       │                           │
│              └───────────┬───────────┘                           │
│              ┌───────────▼───────────┐                           │
│              │ Rules, per interface  │                           │
│              └───────────┬───────────┘                           │
└──────────────────────────┼──────────────────────────────────────┘
                           │ RelayCommand::SyncRules
         ┌─────────────────┼─────────────────┐
         ▼                 ▼                 ▼
    ┌─────────┐       ┌─────────┐       ┌─────────┐
    │ Worker  │       │ Worker  │       │ Worker  │
    └─────────┘       └─────────┘       └─────────┘
```

### IGMP Querier (RFC 2236, RFC 3376)

MCR is an IGMP querier on the interfaces that the configuration names. Its General and Group-Specific Queries are IGMPv3 (RFC 3376 §4.1) without source lists.

- **Querier election:** The lower IP address wins. MCR stops its queries when it hears a querier with a lower address.
- **Membership:** MCR records the groups that have members on each interface. It keeps membership for a group, not for a source.

### PIM-SM (RFC 7761 Subset)

- **Neighbours:** MCR sends Hello messages and keeps a neighbour table.
- **DR election:** The highest priority wins, then the highest IP address.
- **(\*,G) and (S,G) state:** MCR keeps the upstream and downstream interfaces of shared trees and of source trees.
- **Static RP only:** The configuration gives the RP address. BSR, Auto-RP, Assert and the switch to the shortest-path tree are not in the code.

### MSDP (RFC 3618)

MSDP tells a PIM-SM domain about active sources in other domains.

- **Peers:** Each peer has a TCP connection on port 639 with keepalive and hold timers. The peer with the higher IP address starts the connection.
- **SA cache:** MCR stores learned and local Source-Active (SA) entries until they expire.
- **Flooding:** MCR sends a new SA to all connected peers but the peer that sent it. The configuration stores a `mesh_group` for a peer, but the flood path does not use it.

The protocols work together in this sequence:

1. PIM, as the RP, receives a Register message for a new source and tells MSDP.
2. MSDP sends an SA for the source to its peers.
3. When MSDP learns an SA for a group that has IGMP members, the supervisor adds an (S,G) route to the multicast RIB. This route has no upstream interface, so it makes no rule.

### Timer Defaults

| Protocol | Timer | Default |
| --- | --- | --- |
| IGMP | Query interval | 125 s |
| IGMP | Query response interval | 10 s |
| IGMP | Robustness variable | 2 |
| PIM | Hello period | 30 s |
| MSDP | ConnectRetry | 30 s |
| MSDP | Keepalive | 60 s |
| MSDP | Hold | 75 s |
| MSDP | SA cache entry | 60 s |

### Static and Protocol-Learned Rules

A PIM route makes a rule only when it has an upstream interface and one or more outputs. The upstream interface is the input of the rule. The outputs are the downstream interfaces of the route and the interfaces that have IGMP members of the group. IGMP membership without a PIM route makes no rule.

Static rules and protocol-learned rules are different rules. The static rules are in `master_rules`. `MulticastRib` can merge protocol-learned outputs into a static rule, but the supervisor does not put the static rules into it. After a protocol event, the supervisor sends each worker the static rules and the protocol-learned rules. It omits a protocol-learned rule that has the ID of a static rule.

All other `SyncRules` commands contain only `master_rules`: the periodic one, the one after a worker restart and the one after a configuration load. Such a command removes the protocol-learned rules from a worker until the next protocol event.

## 7. Monitoring and Hotspot Strategy

MCR does not move load away from a saturated core. It makes the load visible, and the operator decides.

- **Per-core load:** Standard tools (`top`, `htop`) show the CPU use of each worker.
- **Per-worker counters:** `GetWorkerStats` returns the counters of each worker. A worker that cannot keep up shows a rising `capture_dropped`.
- **Per-flow statistics:** `GetStats` returns packets, bytes and rates for each flow, summed across workers (see section 9).

The control socket gives data that standard network tools such as `netstat` do not show:

| Command | `mcrctl` | Returns |
| --- | --- | --- |
| `ListRules` | `list-rules` | The rules in `master_rules` |
| `ListWorkers` | `list-workers` | PID, interface, core number and status of each worker |
| `GetStats` | `stats` | Flow statistics, summed across workers |
| `GetWorkerStats` | `worker-stats` | The counters of each worker, from its latest report |
| `GetVersion` | `version` | The protocol version |

## 8. Logging Architecture

Workers do not write logs to files. A pipe from each worker to the supervisor keeps slow I/O away from the workers. A worker writes a log line into its pipe and does not wait for the reader. The supervisor reads the pipes asynchronously and prints the lines to its standard error.

For the logging design, the API and monitoring methods, see the [Logging Design Document](../design/LOGGING_DESIGN.md).

## 9. Statistics Reporting Architecture

### Design Principles for Data Plane Stats

Statistics must not slow the relay path. These rules apply:

1. **No locks:** The worker has one thread.
2. **Never block:** The worker does not wait for I/O when it reports.
3. **No allocation for each packet.**
4. **Push only:** A worker pushes reports to the supervisor. It does not answer queries.

### Current Implementation

- **Flow counters:** A worker counts packets and bytes for each flow in `flow_counters`. The key is source, group, protocol and port. The table holds a maximum of 100000 flows. When it is full, the worker removes the flow with the fewest packets.
- **Rates:** The worker computes packets per second and bits per second from the change since the previous report.
- **Report:** Each interval, the worker writes one JSON line to its stats pipe. The line is a `WorkerReport`: the flow statistics and the worker counters. The default interval is 10 s. The environment variable `MCR_STATS_INTERVAL_MS` changes it.
- **Timer:** A timeout on the ring starts the report. The worker arms it one time for each interval, and only while counters changed. Thus a worker that becomes idle still sends its last counters.
- **Log lines:** With each report, the worker logs `[STATS]`, `[STATS:DROP]` and `[STATS:ENCAP]` lines. The [Operational Guide](../user_docs/OPERATIONAL_GUIDE.md) explains them.
- **Supervisor:** The supervisor reads each pipe asynchronously and keeps the latest report of each worker. `GetStats` sums counters and rates across workers for each flow.

### Fast Path Guarantee

The stats pipe is non-blocking (`O_NONBLOCK`). A report costs about one `write()` for each interval, not one for each packet. When the pipe does not accept a report, the worker holds it and replaces it with the next one. The worker counts such reports in `stats_pipe_errors`. The supervisor always reads complete lines. The counters are cumulative, so a replaced report loses no counts.

## 10. Memory Management

- **Fixed receive buffers:** Each worker allocates 64 receive buffers of 2048 bytes one time, at start. It allocates nothing to relay a packet, and it builds the headers that an output needs on the stack. There are two exceptions. The worker reassembles a fragmented ESP datagram into a heap buffer. On an Ethernet interface, it copies a decapsulated packet behind a new Ethernet header.
- **Oversize frames:** A frame longer than a receive buffer arrives truncated (`MSG_TRUNC`). The worker drops it and counts it in `oversize_dropped`. It never relays a truncated frame.
- **Table limits:** A worker holds a maximum of 10000 rules and 10000 egress sockets. A rule above the limit counts in `rules_rejected`. A removed egress socket counts in `egress_sockets_evicted`.

## 11. Reliability and Resilience

The supervisor controls the lifecycle of the workers.

- **Monitoring:** Each 250 ms, the supervisor checks for workers that exited.
- **Restart:** The supervisor restarts a worker that failed after a backoff. The backoff starts at 250 ms and doubles to a maximum of 16 s. It restarts a worker that exited with status 0 immediately.
- **Rules after a restart:** The supervisor sends `SyncRules` with the rules from `master_rules` to the new worker.
- **Supervisor loss:** A worker exits with status 0 when its command stream closes or resets. This is how it learns that the supervisor is gone, also after a SIGKILL. Workers run in their own process group, so a signal to the supervisor does not reach them. Other errors on the command stream make the worker exit with a non-zero status. The supervisor then restarts it after the backoff, not immediately.
- **Drift:** See "Drift detection" in section 5.

### Interface Re-create

The sockets of a worker are bound to an interface index (ifindex). The capture socket and Forward sockets are bound directly. Republish and Encap sockets are bound through `SO_BINDTODEVICE`. When an interface is deleted and created again with the same name, the name gets a new ifindex and those sockets are dead. Admin-down keeps the ifindex, and the kernel attaches the capture socket again when the interface comes up.

A worker with dead sockets goes through the usual restart path. The supervisor reaps it, starts a new worker on the interface name, and sends `SyncRules` from `master_rules`. Three checks start that restart.

**Worker, capture socket:**

- The kernel completes one capture receive with `ENETDOWN` when the interface goes down, for admin-down and for deletion.
- The worker then does two checks. The interface name must still resolve to the bound ifindex (`if_nametoindex(name) == bound`). The `sll_ifindex` that `getsockname` returns for the socket must still be the bound ifindex. If a check fails, the worker exits with a non-zero status.
- If both checks pass, the worker repeats them each second until it receives a frame again. The kernel resets `sll_ifindex` to -1 only when it unregisters the interface, after the one `ENETDOWN`. A new interface with the same name can also get the same ifindex.
- The worker does not use the reverse lookup, `if_indextoname(bound) == name`. That lookup returns only the primary name, so it would report every interface that a rule names by an altname as stale.

**Worker, egress socket:**

- A send that fails with `ENXIO` (an `AF_PACKET` socket bound to a deleted ifindex) makes the worker exit. So does `ENODEV` (a UDP or raw ESP socket with `SO_BINDTODEVICE`).
- An admin-down Forward output returns `ENETDOWN`. The worker exits on `ENETDOWN` only when the ifindex of the output no longer belongs to the output name.

**Supervisor:**

- The supervisor records the capture ifindex of each worker. A worker is stale when its interface name no longer resolves to that ifindex.
- The supervisor marks a stale worker as stopping, sends it no more commands, and kills it. After it reaps the worker, it restarts the worker without backoff.
- On each rule add, the supervisor checks the workers of the input interface of the rule. This finds an interface that was renamed while it was up, which causes no error. It also works when the netlink monitor has stopped.
- On a netlink `RTM_DELLINK`, the supervisor checks the workers bound to the removed ifindex. This finds an interface that was set admin-down before its removal. Such a capture socket got its `ENETDOWN` at the admin-down and gets none at the removal. It also finds a worker that did its check before the kernel removed the name.
- The supervisor matches `RTM_DELLINK` by ifindex, not by name, because a rule can name the interface by an altname that the message does not contain.
- When the netlink receive queue overruns, the supervisor checks every worker against the current interfaces.
- A late `RTM_DELLINK`, or a rule add, does not stop a worker that is already bound to the new interface. The check passes, because the new ifindex of the worker belongs to the name.

These properties also apply:

- The supervisor reaps the old worker before it starts the replacement. `PACKET_FANOUT` refuses a socket for a group whose members are bound to a different interface.
- While the interface is absent, the start of the new worker fails. The supervisor tries again with the backoff (250 ms, doubling to 16 s).
- Each 250 ms check moves a failed start into a task that sleeps for the backoff. The netlink "interface up" handler tries only starts that are still queued, so it rarely finds one. Thus recovery can come up to one backoff interval after the interface returns.
- An egress failure restarts the complete worker, not one socket. Each output that is created again therefore also causes a short gap in capture.
- The code does not detect a change of interface address.

### Supervisor Lifecycle Management

```mermaid
stateDiagram-v2
    [*] --> Initializing
    Initializing --> Running: Workers started + SyncRules sent

    state Running {
        [*] --> MonitoringWorkers
        MonitoringWorkers --> WorkerExited: Worker exit (250ms check)
        WorkerExited --> BackoffDelay: Non-zero status
        WorkerExited --> RespawningWorker: Status 0 or stopped to re-bind
        BackoffDelay --> RespawningWorker: After delay
        RespawningWorker --> ResyncingRules: Worker restarted
        ResyncingRules --> MonitoringWorkers: SyncRules sent
    }

    Running --> ShuttingDown: SIGTERM/SIGINT
    ShuttingDown --> [*]: All workers stopped
```

- At startup, the supervisor starts the workers for the interfaces in the configuration file and sends each one `SyncRules`.
- At shutdown (SIGTERM or SIGINT), the supervisor sends `Shutdown` to each worker. It kills workers that still run after 10 s.
- A worker that exits, or that the supervisor stops after an interface re-create, goes through the same restart path.

## 12. Security and Privilege Model

The [security document](../user_docs/SECURITY.md) owns the privilege model. This section describes the mechanism in the code.

### Privilege Separation Architecture

- **Supervisor:** The supervisor runs with privileges. It needs `CAP_NET_RAW` to open capture sockets. Its workers need `CAP_SETUID` and `CAP_SETGID` to change user.
- **Workers:** The supervisor starts each worker as a separate process with `tokio::process::Command`, in its own process group. A worker runs as `nobody` (uid 65534, gid 65534).

A worker gets its capture socket from the supervisor:

1. **The supervisor opens the socket.** It creates the `AF_PACKET` socket, binds it, adds it to the fanout group of the interface, and attaches the first BPF filter.
2. **The supervisor passes file descriptors.** The worker inherits a Unix socket as file descriptor 3. Over it, the supervisor sends the command stream and the capture socket with `SCM_RIGHTS`.
3. **The worker opens its decap listener.** It does this before it drops privileges, because a receive queue larger than `net.core.rmem_max` needs `CAP_NET_ADMIN`.
4. **The worker drops privileges.** It changes to `nobody` and keeps two capabilities: `CAP_NET_RAW` and `CAP_NET_BIND_SERVICE`. It needs `CAP_NET_RAW` to open Forward and ESP egress sockets later.
5. **The worker relays.** It uses the capture socket that it received and opens egress sockets as rules need them.

The worker parses packets from the network, which are not trusted. A fault in that code gives an attacker the rights of `nobody` with those two capabilities, not root.

### Trusted Inputs

MCR does not authenticate or rate-limit the packets that it relays. A rule relays every packet that matches it. Connect input interfaces only to trusted networks.
