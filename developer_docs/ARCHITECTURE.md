# Multicast Relay - Architecture

**Status:** ✅ CURRENT
**Last Updated:** 2025-12-04

---

This document describes the architecture of the `mcrd` application. It is the definitive, up-to-date guide to the system's design, components, and core technical decisions. As the project evolves, this document is updated to reflect the current state of the implementation.

## 1. System Overview

The `mcrd` is a high-performance userspace application designed to address the "unroutable source" problem for multicast traffic. It receives multicast UDP packets, which may originate from unroutable sources, and re-transmits them from a routable local interface.

The architecture is designed around three core principles:

1. **Peak Performance:** To handle millions of packets per second by minimizing system calls, memory copies, and cross-core cache misses.
2. **Dynamic Reconfiguration:** To allow for adding, removing, and monitoring forwarding flows at runtime without service interruption.
3. **Testability:** To structure the code in a way that is modular and verifiable.

### Implementation Status

This document describes both **current implementation** and **target architecture**. Features marked with "(NOT IMPLEMENTED)" or "(PARTIALLY IMPLEMENTED)" represent the designed architecture that is not yet fully operational.

**✅ Fully Implemented:**

- Multi-process architecture with supervisor and data plane worker processes
- Unified io_uring-based data plane for packet forwarding
- JSON-based control protocol (AddRule, RemoveRule, ListRules, ListWorkers)
- JSON5 configuration file support (`mcrd supervisor --config`)
- Configuration management via mcrctl (show, load, save, check)
- Hash-based rule IDs (stable across config reloads)
- Fire-and-forget command delivery to workers
- Hash-based ruleset drift detection (manual, via logs)
- Real-time statistics aggregation (pipe-based IPC from workers to supervisor)
- Worker process monitoring and restart with rule resynchronization
- Periodic health checks (250ms with auto-restart + SyncRules)
- Protocol versioning (PROTOCOL_VERSION, GetVersion command)
- Data plane worker privilege dropping (AF_PACKET FD passing via SCM_RIGHTS)
- IGMPv2 querier with group membership tracking (RFC 2236)
- PIM-SM state machine with neighbor discovery and DR election (RFC 7761 subset)
- MSDP for inter-domain multicast source discovery (RFC 3618)
- Multicast RIB merging static rules with protocol-learned routes
- Per-interface rule filtering for data plane workers

**⚠️ Partially Implemented:**

- Observability via GetStats (functional, aggregates stats from all workers)

**❌ Not Yet Implemented:**

- Rule hashing to specific CPU cores (all workers receive all rules)
- Automated drift detection and recovery (Phase 2 - detection complete, recovery pending)
- Network state reconciliation via Netlink
- On-demand packet tracing

## 2. Architectural Principles

The current architecture is the result of a significant refactor guided by the following principles:

### 1. Simplicity Through Unification

Use a single, consistent mechanism for asynchronous I/O to reduce complexity and eliminate entire classes of synchronization bugs. A data-plane worker waits on one `io_uring` for everything it serves (capture readiness, commands, timers) and does its packet I/O with direct non-blocking calls (`recvmmsg`, `send`); `tokio` runs the less-critical supervisor tasks.

### 2. Kernel-Managed State

Let the kernel manage as much state and synchronization as possible. The kernel's event notification mechanisms (e.g., pipes, sockets) are well-tested and highly optimized. This is preferred over custom, error-prone userspace synchronization primitives.

### 3. Zero-Copy Where Possible

Minimize data copying in the fast path. The architecture prefers passing metadata and buffer references between threads and processes over copying entire packets, especially at high packet rates.

### 4. Fail-Fast Error Handling

Worker threads are designed as isolated, restartable processes. They prefer to panic on unrecoverable errors rather than continuing in a potentially corrupt state. The Supervisor process is responsible for monitoring workers and restarting them if they fail.

### 5. Why PACKET_FANOUT_CPU

The per-CPU worker model with `PACKET_FANOUT_CPU` was chosen over alternatives for these reasons:

- **Cache locality:** Packets processed on the same CPU where they arrived stay hot in L1/L2 cache (1-10ns access vs 60ns+ for RAM or cross-CPU coherency).
- **No synchronization:** Each worker is independent with its own ruleset copy. No locks, no contention, no cache-line ping-pong.
- **True parallelism:** N CPUs = N× throughput (typically 40-45× speedup on 48 cores).
- **Fault isolation:** Worker crash affects only that CPU's traffic; supervisor restarts it.

**Trade-offs accepted:**

- Memory overhead: Each worker has full ruleset copy (mitigated by planned rule sharding).
- RSS/RPS dependency: Requires NIC or kernel packet steering configuration.

**Alternatives considered but rejected:**

- Single worker with io_uring: Simpler but bottlenecked at ~1 Gbps.
- Thread pool with shared queue: Loses cache locality, adds lock contention.
- XDP/eBPF: Higher performance but limits flexibility and debuggability.
- DPDK: Maximum performance but requires dedicated CPUs and kernel bypass.

For the 10-40 Gbps target, PACKET_FANOUT_CPU provides the best balance of performance, simplicity, and maintainability.

## 3. High-Level Design

The system is architected as a multi-process application to ensure robust privilege separation and scalability. It is composed of a single supervisor process that manages multiple data plane worker processes.

```mermaid
graph TD
    subgraph User Space
        A["User/Operator"] --> B{"mcrctl"};
    end

    subgraph MCR Application
        B -- JSON over Unix Socket --> C["Supervisor Process"];

        subgraph "Data Plane (Privileged)"
            C -- Command Dispatch --> D1["Worker 1<br/>Core 0"];
            C -- Command Dispatch --> D2["Worker 2<br/>Core 1"];
            C -- Command Dispatch --> DN["Worker N<br/>Core N-1"];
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

- **User/Operator:** Interacts with the system via the `mcrctl`.
- **`mcrctl`:** A command-line tool that sends JSON commands to the supervisor over a Unix socket.
- **Supervisor Process:** The main process that manages workers, handles configuration commands, and centralizes logging and statistics. It runs with privileges but does not handle high-speed packet forwarding.
- **Worker Processes:** High-performance data plane processes, pinned to a CPU core when the config's `pinning` section names one. They receive, process, and re-transmit all multicast traffic.

## 4. The Data Plane: A Unified, Hybrid Architecture

The MCR data plane uses a **single-threaded, unified event loop model** with a **hybrid networking architecture**. This hybrid approach combines the power of raw sockets for ingress with the flexibility of standard sockets for egress.

**Implementation:** `run_unified_data_plane()` in `src/worker/data_plane_integrated.rs`

- **Hybrid I/O Strategy (Asymmetrical Pipeline):**
  - **Ingress (Layer 2 - `AF_PACKET`):** Workers indiscriminately capture multicast traffic using raw `AF_PACKET` sockets. This occurs at Layer 2, effectively "sniffing" the wire before the kernel's IP stack can process the packet. This allows MCR to bypass the kernel's Reverse Path Forwarding (RPF) checks, which would otherwise drop traffic from unroutable sources.
  - **Egress:** MCR supports two egress modes, configured per-rule via the `egress` field:

    1. **Republish (default):** `SOCK_DGRAM` (UDP) sockets. MCR extracts the payload and sends a _new_ UDP datagram from the relay node's own IP address. The Linux kernel handles Layer 3 routing, Layer 2 encapsulation (ARP/Neighbor Discovery), and IP fragmentation. This mode is compatible with any interface the kernel supports, including **VPNs (WireGuard, OpenVPN)**, **Tun/Tap interfaces**, and **cellular/satellite links**.

    2. **Forward:** `SOCK_RAW` with `IP_HDRINCL`. MCR sends the original IP packet (header and payload) verbatim, preserving the original source IP address. This mode is used for **transit relay**, where an intermediate MCR node must pass traffic through without rewriting the source identity. It is also required for non-UDP IP protocols such as **ESP (IPsec, protocol 50)**, which have no UDP layer and cannot use `SOCK_DGRAM`.

  **When to use Forward mode:** In a chain or ring of MCR nodes where downstream hops use per-source rules (`input_source` filtering), Republish mode breaks because each hop rewrites the source IP to its own address. Forward mode preserves the original sender's identity through the chain, allowing downstream per-source rules to match correctly.

  **Forward mode TTL handling:** Because the original IP header is preserved, TTL must be managed explicitly. The `ttl_policy` field controls this: `decrement` (default) decrements TTL and drops packets at zero (standard router behavior, provides loop protection); `preserve` passes TTL through unchanged; `reset` overrides TTL to a configured value.

  **Trade-offs:** Forward mode bypasses kernel UDP services — there is no kernel-level fragmentation on the egress path, and the relay node's routing table is not consulted for source address selection. Operators must ensure consistent MTU across the forwarding path. Forward mode requires `CAP_NET_RAW` (already required by MCR for `AF_PACKET` ingress).

- **Core Affinity:** For an interface with a `pinning` entry, the supervisor spawns one data plane worker per listed core and pins it there. Other workers carry a core number as their identity only and are placed by the scheduler; pinning them to cores counted from 0 would put every interface's first worker on the same core.

- **Unified `io_uring` Instance:** Each worker process uses a **single `io_uring` instance** as its event queue: readiness of its sockets, the supervisor's command stream, and its timers.

**Event Loop Architecture:**

1. **Readiness:** A single-shot io_uring poll on the `AF_PACKET` capture socket (and on the decap listener) completes when it is readable. The worker arms the next one only after a batch comes back short: a multishot poll would stay armed while the worker drains, so under a flood every arrival would wake it and interrupt the worker's CPU.
2. **Ingress:** For each readable socket the worker reads up to 64 packets with one non-blocking `recvmmsg` into its own fixed buffers. A full batch leaves the socket marked readable: the loop handles its other completions without blocking and reads again, so a socket that never empties cannot hold off commands or timers.
3. **Egress:** Each copy of a packet is sent with a non-blocking `send`/`sendmsg` straight from the receive buffer before the next packet is handled. A copy whose socket buffer is full, or for Forward whose qdisc drops it, is dropped and counted (`egress_full_dropped`).
4. **Waiting:** When no socket is readable the worker makes its one blocking call, `submit_and_wait()`, until any completion arrives.

Per wakeup this is one `recvmmsg`, and per copy one send: the kernel's send path (about 1 µs per copy) sets the cost at fan-out, and batching sends through io_uring measured the same as direct calls.

### Data Plane Packet Flow

```mermaid
flowchart LR
    subgraph "Worker Thread (Unified `io_uring`)"
        NIC[NIC Hardware Filter] --> AF[AF_PACKET Socket];
        AF --> RECV[recvmmsg Batch];
        RECV --> PARSE[Parse Headers];
        PARSE --> LOOKUP{Rule Lookup};
        LOOKUP -- Match --> MODE{Egress Mode};
        LOOKUP -- No Match --> DROP([Drop]);
        MODE -- Republish --> EXTRACT[Extract Payload];
        MODE -- Forward --> HDRINCL[Preserve IP Header];
        EXTRACT --> UDP[SOCK_DGRAM];
        HDRINCL --> RAW[SOCK_RAW / IP_HDRINCL];
        UDP --> OUT[Output Interface];
        RAW --> OUT;
    end
```

- **Benefits of this Model:**
  - **No Inter-Thread Communication:** This architecture completely eliminates the need for complex, performance-sapping cross-thread communication mechanisms.
  - **Simplified Buffer Management:** The receive buffers are a fixed array owned by the one thread, and every copy is sent before they are reused.
  - **Receive Batching:** One system call reads every packet that queued while the worker was busy, up to 64.

- **Filtering and Demultiplexing:**
  - **Hardware Filtering:** The primary filtering is done by the NIC hardware. For each multicast group we need to receive, a standard `AF_INET` "helper" socket is created solely to trigger the kernel to send an IGMP Join and program the NIC's MAC address filter.
  - **Kernel Filtering:** The `AF_PACKET` socket is bound with `ETH_P_ALL`, so a classic BPF filter on it decides what is copied to userspace: IPv4 only, never a frame the host sent (`PACKET_OUTGOING`, which would loop), every multicast destination (unmatched groups and fragments are still counted), and a unicast destination only when a rule with outputs names it, or, for a rule with input group `0.0.0.0`, its protocol and UDP port. The worker rebuilds the filter whenever its rules change (`src/worker/tap_filter.rs`). Without it, every unicast frame the interface receives is copied to each of its workers.
  - **Unfinished Checksums:** A local sender with TX checksum offload leaves the L4 checksum for the device to finish, and a veth or tap passes the frame on unfinished. The tap is opened with `PACKET_VNET_HDR`, so each frame arrives after a `virtio_net_hdr`; when it says the checksum is still needed, the worker finishes it at `csum_start + csum_offset` before any egress mode copies the frame. For VXLAN from an offloading device the unfinished checksum is the inner one, which Republish would otherwise carry on verbatim.
  - **Userspace Demultiplexing:** The `AF_PACKET` socket receives all relevant multicast frames. The unified event loop inspects the headers of each packet to identify its destination group/port and looks up the corresponding `ForwardingRule` in a hash map.

- **Egress Path and Fan-Out:** Every copy of a packet is sent from the one receive buffer, which is never written per copy. An output that needs its own header (Forward's Ethernet and rewritten IP header, encap's shim) builds it on the stack and sends it gathered in front of the packet. Nothing is allocated or copied in userspace per packet; the kernel copies each send into its own buffer.

  The application utilizes four distinct egress paths:
  1. **Control Interface:** Uses `AF_UNIX` sockets for local IPC. MTU is not applicable.
  2. **IGMP Signaling:** Uses `AF_INET` sockets managed by the Supervisor. MTU is not a practical concern.
  3. **Republish Data Path:** Uses `AF_INET`/`SOCK_DGRAM` sockets managed by the data plane workers. MCR creates a new UDP datagram from the extracted payload. The kernel handles routing, ARP, and fragmentation.
  4. **Forward Data Path:** Uses `AF_PACKET` sockets bound to the output device, managed by the data plane workers. MCR sends the original IP packet verbatim in a new Ethernet frame. Used for transit relay (source IP preservation) and non-UDP protocols (ESP). No kernel fragmentation — MTU must be consistent across the path.

- **Egress Error Handling:** "Drop and Count": a copy that fails to send is dropped with no retry, to preserve low latency and prevent head-of-line blocking. A full socket send buffer counts in `egress_full_dropped`, and so does, for Forward, a qdisc drop (an `AF_PACKET` send reports it as `ENOBUFS`); other failures count in `send_errors`. Every egress socket requests a 212992-byte send buffer (on a 64-bit kernel 416 KB as the kernel doubles it, about 185 copies of a 1300-byte packet; a 32-bit kernel before Linux 6.18 clamps it to its lower default `wmem_max`; since 6.18 the default `wmem_max` is 4 MB): the burst a slow output absorbs before its copies are dropped. A send that finds the output's device gone exits the worker so its replacement re-binds.

- **IP Reassembly for ESP only:** The data plane inspects the IP header of every incoming packet to identify fragments. A fragment of an ESP (protocol 50) datagram whose source and destination an ESP rule matches is held until the datagram is complete, then relayed whole (`src/worker/esp_reassembly.rs`); the table holds at most 64 datagrams for at most 2 s, and an overlapping or inconsistent fragment discards its datagram. ESP is the exception because Forward mode re-emits it from a fresh IP header, so a fragment cannot be relayed as a fragment, and a sender below its path MTU fragments ESP after encryption (RFC 4303 §3.3.5). Every other fragment (first, middle, or last) is dropped and counted in `fragments_dropped`: a UDP fragment past the first carries no port to match a rule on.

- **Egress Fragmentation by Kernel:** The application will not implement userspace IP fragmentation. It will always present the complete, reconstructed datagram (UDP payload) to the egress `AF_INET` socket, regardless of size. The application will rely entirely on the Linux kernel's IP stack to perform any necessary fragmentation on the egress path if a packet's size exceeds the egress interface's MTU. The operational documentation will strongly recommend that operators maintain consistent MTU sizes across the data path to avoid performance degradation from fragmentation, and will instruct them to use tools like `netstat` to monitor for kernel-level fragmentation.

### Interface Management

- **Explicit Interface Configuration:** The `ForwardingRule` structure includes a mandatory `input_interface` field. The application supports configuring rules across multiple distinct input and output interfaces. Each core-pinned data plane thread is designed to manage `AF_PACKET` sockets for multiple ingress interfaces simultaneously, if required.

- **Nuanced NIC Offloading:** For the application to function correctly, NIC offloading features that coalesce packets must be disabled on all ingress interfaces. Generic Receive Offload (GRO) and Large Receive Offload (LRO) **must be disabled** on all `input_interface`s. These features are fundamentally incompatible with the application's `AF_PACKET` processing model and can cause artificial jumbo frames, leading to unnecessary egress fragmentation. For egress offloads (GSO/TSO), the recommendation depends on the operator's goal: for handling MTU mismatches, it is **recommended to enable** GSO/TSO on the egress interface; for maximum predictability or performance testing, it is **recommended to disable** GSO/TSO. These explicit, nuanced recommendations will be a critical part of the operational documentation.

## 5. The Control Interface

The control interface provides runtime configuration and monitoring. The supervisor handles all control operations directly via a Unix domain socket.

- **Centralized in Supervisor:** Control socket handling runs within the supervisor's tokio async runtime.
- **Communication:** Listens on a Unix Domain Socket for local, secure communication.
- **Protocol:** Uses a **JSON**-based protocol for commands and responses. This was chosen for ease of debugging, testing, and future interoperability over the negligible performance gains of a binary format for this interface.
- **Protocol Versioning:** A `PROTOCOL_VERSION` constant is compiled into the application. The `GetVersion` command returns this version for client compatibility checks.
- **Server-Side Idempotency:** Rule IDs are computed as a hash of the input tuple (interface, group, port), making them stable across config reloads and restarts. The `ListRules` command is the primary mechanism for a client to reconcile its state after a disconnect or timeout.

### Rule Assignment

- **Rule-to-Core Assignment Strategy (NOT IMPLEMENTED):** _Future work:_ The application is designed to use a hybrid strategy for assigning forwarding rules to data plane cores using a consistent hash of the rule's stable identifiers (e.g., `input_group`, `input_port`). **Current implementation:** All rules are broadcast to all data plane workers. Each worker maintains a complete copy of the ruleset and processes packets for any matching rule. This simplifies implementation but reduces cache locality and limits scalability.

- **Statistics Aggregation:** Data plane workers push statistics to the supervisor via pipes. The supervisor aggregates stats from all workers and returns them via the `GetStats` command.

- **Command Dispatch via Unix Sockets (Fire-and-Forget):** Communication from the Supervisor to the data plane worker processes uses a dedicated `UnixStream` socket pair for each worker.
  - The Supervisor serializes commands (e.g., `AddRule`, `RemoveRule`, `SyncRules`) into a length-prefixed JSON payload and writes them to its end of the socket using its `tokio` runtime.
  - The worker's `io_uring` runtime polls its end of the socket. When data arrives, a command reader parses the length-prefixed JSON back into a command struct for processing.
  - This mechanism bridges the supervisor's `tokio`-based async runtime and the worker's `io_uring`-based data plane.

  **Reliability Characteristics:**
  - **Fire-and-Forget Delivery:** The supervisor broadcasts commands to all workers asynchronously. Send errors are **explicitly ignored** to prioritize supervisor responsiveness over guaranteed delivery.
  - **No Acknowledgments:** Workers do not send acknowledgments when they receive or process commands.
  - **No Retries:** Failed sends are not retried. If a worker's socket buffer is full or the worker is unresponsive, the command is silently lost.
  - **Eventual Consistency:** The system is designed for eventual consistency. The supervisor's `master_rules` HashMap is the authoritative source of truth. Workers may temporarily have stale state due to lost broadcasts.
  - **Rule Resynchronization:** When workers restart, the supervisor sends a `SyncRules` command with the complete ruleset. Periodic health checks (every 250ms) detect dead workers and trigger automatic restart with rule resync.
  - **Drift Detection:** Hash-based drift detection enables manual detection of workers with stale rulesets by comparing hash values in log output. Each component (supervisor, workers) logs a hash of its ruleset when rules change.

## 6. Protocol Subsystem (IGMP, PIM-SM, and MSDP)

MCR includes optional support for multicast routing protocols, transforming it from a pure static relay into a multicast router capable of learning routes dynamically.

### Design Principles

- **State Machines in Supervisor:** IGMP and PIM state machines run in the supervisor process, not workers. This centralizes protocol state (neighbor tables, group membership, routing entries) while keeping workers as stateless relay engines.
- **Raw Sockets for Protocol Packets:** The supervisor uses raw IP sockets (protocol 2 for IGMP, protocol 103 for PIM) to send and receive control plane packets.
- **Unified Multicast RIB:** A `MulticastRib` abstraction merges static rules (from config/CLI) with protocol-learned routes (from IGMP/PIM). This ensures both coexist with union semantics.

### Architecture

```text
┌─────────────────────────────────────────────────────────────┐
│                      Supervisor                              │
│  ┌─────────────┐  ┌─────────────┐  ┌──────────────────────┐ │
│  │ IGMP FSM    │  │ PIM-SM FSM  │  │ Multicast RIB        │ │
│  │ (per-iface) │  │ (global)    │  │ (*,G) and (S,G)      │ │
│  └──────┬──────┘  └──────┬──────┘  └──────────┬───────────┘ │
│         │                │                    │              │
│         └────────────────┴────────────────────┘              │
│                          │                                   │
│              ┌───────────▼───────────┐                       │
│              │  Forwarding Rules     │                       │
│              │  (per-interface sync) │                       │
│              └───────────────────────┘                       │
└──────────────────────────┬──────────────────────────────────┘
                           │ IPC (RelayCommand::SyncRules)
         ┌─────────────────┼─────────────────┐
         ▼                 ▼                 ▼
    ┌─────────┐       ┌─────────┐       ┌─────────┐
    │ Worker 0│       │ Worker 1│       │ Worker N│
    │ (relay) │       │ (relay) │       │ (relay) │
    └─────────┘       └─────────┘       └─────────┘
```

### IGMP Querier (RFC 2236, RFC 3376)

When configured, MCR acts as an IGMP querier on specified interfaces. Its General and Group-Specific Queries are IGMPv3 (RFC 3376 §4.1) without source lists:

- **Querier Election:** Lower IP address wins. MCR tracks other queriers and yields if a lower-IP querier is detected.
- **Group Membership Tracking:** Maintains per-interface group membership with RFC-compliant timers.
- **Timer Defaults:** Query interval 125s, query response interval 10s, robustness 2.

### PIM-SM (RFC 7761 Subset)

MCR implements a subset of PIM Sparse Mode for dynamic multicast routing:

- **Neighbor Discovery:** Sends periodic Hello messages (30s interval) and maintains neighbor table.
- **DR Election:** Highest priority wins, then highest IP as tiebreaker.
- **(*,G) Shared Trees:** Tracks shared tree state with upstream/downstream interfaces.
- **(S,G) Shortest-Path Trees:** Tracks source-specific tree state for SPT switchover.
- **Static RP Only:** RP address is statically configured; BSR/Auto-RP not implemented.

### Rule Merging (Union Semantics)

Static rules and protocol-learned routes are merged using union semantics:

| Scenario | Resolution |
|----------|------------|
| Static rule + IGMP membership | Union: Static outputs + IGMP-joined interfaces |
| Static rule + PIM (*,G) | Union: Static outputs + PIM downstream interfaces |
| PIM (*,G) + (S,G) | (S,G) is more specific for that source |

### Configuration

Protocol support is configured in JSON5:

```json5
{
  rules: [...],  // Static forwarding rules

  pim: {
    enabled: true,
    router_id: "10.0.0.1",
    interfaces: [
      { name: "eth0", dr_priority: 100 }
    ],
    static_rp: [
      { group: "239.0.0.0/8", rp: "10.0.0.1" }
    ],
    rp_address: "10.0.0.1"  // We are the RP
  },

  igmp: {
    querier_interfaces: ["eth0", "eth1"],
    query_interval: 125,
    robustness: 2
  }
}
```

### CLI Commands

```bash
mcrctl pim neighbors           # Show PIM neighbor table
mcrctl igmp groups             # Show IGMP group membership
mcrctl mroute                  # Show multicast routing table
```

### MSDP (RFC 3618)

MCR implements Multicast Source Discovery Protocol for inter-domain multicast source discovery between PIM-SM domains.

#### Purpose

MSDP enables receivers in one PIM domain to learn about active sources in other domains:

- **Source-Active (SA) Messages:** Announce (source, group) pairs to MSDP peers
- **Anycast-RP Support:** Multiple RPs sharing the same IP can synchronize via mesh groups
- **Inter-domain Multicast:** Sources in one domain can reach receivers in another

#### Architecture

```text
┌─────────────────────────────────────────────────────────────────┐
│                         Supervisor                               │
│  ┌─────────────┐  ┌─────────────┐  ┌─────────────┐              │
│  │ IGMP FSM    │  │ PIM-SM FSM  │  │ MSDP FSM    │              │
│  │ (per-iface) │  │ (global)    │  │ (global)    │              │
│  └──────┬──────┘  └──────┬──────┘  └──────┬──────┘              │
│         │                │                │                      │
│         └────────────────┴────────────────┘                      │
│                          │                                       │
│  ┌───────────────────────┼───────────────────────┐              │
│  │ Raw Sockets           │  TCP Connections      │              │
│  │ (IGMP/PIM)            │  (MSDP port 639)      │              │
│  └───────────────────────┴───────────────────────┘              │
└─────────────────────────────────────────────────────────────────┘
```

#### Key Features

- **Peer Connections:** TCP connections on port 639 with keepalive/hold timers
- **Collision Resolution:** Higher IP address initiates connection (RFC 3618)
- **SA Cache:** Stores learned and local source-active entries with expiry
- **Mesh Groups:** Peers in the same mesh group don't flood SAs to each other
- **PIM Integration:** New sources trigger SA origination; learned SAs create (S,G) routes

#### Integration Flow

1. **PIM → MSDP:** When PIM receives a Register message for a new source, MSDP is notified
2. **MSDP Flooding:** SA is flooded to all active peers (respecting mesh group rules)
3. **MSDP → PIM:** When SA is learned for a group with IGMP receivers, an (S,G) route is created

#### Configuration

```json5
{
  msdp: {
    enabled: true,
    local_address: "10.0.0.1",
    keepalive_interval: 60,
    hold_time: 75,
    peers: [
      {
        address: "10.0.0.2",
        description: "Remote RP",
        mesh_group: "anycast-rp"
      },
      {
        address: "10.0.0.3",
        description: "Backup RP",
        mesh_group: "anycast-rp"
      }
    ]
  }
}
```

#### CLI Commands

```bash
mcrctl msdp peers              # Show MSDP peer table
mcrctl msdp sa-cache           # Show SA cache entries
mcrctl msdp add-peer           # Add a peer dynamically
mcrctl msdp remove-peer        # Remove a peer
mcrctl msdp clear-sa-cache     # Clear SA cache
```

#### Timer Reference (RFC 3618)

| Timer | Default | Purpose |
|-------|---------|---------|
| ConnectRetry | 30s | Retry interval after connection failure |
| Keepalive | 60s | Send keepalive if no other message sent |
| Hold | 75s | Peer considered dead if no message received |
| SA Cache | 60s | SA entry expiry (refreshed on receipt) |

## 7. Monitoring and Hotspot Strategy

- **Hotspot Management (Observe, Don't Act):** The initial design will not implement an automatic hotspot mitigation strategy. Instead, it will rely on a robust, **core-aware monitoring system** to make any potential single-core saturation observable to the operator.

  **Current Status:**
  - **Statistics Collection:** Data plane workers push per-flow statistics (packets/bytes relayed, packets/bits per second) to the supervisor via pipes.
  - **Aggregation:** The supervisor aggregates statistics from all workers, summing counters and rates for flows handled by multiple workers (via PACKET_FANOUT_CPU).
  - **Manual monitoring:** Operators can use standard tools (`top`, `htop`) to observe per-core CPU usage.

- **Custom Observability via Control Interface:** The application provides observability through its control interface, compensating for the lack of visibility from standard networking tools like `netstat`.

  **Available Commands:**
  - **ListRules:** Returns the complete forwarding table from the supervisor's authoritative `master_rules`.
  - **ListWorkers:** Returns information about all spawned worker processes (PID, type, core assignment).
  - **GetStats:** Returns aggregated statistics from all data plane workers (packets/bytes relayed, rates per flow).
  - **GetVersion:** Returns the protocol version for client compatibility checks.

- **On-Demand Packet Tracing (NOT IMPLEMENTED):** _Future work:_ The application will implement a low-impact, on-demand packet tracing capability. Tracing will be configurable on a per-rule basis via control interface commands (`EnableTrace`, `DisableTrace`, `GetTrace`) and disabled by default. Each data plane worker will maintain a pre-allocated, in-memory ring buffer to store key diagnostic events for packets matching an enabled rule. The `GetTrace` command will retrieve these events, providing a detailed, chronological log of a packet's lifecycle or the reason for its drop.

## 8. Logging Architecture

Worker processes do not log directly to files. Instead, a simple and robust pipe-based mechanism decouples the high-performance workers from slower I/O by centralizing logging in the supervisor. Workers emit logs as a fast "fire-and-forget" operation into a pipe, and the supervisor asynchronously reads from these pipes, aggregates the messages, and prints them to its standard output.

For a comprehensive guide to the logging system, including the high-performance cross-process design for the data plane, API usage, and monitoring techniques, see the detailed **[Logging Design Document](../design/LOGGING_DESIGN.md)**.

## 9. Statistics Reporting Architecture

### Design Principles for Data Plane Stats

The statistics reporting system must respect critical fast path constraints to maintain high-performance packet forwarding:

**Fast Path Constraints:**

1. **Minimize System Calls:** The packet processing loop must avoid syscalls where possible. Even amortized periodic syscalls add measurable latency at high packet rates.
2. **No Locks/Mutexes:** Data plane is single-threaded by design to eliminate synchronization overhead.
3. **Never Block:** Data plane must continue processing packets without waiting for I/O operations.
4. **No Dynamic Allocation:** Memory allocation in the fast path causes unpredictable latency.
5. **Fire-and-Forget Only:** Data plane should push stats asynchronously, never respond to queries.

**Architectural Decision:** Data plane workers **push** statistics periodically to the supervisor via pipes. They do NOT handle request-response IPC (no stats queries). This keeps the data plane event loop simple and focused solely on packet forwarding.

### Current Implementation

**✅ Fully Implemented:**

- Per-flow counters tracked in data plane workers (`flow_counters: HashMap<(Ipv4Addr, u16), FlowCounters>`)
- Rate calculation (packets_per_second, bits_per_second) using snapshot-based deltas
- Pipe-based IPC: Workers write stats to dedicated pipes, supervisor reads asynchronously
- Supervisor aggregates stats from all workers (summing counters and rates for PACKET_FANOUT flows)
- `GetStats` returns real aggregated data

**Implementation Details:**

1. **Worker → Supervisor:** Stats written to dedicated pipe per worker (JSON-serialized `Vec<FlowStats>`)
2. **Timing:** Stats pushed at configurable reporting interval (default 10 seconds)
3. **Non-blocking:** Workers use non-blocking writes; on buffer full, update is dropped
4. **Aggregation:** Supervisor sums stats across workers for flows distributed via PACKET_FANOUT_CPU

**Performance Characteristics:**

- Stats written during periodic interval (off critical per-packet path)
- Fire-and-forget: write failures don't block packet processing
- Overhead: ~1 `write()` syscall per reporting interval per worker

### Fast Path Guarantee

**Critical Constraint:** Stats writes must NEVER block packet processing. Implementation guarantees:

- Non-blocking writes (O_NONBLOCK)
- Failure handling: drop stats update, continue processing
- No synchronous I/O in packet processing loop
- Periodic stats writes only (not per-packet)

## 10. Memory Management

- **Fixed Receive Buffers:** Each worker allocates 64 receive buffers of 2048 bytes once, at start. Relaying a packet allocates nothing: headers an output needs are built on the stack. The exception is a fragmented ESP datagram, which is reassembled into a heap buffer before it is relayed.
- **Oversize Frames:** A frame longer than a receive buffer arrives truncated (`MSG_TRUNC`); it is dropped and counted in `oversize_dropped`, never relayed short.

## 11. Reliability and Resilience

- **Supervisor Pattern for Resilience:** The application implements a supervisor pattern. The main supervisor process is responsible for the lifecycle of the data plane worker processes.

  **Current Implementation:**
  - **Worker Process Monitoring:** The supervisor monitors child worker processes for crashes via 250ms health checks.
  - **Worker Restart:** The supervisor automatically restarts failed worker processes with exponential backoff.
  - **Rule Resynchronization:** When a worker restarts, the supervisor automatically sends a `SyncRules` command with the complete ruleset.
  - **Supervisor Loss:** A worker exits 0 when its command stream closes or resets, which is how it learns the supervisor is gone, SIGKILL included (workers run in their own process group, so no signal reaches them). Any other command-read error exits the worker non-zero, so the supervisor restarts it with backoff rather than at once.

- **Worker Drift Detection (IMPLEMENTED):** Hash-based drift detection enables manual identification of workers with stale rulesets:
  - Each component (supervisor, data plane workers) logs a hash of its ruleset when rules change.
  - Operators can compare hashes in logs to detect when worker state diverges from supervisor's authoritative `master_rules`.
  - **Manual process:** No automated comparison or recovery yet.

- **Interface Re-create (IMPLEMENTED):** A worker's capture socket and its egress sockets are bound to an ifindex: the capture socket and Forward sockets directly, Republish/Encap sockets through `SO_BINDTODEVICE`. Deleting an interface and re-creating it under the same name gives the name a new ifindex and leaves those sockets dead. Admin-down keeps the ifindex, and the kernel re-attaches the capture socket when the interface comes back up. A worker whose sockets are dead is restarted through the normal restart path: the health tick reaps it, respawns it on the interface name, and replays `SyncRules` from `master_rules`. Three things trigger that restart:
  - **Worker, capture:** the kernel completes one capture receive with `ENETDOWN` when the device goes down, for admin-down and deletion alike. The worker then checks whether its interface name still resolves to its bound ifindex (`if_nametoindex(name) == bound`). If not, it exits non-zero. The reverse lookup, `if_indextoname(bound) == name`, is not used: it returns only the primary name, so it would call every interface a rule names by an altname stale. `getsockname`'s `sll_ifindex` is not used for this: the kernel resets it to -1 only at unregister, after the one `ENETDOWN`.
  - **Worker, egress:** a send that completes with `ENXIO` (AF_PACKET bound to a deleted ifindex) or `ENODEV` (UDP or raw ESP with `SO_BINDTODEVICE`) exits the worker. `ENETDOWN`, which an admin-down Forward output returns, exits it only when the output's ifindex no longer names the output.
  - **Supervisor:** the supervisor records each worker's capture ifindex. On `EnsureWorkers` (every rule add) it compares the recorded ifindex with the interface name, and on a netlink `RTM_DELLINK` it checks the workers bound to the removed ifindex. A worker whose ifindex no longer names its interface is marked stopping (it gets no further commands), killed, reaped and restarted without backoff. `RTM_DELLINK` covers an interface set admin-down before its removal: its capture socket got its `ENETDOWN` at the admin-down and gets none at the removal. It also covers a worker that checked before the kernel removed the name. `EnsureWorkers` covers an interface renamed away while still alive, which raises no error, and a netlink monitor that has exited. `RTM_DELLINK` is matched by the removed ifindex, not by name, because a rule may name the interface by an altname the message does not carry. What keeps a late `RTM_DELLINK`, or a rule re-add, from stopping a worker already bound to the re-created interface is the check itself: the worker's new ifindex names the interface.

  The old worker is reaped before its replacement starts, because `PACKET_FANOUT` refuses to add a socket to a group whose members are bound to another device. While the interface is absent, the respawn fails and is retried with backoff (250 ms, doubling to 16 s). The health tick moves each failed spawn into a sleeping retry task, so the netlink "interface up" handler, which retries only queued spawns, rarely finds one. Recovery therefore lags the interface's return by up to one backoff interval. An egress failure restarts the whole worker, capture included, instead of replacing one output's socket, so each output re-create also costs a short capture gap. Changes of interface address are not reconciled.

### Supervisor Lifecycle Management

**Current Behavior:**

```mermaid
stateDiagram-v2
    [*] --> Initializing
    Initializing --> Running: All workers spawned + SyncRules sent

    state Running {
        [*] --> MonitoringWorkers
        MonitoringWorkers --> WorkerCrashed: Worker panic/exit (250ms health check)
        WorkerCrashed --> BackoffDelay: failure_count++
        BackoffDelay --> RespawningWorker: After delay
        RespawningWorker --> ResyncingRules: Worker restarted
        ResyncingRules --> MonitoringWorkers: SyncRules sent
    }

    Running --> ShuttingDown: SIGTERM/SIGINT
    ShuttingDown --> [*]: All workers stopped
```

- Workers receive full ruleset via `SyncRules` on initial startup
- Health checks run every 250ms to detect crashed workers
- Crashed workers are restarted with exponential backoff
- Workers stranded by an interface re-create exit, or are stopped, and take the same restart path (see Interface Re-create above)
- Restarted workers receive `SyncRules` with complete ruleset

## 12. Security and Privilege Model

### Privilege Separation Architecture

**Multi-Process Architecture:**

The application uses a **multi-process architecture** where components run as separate OS processes:

- **Supervisor Process**: Main tokio-based async process that spawns and monitors workers, handles control socket. Runs as root.
- **Data Plane Workers**: Separate processes, one per CPU core. Run as `nobody` (uid=65534, gid=65534).

Each worker is spawned as a separate OS process with its own PID using `tokio::process::Command`.

**✅ Privilege Separation (Implemented):**

Data plane workers drop all privileges and run as `nobody:nobody` immediately after startup. This is achieved through **AF_PACKET FD passing**:

1. **Supervisor creates sockets**: The supervisor creates fully-configured `AF_PACKET` sockets with `PACKET_FANOUT_CPU` enabled while running as root.
2. **FD passing via SCM_RIGHTS**: The supervisor passes the socket file descriptor to each worker via Unix domain socket using `SCM_RIGHTS` ancillary data.
3. **Worker drops privileges**: After receiving the pre-configured socket, each worker drops all privileges to `nobody:nobody` (uid=65534, gid=65534) with no retained capabilities.
4. **Unprivileged operation**: Workers can continue using the inherited socket FD for packet processing without requiring any privileges.

This architecture ensures that any vulnerability in the high-performance data plane code (which processes untrusted network data) cannot lead to root compromise.

- **DDoS Amplification Risk (Trusted Network & QoS Mitigation):** The risk of DDoS amplification from external, malicious actors is considered mitigated by the operational requirement that the relay's ingress interfaces are connected only to physically secured, trusted network segments. The risk of accidental overload of a unicast destination due to misconfiguration is fully mitigated by the existing advanced QoS design, which allows for the classification and rate-limiting/prioritized dropping of high-bandwidth flows. No additional security-specific mechanisms are required for this threat vector.
