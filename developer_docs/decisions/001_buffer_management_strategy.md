# ADR 001: Data Plane Buffer Management Strategy

- **Status:** Superseded 2026-12-18: the capture socket now has a `PACKET_MMAP` receive ring (see Outcome). Analysis corrected 2026-10-16 (see Correction).
- **Date:** 2025-12-03
- **Subject:** Zero-copy ingress (`PACKET_MMAP`, `IORING_OP_RECV_ZC`) compared with the implementation of that date.

The Context, Analysis, Decision and Consequences sections record the decision of 2025-12-03.
They do not describe the current code. The Correction and Outcome sections describe later changes.

## Context

The MCR data plane uses `io_uring` with `AF_PACKET` sockets.
The kernel copies each ingress packet into a userspace buffer from a `BufferPool`.
The buffer is wrapped in an `Arc<[u8]>`, so fan-out to many egress destinations needs no more copies.

A proposal was made to change to `PACKET_MMAP` (TPACKET_V3) or `IORING_OP_RECV_ZC`.
Each gives ingress without a copy from the kernel to userspace.

## Analysis

1. **The implementation is correct.**
   - **Mechanism:** `src/worker/unified_loop.rs` uses `opcode::Recv` with buffers from `src/worker/buffer_pool.rs`.
   - **The copy:** The kernel copies the packet data during the `recv` system call. This is the only data copy in the pipeline.
   - **Fan-out:** In userspace, the `Arc<[u8]>` prevents more copies for each fan-out factor (1 to N).
   - **Safety:** The drop of `ManagedBuffer` returns a buffer to the pool only when the last `Arc` reference is dropped. This is safe when one slow egress holds a buffer longer than the others.

2. **The zero-copy alternatives are complex.**
   - **Buffer lifetime:** `PACKET_MMAP` and `RECV_ZC` use ring buffers that the kernel owns. For fan-out, the worker must hold a ring slot until all egress operations for that packet complete.
   - **Head-of-line blocking:** One slow or congested egress destination holds its ring slot. If it holds enough slots, the ingress ring fills, and the kernel drops packets of all flows.
   - **Cost of a remedy:** One remedy copies the data out of the ring for fan-out, which removes the benefit. The other is a ring allocator with reference counts, which conflicts with how the kernel recycles the ring.

3. **The performance benefit is small.**
   - At the target speeds of 1 to 10 Gbps, one `memcpy` of about 1400 bytes costs little compared with the complexity of zero-copy buffer management. The `io_uring` batching already reduces the system call overhead, which is the primary bottleneck.

## Decision

Keep the `io_uring` and `BufferPool` implementation.

- **Reject `PACKET_MMAP`:** It uses older APIs. It needs a second polling model, which breaks the single event loop. It makes fan-out complex.
- **Defer `IORING_OP_RECV_ZC`:** Its design is cleaner than `PACKET_MMAP`. But it has the same buffer lifetime and head-of-line blocking problems for multicast fan-out, and it needs Linux 6.0 or later.

## Consequences

- **Benefit:** The architecture stays simple and has one event loop. A slow consumer cannot cause head-of-line blocking.
- **Cost:** Each ingress packet costs the CPU time of one memory copy.

## Correction (2026-10-16)

The analysis described code that did not exist. Nobody measured its performance premise below saturation.

- **There was a second copy.** From 2025-11-18 the receive completion built `Arc::from(&buffer[..])`. This allocated on the heap and copied every packet out of the pool buffer, which went back to the pool at once. Forward and encap allocated again for each packet. The drop of `ManagedBuffer` never waited for an egress operation.
- **io_uring did not batch receives.** Each packet completed a single-use `Recv`, and the worker armed a new one for each packet. With evenly spaced arrivals, each `Recv` found the socket empty and armed an internal poll (`io_arm_apoll`, 37% of the worker at 100k pps). Against a relay with one blocking `recv()` and one `send()` for each packet, the worker used 1.4 to 4.1 times the CPU for each packet (untraced).

The data plane was then changed:

- A single-shot io_uring poll tells when the capture socket is readable.
- One non-blocking `recvmmsg` reads up to 64 packets into the fixed buffers of the worker. The kernel's copy into those buffers is the only copy.
- The worker sends each copy with a non-blocking `send` or `sendmsg` directly from the buffer. A header for an output is built on the stack and sent in front of the packet.
- A copy whose socket buffer is full is dropped and counted (`egress_full_dropped`).
- There is no buffer pool.

With synchronous sends, the head-of-line argument against `PACKET_MMAP` no longer applies: a ring slot is free when its sends return.
At fan-out, the kernel send path (about 1 µs for each copy) costs more than the receive copy.

## Outcome (2026-12-18)

The capture socket now has a TPACKET_V2 receive ring (`PACKET_MMAP`, `src/worker/rx_ring.rs`).
The reasons for the rejection do not apply to the current data plane:

- **Buffer lifetime:** Sends are synchronous. The worker gives a slot back when it has sent the copies of its frame.
- **Polling model:** The same single-shot io_uring poll tells when the ring has frames. There is no second polling model.
- **Cost:** The ring removes the receive copy and the `recvmmsg` call. [PERFORMANCE_HISTORY.md](../PERFORMANCE_HISTORY.md) gives the measured effect.

TPACKET_V3 was measured and is not used.
It gives the worker blocks of frames when a block is full, or after a timeout of at least 1 ms.
At steady moderate rates it costs less, but it holds packets back by up to the timeout.
`IORING_OP_RECV_ZC` is still not used, because it serves TCP only.

For the current data plane, see [ARCHITECTURE.md](../ARCHITECTURE.md), section 4.
