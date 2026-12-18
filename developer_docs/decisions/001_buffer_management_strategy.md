# ADR 001: Data Plane Buffer Management Strategy

- **Status:** Superseded 2026-12-18: the capture socket now has a `PACKET_MMAP`
  receive ring (see Outcome). Analysis corrected 2026-10-16 (see Correction).
- **Date:** 2025-12-03
- **Subject:** Zero-copy ingress (`PACKET_MMAP`, `IORING_OP_RECV_ZC`) compared with the implementation of that date.

The Context, Analysis, Decision and Consequences sections record the decision of 2025-12-03. They do not describe the current code. The Correction section does.

## Context

The MCR data plane uses `io_uring` with `AF_PACKET` sockets. The kernel copies each ingress packet into a userspace buffer from a `BufferPool`. The buffer is wrapped in an `Arc<[u8]>`, so that fan-out to many egress destinations needs no more copies.

A proposal was made to change to `PACKET_MMAP` (TPACKET_V3) or `IORING_OP_RECV_ZC`. Each gives ingress without a copy from the kernel to userspace.

## Analysis

1. **The implementation is correct.**
   - **Mechanism:** `src/worker/unified_loop.rs` uses `opcode::Recv` with buffers from `src/worker/buffer_pool.rs`.
   - **The copy:** The kernel copies the packet data during the `recv` system call. This is the only data copy in the pipeline.
   - **Fan-out:** In userspace, the `Arc<[u8]>` prevents more copies for each fan-out factor (1 to N).
   - **Safety:** The drop implementation of `ManagedBuffer` returns a buffer to the pool only when the last `Arc` reference is dropped. This is safe when one slow egress holds a buffer longer than the others.

2. **The zero-copy alternatives are complex.**
   - **Buffer lifetime:** `PACKET_MMAP` and `RECV_ZC` use ring buffers that the kernel owns. For fan-out, the worker must hold a reference on a ring slot until all egress operations for that packet complete.
   - **Head-of-line blocking:** One slow or congested egress destination holds its ring slot. If it holds sufficient slots, the ingress ring fills, and the kernel drops packets of all flows.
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

The analysis described code that did not exist. Its performance premise was never measured below saturation.

- **There was a second copy.** From 2025-11-18 the receive completion built `Arc::from(&buffer[..])`. This is a heap allocation and a copy of every packet out of the pool buffer. The pool buffer went back to the pool immediately. Forward and encap allocated again for each packet. The drop of `ManagedBuffer` never waited for an egress operation.
- **io_uring did not batch receives.** Each packet completed a single-use `Recv`, and the worker armed a new one for every packet. With evenly spaced arrivals, each `Recv` found the socket empty and armed an internal poll (`io_arm_apoll`, 37% of the worker at 100k pps). The comparison was a relay that does one blocking `recv()` and one `send()` for each packet. The worker cost 1.4 to 4.1 times the CPU for each packet (untraced).

The data plane now works as follows:

- A single-shot io_uring poll reports when the capture socket is readable.
- One non-blocking `recvmmsg` reads up to 64 packets into the fixed buffers of the worker. The kernel's copy into those buffers is the only copy.
- Each output gets a non-blocking `send` or `sendmsg` directly from the buffer. The worker builds a header that an output needs on the stack and sends it gathered in front of the packet.
- A copy whose socket buffer is full is dropped and counted (`egress_full_dropped`).
- There is no buffer pool.

The head-of-line argument against `PACKET_MMAP` is no longer correct as written. Sends are synchronous, so a ring slot would be free when its sends return. This has not been measured. At fan-out, the kernel send path (about 1 µs for each copy) costs more than the receive copy.

For the current data plane, see [ARCHITECTURE.md](../ARCHITECTURE.md), section 4.

## Outcome (2026-12-18)

The capture socket now has a TPACKET_V2 receive ring (`PACKET_MMAP`). The
reasons for the rejection do not apply to the current data plane:

- **Buffer lifetime:** sends are synchronous, so a slot is free when the
  copies of its frame are sent. The worker gives it back then.
- **Polling model:** the ring is polled with the same single-shot io_uring
  poll as before. There is no second polling model.
- **Cost:** reading from the ring removes the copy and the `recvmmsg` call.
  For the measured effect, see [PERFORMANCE.md](../PERFORMANCE.md).

TPACKET_V3 was measured too, and is not used. It gives the worker blocks of
frames, when a block is full or after a timeout of at least 1 ms. At steady
moderate rates it costs less, but it holds packets back by up to the timeout.
`IORING_OP_RECV_ZC` is still not used: it serves TCP only.
