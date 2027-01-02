# MCR Operational Guide

This guide explains how to read the statistics that MCR writes to its log.
For faults and their fixes, see [TROUBLESHOOTING.md](./TROUBLESHOOTING.md).

## Where the Log Is

The supervisor writes its log to `stderr`. Each worker writes its log to a
pipe. The supervisor copies each worker line to its own `stderr` with the
prefix `[Worker <pid>]`.

A worker line is a JSON object. The statistics text is in the `message`
field:

```text
[Worker 4242] {"facility":"DataPlane","level":"Info","message":"[STATS] if=eth0 t_ms=10000 rx=6129022 ...","timestamp":"2026-01-01T12:00:10.000000000+00:00"}
```

Under systemd, `journald` keeps the log:

```bash
journalctl -u mcrd -f | grep STATS
```

If you send `stderr` to a file, rotate the file with a tool such as
`logrotate`.

A log message longer than 160 bytes is cut. A statistics line with very
large counters can lose its last fields.

## Link Failures

The supervisor logs one line when an interface of a rule goes down, and one line when it is up again:

```text
[2026-01-01 12:00:00.000] [Warning] [Supervisor] Interface 'eth0' is down: no packets are relayed from it or to it
[2026-01-01 12:00:05.000] [Info] [Supervisor] Interface 'eth0' is up again after 5.00 s
```

An interface is down when it is deleted, set down, or has no carrier, for example because the cable is out.
Use these lines to explain a gap in the packets that a receiver got.
The gap can be a little longer than the time in the log, because the relay needs a moment to start again.

- The kernel can report a loss of carrier up to about one second late, and can leave out a very short one.
- MCR logs changes only. An interface that is already down when MCR starts, or when you add its rule, can give no line.
- Interfaces that no rule uses give no lines.

## When a Worker Reports

Each worker logs a `[STATS]`, a `[STATS:DROP]` and a `[STATS:ENCAP]` line
every `MCR_STATS_INTERVAL_MS` milliseconds. The default is 10000 (10 s). See
[REFERENCE.md](./REFERENCE.md) for the environment variables.

- A worker logs only when a counter changed after its last report.
- All counters are totals from the start of the worker.
- `if` is the input interface of the worker.
- `t_ms` is the time from the start of the worker, in milliseconds.
- Each worker counts only its own packets. If an interface has more than one
  worker, add their counters.

With each report, the worker also sends its counters to the supervisor.
`mcrctl worker-stats` returns the latest report of each worker as JSON, with
the long counter names from the tables below. A worker that has not reported
has no row.

## The `[STATS]` Line

```text
[STATS] if=eth0 t_ms=10000 rx=6129022 tx=6129000 matched=6129000 not_matched=21 filtered=1 rx_err=0 tx_err=0 oversize=0 default_dropped=0
```

| Field | `worker-stats` name | Meaning |
| --- | --- | --- |
| `rx` | `packets_received` | Frames read from the capture socket. |
| `tx` | `packets_sent` | Copies sent. |
| `matched` | `rules_matched` | Packets that matched a rule. Each packet counts one time. |
| `not_matched` | `rules_not_matched` | UDP or ESP packets that matched no rule. |
| `filtered` | `packets_filtered` | Packets that are not UDP or ESP, or that have a header MCR cannot parse. |
| `rx_err` | `recv_errors` | Reads from the capture socket that failed. |
| `tx_err` | `send_errors` | Copies that failed for a reason other than a full egress socket. This includes an egress socket that the worker cannot set up. |
| `oversize` | `oversize_dropped` | Frames too long for a receive slot (longer than 1972 bytes). MCR drops them. |
| `default_dropped` | `rules_default_dropped` | Packets that matched a rule with no outputs. They also count in `matched`. |

The capture socket has a kernel filter. The filter passes only IPv4 frames
that the host did not send. It passes all multicast destinations, and a
unicast destination only if a rule names it. Other frames do not count in
`rx`.

A packet with three outputs adds 1 to `matched` and 3 to `tx` when all sends
succeed.

## The `[STATS:DROP]` Line

```text
[STATS:DROP] if=eth0 t_ms=10000 fragments=15 capture=0 oversize=0 egress_full=0
```

| Field | `worker-stats` name | Meaning |
| --- | --- | --- |
| `fragments` | `fragments_dropped` | IPv4 fragments that MCR dropped: no rule names their addresses, or the packet stayed incomplete. |
| `capture` | `capture_dropped` | Frames the kernel dropped because the queue of the capture socket was full. |
| `oversize` | `oversize_dropped` | The same counter as in `[STATS]`. |
| `egress_full` | `egress_full_dropped` | Copies dropped because the send buffer of the egress socket was full. |

MCR reassembles the fragments of a UDP or ESP datagram that a rule names, and
relays the complete datagram. `rx` counts each fragment and `matched` counts
the complete datagram.

Frames in `capture` did not get to the worker. They do not count in `rx`.

For a Forward output, `egress_full` also counts frames that the qdisc of the
output interface dropped. When MCR drops one copy, it still sends the other
copies of the packet.

## The `[STATS:ENCAP]` Line

```text
[STATS:ENCAP] if=eth0 t_ms=10000 encap=0 encap_mtu_drop=0 decap=0 decap_bad_shim=0
```

| Field | `worker-stats` name | Meaning |
| --- | --- | --- |
| `encap` | `encap_packets` | Packets that matched an encap rule. |
| `encap_mtu_drop` | `encap_mtu_dropped` | Encap copies not sent because the wrapped packet is larger than the MTU of the output interface. |
| `decap` | `decap_packets` | Wrapped datagrams that the worker unwrapped. |
| `decap_bad_shim` | `decap_bad_shim` | Wrapped datagrams dropped because the wrap header or the inner packet is not valid. |

These counters stay at 0 unless a client of the control socket adds encap or
decap rules. `mcrctl` has no command for these rules.

## Counters Only in `worker-stats`

| Name | Meaning |
| --- | --- |
| `bytes_received` | Bytes of the frames in `packets_received`, without oversize frames. |
| `bytes_sent` | Bytes sent. Republish counts payload bytes. Forward counts frame bytes. |
| `ttl_expired_dropped` | Forward copies dropped because the TTL decreased to 0, and [copies of PIM](./PROTOCOL_CAPABILITIES.md#the-ttl-of-a-copy) that came back or went through too many relays. |
| `stats_pipe_errors` | Reports that the worker could not deliver to the supervisor. |
| `rules_rejected` | Rules refused because the worker holds its maximum of 10000 rules. |
| `flow_counters_evicted` | Flow counters removed because the worker holds its maximum of 100000. |
| `egress_sockets_evicted` | Egress sockets closed because the worker holds its maximum of 10000. |
| `esp_not_matched_logged` | ESP packets without a rule that the worker logged. The worker logs the first 10. |

## Other Statistics Lines

At log level `debug`, each report also has one `[FLOW_STATS]` line for each
flow:

```text
[FLOW_STATS] 239.1.1.1:5000 packets=6129000 bytes=7845120000 pps=50000 bps=512000000
```

`mcrctl stats` returns the same flow counters, added across all workers.

For ESP packets to Forward outputs, each report has one `[FWD_ESP]` line for
each SPI, source and destination. `pkts` is the count of ESP packets that
Forward sent in the last interval, not a total. A copy that Forward drops
(for example, because the TTL decreased to 0, or because the send failed) is
not in `pkts`:

```text
[FWD_ESP] SPI=0000beef src=10.0.0.1 dst=239.1.1.1 pkts=50000
```

`SPI` is the SPI field of the ESP header. A UDP packet to a Forward output
does not make a `[FWD_ESP]` line.

## Final Lines

When a worker stops on request, it logs its totals in three lines:

```text
[STATS:Ingress FINAL] total: recv=6129022 matched=6129000 egr_sent=6129000 filtered=1 no_match=21 oversize=0 default_dropped=0 ttl_dropped=0
[STATS:Drop FINAL] total: fragments=15 capture=0 oversize=0 egress_full=0
[STATS:Egress FINAL] total: sent=6129000 submitted=6129000 ch_recv=6129000 errors=0 bytes=7845120000
```

These lines use other names for some counters:

| Final field | Periodic field or `worker-stats` name |
| --- | --- |
| `recv` | `rx` |
| `egr_sent`, `sent`, `submitted`, `ch_recv` | `tx` |
| `no_match` | `not_matched` |
| `ttl_dropped` | `ttl_expired_dropped` |
| `errors` | `tx_err` |
| `bytes` | `bytes_sent` |

`submitted` and `ch_recv` are always equal to `sent`. They stay in the line
for tools that read it.

A worker that stops because of an error does not log these lines.

## How to Read the Counters

Read the `[STATS]` and `[STATS:DROP]` lines together.

| What you see | What it means |
| --- | --- |
| `rx` does not increase | No frames get to the capture socket. |
| `not_matched` increases, `matched` does not | Packets arrive, but no rule matches them. |
| `capture` increases | The input is faster than the worker. The kernel drops the excess and the worker relays the remaining packets. |
| `egress_full` increases, `capture` does not | The worker keeps up with its input. One output is slower than the traffic sent to it. |
| `tx_err` increases | Sends fail. The log has `Send error: errno=N` lines. |
| `fragments` increases | Fragments arrive that no rule names, or fragments are lost before they get to MCR. |
| `oversize` increases | The input has frames longer than 1972 bytes. |

In normal operation `rx_err`, `tx_err`, `capture` and `egress_full` do not
increase. [TROUBLESHOOTING.md](./TROUBLESHOOTING.md) gives the causes and the
fixes.

## Many Outputs on One Port

MCR sends all copies of a packet at almost the same moment. If many outputs
are VLANs on one network port, the copies wait in the queue that Linux keeps
for that port (the qdisc). If the queue is full, Linux drops copies.

**Size:** The queue must hold the largest burst. The largest burst is the
number of packets that arrive together, times the number of outputs. For
example, a video frame of 107 packets to 50 outputs is 5350 packets.

**Default sizes:** `fq_codel` holds 10240 packets. `pfifo_fast` holds the
`txqueuelen` of the interface, usually 1000 packets. To see which one the port
has, use `tc qdisc show dev eth1`.

**Drops:** `tc -s qdisc show dev eth1` shows them as `dropped`.

- For a Forward output, MCR also counts them in `egress_full`.
- For a Republish or Encap output, the kernel does not tell MCR about them.
  MCR counts these copies as sent, in `tx`.

**Delay:** A larger queue does not make the port faster. The example above
takes about 60 ms on a 1 Gbit/s port.

In a test with this example on a virtual port of 1 Gbit/s, each queue with
1000 packets lost part of each large frame. The defaults of `fq_codel` lost
nothing, and most small packets did not wait for the large frame. The test did
not include a physical network card, which has more queues of its own.
