# MCR Operational Guide

This guide explains how to monitor the Multicast Relay (MCR) application, understand its statistical output, and diagnose common operational issues.

## Table of Contents

- [Monitoring MCR](#monitoring-mcr)
- [Understanding the Statistics Output](#understanding-the-statistics-output)
  - [Traffic Statistics](#traffic-statistics)
  - [Drop Statistics](#drop-statistics)
- [Troubleshooting & Common Scenarios](#troubleshooting--common-scenarios)
  - [Healthy Operation (At Capacity)](#healthy-operation-at-capacity)
  - [Egress Path Failure](#egress-path-failure)
  - [No Matching Rules](#no-matching-rules)

## Monitoring MCR

MCR is designed for "at-a-glance" observability. All key metrics are regularly printed to the console (or log file) as structured, single-line messages. For most use cases, monitoring the application is as simple as using `tail -f` on the log output.

```bash
# Example: Watch MCR's live statistics
tail -f /var/log/mcr.log | grep STATS
```

## Understanding the Statistics Output

Each worker logs a `[STATS]`, a `[STATS:DROP]` and a `[STATS:ENCAP]` line every
`MCR_STATS_INTERVAL_MS` (10 s by default), when its counters have changed.
All counters are totals since the worker started.

### Traffic Statistics

**Example:**
`[STATS] if=eth0 t_ms=10000 rx=6129022 tx=6129000 matched=6129000 not_matched=21 filtered=1 rx_err=0 tx_err=0 oversize=0 default_dropped=0`

- **`rx`**: raw frames the worker read from the interface's `AF_PACKET` capture socket. Frames the kernel dropped at a full capture queue never reach it; they count in `capture`.
- **`tx`**: copies sent. One packet relayed to several outputs counts once per output.
- **`matched`**: received packets that matched a forwarding rule.
- **`not_matched`**: valid UDP or ESP packets that matched no rule. Expected when the network carries other traffic you do not relay.
- **`filtered`**: frames that are not IPv4 UDP or ESP, or do not parse as such (ARP, IPv6, a malformed header). A high number may indicate non-IP traffic on the network.
- **`rx_err`**, **`tx_err`**: receive and send failures other than the drops below. Both **should be 0** in a healthy system.
- **`oversize`**: frames longer than a receive buffer (2048 bytes), dropped rather than relayed short.
- **`default_dropped`**: packets dropped by a default-drop rule.

On shutdown each worker also logs `[STATS:Ingress FINAL]`,
`[STATS:Egress FINAL]` and `[STATS:Drop FINAL]` totals. In the Egress line,
`submitted` and `ch_recv` always equal `sent`, since sends are synchronous;
they stay for the tools that parse it.

### Drop Statistics

**Example:**
`[STATS:DROP] if=eth0 t_ms=5000 fragments=15 capture=0 oversize=0 egress_full=0`

- **`capture`**: frames the kernel dropped because the capture socket's queue was full: the worker could not keep up with its input. This is the primary indicator of **overload**.
- **`egress_full`**: copies dropped because one output's socket send buffer was full, or, for a Forward output, because its qdisc dropped the frame: that output is slower than the traffic sent to it. The packet's other copies still go.
- **`oversize`**: as above.
- **`fragments`**: IPv4 fragments received and dropped. MCR does not relay fragments and reassembles only ESP datagrams an ESP rule matches, so any other datagram larger than the input link's MTU is never relayed; each of its fragments counts here. On shutdown the total is logged as `[STATS:Drop FINAL] total: fragments=N`.

## Troubleshooting & Common Scenarios

Read the `[STATS]` and `[STATS:DROP]` lines together.

### Healthy Operation (At Capacity)

**Scenario:** You are intentionally sending more traffic than MCR can handle.

```text
[STATS] if=eth0 ... rx=800 tx=800 matched=800 ... tx_err=0 ...
[STATS:DROP] if=eth0 ... capture=200 ... egress_full=0
```

**Interpretation:**

- **`capture > 0`**: expected when the input exceeds what the worker can relay. The kernel drops the excess in the capture socket's queue, and the worker relays the rest at its full rate.
- **`tx_err = 0`** and **`egress_full = 0`**: every copy the worker relayed was sent.

### Egress Path Failure

**Scenario:** The network downstream of MCR is having problems (e.g., a saturated link, a disconnected cable).

```text
[STATS] if=eth0 ... rx=800 tx=750 matched=800 ... tx_err=0 ...
[STATS:DROP] if=eth0 ... capture=0 ... egress_full=50
```

**Interpretation:**

- **`capture = 0`, `egress_full > 0`**: the worker keeps up with its input; an output (or the network behind it) does not take what is sent to it, and copies to it are dropped. The packet's other copies still go.
- **`tx_err > 0`**: sends that failed for another reason (no route, a refused destination). This points to a problem outside MCR, in the downstream network or the kernel's configuration.

### No Matching Rules

**Scenario:** MCR is running, but no traffic is being forwarded.

```text
[STATS] if=eth0 ... rx=1000 tx=0 matched=0 not_matched=1000 ...
```

**Interpretation:**

- **`matched = 0` and `not_matched > 0`**: This is a configuration issue. Packets are arriving at the MCR host, but their destination multicast group and/or port do not match any of the forwarding rules you have configured.
- **Action:** Use the `mcrctl list` command to verify your rules and compare them against the source traffic.

## Log Management

MCR logs to `stdout` (standard output) by default. When running via systemd, these logs are captured by `journald`.

**Viewing Logs:**

```bash
journalctl -u mcrd -f
```

**Log Rotation:**
Since `journald` handles rotation automatically, no additional configuration is required. If you redirect output to a file manually, ensure you use a tool like `logrotate` to prevent disk exhaustion.
