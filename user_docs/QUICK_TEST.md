# Quick Performance Test

This test sends a stream of packets through two MCR instances and checks how many packets each instance relays.

## Run the Test

```bash
just test-performance
```

The recipe builds the release binaries and runs `tests/topologies/baseline_test.sh` with `sudo`.

The script creates a network namespace and deletes it at the end.
In the namespace, `mcrgen` sends packets to the first instance, MCR-1.
MCR-1 relays them to MCR-2, and MCR-2 relays them to the loopback interface.
Each instance runs one worker.

By default, `mcrgen` sends 100000 packets of 1400 bytes at 100000 packets per second.
To change these values, set environment variables:

```bash
SEND_RATE=200000 PACKET_COUNT=400000 just test-performance
```

| Variable | Default | Meaning |
| :------- | :------ | :------ |
| `SEND_RATE` | `100000` | Packets per second |
| `PACKET_COUNT` | `100000` | Number of packets |
| `PACKET_SIZE` | `1400` | Packet size in bytes |

You can also run the script directly with `sudo`.
It then accepts `--rate`, `--packets`, and `--profiling`, which records the system with `perf` to `/tmp/mcr.perf.data`.

The test needs no kernel tuning.
It runs as root, and MCR then sets its capture queue size without regard to `net.core.rmem_max`.

## Pass Conditions

After the traffic, the script stops the two instances and reads their final statistics lines.

| Value | Pass condition |
| :---- | :------------- |
| MCR-1 `matched` | At least 80% of the packets sent |
| MCR-1 `sent` | Within 5% of MCR-1 `matched` |
| MCR-2 `matched` | At least 80% of the packets sent |

The 80% limit applies to rates up to 100000 packets per second.
The limit is 70% for higher rates, and 60% when the environment variable `CI` is `true`.

The script prints `=== BASELINE TEST PASSED ===` and exits with status 0 when all conditions pass.
If a condition fails, it prints `=== BASELINE TEST FAILED ===` and exits with status 1.

## Read the Output

For each instance, the script prints the two final lines that the worker logs when it stops:

```text
[STATS:Ingress FINAL] total: recv=X matched=X egr_sent=X filtered=X no_match=X oversize=X default_dropped=X ttl_dropped=X
[STATS:Egress FINAL] total: sent=X submitted=X ch_recv=X errors=X bytes=X
```

| Field | Meaning |
| :---- | :------ |
| `recv` | Frames that the worker read from its capture socket |
| `matched` | Packets that matched a rule |
| `egr_sent`, `sent` | Copies sent |
| `filtered` | Frames that are not IPv4 UDP or ESP, or that do not parse |
| `no_match` | Valid packets that matched no rule |
| `oversize` | Frames longer than 1972 bytes. The worker drops them. |
| `default_dropped` | Packets that matched a rule with no outputs |
| `ttl_dropped` | Copies that were not sent because of their TTL: in Forward mode at 0, and [copies of PIM](./PROTOCOL_CAPABILITIES.md#the-ttl-of-a-copy) |
| `submitted`, `ch_recv` | Always equal to `sent` |
| `errors` | Sends that failed for a reason other than a full egress socket |
| `bytes` | Bytes sent |

In a good run, `oversize` and `errors` are 0, and `sent` equals `matched` on MCR-1.

The complete logs are in `/tmp/mcr1.log` and `/tmp/mcr2.log`.
Each log also contains a `[STATS:Drop FINAL]` line, which the script does not print:

```text
[STATS:Drop FINAL] total: fragments=X capture=X oversize=X egress_full=X
```

The [Operational Guide](./OPERATIONAL_GUIDE.md) explains these counters and the periodic `[STATS]` lines.

## Troubleshooting

If `matched` is low, read the `[STATS:Drop FINAL]` line in each log:

```bash
grep 'STATS:Drop FINAL' /tmp/mcr1.log /tmp/mcr2.log
```

- `capture` counts frames that the kernel dropped because the capture socket's queue was full. The worker did not keep up with its input.
- `egress_full` counts copies that the worker dropped because an egress socket was full. The output did not keep up.

Stop other load on the host, or decrease the rate, and run the test again.
