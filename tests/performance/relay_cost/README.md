# Relay cost harness

Measures what relaying a packet costs mcrd, beside two reference relays run
under the same harness:

- `naive`: one blocking `recv()` on an AF_PACKET socket and one `send()` per
  packet. The data plane exists to do better than this.
- `pollrelay`: a multishot io_uring poll on the capture socket, a
  non-blocking `recvmmsg` of up to 64 packets per wakeup into fixed buffers,
  and a direct `send()` per copy, in about 90 lines. `URING_POLL_SINGLE=1`
  makes the poll single-shot, which is what mcrd's data plane does.

Each trial sends ESP packets of 1300 bytes from a generator on a veth into
the relay, which republishes them as raw ESP to `RELAY_FANOUT` groups on a
dummy device. It reports the relay's CPU per input packet, from `/proc/<pid>/stat` ticks
(at 100 ticks a second over 50,000 packets, one tick is 200 ns a packet).
Options, all off by default:

- `COUNTS=1`: from perf, its system calls, io_uring poll arms and context
  switches per input packet. Tracing adds its own cost to every system call,
  so a counted trial's CPU is not comparable with an uncounted one.
- `INSNS=1`: instructions and cycles per input packet, user and kernel, from
  hardware counters. These move far less with host load than CPU time does.
  Ignored when `COUNTS` or `MALLOC` is set: one perf counts at a time.
- `MALLOC=1`: a uprobe count of `malloc` calls (implies `COUNTS`).
- `RULE=forward|encap` (mcrd only): the Forward or encap egress instead of
  Republish.
- `PROF=<file>`: also record a call graph (`PROF_EVENT` picks the event).
- `DROPS=1` (mcrd only): stats every 500 ms, and the worker's `capture=`
  (kernel drops at the capture socket) and `egress_full=` counts from its
  last report.
- `LAT=1`: the relay's delay. `tcpdump` (on `LAT_CPU`, default 9) records
  both interfaces with kernel timestamps, the generator writes a number
  into each packet (`BENCH_SEQ`), and `latency.py` matches each packet to
  its last copy and prints percentiles in microseconds (`n` matched of the
  packets tcpdump saw). The capture adds work to the relay's sends, so do
  not combine it with `INSNS` or `PROF`.

## The arrival shape matters

`BENCH_BATCH=1` (the default) spaces every packet evenly; `BENCH_BATCH=64`
sends bursts of 64 per pacing tick. A relay that arms a receive per packet
looks cheap under bursts, because each wakeup finds many packets queued, and
expensive when packets arrive one at a time, as most real traffic below line
rate does. Saturation throughput says nothing about per-packet cost. Report
both shapes, and the reference relays beside mcrd.

## Running

```sh
cargo build --release                       # in this directory
sudo unshare --net ./run.sh <path/to/mcrd> 10000 50000
sudo ./matrix.sh <path/to/mcrd> [other mcrd builds...]
python3 summarise.py results.txt
```

Root is needed for the network namespace, the AF_PACKET sockets, CPU
pinning and perf. The relay and generator are pinned to `RELAY_CPU` and
`GEN_CPU` (default 5 and 7); pick two idle cores of the same type.

## Comparing two commits

```sh
./compare.sh <old-rev> <new-rev> <outdir>    # calls sudo for each trial
python3 compare_summary.py <outdir>
```

`compare.sh` builds both commits, then measures cost per packet with
hardware counters, records a profile of each build, measures delivery at
100k to 500k packets/s and at saturation with mcrd's drop counts, measures
the delay through each relay (`LAT=1`), and runs each build's own
`tests/topologies/baseline_test.sh`. It takes about 75 minutes. Each build
uses the toolchain its commit pins. Each `run.sh`
line also records `gen_pps`, the rate the generator achieved. The results of
2026-12-18 are in `results/2026-12-18/` and are discussed in
[developer_docs/PERFORMANCE.md](../../../developer_docs/PERFORMANCE.md).
