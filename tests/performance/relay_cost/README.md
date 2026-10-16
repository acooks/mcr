# Relay cost harness

Measures what relaying a packet costs mcrd, beside two reference relays run
under the same harness:

- `naive`: one blocking `recv()` on an AF_PACKET socket and one `send()` per
  packet. The data plane exists to do better than this.
- `pollrelay`: a multishot io_uring poll on the capture socket, a
  non-blocking `recvmmsg` of up to 64 packets per wakeup into fixed buffers,
  and a direct `send()` per copy (`URING_POLL_SINGLE=1`: single-shot poll).
  It is the design mcrd's data plane follows, in about 90 lines.

Each trial sends ESP packets of 1300 bytes from a generator on a veth into
the relay, which republishes them as raw ESP to `RELAY_FANOUT` groups on a
dummy device. It reports the relay's CPU per input packet and, from perf, its
system calls, io_uring poll arms and context switches per input packet.
`MALLOC=1` adds a uprobe count of `malloc` calls.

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
