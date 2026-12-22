# Relay cost harness

This harness measures the cost of one relayed packet for `mcrd`, and for two reference relays in `src/bin/`:

- `naive`: one blocking `recv()` on an AF_PACKET socket and one `send()` for each packet. The data plane must cost less than this.
- `pollrelay`: a multishot io_uring poll on the capture socket. At each wakeup, a non-blocking `recvmmsg` reads up to 64 packets into fixed buffers, and `send()` sends each copy. `URING_POLL_SINGLE=1` makes the poll single-shot, as in `mcrd`.

## One trial

[run.sh](run.sh) sends ESP packets of 1300 bytes from a generator on a veth into the relay.
The relay republishes them as raw ESP to `RELAY_FANOUT` groups on a dummy device.
The script prints the CPU time of the relay for each input packet, from `/proc/<pid>/stat`.
At 100 ticks a second, one tick over 50,000 packets is 200 ns a packet.
It also prints `gen_pps`, the rate that the generator got.
The header of `run.sh` gives the arguments and all variables. These options are off by default:

| Variable | Effect |
| --- | --- |
| `INSNS=1` | Instructions and cycles for each input packet, user and kernel, from hardware counters. These change much less with host load than CPU time. Ignored with `COUNTS` or `MALLOC`: perf counts one set at a time. |
| `COUNTS=1` | System calls, io_uring poll arms and context switches for each input packet, from perf. Tracing adds cost to each system call, so do not compare CPU time between counted and uncounted trials. |
| `MALLOC=1` | Also counts `malloc` calls with a uprobe. Sets `COUNTS`. |
| `MROUTE=1` | Adds a route for the output groups on the output device, so that the kernel keeps the route object of each send. |
| `RULE=forward` or `encap` | `mcrd` only: the Forward or encap egress instead of Republish. |
| `PROF=<file>` | Also records a call graph. `PROF_EVENT` selects the event. |
| `DROPS=1` | `mcrd` only: stats every 500 ms. Prints `capture=` (kernel drops at the capture socket) and `egress_full=` from the last worker report. |
| `LAT=1` | The delay through the relay (see below). |

With `LAT=1`, `tcpdump` on CPU `LAT_CPU` (default 9) records both interfaces with kernel timestamps.
The generator writes a sequence number into each packet (`BENCH_SEQ`).
[latency.py](latency.py) matches each packet to its last copy and prints percentiles in microseconds.
In `n=X of Y`, X is the matched packets and Y is the packets that tcpdump saw at the input.
The capture adds work to each send, so do not use `LAT` with `INSNS` or `PROF`.

## Arrival shape

`BENCH_BATCH=1` (default) spaces the packets evenly. `BENCH_BATCH=64` sends bursts of 64.
A relay that arms a receive for each packet costs little under bursts, because each wakeup finds many packets.
It costs much more when packets arrive one at a time, as most real traffic below line rate does.
Throughput at saturation does not show the cost of one packet.
Report both shapes, and the reference relays next to `mcrd`.

## Running

Root is necessary for the network namespace, the AF_PACKET sockets, CPU pinning and perf.
`RELAY_CPU` and `GEN_CPU` (default 5 and 7) pin the relay and the generator. Use two idle cores of the same type.

```sh
cargo build --release                        # in this directory
sudo unshare --net ./run.sh <path/to/mcrd> 10000 50000
sudo ./matrix.sh <path/to/mcrd> [other mcrd builds...]
python3 summarise.py results.txt
```

[matrix.sh](matrix.sh) adds its trials to `results.txt`. Its header gives the trials.

## Comparing two commits

```sh
./compare.sh <old-rev> <new-rev> <outdir>    # calls sudo for each trial
```

[compare.sh](compare.sh) builds `mcrd` from each commit, with the toolchain that the commit pins.
Then it measures the cost for each packet (`INSNS=1`), a profile, the delivery rate with drop counts (`DROPS=1`) and the delay (`LAT=1`).
At the end it runs `tests/topologies/baseline_test.sh` from each commit.
The header gives the rates, fan-outs and trial counts. A full run takes about 75 minutes.
`compare_summary.py` writes the summary to `<outdir>/summary.txt`.

## The highest rate with no loss, and delay under load

```sh
./reserve.sh 4-7 ./campaign.py <mcrd> <results file>    # calls sudo
./report.py <results file> [plot directory]
```

[reserve.sh](reserve.sh) keeps all other programs off the CPUs of the relay and the generator while a command runs, with an isolated cpuset partition (cgroup v2). Without it, other programs cause loss, and the rates vary by a factor of 5. Name whole cores: the hardware threads that share a core with `RELAY_CPU` and `GEN_CPU` must be in the list.

[capacity.py](capacity.py) measures one setup: the highest rate that one worker relays with no loss, or the delay at given rates.

[campaign.py](campaign.py) runs it for UDP and ESP, two packet sizes, three fan-outs and three egress setups, then for the delay at 10% to 90% of the highest rate. This takes about 45 minutes. Start it again with the same results file to continue a stopped run.

[report.py](report.py) prints the tables, reports the setups whose rounds do not agree, and draws the plots in [developer_docs/images/](../../../developer_docs/images/).

## Comparing the send paths

```sh
./send_path.sh <old mcrd> <new mcrd> <outdir>    # calls sudo for each trial
```

[send_path.sh](send_path.sh) measures two builds with Republish, Republish with a multicast route, and Forward.
A full run takes about 17 minutes.

[send_micro.sh](send_micro.sh) measures one send with no relay ([send_micro.c](send_micro.c)): each socket type and system call, with and without a multicast route. It takes about one minute.

## Results

[PERFORMANCE.md](../../../developer_docs/PERFORMANCE.md) uses `2026-12-22-capacity`. [PERFORMANCE_HISTORY.md](../../../developer_docs/PERFORMANCE_HISTORY.md) discusses the others:

- `results/2026-12-18/`: io_uring compared with recvmmsg. This run came before the drop counts and the delay step.
- `results/2026-12-18-ring/`: recvmmsg compared with the receive ring.
- `results/2026-12-18-experiments/`: the experiments that chose the receive ring (see its README).
- `results/2026-12-22-send-path/`: the send paths. `micro.txt` is the output of `send_micro.sh`.
- `results/2026-12-22-capacity/`: the highest rates with no loss, the delay under load (`campaign.txt`, from `campaign.py`), and the comparison of two ring sizes.
