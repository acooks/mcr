#!/bin/bash
# One relay cost trial: ESP packets from a generator on a veth into a relay,
# republished as raw ESP to RELAY_FANOUT groups on a dummy device. Prints the
# relay's CPU per input packet and the rate the generator achieved (gen_pps).
# INSNS=1 adds the instructions and cycles it
# spends per input packet in user space and in the kernel, from hardware
# counters, which add nothing to its system calls and move little with host
# load. DROPS=1 (mcrd) adds the worker's capture and egress drop counts.
# COUNTS=1 adds its system calls, io_uring poll
# arms and context switches per input packet, counted by perf. Counting
# traces every system call and adds its own cost to each, so the CPU of a
# counted trial is not comparable with an uncounted one.
#
# Run as root in a network namespace of its own:
#   sudo unshare --net ./run.sh <relay> <rate> <count>
# <relay>: path to mcrd, or `naive` / `pollrelay` (built from this crate).
# <rate>: packets/s, 0 for as fast as the generator goes.
# env: BENCH_BATCH (1: evenly spaced, the default; 64: bursts of 64),
#      RELAY_FANOUT (outputs per packet, default 1), MALLOC=1 (count malloc
#      calls in the relay with a uprobe; implies COUNTS), RULE=forward|encap (mcrd only: the
#      Forward or encap egress instead of Republish), PROF=<file> (also record a call
#      graph of the relay; PROF_EVENT=instructions:u samples that event instead
#      of cycles), MROUTE=1 (a route for the output groups on the output
#      device, so the kernel caches the route of each send), INSNS=1, RELAY_CPU / GEN_CPU (default 5 / 7).
set -e
RELAY=$1 RATE=$2 COUNT=$3
FAN=${RELAY_FANOUT:-1} RCPU=${RELAY_CPU:-5} GCPU=${GEN_CPU:-7}
D=$(cd "$(dirname "$0")" && pwd)
BIN=$D/target/release
[ -x "$BIN/generator" ] || { echo "build first: cargo build --release in $D" >&2; exit 1; }
ip link set lo up
ip link add g0 type veth peer name m0
ip addr add 10.88.0.1/24 dev g0; ip addr add 10.88.0.2/24 dev m0
ip link set g0 up; ip link set m0 up
ip link add bench0 type dummy; ip addr add 10.77.0.1/24 dev bench0; ip link set bench0 up
[ -n "$MROUTE" ] && ip route add 239.9.9.0/24 dev bench0
T=$(mktemp -d /tmp/relay-cost.XXXXXX); chmod 755 "$T"
cleanup() { [ -n "$PERF" ] && kill -INT "$PERF" 2>/dev/null; [ -n "$R" ] && kill "$R" 2>/dev/null; rm -rf "$T"; }
trap cleanup EXIT

pids() { echo "$1"; for c in $(pgrep -P "$1"); do pids "$c"; done; }
case $RELAY in
  naive|pollrelay)
    RELAY_FANOUT=$FAN taskset -c "$RCPU" "$BIN/$RELAY" m0 239.1.2.3 bench0 10.77.0.1 239.9.9.10 &
    R=$! W=$R EXE=$BIN/$RELAY ;;
  *)
    OUT=$(for i in $(seq 0 $((FAN - 1))); do echo -n "{ interface: \"bench0\", group: \"239.9.9.$((10 + i))\", port: 1 }, "; done)
    EGRESS=""
    case ${RULE:-republish} in
      forward) EGRESS=', egress: "forward"' ;;
      encap) ip neigh add 10.77.0.2 lladdr 02:00:00:00:00:02 nud permanent dev bench0
             OUT='{ interface: "bench0", group: "10.77.0.2", port: 45000 }, '
             EGRESS=', egress: { encap: { vni: 42 } }' ;;
    esac
    cat > "$T/c.json5" <<J
{ pinning: { "m0": [$RCPU] }, rules: [ { name: "r",
  input: { interface: "m0", group: "239.1.2.3", port: 0, protocol: "esp" }, outputs: [ $OUT ]$EGRESS } ] }
J
    SI=60000; [ -n "$DROPS" ] && SI=500
    MCR_STATS_INTERVAL_MS=$SI "$RELAY" supervisor --config "$T/c.json5" --interface m0 \
      --num-workers 1 --control-socket-path "$T/s.sock" > "$T/log" 2>&1 &
    R=$! EXE=$(readlink -f "$RELAY")
    sleep 1.5
    W=""
    for p in $(pids $R); do [ "$p" != "$R" ] && grep -qa m0 /proc/$p/cmdline 2>/dev/null && W=$p; done
    [ -n "$W" ] || { cat "$T/log" >&2; exit 1; } ;;
esac
sleep 0.5

EVENTS=syscalls:sys_enter_io_uring_enter,syscalls:sys_enter_recvmmsg,syscalls:sys_enter_recvfrom,syscalls:sys_enter_sendto,syscalls:sys_enter_sendmsg,context-switches
[ -n "$MALLOC" ] && COUNTS=1
if [ -n "$MALLOC" ]; then
  # A static musl mcrd has malloc in the binary itself; otherwise libc's.
  LIB=$EXE; nm -D "$EXE" 2>/dev/null | grep -q " U malloc" && LIB=$(ldd "$EXE" | awk '/libc\.so/ {print $3}')
  perf probe -q -d probe_relay:malloc 2>/dev/null || true
  perf probe -q -x "$LIB" --add 'probe_relay:malloc=malloc' 2>/dev/null
  EVENTS=$EVENTS,probe_relay:malloc
fi
tx() { ip -s -j link show bench0 | python3 -c 'import json,sys; print(json.load(sys.stdin)[0]["stats64"]["tx"]["packets"])'; }
ut() { read -r -a f < /proc/$W/stat; echo "${f[13]} ${f[14]}"; }
: > "$T/pstat"
[ -n "$INSNS" ] && [ -z "$COUNTS" ] && { perf stat -x, -e instructions:u,instructions:k,cycles:u,cycles:k -p "$W" -o "$T/pstat" > /dev/null 2>&1 & PERF=$!; }
[ -n "$COUNTS" ] && { perf stat -x, -e "$EVENTS" -e io_uring:io_uring_submit_req --filter 'opcode == 6' -p "$W" -o "$T/pstat" > /dev/null 2>&1 & PERF=$!; }
[ -n "$PROF" ] && { perf record -q -g ${PROF_EVENT:+-e "$PROF_EVENT"} -p "$W" -o "$PROF" > /dev/null 2>&1 & REC=$!; }
[ -n "$COUNTS$INSNS$PROF" ] && sleep 0.5
# LAT=1: record both interfaces with kernel timestamps (on CPU LAT_CPU,
# default 9) and print the relay's delay; see latency.py.
if [ -n "$LAT" ]; then
  taskset -c "${LAT_CPU:-9}" tcpdump -Z root -i any -nn -q -B 65536 --time-stamp-precision=nano \
    -s 96 -w "$T/lat.pcap" 'ip proto 50' 2> "$T/td.err" & TD=$!
  sleep 1
fi
read -r u0 s0 < <(ut); t0=$(tx); g0=$(date +%s%N)
BENCH_SEQ=$LAT BENCH_DEV=g0 BENCH_SRC=10.88.0.1 BENCH_DST=239.1.2.3:0 BENCH_RATE=$RATE \
  taskset -c "$GCPU" "$BIN/generator" esp send pool 0 "$COUNT" 1300 > "$T/gen"
g1=$(date +%s%N)
GEN_ERRS=$(grep -oE 'errs=[0-9]+' "$T/gen" | cut -d= -f2)
sleep 0.5
LATENCY=""
if [ -n "$LAT" ]; then
  kill -INT "$TD"; wait "$TD" 2>/dev/null
  grep -qE '(^| )0 packets dropped by kernel' "$T/td.err" || LATENCY="tcpdump_dropped "
  idx() { ip -o link show "$1" | cut -d: -f1; }
  LATENCY+=$(python3 "$D/latency.py" "$T/lat.pcap" "$(idx g0)" "$(idx bench0)")
fi
# DROPS=1 (mcrd only): stats every 500 ms, and the worker's drop counters
# from its last report after the run.
DROPCOUNTS=""
if [ -n "$DROPS" ] && [ -f "$T/log" ]; then
  sleep 0.6
  DROPCOUNTS=$(grep -a 'STATS:DROP' "$T/log" | tail -1 | grep -oE '(capture|egress_full)=[0-9]+' | tr '\n' ' ')
fi
read -r u1 s1 < <(ut); t1=$(tx)
[ -n "$PERF" ] && { kill -INT $PERF; wait $PERF 2>/dev/null || true; PERF=""; }
[ -n "$REC" ] && { kill -INT $REC; wait $REC 2>/dev/null || true; }
[ -n "$MALLOC" ] && perf probe -q -d probe_relay:malloc 2>/dev/null
python3 - "$T/pstat" <<PY
import re, sys
hz = $(getconf CLK_TCK)
copies = $t1 - $t0
inputs = max(copies // $FAN, 1)

cpu = (($u1 - $u0) + ($s1 - $s0)) * 1e9 / hz / inputs
counts = {}
# io_uring_submit_req is filtered to opcode 6, IORING_OP_POLL_ADD.
# A hybrid CPU names a hardware event once per core type (cpu_core/cycles/u).
def name(e):
    e = re.sub(r'^cpu_\w+/(\w+)/(\w)$', r'\1:\2', e)
    return e if e.split(':')[0] in ('instructions', 'cycles') else \
        e.split(':')[-1].replace('sys_enter_', '').replace('io_uring_submit_req', 'poll_add')
for line in open(sys.argv[1]):
    f = line.strip().split(',')
    if len(f) > 2 and f[0].replace('.', '').isdigit():
        counts[name(f[2])] = counts.get(name(f[2]), 0) + int(float(f[0]))
    elif len(f) > 2 and f[0] == '<not counted>':
        counts.setdefault(name(f[2]), 0)
per = ' '.join(f'{k}={v / inputs:.2f}' for k, v in sorted(counts.items()))
# A send the generator saw fail never reached the relay.
print(f'relay=$(basename "$RELAY") fanout=$FAN batch=${BENCH_BATCH:-1} rate=$RATE sent=$((COUNT - ${GEN_ERRS:-0})) '
      f'relayed={copies} cpu_ns_per_pkt={cpu:.0f} gen_pps={$COUNT * 1e9 / max($g1 - $g0, 1):.0f} $DROPCOUNTS $LATENCY per_pkt: {per}')
PY
