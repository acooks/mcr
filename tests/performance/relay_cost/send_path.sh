#!/usr/bin/env bash
# The cost of a copy on each send path. Run as a user with sudo.
#
#   ./send_path.sh <old mcrd> <new mcrd> <outdir>
#
# Relays, alternating trial by trial: the old build, the new build, the new
# build with a multicast route on the output device (MROUTE=1, "route"), the
# Forward egress of both builds ("fwd-old", "fwd-new"), and the reference relays.
# 1. cost.txt: INSNS=1, fan-out 1 and 8, 50k packets/s evenly spaced and in
#    bursts, and saturation. COST_TRIALS rounds (default 5).
# 2. rate.txt: DROPS=1, saturation, fan-out 1, 3 and 8. RATE_TRIALS rounds
#    (default 3).
# 3. delay.txt: LAT=1, fan-out 1 and 8, 10k evenly spaced and 50k in bursts.
#    RATE_TRIALS rounds.
# About 17 minutes. Keep the host quiet: each line records the load.
set -uo pipefail
OUT=$(mkdir -p "$3" && cd "$3" && pwd)
B=$(mktemp -d); trap 'rm -rf "$B"' EXIT; chmod 755 "$B"
ln -s "$(realpath "$1")" "$B/mcrd-old"
ln -s "$(realpath "$1")" "$B/mcrd-fwd-old"
for v in new route fwd-new; do ln -s "$(realpath "$2")" "$B/mcrd-$v"; done
cd "$(dirname "$0")" || exit 1
trial() { # file fan batch rate count relay env...
  local f=$1 fan=$2 b=$3 r=$4 n=$5 v=$6 relay=$6; shift 6
  case $v in old|new|route|fwd-*) relay=$B/mcrd-$v ;; esac
  [ "$v" = route ] && set -- "$@" MROUTE=1
  case $v in fwd-*) set -- "$@" RULE=forward ;; esac
  echo "trial=$t load=$(cut -d' ' -f1 /proc/loadavg) $(sudo env RELAY_FANOUT="$fan" BENCH_BATCH="$b" "$@" \
    unshare --net ./run.sh "$relay" "$r" "$n" 2>&1 | tail -1)" >> "$OUT/$f"
}
: > "$OUT/cost.txt"; : > "$OUT/rate.txt"; : > "$OUT/delay.txt"
for t in $(seq "${COST_TRIALS:-5}"); do
  for fan in 1 8; do for c in "1 50000 40000" "64 50000 40000" "64 0 200000"; do
    read -r b r n <<< "$c"
    for v in old new route fwd-old fwd-new naive pollrelay; do trial cost.txt $fan "$b" "$r" "$n" $v INSNS=1; done
  done; done
  echo "$(date +%T) cost round $t, load $(cut -d' ' -f1 /proc/loadavg)"
done
for t in $(seq "${RATE_TRIALS:-3}"); do
  for fan in 1 3 8; do for v in old new route fwd-new pollrelay; do trial rate.txt $fan 64 0 1000000 $v DROPS=1; done; done
  for fan in 1 8; do for c in "1 10000 20000" "64 50000 50000"; do
    read -r b r n <<< "$c"
    for v in old new route fwd-new; do trial delay.txt $fan "$b" "$r" "$n" $v LAT=1; done
  done; done
  echo "$(date +%T) rate and delay round $t, load $(cut -d' ' -f1 /proc/loadavg)"
done
python3 compare_summary.py "$OUT" > "$OUT/summary.txt"
