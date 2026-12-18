#!/bin/bash
# The relay cost comparison: each relay at fan-out 1 and 8, evenly spaced and
# in bursts, at 10k and 50k packets/s, and at saturation; TRIALS rounds,
# relays alternating trial by trial. Appends to results.txt; summarise with
#   python3 summarise.py results.txt
# usage: sudo ./matrix.sh <mcrd> [more relays...]   (default baselines added:
# naive, pollrelay)
set -e
cd "$(dirname "$0")"
RELAYS=("$@" naive pollrelay)
for t in $(seq "${TRIALS:-3}"); do
  for f in 1 8; do
    for b in 1 64; do for r in 10000 50000; do for relay in "${RELAYS[@]}"; do
      echo "trial=$t $(RELAY_FANOUT=$f BENCH_BATCH=$b unshare --net ./run.sh "$relay" $r 50000 2>&1 | tail -1)" >> results.txt
    done; done; done
    for relay in "${RELAYS[@]}"; do
      echo "trial=$t $(RELAY_FANOUT=$f BENCH_BATCH=64 unshare --net ./run.sh "$relay" 0 300000 2>&1 | tail -1)" >> results.txt
    done
  done
done
