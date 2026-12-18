#!/usr/bin/env bash
# Compare the data plane of two commits. Run as a user with sudo; it calls
# sudo for each trial.
#
#   ./compare.sh <old-rev> <new-rev> <outdir>
#
# 1. Cost: run.sh with INSNS=1 for both builds and the reference relays
#    (naive, pollrelay): fan-out 1 and 8, evenly spaced and in bursts of 64,
#    at 10k and 50k packets/s and at saturation. COST_TRIALS rounds (default
#    5), relays alternating trial by trial.
# 2. Profiles: a call graph of each build at 50k evenly spaced packets/s,
#    fan-out 1 and 8, reported per symbol.
# 3. Rate: run.sh for both builds and pollrelay at 100k-500k packets/s and at
#    saturation, fan-out 1 and 3, both arrival shapes. Copies are counted on
#    the output device. RATE_TRIALS rounds (default 3).
# 4. Delay: run.sh with LAT=1 for both builds and pollrelay, fan-out 1, at
#    1k, 10k and 100k evenly spaced packets/s and 100k in bursts.
#    RATE_TRIALS rounds.
# 5. Topology: each build's own tests/topologies/baseline_test.sh (two relays
#    on veths, 1400-byte packets) at 100k, 300k and 500k packets/s.
#
# Each build is built from `git archive` of its commit, with the toolchain
# its rust-toolchain.toml names (through `rustup run`: a cargo earlier in
# PATH than rustup's would ignore the file), and line tables, so perf can
# name functions. The harness itself
# (this directory) is used for both. Summarise with compare_summary.py.
set -uo pipefail
OLD=$1; NEW=$2; OUT=$(mkdir -p "$3" && cd "$3" && pwd)
H=$(cd "$(dirname "$0")" && pwd)
REPO=$(git -C "$H" rev-parse --show-toplevel)
mkdir -p "$OUT/bin" "$OUT/prof"
LOG="$OUT/log.txt"; : > "$LOG"
note() { echo "$(date +%T) $*" | tee -a "$LOG"; }
export CARGO_PROFILE_RELEASE_DEBUG=line-tables-only CARGO_PROFILE_RELEASE_STRIP=none

build() { # name rev
  local src="$OUT/src-$1"; rm -rf "$src"; mkdir -p "$src"
  git -C "$REPO" archive "$2" | tar -x -C "$src"
  local tc; tc=$(sed -n 's/^channel *= *"\(.*\)"/\1/p' "$src/rust-toolchain.toml" 2>/dev/null)
  ( cd "$src" && if [ -n "$tc" ]; then rustup run "$tc" cargo build --locked --release --bins
                 else cargo build --locked --release --bins; fi ) > "$OUT/build-$1.log" 2>&1 \
    || { note "build failed: $1 ($2), see build-$1.log"; exit 1; }
  cp "$src/target/release/mcrd" "$OUT/bin/mcrd-$1"
  note "mcrd-$1: $2 = $(git -C "$REPO" rev-parse --short "$2"), $(strings "$OUT/bin/mcrd-$1" | grep -om1 'rustc/[0-9a-f]*'), toolchain ${tc:-PATH}"
}
build old "$OLD"
build new "$NEW"
( cd "$H" && cargo build --release ) > "$OUT/build-harness.log" 2>&1 || { note "harness build failed"; exit 1; }
note "host: $(uname -r), $(grep -m1 'model name' /proc/cpuinfo | cut -d: -f2 | xargs), load $(cut -d' ' -f1-3 /proc/loadavg)"

trial() { # file fan batch rate count relay [env...]
  local f=$1 fan=$2 b=$3 r=$4 n=$5 relay=$6; shift 6
  echo "trial=$t load=$(cut -d' ' -f1 /proc/loadavg) $(cd "$H" && sudo env RELAY_FANOUT=$fan BENCH_BATCH=$b "$@" \
    unshare --net ./run.sh "$relay" "$r" "$n" 2>&1 | tail -1)" >> "$OUT/$f"
}

note "1: cost"
: > "$OUT/cost.txt"
RELAYS=("$OUT/bin/mcrd-old" "$OUT/bin/mcrd-new" naive pollrelay)
for t in $(seq "${COST_TRIALS:-5}"); do
  for fan in 1 8; do
    for b in 1 64; do for r in 10000 50000; do for relay in "${RELAYS[@]}"; do
      trial cost.txt $fan $b $r 50000 "$relay" INSNS=1
    done; done; done
    for relay in "${RELAYS[@]}"; do trial cost.txt $fan 64 0 300000 "$relay" INSNS=1; done
  done
  note "cost trial $t done, load $(cut -d' ' -f1 /proc/loadavg)"
done

note "2: profiles"
for fan in 1 8; do for v in old new; do
  p="$OUT/prof/mcrd-$v-fan$fan.data"
  (cd "$H" && sudo env RELAY_FANOUT=$fan BENCH_BATCH=1 PROF="$p" unshare --net ./run.sh "$OUT/bin/mcrd-$v" 50000 100000 >/dev/null 2>&1)
  sudo perf report -f -i "$p" --stdio --no-children -g none --percent-limit 1 --sort dso,sym 2>/dev/null \
    | grep -E '^ +[0-9]' | sed 's/  */ /g' | head -25 > "$OUT/profile-$v-fan$fan.txt"
done; done

note "3: rate"
: > "$OUT/rate.txt"
for t in $(seq "${RATE_TRIALS:-3}"); do
  for fan in 1 3; do for b in 1 64; do for r in 100000 200000 300000 400000 500000 0; do
    [ "$b" = 1 ] && [ "$r" = 0 ] && continue
    for relay in "$OUT/bin/mcrd-old" "$OUT/bin/mcrd-new" pollrelay; do
      trial rate.txt $fan $b $r $(( r == 0 ? 1000000 : r * 3 )) "$relay" DROPS=1
    done
  done; done; done
  note "rate trial $t done"
done

note "4: delay"
: > "$OUT/delay.txt"
for t in $(seq "${RATE_TRIALS:-3}"); do
  for c in "1 1000 3000" "1 10000 30000" "1 100000 200000" "64 100000 200000"; do
    set -- $c
    for relay in "$OUT/bin/mcrd-old" "$OUT/bin/mcrd-new" pollrelay; do
      trial delay.txt 1 $1 $2 $3 "$relay" LAT=1
    done
  done
  note "delay trial $t done"
done

note "5: topology"
: > "$OUT/baseline.txt"
for t in $(seq "${RATE_TRIALS:-3}"); do for r in 100000 300000 500000; do for v in old new; do
  l="$OUT/baseline-$v-$r-$t.log"
  ( cd "$OUT/src-$v" && sudo -E timeout 600 bash tests/topologies/baseline_test.sh --rate $r --packets $(( r * 5 )) ) > "$l" 2>&1
  echo "build=$v rate=$r trial=$t $(grep -hoE 'MCR-1 ingress matched: [0-9]+|BASELINE TEST (PASSED|FAILED)' "$l" | tr '\n' ' ' | sed 's/ *$//')" >> "$OUT/baseline.txt"
done; done; done
sudo chown -R "$(id -un)" "$OUT"
python3 "$H/compare_summary.py" "$OUT" > "$OUT/summary.txt"
note "done: $OUT/summary.txt"
