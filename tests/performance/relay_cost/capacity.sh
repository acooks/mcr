#!/usr/bin/env bash
# The highest rate one worker relays with no loss: capacity.py for UDP
# packets of 128 and 1400 bytes and ESP packets of 1400, at fan-out 1, 3
# and 8, with Republish, Republish with a multicast route, and Forward.
# ROUNDS rounds (default 3), setups alternating. Run as a user with sudo on
# a quiet host; each line records the load. About 25 minutes.
#   ./capacity.sh <mcrd> <outfile>
#   ./capacity_summary.py <outfile>
set -uo pipefail
M=$(realpath "$1"); OUT=$(realpath "$2"); : > "$OUT"
cd "$(dirname "$0")"
for t in $(seq "${ROUNDS:-3}"); do
  for p in "udp 128" "udp 1400" "esp 1400"; do for fan in 1 3 8; do for mode in republish route forward; do
    # shellcheck disable=SC2086
    r=$(sudo -E unshare --net python3 capacity.py "$M" $p $fan $mode 2>&1 | tail -1)
    echo "round=$t load=$(cut -d' ' -f1 /proc/loadavg) $r" >> "$OUT"
  done; done; done
  echo "$(date +%T) round $t done, load $(cut -d' ' -f1 /proc/loadavg)"
done
