#!/usr/bin/env bash
# The cost of one 1300-byte multicast send on a dummy device, with no relay:
# median of 5 for each socket type and system call (send_micro.c), under
# these routes:
#   none: no route. default: only a default route. mroute: 239.0.0.0/8 on
#   both devices, with different metrics. joined: mroute, and the host is a
#   member of the groups on dev0.
# usage: sudo unshare --net ./send_micro.sh    (CPU: default 5)
set -euo pipefail
cd "$(dirname "$0")"
B=$(mktemp -d); trap 'rm -rf "$B"' EXIT
cc -O2 -o "$B/m" send_micro.c
ip link set lo up
for i in 0 1; do ip link add dev$i type dummy; ip addr add 10.7$i.0.1/24 dev dev$i; ip link set dev$i up; done
echo "kernel $(uname -r), load $(cut -d' ' -f1 /proc/loadavg)"
run() { # route dev kind call dests
  for _ in 1 2 3 4 5; do taskset -c "${CPU:-5}" "$B/m" "$3" "$4" "$5" "dev$2" "10.7$2.0.1"; done |
    sort -t= -k3 -n | sed -n 3p | sed "s/^/route=$1 dev$2 /"
}
all() {
  for d in 1 8; do for c in send syscall mmsg; do for k in raw udp; do run "$1" 0 $k $c $d; done; done; done
  run "$1" 0 hdrincl send 1; run "$1" 0 packet send 1
}
few() { for i in 0 1; do for k in raw udp; do run "$1" $i $k send 8; done; done; }
all none
ip route add default dev dev0; few default; ip route del default
for i in 0 1; do ip route add 239.0.0.0/8 dev dev$i metric 1$i; done
all mroute; few mroute
for g in $(seq 10 17); do ip addr add 239.9.9.$g/32 dev dev0 autojoin; done
few joined
