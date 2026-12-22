#!/usr/bin/env bash
# Keep other programs off the benchmark CPUs while a command runs.
#   ./reserve.sh <cpus, e.g. 4-7> <command...>     (calls sudo)
# Makes an isolated cpuset partition (cgroup v2) and sets CGROUP for the
# command, whose relay and generator capacity.py puts there. All other
# programs run on the remaining CPUs until the command ends. A systemd timer
# removes the partition after MAX_HOURS (default 3) if this script cannot.
set -euo pipefail
CPUS=$1; shift
export CGROUP=/sys/fs/cgroup/mcrbench
UNIT=mcrbench-release
CTL=/sys/fs/cgroup/cgroup.subtree_control
[ -e "$CGROUP" ] && { echo "$CGROUP exists: in use, or left by a stopped run" >&2; exit 1; }
HAD=$(grep -cw cpuset "$CTL" || true)
RELEASE="echo 1 > $CGROUP/cgroup.kill; sleep 1; rmdir $CGROUP"
[ "$HAD" = 0 ] && RELEASE="$RELEASE; echo -cpuset > $CTL"
release() {
  trap - EXIT INT TERM
  sudo sh -c "$RELEASE" || true
  sudo systemctl stop "$UNIT.timer" 2>/dev/null || true
  echo "released: isolated CPUs now '$(cat /sys/fs/cgroup/cpuset.cpus.isolated)'"
}
sudo systemd-run --quiet --collect --unit="$UNIT" --on-active="${MAX_HOURS:-3}h" sh -c "$RELEASE"
trap release EXIT INT TERM
sudo sh -c "echo +cpuset > $CTL; mkdir $CGROUP; echo $CPUS > $CGROUP/cpuset.cpus; echo isolated > $CGROUP/cpuset.cpus.partition"
state=$(cat "$CGROUP/cpuset.cpus.partition")
[ "$state" = isolated ] || { echo "partition: $state" >&2; exit 1; }
echo "reserved CPUs $(cat /sys/fs/cgroup/cpuset.cpus.isolated)"
"$@" &
wait $!
