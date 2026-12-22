#!/usr/bin/env bash
# Install, start, upgrade and remove the RPM under systemd, and relay packets.
#   test_install.sh <old.rpm> <new.rpm> [examples/mcrd-namespace.service]
# Run as root on a disposable host or in a systemd container. It changes
# /etc/mcr and installs packages. Needs dnf, iproute, and procps-ng.
set -euo pipefail
OLD=$1 NEW=$2 TEMPLATE=${3:-}
SOCK=/run/mcr/mcrd.sock
CONF=/etc/mcr/rules.json5
ok() { echo "ok: $*"; }
die() { echo "FAIL: $*" >&2; journalctl -u mcrd --no-pager -n 40 >&2 || true; exit 1; }
ctl() { mcrctl --socket-path "$SOCK" "$@"; }
until_true() { local i; for i in $(seq 100); do "$@" >/dev/null 2>&1 && return 0; sleep 0.1; done; return 1; }
main_pid() { systemctl show -p MainPID --value mcrd; }

[ ! -e /etc/mcr ] || { echo "refusing to run: /etc/mcr exists" >&2; exit 2; }
trap 'ip link del mtin 2>/dev/null || true; ip link del mtout 2>/dev/null || true' EXIT

dnf -qy install "$OLD" >/dev/null 2>&1 || die "install"
getent passwd mcr >/dev/null || die "no user mcr"
systemd-analyze verify /usr/lib/systemd/system/mcrd.service || die "unit file"
[ "$(systemctl is-active mcrd || true)" = inactive ] || die "the service runs before the user starts it"
ok "install"

systemctl start mcrd; until_true ctl ping || die "no answer with the installed configuration"
ok "start with the installed configuration"

ip link add mtin type veth peer name mtgen
ip link add mtout type veth peer name mtsink
ip addr add 10.66.1.1/24 dev mtgen; ip addr add 10.66.2.1/24 dev mtout
for i in mtin mtgen mtout mtsink; do ip link set "$i" up; done
cat > "$CONF" <<'J'
{ rules: [ { name: "t", input: { interface: "mtin", group: "239.66.1.1", port: 5001 },
             outputs: [ { interface: "mtout", group: "239.66.2.2", port: 5002 } ] } ] }
J

relay() {
    until_true ctl ping || die "no answer: $1"
    sleep 1
    local before after
    before=$(cat /sys/class/net/mtsink/statistics/rx_packets)
    mcrgen --interface 10.66.1.1 --group 239.66.1.1 --port 5001 --count 1000 --rate 1000 --size 500 >/dev/null
    sleep 1
    after=$(cat /sys/class/net/mtsink/statistics/rx_packets)
    [ $((after - before)) -ge 1000 ] || die "$1: $((after - before)) of 1000 packets relayed"
    ok "relay $1"
}

systemctl restart mcrd; relay "after a configuration change"

[ "$(ps -o user= -p "$(main_pid)")" = mcr ] || die "the supervisor does not run as mcr"
workers=$(pgrep -P "$(main_pid)") || die "no workers"
for p in $workers; do
    [ "$(awk '/^Uid:/ {print $3}' "/proc/$p/status")" = 65534 ] || die "worker $p does not run as nobody"
    caps=$((16#$(awk '/^CapEff:/ {print $2}' "/proc/$p/status")))
    [ $((caps & ~(1 << 13))) = 0 ] || die "worker $p has more than CAP_NET_RAW"
done
ok "workers run as nobody, with CAP_NET_RAW at most"

! systemctl reload mcrd 2>/dev/null || die "systemctl reload is accepted, but mcrd does not reload"
pid=$(main_pid); kill -HUP "$pid"; sleep 1
[ "$(main_pid)" = "$pid" ] || die "SIGHUP stopped mcrd"
ok "reload is refused, and SIGHUP does not stop mcrd"

if [ -n "$TEMPLATE" ]; then
    cp "$TEMPLATE" /etc/systemd/system/mcrd@.service; systemctl daemon-reload
    for n in red blue; do
        ip netns add "$n"; echo '{ rules: [] }' > "/etc/mcr/$n.json5"
        systemctl start "mcrd@$n"
        until_true mcrctl --socket-path "/run/mcr-$n/mcrd.sock" ping || die "no answer from mcrd@$n"
    done
    systemctl stop mcrd@red
    mcrctl --socket-path /run/mcr-blue/mcrd.sock ping >/dev/null || die "stopping mcrd@red cut off mcrd@blue"
    ctl ping >/dev/null || die "stopping mcrd@red cut off mcrd"
    systemctl stop mcrd@blue; ip netns del red; ip netns del blue
    rm /etc/systemd/system/mcrd@.service /etc/mcr/red.json5 /etc/mcr/blue.json5; systemctl daemon-reload
    ok "two namespace instances are independent"
fi

pid=$(main_pid); sum=$(sha256sum "$CONF")
dnf -qy install "$NEW" >/dev/null 2>&1 || die "upgrade"
[ "$(rpm -q mcr)" = "$(rpm -qp "$NEW")" ] || die "the new package is not installed"
restarted() { local p; p=$(main_pid); [ "$p" != 0 ] && [ "$p" != "$pid" ]; }
until_true restarted || die "the upgrade did not restart the service"
[ "$(sha256sum "$CONF")" = "$sum" ] || die "the upgrade changed the configuration"
relay "after the upgrade"

dnf -qy remove mcr >/dev/null 2>&1 || die "remove"
! pgrep -x mcrd >/dev/null || die "mcrd runs after the removal"
[ ! -e /usr/bin/mcrd ] || die "files stay after the removal"
[ -e "$CONF.rpmsave" ] || die "the changed configuration was not kept"
ok "remove; the changed configuration is kept as rules.json5.rpmsave"
