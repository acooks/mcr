#!/bin/bash
#
# PIM Transit Router Test
#
# Topology:
#   [Source]  --veth_pt_s--  [MCR-RP]  --veth_pt_rt--  [MCR-TR]  --veth_pt_tl--  [MCR-LHR]  --veth_pt_h--  [Receiver]
#   10.0.0.1                 10.0.0.2                   10.1.0.2                    10.2.0.2                   10.3.0.2
#                            10.1.0.1                   10.2.0.1                    10.3.0.1
#                            (RP for 239.0.0.0/8)
#
# MCR-TR is a transit router: it has no receivers and is not the RP.
#
# This test validates:
# - (S,G): a Join(S,G) that MCR-TR receives makes it send a Join(S,G)
#   towards the source, and the RP gets (S,G) state. A Prune(S,G) makes
#   MCR-TR send a Prune(S,G), and the RP removes the state. The script
#   sends the Join and the Prune itself, because no MCR sends a Join(S,G)
#   for a receiver.
# - (*,G): the IGMP report on MCR-LHR makes it send a Join(*,G) to MCR-TR.
#   MCR-TR sends a Join(*,G) to the RP. Traffic from the source reaches
#   the receiver through the three routers.
# - When the receiver leaves, MCR-LHR sends a Prune(*,G), MCR-TR sends a
#   Prune(*,G) to the RP, and the (*,G) state goes on MCR-TR and the RP.
#
# Uses one network namespace for each router and one for the receiver.
#

set -euo pipefail

# --- Configuration ---
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PROJECT_ROOT="$(cd "$SCRIPT_DIR/../.." && pwd)"
cd "$PROJECT_ROOT"

source "$SCRIPT_DIR/common.sh"

# Test namespaces
NS_RP="mcr_pt_rp"
NS_TR="mcr_pt_tr"
NS_LHR="mcr_pt_lhr"
NS_RECV="mcr_pt_recv"

# Source side: both ends in the RP namespace
VETH_S="veth_pt_s"       # Source
VETH_S_P="veth_pt_sp"    # RP side

# RP to transit
VETH_RT1="veth_pt_rt1"   # RP side
VETH_RT2="veth_pt_rt2"   # Transit side (its upstream interface)

# Transit to LHR
VETH_TL1="veth_pt_tl1"   # Transit side (its downstream interface)
VETH_TL2="veth_pt_tl2"   # LHR side

# LHR to receiver
VETH_H1="veth_pt_h1"     # LHR side
VETH_H2="veth_pt_h2"     # Receiver side

IP_SRC="10.0.0.1"
IP_RP="10.1.0.1"         # RP address: the RP side of the RP-transit link
IP_TR_UP="10.1.0.2"
IP_TR_DOWN="10.2.0.1"
IP_LHR_UP="10.2.0.2"
IP_LHR_DOWN="10.3.0.1"
IP_RECV="10.3.0.2"

MCAST_GROUP="239.1.1.1"
MCAST_PORT="5001"

# Control sockets and logs (wait_for_sockets finds each log from its socket)
SOCK_RP="/tmp/mcr_pt_rp.sock"
SOCK_TR="/tmp/mcr_pt_tr.sock"
SOCK_LHR="/tmp/mcr_pt_lhr.sock"
LOG_RP="/tmp/mcr_pt_rp.log"
LOG_TR="/tmp/mcr_pt_tr.log"
LOG_LHR="/tmp/mcr_pt_lhr.log"
CONFIG_RP="/tmp/mcr_pt_rp.json5"
CONFIG_TR="/tmp/mcr_pt_tr.json5"
CONFIG_LHR="/tmp/mcr_pt_lhr.json5"

MCR_RP_PID=""
MCR_TR_PID=""
MCR_LHR_PID=""
RECEIVER_PID=""

RECV_FILE="/tmp/mcr_pt_recv.dat"
RECV_LOG="/tmp/mcr_pt_recv.log"

cleanup() {
    log_info "Running cleanup..."
    # Keep the logs for debugging
    cp "$LOG_RP" /tmp/mcr_pt_rp_saved.log 2>/dev/null || true
    cp "$LOG_TR" /tmp/mcr_pt_tr_saved.log 2>/dev/null || true
    cp "$LOG_LHR" /tmp/mcr_pt_lhr_saved.log 2>/dev/null || true
    [ -n "$RECEIVER_PID" ] && sudo kill "$RECEIVER_PID" 2>/dev/null || true
    [ -n "$MCR_RP_PID" ] && sudo kill -TERM "$MCR_RP_PID" 2>/dev/null || true
    [ -n "$MCR_TR_PID" ] && sudo kill -TERM "$MCR_TR_PID" 2>/dev/null || true
    [ -n "$MCR_LHR_PID" ] && sudo kill -TERM "$MCR_LHR_PID" 2>/dev/null || true
    sleep 1
    cleanup_multi_ns "$NS_RP" "$NS_TR" "$NS_LHR"
    sudo ip netns delete "$NS_RECV" 2>/dev/null || true
    rm -f "$SOCK_RP" "$SOCK_TR" "$SOCK_LHR" "$LOG_RP" "$LOG_TR" "$LOG_LHR"
    rm -f "$CONFIG_RP" "$CONFIG_TR" "$CONFIG_LHR" "$RECV_FILE" "$RECV_LOG"
}
trap cleanup EXIT

# --- Helpers ---

# Exit 0 if `mcrctl mroute` on <socket> has an entry for <source> ("*" for
# (*,G)) and <group> whose input is <input> ("-" for any) and whose outputs
# contain <output>.
# Usage: mroute_has <socket> <source|*> <group> <input|-> <output>
mroute_has() {
    "$CONTROL_CLIENT_BINARY" --socket-path "$1" mroute 2>/dev/null | python3 -c '
import json, sys
src, grp, iif, oif = sys.argv[1:5]
want = None if src == "*" else src
try:
    entries = json.load(sys.stdin).get("Mroute", [])
except ValueError:
    sys.exit(1)
sys.exit(0 if any(
    e["source"] == want and e["group"] == grp
    and (iif == "-" or e["input_interface"] == iif)
    and oif in e["output_interfaces"]
    for e in entries) else 1)
' "$2" "$3" "$4" "$5"
}

# Exit 0 if `mcrctl mroute` on <socket> has no PIM entry for <source> ("*"
# for (*,G)) and <group>.
# Usage: mroute_gone <socket> <source|*> <group>
mroute_gone() {
    "$CONTROL_CLIENT_BINARY" --socket-path "$1" mroute 2>/dev/null | python3 -c '
import json, sys
src, grp = sys.argv[1:3]
want = None if src == "*" else src
try:
    entries = json.load(sys.stdin).get("Mroute", [])
except ValueError:
    sys.exit(1)
sys.exit(1 if any(
    e["source"] == want and e["group"] == grp and e["entry_type"] != "Static"
    for e in entries) else 0)
' "$2" "$3"
}

# Run <command...> each 0.5 s until it exits 0, for up to <timeout> seconds.
# Usage: wait_until <timeout> <command...>
wait_until() {
    local timeout="$1"
    shift
    local start
    start=$(date +%s)
    until "$@"; do
        if [ "$(($(date +%s) - start))" -gt "$timeout" ]; then
            return 1
        fi
        sleep 0.5
    done
}

# Send one (S,G) Join or Prune from MCR-LHR's address on the transit link
# to MCR-TR (the upstream neighbor), as a downstream PIM router would.
# Usage: send_sg_join_prune join|prune <source> <group>
send_sg_join_prune() {
    sudo ip netns exec "$NS_LHR" python3 -c '
import socket, struct, sys
mode, source, group, local, upstream = sys.argv[1:6]
join = mode == "join"

def checksum(data):
    if len(data) % 2:
        data += b"\0"
    total = sum(struct.unpack("!%dH" % (len(data) // 2), data))
    while total >> 16:
        total = (total & 0xFFFF) + (total >> 16)
    return ~total & 0xFFFF

# RFC 7761 4.9.5: Encoded-Unicast upstream neighbor, one group, Holdtime 210 s
body = bytes([1, 0]) + socket.inet_aton(upstream) + bytes([0, 1]) + struct.pack("!H", 210)
body += bytes([1, 0, 0, 32]) + socket.inet_aton(group)
body += struct.pack("!HH", 1 if join else 0, 0 if join else 1)
# Encoded-Source: S bit set, WC and RPT clear: an (S,G) entry
body += bytes([1, 0, 0x04, 32]) + socket.inet_aton(source)
message = bytes([0x23, 0, 0, 0]) + body
message = message[:2] + struct.pack("!H", checksum(message)) + message[4:]

sock = socket.socket(socket.AF_INET, socket.SOCK_RAW, 103)
sock.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_IF, socket.inet_aton(local))
sock.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_TTL, 1)
sock.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_LOOP, 0)
sock.sendto(message, ("224.0.0.13", 0))
' "$1" "$2" "$3" "$IP_LHR_UP" "$IP_TR_DOWN"
}

if ! command -v python3 &> /dev/null; then
    echo "ERROR: python3 is required but not installed"
    exit 1
fi

init_multi_ns_test "PIM Transit Router Test" "$NS_RP" "$NS_TR" "$NS_LHR"

log_section 'Creating Network Topology'

# Source veth pair, both ends in the RP namespace
sudo ip netns exec "$NS_RP" ip link add "$VETH_S" type veth peer name "$VETH_S_P"
sudo ip netns exec "$NS_RP" ip addr add "$IP_SRC/24" dev "$VETH_S"
sudo ip netns exec "$NS_RP" ip addr add "10.0.0.2/24" dev "$VETH_S_P"
sudo ip netns exec "$NS_RP" ip link set "$VETH_S" up
sudo ip netns exec "$NS_RP" ip link set "$VETH_S_P" up

create_linked_namespaces "$NS_RP" "$NS_TR" "$VETH_RT1" "$VETH_RT2" "$IP_RP/24" "$IP_TR_UP/24"
create_linked_namespaces "$NS_TR" "$NS_LHR" "$VETH_TL1" "$VETH_TL2" "$IP_TR_DOWN/24" "$IP_LHR_UP/24"

# The receiver must be in its own namespace: multicast does not cross a
# veth pair inside one namespace.
log_info "Creating receiver namespace: $NS_RECV"
sudo ip netns del "$NS_RECV" 2>/dev/null || true
sudo ip netns add "$NS_RECV"
sudo ip netns exec "$NS_LHR" ip link add "$VETH_H1" type veth peer name "$VETH_H2"
sudo ip netns exec "$NS_LHR" ip link set "$VETH_H2" netns "$NS_RECV"
sudo ip netns exec "$NS_LHR" ip addr add "$IP_LHR_DOWN/24" dev "$VETH_H1"
sudo ip netns exec "$NS_LHR" ip link set "$VETH_H1" up
sudo ip netns exec "$NS_RECV" ip link set lo up
sudo ip netns exec "$NS_RECV" ip addr add "$IP_RECV/24" dev "$VETH_H2"
sudo ip netns exec "$NS_RECV" ip link set "$VETH_H2" up
sudo ip netns exec "$NS_RECV" sysctl -w net.ipv4.conf.all.rp_filter=0 >/dev/null 2>&1 || true
sudo ip netns exec "$NS_RECV" sysctl -w net.ipv4.conf."$VETH_H2".rp_filter=0 >/dev/null 2>&1 || true
sudo ip netns exec "$NS_RECV" ip route add 224.0.0.0/4 dev "$VETH_H2" 2>/dev/null || true

# IGMPv2, so that the receiver sends a Leave when it closes its socket
sudo ip netns exec "$NS_RECV" sysctl -w net.ipv4.conf.all.force_igmp_version=2 >/dev/null 2>&1 || true
sudo ip netns exec "$NS_RECV" sysctl -w net.ipv4.conf."$VETH_H2".force_igmp_version=2 >/dev/null 2>&1 || true
sudo ip netns exec "$NS_LHR" sysctl -w net.ipv4.conf."$VETH_H1".force_igmp_version=2 >/dev/null 2>&1 || true

# Unicast routes. MCR finds the upstream interface (RPF) in these: towards
# the RP for (*,G), towards the source for (S,G).
sudo ip netns exec "$NS_RP" ip route add 10.2.0.0/24 via "$IP_TR_UP"
sudo ip netns exec "$NS_RP" ip route add 10.3.0.0/24 via "$IP_TR_UP"
sudo ip netns exec "$NS_TR" ip route add 10.0.0.0/24 via "$IP_RP"
sudo ip netns exec "$NS_TR" ip route add 10.3.0.0/24 via "$IP_LHR_UP"
sudo ip netns exec "$NS_LHR" ip route add 10.0.0.0/24 via "$IP_TR_DOWN"
sudo ip netns exec "$NS_LHR" ip route add 10.1.0.0/24 via "$IP_TR_DOWN"

log_section 'Creating MCR Configurations'

# RP: PIM on the source side and the transit side
cat > "$CONFIG_RP" << EOF
{
    rules: [],
    pim: {
        enabled: true,
        router_id: "$IP_RP",
        rp_address: "$IP_RP",
        interfaces: [
            { name: "$VETH_S_P", hello_period: 5 },
            { name: "$VETH_RT1", hello_period: 5 }
        ],
        static_rp: [
            { rp: "$IP_RP", group: "239.0.0.0/8" }
        ]
    },
    igmp: {
        enabled: true,
        querier_interfaces: ["$VETH_S_P"]
    }
}
EOF

# Transit: PIM on both links, no IGMP, not the RP
cat > "$CONFIG_TR" << EOF
{
    rules: [],
    pim: {
        enabled: true,
        router_id: "$IP_TR_UP",
        interfaces: [
            { name: "$VETH_RT2", hello_period: 5 },
            { name: "$VETH_TL1", hello_period: 5 }
        ],
        static_rp: [
            { rp: "$IP_RP", group: "239.0.0.0/8" }
        ]
    }
}
EOF

# LHR: PIM towards the transit, IGMP querier towards the receiver
cat > "$CONFIG_LHR" << EOF
{
    rules: [],
    pim: {
        enabled: true,
        router_id: "$IP_LHR_UP",
        interfaces: [
            { name: "$VETH_TL2", hello_period: 5 }
        ],
        static_rp: [
            { rp: "$IP_RP", group: "239.0.0.0/8" }
        ]
    },
    igmp: {
        enabled: true,
        querier_interfaces: ["$VETH_H1"],
        query_interval: 5,
        query_response_interval: 2
    }
}
EOF

log_section 'Starting MCR Instances'

start_mcr_with_config mcr_pt_rp "$CONFIG_RP" "$SOCK_RP" "$LOG_RP" 0 "$NS_RP"
MCR_RP_PID=$mcr_pt_rp_PID
start_mcr_with_config mcr_pt_tr "$CONFIG_TR" "$SOCK_TR" "$LOG_TR" 1 "$NS_TR"
MCR_TR_PID=$mcr_pt_tr_PID
start_mcr_with_config mcr_pt_lhr "$CONFIG_LHR" "$SOCK_LHR" "$LOG_LHR" 2 "$NS_LHR"
MCR_LHR_PID=$mcr_pt_lhr_PID

wait_for_sockets "$SOCK_RP" "$SOCK_TR" "$SOCK_LHR"

VALIDATION_PASSED=0

# check <description> <command...>: run the command once, log the result
check() {
    local description="$1"
    shift
    if "$@"; then
        log_info "✓ $description"
    else
        log_error "✗ $description"
        VALIDATION_PASSED=1
    fi
}

log_section 'Verifying PIM Neighbor Discovery'

check "RP sees the transit" wait_for_pim_neighbor "$SOCK_RP" "$IP_TR_UP" 20
check "Transit sees the RP" wait_for_pim_neighbor "$SOCK_TR" "$IP_RP" 20
check "Transit sees the LHR" wait_for_pim_neighbor "$SOCK_TR" "$IP_LHR_UP" 20
check "LHR sees the transit" wait_for_pim_neighbor "$SOCK_LHR" "$IP_TR_DOWN" 20

log_section 'Verifying (S,G) Join Propagation'

# Before any traffic: traffic makes (S,G) state at the RP by itself.
send_sg_join_prune join "$IP_SRC" "$MCAST_GROUP"

check "Transit has ($IP_SRC,$MCAST_GROUP) from $VETH_RT2 to $VETH_TL1" \
    wait_until 10 mroute_has "$SOCK_TR" "$IP_SRC" "$MCAST_GROUP" "$VETH_RT2" "$VETH_TL1"
check "RP has ($IP_SRC,$MCAST_GROUP) with output $VETH_RT1 (Join(S,G) from the transit)" \
    wait_until 10 mroute_has "$SOCK_RP" "$IP_SRC" "$MCAST_GROUP" - "$VETH_RT1"

log_info "Transit routes:"
"$CONTROL_CLIENT_BINARY" --socket-path "$SOCK_TR" mroute 2>/dev/null || true
log_info "RP routes:"
"$CONTROL_CLIENT_BINARY" --socket-path "$SOCK_RP" mroute 2>/dev/null || true

send_sg_join_prune prune "$IP_SRC" "$MCAST_GROUP"

check "Transit removes ($IP_SRC,$MCAST_GROUP) after the Prune" \
    wait_until 10 mroute_gone "$SOCK_TR" "$IP_SRC" "$MCAST_GROUP"
check "RP removes ($IP_SRC,$MCAST_GROUP) (Prune(S,G) from the transit)" \
    wait_until 10 mroute_gone "$SOCK_RP" "$IP_SRC" "$MCAST_GROUP"

log_section 'Starting Receiver (IGMP Join)'

rm -f "$RECV_FILE" "$RECV_LOG"

# Waits up to 60 s for the first packet, then stops 3 s after the last
# one. Closing the socket sends an IGMP Leave.
sudo ip netns exec "$NS_RECV" python3 -c "
import socket
import struct
import sys

try:
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM, socket.IPPROTO_UDP)
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    sock.bind(('', $MCAST_PORT))
    mreq = struct.pack('4s4s', socket.inet_aton('$MCAST_GROUP'), socket.inet_aton('$IP_RECV'))
    sock.setsockopt(socket.IPPROTO_IP, socket.IP_ADD_MEMBERSHIP, mreq)
    print('Joined $MCAST_GROUP on $IP_RECV', file=sys.stderr)

    sock.settimeout(60.0)
    count = 0
    total_bytes = 0
    try:
        while count < 100000:
            data, addr = sock.recvfrom(2048)
            if count == 0:
                print(f'First packet from {addr}', file=sys.stderr)
                sock.settimeout(3.0)
            count += 1
            total_bytes += len(data)
    except socket.timeout:
        print(f'Timeout after {count} packets', file=sys.stderr)
    sock.close()

    with open('$RECV_FILE', 'w') as f:
        f.write(f'packets={count} bytes={total_bytes}\n')
except Exception as e:
    print(f'Error: {e}', file=sys.stderr)
    with open('$RECV_FILE', 'w') as f:
        f.write(f'error={e}\n')
" > "$RECV_LOG" 2>&1 &
RECEIVER_PID=$!
log_info "Receiver started (PID: $RECEIVER_PID)"

log_section 'Verifying (*,G) Join Propagation'

check "LHR has IGMP group $MCAST_GROUP" wait_for_igmp_group "$SOCK_LHR" "$MCAST_GROUP" 15
check "LHR has (*,$MCAST_GROUP) from $VETH_TL2 to $VETH_H1" \
    wait_until 15 mroute_has "$SOCK_LHR" "*" "$MCAST_GROUP" "$VETH_TL2" "$VETH_H1"
check "Transit has (*,$MCAST_GROUP) from $VETH_RT2 to $VETH_TL1 (Join(*,G) from the LHR)" \
    wait_until 15 mroute_has "$SOCK_TR" "*" "$MCAST_GROUP" "$VETH_RT2" "$VETH_TL1"
check "RP has (*,$MCAST_GROUP) with output $VETH_RT1 (Join(*,G) from the transit)" \
    wait_until 15 mroute_has "$SOCK_RP" "*" "$MCAST_GROUP" - "$VETH_RT1"
check "Transit logged its upstream Join(*,G)" \
    grep -q "Sending (\*,$MCAST_GROUP) Join to $IP_RP on $VETH_RT2" "$LOG_TR"

for sock in "$SOCK_LHR" "$SOCK_TR" "$SOCK_RP"; do
    log_info "Routes on $sock:"
    "$CONTROL_CLIENT_BINARY" --socket-path "$sock" mroute 2>/dev/null || true
done

# Let the supervisors start the workers for the new rules
sleep 2

log_section 'Sending Multicast Traffic'

PACKET_COUNT=20000
PACKET_SIZE=100

sudo ip netns exec "$NS_RP" "$TRAFFIC_GENERATOR_BINARY" \
    --interface "$IP_SRC" \
    --group "$MCAST_GROUP" \
    --port "$MCAST_PORT" \
    --count "$PACKET_COUNT" \
    --size "$PACKET_SIZE" \
    --rate 10000 2>/dev/null || true
log_info "Traffic sent"

log_info "Waiting for the receiver to finish..."
wait "$RECEIVER_PID" 2>/dev/null || true
RECEIVER_PID=""

log_section 'Verifying End-to-End Packet Delivery'

cat "$RECV_LOG" 2>/dev/null || true
if [ -s "$RECV_FILE" ]; then
    log_info "Receiver output: $(cat "$RECV_FILE")"
    RECV_PACKETS=$(grep -oP 'packets=\K[0-9]+' "$RECV_FILE" 2>/dev/null || echo 0)
    EXPECTED_MIN=$((PACKET_COUNT * 80 / 100))
    check "Receiver got $RECV_PACKETS packets (expected >= $EXPECTED_MIN)" \
        test "$RECV_PACKETS" -ge "$EXPECTED_MIN"
else
    check "Receiver got packets" false
fi

log_section 'Verifying (*,G) Prune Propagation'

# The receiver closed its socket: IGMP Leave, then the LHR's Last Member
# Query Time (2 s). The LHR then sends a Prune(*,G), and the transit sends
# one to the RP.
check "LHR removes (*,$MCAST_GROUP)" wait_until 20 mroute_gone "$SOCK_LHR" "*" "$MCAST_GROUP"
check "Transit removes (*,$MCAST_GROUP) (Prune(*,G) from the LHR)" \
    wait_until 10 mroute_gone "$SOCK_TR" "*" "$MCAST_GROUP"
check "RP removes (*,$MCAST_GROUP) (Prune(*,G) from the transit)" \
    wait_until 10 mroute_gone "$SOCK_RP" "*" "$MCAST_GROUP"
check "Transit logged its upstream Prune(*,G)" \
    grep -q "Sending (\*,$MCAST_GROUP) Prune to $IP_RP on $VETH_RT2" "$LOG_TR"

for sock in "$SOCK_LHR" "$SOCK_TR" "$SOCK_RP"; do
    log_info "Routes on $sock:"
    "$CONTROL_CLIENT_BINARY" --socket-path "$sock" mroute 2>/dev/null || true
done

log_section 'Test Summary'

if [ $VALIDATION_PASSED -eq 0 ]; then
    log_info '=== PIM Transit Router Test PASSED ==='
    echo ""
    echo "=== PASS ==="
    exit 0
else
    log_error '=== PIM Transit Router Test FAILED ==='
    for log in "$LOG_RP" "$LOG_TR" "$LOG_LHR"; do
        log_info ""
        log_info "$log (last 50 lines):"
        tail -50 "$log" 2>/dev/null || true
    done
    echo ""
    echo "=== FAIL ==="
    exit 1
fi
