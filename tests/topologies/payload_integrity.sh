#!/bin/bash
#
# Payload Integrity Test
#
# Verifies that data is preserved exactly through the relay by:
# 1. Generating deterministic random data from a known seed
# 2. Sending it through MCR in UDP packets
# 3. Receiving and reassembling on the other side
# 4. Comparing SHA256 checksums
#
# This tests ~100MB of data to ensure the relay doesn't corrupt
# any bytes under sustained load.
#
# Missing packets and changed bytes both fail the test, with different
# messages.
#

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PROJECT_ROOT="$(cd "$SCRIPT_DIR/../.." && pwd)"
cd "$PROJECT_ROOT"
source "$SCRIPT_DIR/common.sh"

# Test parameters
SEED=12345
PACKET_SIZE=1400  # Standard MTU-safe size
PAYLOAD_SIZE=$((PACKET_SIZE - 4))  # 4 bytes for sequence number
PACKET_COUNT=75000  # Fixed packet count for reproducibility
TOTAL_BYTES=$((PACKET_COUNT * PAYLOAD_SIZE))  # ~104MB
SEND_RATE=50000  # Upper limit; making the payloads in Python is slower than this

RECV_FILE="/tmp/integrity_received.dat"

# Initialize test
init_test "Payload Integrity Test (100MB)" mcr_PID

# Create simple bridge topology
setup_bridge_topology "$NETNS" br0 veth-gen veth-mcr 10.0.0.1/24 10.0.0.2/24

log_section 'Starting MCR Instance'

start_mcr mcr veth-mcr /tmp/mcr_integrity.sock /tmp/mcr_integrity.log 0 "$NETNS"
wait_for_sockets /tmp/mcr_integrity.sock
sleep 1

log_section 'Configuring Forwarding Rule'

add_rule /tmp/mcr_integrity.sock veth-mcr 239.1.1.1 5001 '239.2.2.2:5002:lo'
sleep 1

log_section 'Starting Receiver'

rm -f "$RECV_FILE"

# Start receiver that reassembles packets in order using sequence numbers
# Each packet: [4-byte seq BE][payload]
ip netns exec "$NETNS" python3 << RECV_SCRIPT &
import socket
import struct
import sys
import time

RECV_FILE = "/tmp/integrity_received.dat"
PACKET_SIZE = $PACKET_SIZE
PAYLOAD_SIZE = $PAYLOAD_SIZE
EXPECTED_PACKETS = $PACKET_COUNT

# Create multicast socket
sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
# Room for tens of thousands of packets. The default holds about 92, and on a
# busy host two things overflow it: this program waits for a CPU, or MCR waits
# for one and then sends the packets that queued up in one burst.
SO_RCVBUFFORCE = 33
sock.setsockopt(socket.SOL_SOCKET, SO_RCVBUFFORCE, 64 * 1024 * 1024)
# The kernel gives each packet the time it reached this socket
SO_TIMESTAMPNS = 35
sock.setsockopt(socket.SOL_SOCKET, SO_TIMESTAMPNS, 1)
sock.bind(("", 5002))

# Join multicast group
import struct as st
mreq = st.pack("4s4s", socket.inet_aton("239.2.2.2"), socket.inet_aton("127.0.0.1"))
sock.setsockopt(socket.IPPROTO_IP, socket.IP_ADD_MEMBERSHIP, mreq)

sock.settimeout(10.0)  # 10 second timeout

received = {}
packets_received = 0
last_arrival = None
max_arrival_gap = 0
max_read_delay = 0

print(f"Receiver waiting for {EXPECTED_PACKETS} packets...", file=sys.stderr)

try:
    while packets_received < EXPECTED_PACKETS:
        try:
            data, control, _, _ = sock.recvmsg(2048, socket.CMSG_SPACE(16))
            read_time = time.time_ns()
            for level, kind, value in control:
                if level == socket.SOL_SOCKET and kind == SO_TIMESTAMPNS:
                    sec, nsec = struct.unpack("@qq", value)
                    arrival = sec * 10**9 + nsec
                    max_read_delay = max(max_read_delay, read_time - arrival)
                    if last_arrival is not None:
                        max_arrival_gap = max(max_arrival_gap, arrival - last_arrival)
                    last_arrival = arrival
            if len(data) < 4:
                continue

            seq = struct.unpack(">I", data[:4])[0]
            payload = data[4:]

            if seq not in received:
                received[seq] = payload
                packets_received += 1

                if packets_received % 10000 == 0:
                    print(f"Received {packets_received}/{EXPECTED_PACKETS} packets", file=sys.stderr)
        except socket.timeout:
            print(f"Timeout after {packets_received} packets", file=sys.stderr)
            break
except KeyboardInterrupt:
    pass

print(f"Total received: {packets_received} packets", file=sys.stderr)

# Which side paused: a long gap between arrivals is a pause of the sender or
# of MCR, a long wait in the socket buffer is a pause of this program.
SO_MEMINFO = 55
SK_MEMINFO_DROPS = 8
meminfo = struct.unpack("@9I", sock.getsockopt(socket.SOL_SOCKET, SO_MEMINFO, 36))
print(f"Dropped at the receiver's socket: {meminfo[SK_MEMINFO_DROPS]} packets", file=sys.stderr)
print(f"Longest gap between arrivals: {max_arrival_gap / 1e6:.1f} ms", file=sys.stderr)
print(f"Longest wait in the socket buffer: {max_read_delay / 1e6:.1f} ms", file=sys.stderr)

# Reassemble in order
with open(RECV_FILE, "wb") as f:
    for seq in range(EXPECTED_PACKETS):
        if seq in received:
            f.write(received[seq])
        else:
            # Missing packet - write zeros to maintain alignment
            f.write(b'\x00' * PAYLOAD_SIZE)

print(f"Wrote reassembled data to {RECV_FILE}", file=sys.stderr)
RECV_SCRIPT
RECV_PID=$!

sleep 1

log_section 'Generating and Sending Data'

log_info "Seed: $SEED"
log_info "Total data: $((TOTAL_BYTES / 1024 / 1024))MB in $PACKET_COUNT packets"
log_info "Send rate: $SEND_RATE pps"

# Generate and send deterministic random data
SEND_SHA=$(ip netns exec "$NETNS" python3 << SEND_SCRIPT
import socket
import struct
import hashlib
import time
import sys

SEED = $SEED
PACKET_COUNT = $PACKET_COUNT
PAYLOAD_SIZE = $PAYLOAD_SIZE
SEND_RATE = $SEND_RATE

# Deterministic random generator
import random
rng = random.Random(SEED)

# Create socket
sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
sock.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_IF, socket.inet_aton("10.0.0.1"))

hasher = hashlib.sha256()
start_time = time.time()
interval = 1.0 / SEND_RATE

for seq in range(PACKET_COUNT):
    # Generate deterministic random payload
    payload = bytes(rng.getrandbits(8) for _ in range(PAYLOAD_SIZE))
    hasher.update(payload)

    # Prepend sequence number
    packet = struct.pack(">I", seq) + payload

    sock.sendto(packet, ("239.1.1.1", 5001))

    # Rate limiting
    expected_time = start_time + ((seq + 1) * interval)
    sleep_time = expected_time - time.time()
    if sleep_time > 0:
        time.sleep(sleep_time)

    if (seq + 1) % 10000 == 0:
        elapsed = time.time() - start_time
        rate = (seq + 1) / elapsed if elapsed > 0 else 0
        bytes_sent = (seq + 1) * PAYLOAD_SIZE
        print(f"Sent {seq + 1} packets ({bytes_sent // 1024 // 1024}MB) at {rate:.0f} pps", file=sys.stderr)

sock.close()
elapsed = time.time() - start_time
print(f"Sent {PACKET_COUNT} packets in {elapsed:.1f}s ({PACKET_COUNT/elapsed:.0f} pps)", file=sys.stderr)
print(hasher.hexdigest())
SEND_SCRIPT
)

log_info "Sent data SHA256: $SEND_SHA"

log_info 'Waiting for receiver to finish...'
wait $RECV_PID 2>/dev/null || true
sleep 2

log_section 'Validating Data Integrity'

if [ ! -f "$RECV_FILE" ]; then
    log_error "Received file does not exist!"
    exit 1
fi

RECV_SIZE=$(stat -c%s "$RECV_FILE")
log_info "Received file size: $RECV_SIZE bytes (expected: $TOTAL_BYTES)"

# Calculate SHA256 of received data (regenerating expected from seed)
RESULT=$(python3 << VERIFY_SCRIPT
import hashlib
import random
import sys

SEED = $SEED
PACKET_COUNT = $PACKET_COUNT
PAYLOAD_SIZE = $PAYLOAD_SIZE
TOTAL_BYTES = $TOTAL_BYTES
RECV_FILE = "$RECV_FILE"
SEND_SHA = "$SEND_SHA"

# Regenerate expected data and compute hash
rng = random.Random(SEED)
expected_hasher = hashlib.sha256()
for _ in range(PACKET_COUNT):
    payload = bytes(rng.getrandbits(8) for _ in range(PAYLOAD_SIZE))
    expected_hasher.update(payload)

expected_sha = expected_hasher.hexdigest()

# Read received data and compute hash
with open(RECV_FILE, "rb") as f:
    recv_data = f.read()

recv_sha = hashlib.sha256(recv_data).hexdigest()

print(f"Expected SHA256: {expected_sha}")
print(f"Received SHA256: {recv_sha}")
print(f"Send SHA256:     {SEND_SHA}")

# The receiver writes zeros for a missing packet; no payload is all zeros.
rng = random.Random(SEED)
missing = []
changed = []
for seq in range(PACKET_COUNT):
    expected = bytes(rng.getrandbits(8) for _ in range(PAYLOAD_SIZE))
    got = recv_data[seq * PAYLOAD_SIZE:(seq + 1) * PAYLOAD_SIZE]
    if got == expected:
        continue
    (changed if any(got) else missing).append(seq)

print(f"Missing packets: {len(missing)} {missing[:10]}")
print(f"Changed packets: {len(changed)} {changed[:10]}")
if changed:
    print("RESULT=CHANGED")
elif missing:
    print("RESULT=MISSING")
elif recv_sha == expected_sha == SEND_SHA:
    print("RESULT=PASS")
else:
    print("RESULT=CHECKSUM")
VERIFY_SCRIPT
)

echo "$RESULT"

FINAL_RESULT=$(echo "$RESULT" | grep "^RESULT=" | cut -d= -f2)

log_section 'Test Complete'

if [ "$FINAL_RESULT" = "PASS" ]; then
    echo ""
    echo "=== PAYLOAD INTEGRITY TEST PASSED ==="
    echo "100MB of deterministic random data transmitted through MCR"
    echo "SHA256 checksums match - no data corruption detected"
    exit 0
else
    echo ""
    echo "=== PAYLOAD INTEGRITY TEST FAILED ==="
    case "$FINAL_RESULT" in
        CHANGED) echo "Data corruption detected: packets arrived with changed bytes" ;;
        MISSING) echo "Packets are missing; the packets that arrived are unchanged" ;;
        *) echo "The checksums do not match" ;;
    esac
    # The totals of MCR and the socket drops above show where the packets were
    # lost. MCR writes its totals when it stops.
    kill -TERM "$mcr_PID" 2>/dev/null || true
    for _ in {1..50}; do
        grep -q 'STATS:Egress FINAL' /tmp/mcr_integrity.log && break
        sleep 0.2
    done
    grep -o '\[STATS[^"]*FINAL[^"]*' /tmp/mcr_integrity.log || echo "No MCR totals in the log"
    exit 1
fi
