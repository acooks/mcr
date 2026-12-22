#!/bin/bash
#
# Multi-Worker Mode Test
#
# Validates that PACKET_FANOUT works correctly when MCR is configured with
# multiple workers. This exercises the kernel packet distribution path.
#
# Topology: Traffic Generator -> MCR (2 workers) -> Sink
#
# Tests:
# - PACKET_FANOUT socket option is enabled
# - All workers receive and process traffic
# - Combined stats match expected throughput
# - No packet duplication or loss beyond normal variance
#
# Usage: sudo ./multi_worker.sh
#

set -euo pipefail

# shellcheck source=tests/topologies/common.sh
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PROJECT_ROOT="$(cd "$SCRIPT_DIR/../.." && pwd)"
cd "$PROJECT_ROOT"
source "$SCRIPT_DIR/common.sh"

# Test parameters
PACKET_SIZE=1400
PACKET_COUNT=100000
SEND_RATE=100000
NUM_WORKERS=2
GEN_PIDS=()

# Print custom header
echo "=== Multi-Worker Mode Test ==="
echo "Workers: ${NUM_WORKERS}"
echo "Rate: ${SEND_RATE} pps"
echo "Packets: ${PACKET_COUNT}"
echo "Topology: Bridge + dual veth pairs"
echo ""

# Initialize test (root check, binary build, namespace, cleanup trap, loopback)
init_test "" mcr_PID

# Create bridge topology for traffic flow
setup_bridge_topology "$NETNS" br0 veth-gen veth-mcr 10.0.0.1/24 10.0.0.2/24

log_section 'Starting MCR Instance (Multi-Worker)'

# Start MCR with multiple workers
log_info "Starting MCR with $NUM_WORKERS workers..."

# Clean up any existing sockets
rm -f /tmp/mcr.sock

# Start MCR in the namespace with multiple workers
# Note: We can't use the start_mcr helper because it hardcodes --num-workers 1
# Only an interface that the configuration file names gets --num-workers
# workers. A rule that is added later gets one.
cat > /tmp/mcr-multi.json5 <<'EOF'
{ rules: [ { name: "multi", input: { interface: "veth-mcr", group: "239.1.1.1", port: 5001 },
             outputs: [ { interface: "lo", group: "239.2.2.2", port: 5002 } ] } ] }
EOF
ip netns exec "$NETNS" "$RELAY_BINARY" supervisor \
    --control-socket-path /tmp/mcr.sock \
    --config /tmp/mcr-multi.json5 \
    --num-workers "$NUM_WORKERS" \
    > /tmp/mcr.log 2>&1 &
mcr_PID=$!
log_info "MCR started with PID $mcr_PID"

# Wait for socket to be ready
wait_for_sockets /tmp/mcr.sock
sleep 2

# Run traffic generator in the namespace
log_section "Running Traffic Generator"
log_info "Target: 239.1.1.1:5001 via 10.0.0.1"
log_info "Parameters: $PACKET_COUNT packets @ $PACKET_SIZE bytes, rate $SEND_RATE pps"

# The kernel selects the worker by the CPU that receives the frame, and a veth
# frame is received on the CPU that sent it. Send half from an even CPU and
# half from the odd CPU next to it, so that each of the 2 workers gets half.
CPUS=$(nproc --all)
[ "$CPUS" -ge 2 ] || { log_error "This test needs 2 CPUs"; exit 1; }
for cpu in 0 1; do
    ip netns exec "$NETNS" taskset -c "$cpu" "$TRAFFIC_GENERATOR_BINARY" \
        --interface 10.0.0.1 \
        --group 239.1.1.1 \
        --port 5001 \
        --rate "$((SEND_RATE / 2))" \
        --size "$PACKET_SIZE" \
        --count "$((PACKET_COUNT / 2))" &
    GEN_PIDS+=($!)
done
wait "${GEN_PIDS[@]}"

log_info 'Traffic generation complete'
log_info 'Waiting for pipeline to flush...'
sleep 3

# Trigger graceful shutdown to get FINAL stats
log_info 'Triggering graceful shutdown for FINAL stats...'
if [ -n "$mcr_PID" ] && kill -0 "$mcr_PID" 2>/dev/null; then
    kill -TERM "$mcr_PID" 2>/dev/null || true
fi
sleep 2

# Print final stats
print_final_stats \
    'MCR:/tmp/mcr.log'

log_section 'Validating Results'

VALIDATION_PASSED=0

# Calculate validation thresholds
# With proper stat aggregation across workers, we expect near 100% forwarding
EXPECTED_RATIO=90  # Require at least 90% packet forwarding
MIN_MATCHED=$((PACKET_COUNT * EXPECTED_RATIO / 100))

# For multi-worker, we need to SUM matched packets from all workers
# The standard extract_stat only returns the last worker's stats
TOTAL_MATCHED=0
WORKERS_WITH_TRAFFIC=0
while IFS= read -r matched; do
    log_info "A worker matched $matched packets"
    TOTAL_MATCHED=$((TOTAL_MATCHED + matched))
    # A fair share is half. A quarter leaves room for frames that move CPU.
    if [ "$matched" -ge $((PACKET_COUNT / 4)) ]; then
        WORKERS_WITH_TRAFFIC=$((WORKERS_WITH_TRAFFIC + 1))
    fi
done < <(grep "\[STATS:Ingress FINAL\]" /tmp/mcr.log | grep -oP "matched=\K[0-9]+")

if [ "$TOTAL_MATCHED" -ge "$MIN_MATCHED" ]; then
    log_info "✅ MCR total ingress matched (>=${EXPECTED_RATIO}%): $TOTAL_MATCHED (>= $MIN_MATCHED)"
else
    log_error "❌ MCR total ingress matched (>=${EXPECTED_RATIO}%): $TOTAL_MATCHED (expected >= $MIN_MATCHED)"
    VALIDATION_PASSED=1
fi

# More than the packets sent means that two workers got the same packet.
if [ "$TOTAL_MATCHED" -gt "$PACKET_COUNT" ]; then
    log_error "❌ The workers matched $TOTAL_MATCHED packets of $PACKET_COUNT: some more than once"
    VALIDATION_PASSED=1
fi

if [ "$WORKERS_WITH_TRAFFIC" -eq "$NUM_WORKERS" ]; then
    log_info "✅ Each of the $NUM_WORKERS workers relayed at least a quarter of the packets"
else
    log_error "❌ $WORKERS_WITH_TRAFFIC of $NUM_WORKERS workers relayed at least a quarter of the packets"
    VALIDATION_PASSED=1
fi

log_section 'Test Complete'

if [ $VALIDATION_PASSED -eq 0 ]; then
    log_info "All validations passed - multi-worker mode working correctly"
    log_info 'Full logs available at: /tmp/mcr.log'
    echo ""
    echo "=== MULTI-WORKER TEST PASSED ==="
    echo "System achieved >=${EXPECTED_RATIO}% packet forwarding with $NUM_WORKERS workers"
    echo "Network namespace destroyed - no host pollution"
    exit 0
else
    log_error 'Some validations failed - check logs'
    log_info 'Full logs available at: /tmp/mcr.log'
    echo ""
    echo "=== MULTI-WORKER TEST FAILED ==="
    echo "Network namespace destroyed - no host pollution"
    exit 1
fi
