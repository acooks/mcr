#!/bin/bash
# Test that mcrd works with Linux capabilities instead of root.
#
# The test starts the supervisor as the current user, with a rule on lo,
# and checks these things:
# 1. The supervisor starts.
# 2. Each thread of each worker runs as nobody with only CAP_NET_RAW, and
#    the workers stay up.
# 3. The control socket responds.
#
# Prerequisites:
#   - Build: just build-release
#   - Set capabilities: just set-caps (requires sudo once)
#
# Run: ./tests/capabilities_test.sh (no sudo needed!)
# MCRD and MCRCTL in the environment select other binaries.

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PROJECT_ROOT="$(cd "$SCRIPT_DIR/.." && pwd)"
MCRD="${MCRD:-$PROJECT_ROOT/target/release/mcrd}"
MCRCTL="${MCRCTL:-$PROJECT_ROOT/target/release/mcrctl}"
WORK_DIR="$(mktemp -d /tmp/mcr_caps_test.XXXXXX)"
CONTROL_SOCKET="$WORK_DIR/mcrd.sock"
CONFIG="$WORK_DIR/rules.json5"
LOG="$WORK_DIR/mcrd.log"
NOBODY_UID=65534
# CAP_NET_RAW is capability 13.
WORKER_CAPS=0000000000002000

cleanup() {
    if [[ -n "${MCR_PID:-}" ]]; then
        kill "$MCR_PID" 2>/dev/null || true
        wait "$MCR_PID" 2>/dev/null || true
    fi
    rm -rf "$WORK_DIR"
}
trap cleanup EXIT

fail() {
    echo "FAILED: $1"
    echo "--- mcrd log"
    cat "$LOG" || true
    exit 1
}

echo "=== MCR Capabilities Test ==="
echo ""

# Check we're NOT running as root
if [[ $EUID -eq 0 ]]; then
    echo "ERROR: This test should be run WITHOUT sudo"
    echo "It verifies that mcrd works with capabilities instead of root."
    exit 1
fi

# Check binary exists
if [[ ! -x "$MCRD" ]]; then
    echo "ERROR: mcrd not found at $MCRD"
    echo "Run: just build-release"
    exit 1
fi

# Check capabilities are set
CAPS=$(getcap "$MCRD" 2>/dev/null || true)
if [[ -z "$CAPS" ]] || ! echo "$CAPS" | grep -q "cap_net_raw"; then
    echo "ERROR: Capabilities not set on mcrd"
    echo "Run: just set-caps"
    exit 1
fi

echo "Binary: $MCRD"
echo "Capabilities: $CAPS"
echo ""

cat >"$CONFIG" <<'EOF'
{
  rules: [
    {
      input: { interface: "lo", group: "239.255.0.1", port: 5001 },
      outputs: [ { interface: "lo", group: "239.255.0.2", port: 5002 } ]
    }
  ]
}
EOF

# Test 1: Start mcrd without sudo
echo "Test 1: Starting mcrd without sudo..."
"$MCRD" supervisor --config "$CONFIG" --num-workers 1 \
    --control-socket-path "$CONTROL_SOCKET" >"$LOG" 2>&1 &
MCR_PID=$!
sleep 2

if ! ps -p "$MCR_PID" > /dev/null 2>&1; then
    fail "mcrd did not start"
fi
echo "  PASS: mcrd running as $(ps -p $MCR_PID -o user= | tr -d ' ') (PID $MCR_PID)"

# Test 2: Each worker drops to nobody with CAP_NET_RAW only, and stays up.
# A worker that cannot drop its privileges exits, and the supervisor
# starts a new one with a new PID.
echo ""
echo "Test 2: Checking the workers..."
WORKERS=$(pgrep -P "$MCR_PID" -f "mcrd worker" | sort || true)
[[ -n "$WORKERS" ]] || fail "no worker runs"
# capset changes one thread, so examine each thread of each worker.
for pid in $WORKERS; do
    for task in /proc/"$pid"/task/*; do
        tid=$(basename "$task")
        uid=$(awk '/^Uid:/ {print $2}' "$task/status")
        prm=$(awk '/^CapPrm:/ {print $2}' "$task/status")
        [[ "$uid" == "$NOBODY_UID" ]] || fail "worker $pid thread $tid runs as UID $uid, expected $NOBODY_UID"
        [[ "$prm" == "$WORKER_CAPS" ]] || fail "worker $pid thread $tid has CapPrm $prm, expected $WORKER_CAPS"
    done
done
sleep 2
AGAIN=$(pgrep -P "$MCR_PID" -f "mcrd worker" | sort || true)
[[ "$WORKERS" == "$AGAIN" ]] || fail "workers restarted: $(echo $WORKERS) became $(echo $AGAIN)"
echo "  PASS: workers $(echo $WORKERS) run as nobody with CAP_NET_RAW only"

# Test 3: Control socket responds
echo ""
echo "Test 3: Testing control socket..."
PING=$("$MCRCTL" --socket-path "$CONTROL_SOCKET" ping 2>&1 || true)
if ! echo "$PING" | grep -qi "pong"; then
    fail "Ping failed: $PING"
fi
echo "  PASS: Control socket responding"

echo ""
echo "=== All capability tests passed ==="
