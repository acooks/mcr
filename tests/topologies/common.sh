#!/bin/bash
# Common functions for topology tests
# Source this file from topology test scripts

set -euo pipefail

# --- Configuration Variables (can be overridden before sourcing) ---
RELAY_BINARY="${RELAY_BINARY:-target/release/mcrd}"
CONTROL_CLIENT_BINARY="${CONTROL_CLIENT_BINARY:-target/release/mcrctl}"
TRAFFIC_GENERATOR_BINARY="${TRAFFIC_GENERATOR_BINARY:-target/release/mcrgen}"

# --- Test Initialization ---

# Initialize test environment with network namespace
# Handles: root check, binary build, namespace creation, cleanup trap, loopback
#
# Usage: init_test <test_title> [pid_var_names...]
#
# Arguments:
#   test_title    - Display name for the test (e.g., "Edge Case Tests")
#   pid_var_names - Optional: variable names holding PIDs for graceful cleanup
#                   (e.g., mcr1_PID mcr2_PID)
#
# Sets:
#   NETNS - The namespace name (derived from script filename)
#
# Example:
#   init_test "Baseline Performance Test" mcr1_PID mcr2_PID
#   setup_bridge_topology "$NETNS" br0 veth-gen veth-mcr 10.0.0.1/24 10.0.0.2/24
#
init_test() {
    local test_title="$1"
    shift
    local pid_vars=("$@")  # Remaining args are PID variable names for cleanup

    # Derive namespace from calling script's filename
    # e.g., edge_cases.sh -> mcr_edge_cases
    local script_basename
    script_basename=$(basename "${BASH_SOURCE[1]}" .sh)
    NETNS="mcr_${script_basename}"
    export NETNS

    # Check for root privileges
    if [ "$EUID" -ne 0 ]; then
        echo "ERROR: This test requires root privileges for network namespace isolation"
        echo "Please run with: sudo $0"
        exit 1
    fi

    # Build binaries if needed
    ensure_binaries_built

    # Print test header (skip if empty - caller will print custom header)
    if [ -n "$test_title" ]; then
        echo "=== $test_title ==="
        echo ""
    fi

    # Clean up any existing namespace
    ip netns del "$NETNS" 2>/dev/null || true

    # Create new namespace
    ip netns add "$NETNS"

    # Set up cleanup trap with optional PID variables
    if [ ${#pid_vars[@]} -gt 0 ]; then
        # shellcheck disable=SC2064
        trap "graceful_cleanup_namespace '$NETNS' ${pid_vars[*]}" EXIT
    else
        # shellcheck disable=SC2064
        trap "graceful_cleanup_namespace '$NETNS'" EXIT
    fi

    log_section 'Network Namespace Setup'

    # Enable loopback in namespace
    sudo ip netns exec "$NETNS" ip link set lo up
}

# Initialize multi-namespace test environment
# Creates multiple network namespaces with loopback enabled
# Usage: init_multi_ns_test <test_title> <ns1> <ns2> ...
# Example: init_multi_ns_test "PIM Neighbor Test" mcr_pim_1 mcr_pim_2
init_multi_ns_test() {
    local test_title="$1"
    shift
    local namespaces=("$@")

    # Check for root privileges
    if [ "$EUID" -ne 0 ]; then
        echo "ERROR: This test requires root privileges for network namespace isolation"
        echo "Please run with: sudo $0"
        exit 1
    fi

    # Build binaries if needed
    ensure_binaries_built

    # Print test header
    if [ -n "$test_title" ]; then
        echo "=== $test_title ==="
        echo ""
    fi

    log_section 'Creating Network Namespaces'

    # Clean up and create namespaces
    for ns in "${namespaces[@]}"; do
        ip netns del "$ns" 2>/dev/null || true
        ip netns add "$ns"
        sudo ip netns exec "$ns" ip link set lo up
        log_info "Created namespace: $ns"
    done
}

# Cleanup multiple namespaces
# Usage: cleanup_multi_ns <ns1> <ns2> ...
cleanup_multi_ns() {
    log_info "Cleaning up namespaces..."
    for ns in "$@"; do
        # Kill all processes in namespace
        sudo ip netns pids "$ns" 2>/dev/null | xargs -r sudo kill -9 2>/dev/null || true
        # Delete namespace
        sudo ip netns del "$ns" 2>/dev/null || true
    done
    log_info "Cleanup complete"
}

# --- Build Utilities ---

# Ensure required binaries are built
# Checks if pre-built binaries exist; if not, attempts to build with cargo.
# This allows CI to pre-build binaries and skip redundant builds when running
# scripts with sudo (where cargo may not be in PATH).
#
# Usage: ensure_binaries_built
ensure_binaries_built() {
    local need_build=false

    # Check if all required binaries exist and are executable
    for binary in "$RELAY_BINARY" "$CONTROL_CLIENT_BINARY" "$TRAFFIC_GENERATOR_BINARY"; do
        if [ ! -x "$binary" ]; then
            need_build=true
            break
        fi
    done

    if [ "$need_build" = true ]; then
        echo "=== Building Release Binaries ==="
        if ! command -v cargo &> /dev/null; then
            echo "ERROR: cargo not found and pre-built binaries not available"
            echo "Either install Rust/cargo or pre-build with: cargo build --release --bins"
            exit 1
        fi
        cargo build --release
        echo ""
    else
        echo "=== Using Pre-built Binaries ==="
    fi
}

# Default test parameters
DEFAULT_PACKET_SIZE=1400      # Leaves room for headers (UDP 8 + IP 20 + Ethernet 14)
DEFAULT_PACKET_COUNT=1000000  # 1M packets for quick tests
DEFAULT_SEND_RATE=500000      # 500k pps target

# Timeout constants (in seconds) - can be overridden before sourcing
TIMEOUT_INTERFACE_READY="${TIMEOUT_INTERFACE_READY:-5}"    # Wait for interface UP state
TIMEOUT_BRIDGE_FORWARD="${TIMEOUT_BRIDGE_FORWARD:-10}"     # Wait for bridge STP forwarding
TIMEOUT_SOCKET_READY="${TIMEOUT_SOCKET_READY:-30}"         # Wait for control socket creation (CI can be slow)
TIMEOUT_GRACEFUL_SHUTDOWN="${TIMEOUT_GRACEFUL_SHUTDOWN:-2}" # Wait for graceful SIGTERM exit

# --- Logging Utilities ---
log_info() {
    echo "[INFO] $*" >&2
}

log_error() {
    echo "[ERROR] $*" >&2
}

log_section() {
    echo "" >&2
    echo "=== $* ===" >&2
}

# --- Network Setup Functions ---

# Create and configure a veth pair (legacy - prefer setup_bridge_topology for tests)
# Usage: setup_veth_pair <name1> <name2> <ip1/prefix> <ip2/prefix>
setup_veth_pair() {
    local name1="$1"
    local name2="$2"
    local ip1="$3"
    local ip2="$4"

    log_info "Creating veth pair: $name1 ↔ $name2"
    ip link add "$name1" type veth peer name "$name2"
    ip addr add "$ip1" dev "$name1"
    ip addr add "$ip2" dev "$name2"
    ip link set "$name1" up
    ip link set "$name2" up
}

# Enable loopback interface (required in new network namespace)
enable_loopback() {
    log_info "Enabling loopback interface"
    ip link set lo up
}

# Create a bridge topology with dual veth pairs to eliminate AF_PACKET duplication
# This creates a virtual switch with two separate "cables" - one for traffic generator,
# one for MCR - preventing MCR from seeing its own TX traffic on RX.
#
# Topology:
#   [Generator: gen_ip] <--veth-gen--veth-gen-p--> [BRIDGE] <--veth-mcr-p--veth-mcr--> [MCR: mcr_ip]
#
# Usage: setup_bridge_topology <netns> <bridge_name> <gen_veth> <mcr_veth> <gen_ip/prefix> <mcr_ip/prefix>
# Example: setup_bridge_topology "$NS" br0 veth-gen veth-mcr 10.0.0.1/24 10.0.0.2/24
setup_bridge_topology() {
    local netns="$1"
    local bridge="$2"
    local gen_veth="$3"     # Generator-side veth (e.g., veth-gen)
    local mcr_veth="$4"     # MCR-side veth (e.g., veth-mcr)
    local gen_ip="$5"       # Generator IP with prefix (e.g., 10.0.0.1/24)
    local mcr_ip="$6"       # MCR IP with prefix (e.g., 10.0.0.2/24)

    local gen_veth_peer="${gen_veth}-p"
    local mcr_veth_peer="${mcr_veth}-p"

    log_info "Creating bridge topology: $bridge with $gen_veth and $mcr_veth"

    # Create bridge
    sudo ip netns exec "$netns" ip link add name "$bridge" type bridge
    sudo ip netns exec "$netns" ip link set "$bridge" up

    # Create veth pair for traffic generator
    sudo ip netns exec "$netns" ip link add "$gen_veth" type veth peer name "$gen_veth_peer"
    sudo ip netns exec "$netns" ip addr add "$gen_ip" dev "$gen_veth"
    sudo ip netns exec "$netns" ip link set "$gen_veth" up
    sudo ip netns exec "$netns" ip link set "$gen_veth_peer" up
    # Create veth pair for MCR
    sudo ip netns exec "$netns" ip link add "$mcr_veth" type veth peer name "$mcr_veth_peer"
    sudo ip netns exec "$netns" ip addr add "$mcr_ip" dev "$mcr_veth"
    sudo ip netns exec "$netns" ip link set "$mcr_veth" up
    sudo ip netns exec "$netns" ip link set "$mcr_veth_peer" up

    # Attach peer ends to bridge
    sudo ip netns exec "$netns" ip link set "$gen_veth_peer" master "$bridge"
    sudo ip netns exec "$netns" ip link set "$mcr_veth_peer" master "$bridge"

    # Wait for bridge ports to reach forwarding state
    wait_for_bridge_forwarding "$netns" "$bridge" "$gen_veth_peer" "$mcr_veth_peer"

    log_info "Bridge topology created: Generator($gen_veth:$gen_ip) <-> Bridge($bridge) <-> MCR($mcr_veth:$mcr_ip)"
}

# Wait for bridge ports to reach forwarding state
# STP can delay ports through listening/learning states (30+ seconds by default)
# This function waits until all specified ports are forwarding, or times out
# Usage: wait_for_bridge_forwarding <netns> <bridge> <port1> [port2] ...
wait_for_bridge_forwarding() {
    local netns="$1"
    local bridge="$2"
    shift 2
    local ports=("$@")

    local timeout=$TIMEOUT_BRIDGE_FORWARD
    local start=$(date +%s)

    log_info "Waiting for bridge $bridge ports to reach forwarding state..."

    for port in "${ports[@]}"; do
        while true; do
            # Get port state from bridge link output
            # State can be: disabled, blocking, listening, learning, forwarding
            local state=$(sudo ip netns exec "$netns" bridge link show dev "$port" 2>/dev/null | grep -oP 'state \K\w+' || echo "unknown")

            if [ "$state" = "forwarding" ]; then
                log_info "Bridge port $port is forwarding"
                break
            fi

            if [ "$(($(date +%s) - start))" -gt "$timeout" ]; then
                log_error "Timeout waiting for bridge port $port to reach forwarding state (current: $state)"
                log_error "Bridge may have STP enabled with long forward delay"
                # Show bridge STP status for debugging
                sudo ip netns exec "$netns" bridge link show dev "$port" >&2 || true
                return 1
            fi

            sleep 0.1
        done
    done

    log_info "All bridge ports are forwarding"
}

# --- MCR Instance Management ---

# Start an MCR instance
# Usage: start_mcr <name> <interface> <control_socket> [log_file] [core_id] [netns]
start_mcr() {
    local name="$1"
    local interface="$2"
    local control_socket="$3"
    local log_file="${4:-/tmp/${name}.log}"
    local core_id="${5:-0}"
    local netns="${6:-}"  # Optional network namespace

    log_info "Starting $name (interface: $interface, socket: $control_socket, CPU core: $core_id)"

    # Clean up any stale files from previous runs (prevents collision between tests)
    rm -f "$control_socket"
    rm -f "$log_file"

    # Wait for interface to be ready (critical for network namespace timing)
    local timeout=$TIMEOUT_INTERFACE_READY
    local elapsed=0
    if [ -n "$netns" ]; then
        while ! sudo ip netns exec "$netns" ip link show "$interface" >/dev/null 2>&1; do
            if [ $elapsed -ge $timeout ]; then
                log_error "Timeout waiting for interface $interface in namespace $netns"
                return 1
            fi
            sleep 0.1
            elapsed=$((elapsed + 1))
        done
        # Ensure interface is UP
        while ! sudo ip netns exec "$netns" ip link show "$interface" | grep -q 'state UP'; do
            if [ $elapsed -ge $((timeout * 2)) ]; then
                log_error "Timeout waiting for interface $interface to be UP in namespace $netns"
                return 1
            fi
            sleep 0.1
            elapsed=$((elapsed + 1))
        done
        log_info "Interface $interface is ready (state UP)"
    else
        while ! ip link show "$interface" >/dev/null 2>&1; do
            if [ $elapsed -ge $timeout ]; then
                log_error "Timeout waiting for interface $interface"
                return 1
            fi
            sleep 0.1
            elapsed=$((elapsed + 1))
        done
    fi

    # If namespace specified, run in that namespace
    # Note: sudo -E is required to preserve environment variables like MCR_STATS_INTERVAL_MS
    if [ -n "$netns" ]; then
        sudo -E ip netns exec "$netns" taskset -c "$core_id" "$RELAY_BINARY" supervisor \
            --control-socket-path "$control_socket" \
            --interface "$interface" \
            --num-workers 1 \
            > "$log_file" 2>&1 &
    else
        taskset -c "$core_id" "$RELAY_BINARY" supervisor \
            --control-socket-path "$control_socket" \
            --interface "$interface" \
            --num-workers 1 \
            > "$log_file" 2>&1 &
    fi

    local pid=$!
    log_info "$name started with PID $pid"

    # Store PID for cleanup (export so parent shell can access)
    export "${name}_PID=$pid"
}

# Wait for MCR control sockets to be ready and responding
# Verifies both socket file existence AND that mcrctl can connect
# Usage: wait_for_sockets <socket1> [socket2] [socket3] ...
wait_for_sockets() {
    log_info "Waiting for MCR instances to start..."
    local timeout=$TIMEOUT_SOCKET_READY
    local start=$(date +%s)

    for socket in "$@"; do
        # Derive log file from socket path (e.g., /tmp/mcr1.sock -> /tmp/mcr1.log)
        local log_file="${socket%.sock}.log"

        # Phase 1: Wait for socket file to exist
        while ! [ -S "$socket" ]; do
            if [ "$(($(date +%s) - start))" -gt "$timeout" ]; then
                log_error "Timeout waiting for socket file: $socket"
                # Show MCR log to help debug why it didn't start
                if [ -f "$log_file" ]; then
                    log_error "MCR log ($log_file):"
                    tail -20 "$log_file" >&2 || true
                fi
                return 1
            fi
            sleep 0.1
        done

        # Phase 2: Verify mcrctl can actually connect
        while ! "$CONTROL_CLIENT_BINARY" --socket-path "$socket" list >/dev/null 2>&1; do
            if [ "$(($(date +%s) - start))" -gt "$timeout" ]; then
                log_error "Timeout waiting for socket to accept connections: $socket"
                return 1
            fi
            sleep 0.1
        done
        log_info "Socket ready and responding: $socket"
    done
}

# --- Rule Configuration Functions ---

# Add a forwarding rule to an MCR instance
# Usage: add_rule <socket> <input_iface> <input_group> <input_port> <output_spec>
# Output spec format: "group:port:interface"
add_rule() {
    local socket="$1"
    local input_iface="$2"
    local input_group="$3"
    local input_port="$4"
    local output_spec="$5"

    log_info "Adding rule: $input_iface ($input_group:$input_port) → $output_spec"

    "$CONTROL_CLIENT_BINARY" --socket-path "$socket" add \
        --input-interface "$input_iface" \
        --input-group "$input_group" \
        --input-port "$input_port" \
        --outputs "$output_spec" > /dev/null
}

# --- Traffic Generation ---

# Run traffic generator
# Usage: run_traffic <interface_ip> <group> <port> <packet_count> <packet_size> <rate>
run_traffic() {
    local interface_ip="$1"
    local group="$2"
    local port="$3"
    local packet_count="$4"
    local packet_size="$5"
    local rate="$6"

    log_section "Running Traffic Generator"
    log_info "Target: $group:$port via $interface_ip"
    log_info "Parameters: $packet_count packets @ $packet_size bytes, rate $rate pps"

    "$TRAFFIC_GENERATOR_BINARY" \
        --interface "$interface_ip" \
        --group "$group" \
        --port "$port" \
        --rate "$rate" \
        --size "$packet_size" \
        --count "$packet_count"

    log_info "Traffic generation complete"
}

# --- Stats and Validation ---

# Extract stats from MCR log file
# Usage: get_stats <log_file>
get_stats() {
    local log_file="$1"

    if [ ! -f "$log_file" ]; then
        log_error "Log file not found: $log_file"
        return 1
    fi

    # Get FINAL stats lines (graceful shutdown stats)
    # Format: [STATS:Ingress FINAL] and [STATS:Egress FINAL]
    tail -50 "$log_file" | grep -E "\[STATS:(Ingress|Egress) FINAL\]" | tail -2 || true
}

# Print final stats for all MCR instances
# Usage: print_final_stats <name1:logfile1> [name2:logfile2] ...
print_final_stats() {
    log_section "Final Stats Summary"

    for pair in "$@"; do
        local name="${pair%%:*}"
        local logfile="${pair#*:}"

        echo ""
        echo "$name Final Stats:"
        get_stats "$logfile" || echo "No stats found for $name"
    done
}

# Extract specific stat value from log
# Usage: extract_stat <log_file> <stat_type> <field>
# Example: extract_stat /tmp/mcr1.log "STATS:Ingress" "matched"
extract_stat() {
    local log_file="$1"
    local stat_type="$2"
    local field="$3"

    # For ingress stats, prefer FINAL stats for accuracy
    if [[ "$stat_type" == "STATS:Ingress" ]]; then
        # Try to get FINAL stats first (old format)
        local final_value=$(grep "\[STATS:Ingress FINAL\]" "$log_file" | tail -1 | grep -oP "$field=\K[0-9]+" || echo "")
        if [ -n "$final_value" ]; then
            echo "$final_value"
            return
        fi

        # Try new unified stats format [STATS]
        if [[ "$field" == "matched" || "$field" == "oversize" || "$field" == "rx" || "$field" == "not_matched" ]]; then
            # Use word boundary \b to ensure exact field match (e.g., "matched" not "not_matched")
            final_value=$(grep "\[STATS\]" "$log_file" | tail -1 | grep -oP "\b$field=\K[0-9]+" || echo "")
            if [ -n "$final_value" ]; then
                echo "$final_value"
                return
            fi
        fi
    fi

    # For egress stats
    if [[ "$stat_type" == "STATS:Egress" ]]; then
        # Try to get FINAL stats first (old format)
        local final_value=$(grep "\[STATS:Egress FINAL\]" "$log_file" | tail -1 | grep -oP "$field=\K[0-9]+" || echo "")
        if [ -n "$final_value" ]; then
            echo "$final_value"
            return
        fi

        # Try new unified stats format [STATS] with "sent" or "tx" field
        if [[ "$field" == "sent" ]]; then
            # New format uses "tx" instead of "sent" - use word boundary
            final_value=$(grep "\[STATS\]" "$log_file" | tail -1 | grep -oP "\btx=\K[0-9]+" || echo "")
            if [ -n "$final_value" ]; then
                echo "$final_value"
                return
            fi
        fi
    fi

    # Fall back to last periodic stat (old format)
    # Use tail -100000 to handle high-volume trace logs that bury stats
    # With TRACE logging enabled, logs can exceed 300k lines, so stats may be 50k+ lines from end
    # Use word boundary to ensure exact field match
    tail -100000 "$log_file" | \
        grep "\[$stat_type\]" | \
        tail -1 | \
        grep -oP "\b$field=\K[0-9]+" || echo "0"
}

# Validate stats meet expectations
# Usage: validate_stat <log_file> <stat_type> <field> <min_value> <description>
validate_stat() {
    local log_file="$1"
    local stat_type="$2"
    local field="$3"
    local min_value="$4"
    local description="$5"

    local actual=$(extract_stat "$log_file" "$stat_type" "$field")

    if [ "$actual" -ge "$min_value" ]; then
        log_info "✅ $description: $actual (>= $min_value)"
        return 0
    else
        log_error "❌ $description: $actual (expected >= $min_value)"
        return 1
    fi
}

# Validate a statistic is at most a maximum value
# Usage: validate_stat_max <log_file> <stat_type> <field> <max_value> <description>
validate_stat_max() {
    local log_file="$1"
    local stat_type="$2"
    local field="$3"
    local max_value="$4"
    local description="$5"

    local actual=$(extract_stat "$log_file" "$stat_type" "$field")

    if [ "$actual" -le "$max_value" ]; then
        log_info "✅ $description: $actual (<= $max_value)"
        return 0
    else
        log_error "❌ $description: $actual (expected <= $max_value)"
        return 1
    fi
}

# Validate a statistic is at least a percentage of an expected value
# Usage: validate_stat_percent <log_file> <stat_type> <field> <expected> <percent> <description>
# Example: validate_stat_percent /tmp/mcr.log 'STATS:Ingress' 'matched' 10000 95 "Packet match rate"
validate_stat_percent() {
    local log_file="$1"
    local stat_type="$2"
    local field="$3"
    local expected="$4"
    local percent="$5"
    local description="$6"

    local min_value=$((expected * percent / 100))
    local actual=$(extract_stat "$log_file" "$stat_type" "$field")

    if [ "$actual" -ge "$min_value" ]; then
        log_info "✅ $description: $actual (>= ${percent}% of $expected)"
        return 0
    else
        log_error "❌ $description: $actual (expected >= ${percent}% of $expected = $min_value)"
        return 1
    fi
}

# Validate a statistic is within a range [min, max]
# Usage: validate_stat_range <log_file> <stat_type> <field> <min_value> <max_value> <description>
# Example: validate_stat_range /tmp/mcr.log 'STATS:Egress' 'sent' 9500 10500 "Egress count"
validate_stat_range() {
    local log_file="$1"
    local stat_type="$2"
    local field="$3"
    local min_value="$4"
    local max_value="$5"
    local description="$6"

    local actual=$(extract_stat "$log_file" "$stat_type" "$field")

    if [ "$actual" -ge "$min_value" ] && [ "$actual" -le "$max_value" ]; then
        log_info "✅ $description: $actual (in range [$min_value, $max_value])"
        return 0
    else
        log_error "❌ $description: $actual (expected in range [$min_value, $max_value])"
        return 1
    fi
}

# Validate two values are approximately equal (within tolerance percentage)
# Usage: validate_values_match <actual> <expected> <tolerance_percent> <description>
# Example: validate_values_match 9950 10000 5 "Egress matches ingress"
validate_values_match() {
    local actual="$1"
    local expected="$2"
    local tolerance_percent="$3"
    local description="$4"

    local tolerance=$((expected * tolerance_percent / 100))
    local min_value=$((expected - tolerance))
    local max_value=$((expected + tolerance))

    if [ "$actual" -ge "$min_value" ] && [ "$actual" -le "$max_value" ]; then
        log_info "✅ $description: $actual ≈ $expected (±${tolerance_percent}%)"
        return 0
    else
        log_error "❌ $description: $actual (expected $expected ±${tolerance_percent}%)"
        return 1
    fi
}

# Validate a raw value is at least a percentage of an expected value
# Use for calculated values (like deltas) that aren't extracted from logs
# Usage: validate_min_percent <actual> <expected> <percent> <description>
# Example: validate_min_percent $delta 10000 80 "Delta packet count"
validate_min_percent() {
    local actual="$1"
    local expected="$2"
    local percent="$3"
    local description="$4"

    local min_value=$((expected * percent / 100))

    if [ "$actual" -ge "$min_value" ]; then
        log_info "✅ $description: $actual (>= ${percent}% of $expected)"
        return 0
    else
        log_error "❌ $description: $actual (expected >= ${percent}% of $expected = $min_value)"
        return 1
    fi
}

# --- Monitoring ---

# Start log monitoring in background
# Usage: start_log_monitor <name> <log_file>
start_log_monitor() {
    local name="$1"
    local log_file="$2"

    tail -f "$log_file" | sed "s/^/[$name] /" &
    echo $!
}

# Stop log monitor
# Usage: stop_log_monitor <pid>
stop_log_monitor() {
    local pid="$1"
    kill "$pid" 2>/dev/null || true
}

# --- Cleanup ---

# Graceful cleanup for network namespace with proper supervisor shutdown
# Usage: graceful_cleanup_namespace <netns_name> <supervisor_pid_var_names...>
# Example: graceful_cleanup_namespace "$NETNS" mcr1_PID mcr2_PID mcr3_PID
graceful_cleanup_namespace() {
    local netns="$1"
    shift  # Remove first arg, rest are PID variable names

    log_info "Running graceful cleanup"

    # Send SIGTERM to supervisor processes only (for graceful shutdown)
    # Workers are in their own process groups and will be shutdown via command
    for pid_var in "$@"; do
        local pid="${!pid_var}"
        if [ -n "$pid" ] && kill -0 "$pid" 2>/dev/null; then
            log_info "Sending SIGTERM to supervisor PID $pid ($pid_var)"
            sudo kill -TERM "$pid" 2>/dev/null || true
        fi
    done

    # Wait for graceful shutdown (includes 500ms grace period + worker exit time)
    log_info "Waiting for graceful shutdown..."
    sleep "$TIMEOUT_GRACEFUL_SHUTDOWN"

    # Force-kill any remaining processes in namespace
    log_info "Force-killing any remaining processes"
    sudo ip netns pids "$netns" 2>/dev/null | xargs -r sudo kill -9 2>/dev/null || true

    # Remove namespace
    sudo ip netns del "$netns" 2>/dev/null || true
    log_info "Cleanup complete"
}

# --- Protocol Test Helpers ---

# Wait for PIM neighbor to appear
# Usage: wait_for_pim_neighbor <socket> <neighbor_ip> [timeout]
# Example: wait_for_pim_neighbor /tmp/mcr1.sock 10.1.0.2 20
wait_for_pim_neighbor() {
    local socket="$1"
    local neighbor_ip="$2"
    local timeout="${3:-20}"
    local start=$(date +%s)

    log_info "Waiting for PIM neighbor $neighbor_ip..."

    while true; do
        if "$CONTROL_CLIENT_BINARY" --socket-path "$socket" pim neighbors 2>/dev/null | grep -q "$neighbor_ip"; then
            log_info "PIM neighbor $neighbor_ip discovered"
            return 0
        fi

        if [ "$(($(date +%s) - start))" -gt "$timeout" ]; then
            log_error "Timeout waiting for PIM neighbor $neighbor_ip"
            "$CONTROL_CLIENT_BINARY" --socket-path "$socket" pim neighbors 2>/dev/null || true
            return 1
        fi

        sleep 0.5
    done
}

# Wait for PIM neighbor to expire/disappear
# Usage: wait_for_pim_neighbor_expiry <socket> <neighbor_ip> [timeout]
# Example: wait_for_pim_neighbor_expiry /tmp/mcr1.sock 10.1.0.2 120
wait_for_pim_neighbor_expiry() {
    local socket="$1"
    local neighbor_ip="$2"
    local timeout="${3:-120}"
    local start=$(date +%s)

    log_info "Waiting for PIM neighbor $neighbor_ip to expire..."

    while true; do
        if ! "$CONTROL_CLIENT_BINARY" --socket-path "$socket" pim neighbors 2>/dev/null | grep -q "$neighbor_ip"; then
            log_info "PIM neighbor $neighbor_ip expired"
            return 0
        fi

        if [ "$(($(date +%s) - start))" -gt "$timeout" ]; then
            log_error "Timeout waiting for PIM neighbor $neighbor_ip to expire"
            return 1
        fi

        sleep 1
    done
}

# Print the state of an MSDP peer: disabled, connecting or established.
# Prints nothing if there is no such peer or no reply.
# Usage: msdp_peer_state <socket> <peer_ip>
msdp_peer_state() {
    "$CONTROL_CLIENT_BINARY" --socket-path "$1" msdp peers 2>/dev/null | python3 -c '
import json, sys
try:
    peers = json.load(sys.stdin)["MsdpPeers"]
except (ValueError, KeyError):
    peers = []
print(*(p["state"] for p in peers if p["address"] == sys.argv[1]))
' "$2" || true
}

# Wait until the session with an MSDP peer is established
# Usage: wait_for_msdp_peer_established <socket> <peer_ip> [timeout]
# Example: wait_for_msdp_peer_established /tmp/mcr1.sock 10.3.0.2 30
wait_for_msdp_peer_established() {
    local socket="$1"
    local peer_ip="$2"
    local timeout="${3:-30}"
    local start state
    start=$(date +%s)

    log_info "Waiting for the session with MSDP peer $peer_ip..."

    while true; do
        state=$(msdp_peer_state "$socket" "$peer_ip")
        if [ "$state" = "established" ]; then
            log_info "MSDP peer $peer_ip is established after $(($(date +%s) - start)) s"
            return 0
        fi

        if [ "$(($(date +%s) - start))" -gt "$timeout" ]; then
            log_error "MSDP peer $peer_ip is not established after $timeout s. State: ${state:-no such peer}"
            return 1
        fi

        sleep 0.5
    done
}

# Verify MSDP SA cache contains an entry
# Usage: verify_msdp_sa_entry <socket> <source> <group>
# Example: verify_msdp_sa_entry /tmp/mcr1.sock 10.0.0.1 239.1.1.1
verify_msdp_sa_entry() {
    local socket="$1"
    local source="$2"
    local group="$3"

    local sa_output
    sa_output=$("$CONTROL_CLIENT_BINARY" --socket-path "$socket" msdp sa-cache 2>/dev/null || echo "")

    if echo "$sa_output" | grep -q "$source" && echo "$sa_output" | grep -q "$group"; then
        log_info "✅ MSDP SA entry found: ($source, $group)"
        return 0
    else
        log_error "❌ MSDP SA entry not found: ($source, $group)"
        log_info "Current SA cache:"
        echo "$sa_output" >&2
        return 1
    fi
}

# Wait for MSDP SA cache entry to appear
# Usage: wait_for_msdp_sa_entry <socket> <source> <group> [timeout]
# Example: wait_for_msdp_sa_entry /tmp/mcr1.sock 10.0.0.1 239.1.1.1 20
wait_for_msdp_sa_entry() {
    local socket="$1"
    local source="$2"
    local group="$3"
    local timeout="${4:-20}"
    local start=$(date +%s)

    log_info "Waiting for MSDP SA entry ($source, $group)..."

    while true; do
        local sa_output
        sa_output=$("$CONTROL_CLIENT_BINARY" --socket-path "$socket" msdp sa-cache 2>/dev/null || echo "")

        if echo "$sa_output" | grep -q "$source" && echo "$sa_output" | grep -q "$group"; then
            log_info "MSDP SA entry ($source, $group) found"
            return 0
        fi

        if [ "$(($(date +%s) - start))" -gt "$timeout" ]; then
            log_error "Timeout waiting for MSDP SA entry ($source, $group)"
            log_info "Current SA cache:"
            echo "$sa_output" >&2
            return 1
        fi

        sleep 0.5
    done
}

# Wait for IGMP group to appear
# Usage: wait_for_igmp_group <socket> <group> [timeout]
# Example: wait_for_igmp_group /tmp/mcr1.sock 239.1.1.1 15
wait_for_igmp_group() {
    local socket="$1"
    local group="$2"
    local timeout="${3:-15}"
    local start=$(date +%s)

    log_info "Waiting for IGMP group $group..."

    while true; do
        if "$CONTROL_CLIENT_BINARY" --socket-path "$socket" igmp groups 2>/dev/null | grep -q "$group"; then
            log_info "IGMP group $group detected"
            return 0
        fi

        if [ "$(($(date +%s) - start))" -gt "$timeout" ]; then
            log_error "Timeout waiting for IGMP group $group"
            "$CONTROL_CLIENT_BINARY" --socket-path "$socket" igmp groups 2>/dev/null || true
            return 1
        fi

        sleep 0.5
    done
}

# Wait for multicast route to appear
# Usage: wait_for_mroute <socket> <group> [timeout]
# Example: wait_for_mroute /tmp/mcr1.sock 239.1.1.1 15
wait_for_mroute() {
    local socket="$1"
    local group="$2"
    local timeout="${3:-15}"
    local start=$(date +%s)

    log_info "Waiting for multicast route for $group..."

    while true; do
        if "$CONTROL_CLIENT_BINARY" --socket-path "$socket" mroute 2>/dev/null | grep -q "$group"; then
            log_info "Multicast route for $group found"
            return 0
        fi

        if [ "$(($(date +%s) - start))" -gt "$timeout" ]; then
            log_error "Timeout waiting for multicast route for $group"
            "$CONTROL_CLIENT_BINARY" --socket-path "$socket" mroute 2>/dev/null || true
            return 1
        fi

        sleep 0.5
    done
}

# Get PIM DR for an interface
# Usage: get_pim_dr <socket> <interface>
# Returns: The DR IP address, or empty string if not found
get_pim_dr() {
    local socket="$1"
    local interface="$2"

    # Parse pim neighbors output for DR information
    "$CONTROL_CLIENT_BINARY" --socket-path "$socket" pim neighbors 2>/dev/null | \
        grep -A5 "$interface" | grep -oP 'DR:\s*\K[0-9.]+' || echo ""
}

# Verify PIM DR election result
# Usage: verify_pim_dr <socket> <interface> <expected_dr_ip>
verify_pim_dr() {
    local socket="$1"
    local interface="$2"
    local expected_dr="$3"

    local neighbors_output
    neighbors_output=$("$CONTROL_CLIENT_BINARY" --socket-path "$socket" pim neighbors 2>/dev/null || echo "")

    # Check if the expected DR is marked as DR in the output
    if echo "$neighbors_output" | grep -q "DR.*$expected_dr\|$expected_dr.*DR\|is_dr.*true"; then
        log_info "✅ DR election correct: $expected_dr is DR"
        return 0
    else
        log_error "❌ DR election mismatch: expected $expected_dr to be DR"
        log_info "Neighbors output:"
        echo "$neighbors_output" >&2
        return 1
    fi
}

# Start MCR with a config file (for protocol tests)
# Usage: start_mcr_with_config <name> <config_file> <control_socket> [log_file] [core_id] [netns]
start_mcr_with_config() {
    local name="$1"
    local config_file="$2"
    local control_socket="$3"
    local log_file="${4:-/tmp/${name}.log}"
    local core_id="${5:-0}"
    local netns="${6:-}"

    log_info "Starting $name with config $config_file (socket: $control_socket, CPU core: $core_id)"

    # Clean up any stale files
    rm -f "$control_socket"
    rm -f "$log_file"

    if [ -n "$netns" ]; then
        sudo -E ip netns exec "$netns" taskset -c "$core_id" "$RELAY_BINARY" supervisor \
            --control-socket-path "$control_socket" \
            --config "$config_file" \
            --num-workers 1 \
            > "$log_file" 2>&1 &
    else
        taskset -c "$core_id" "$RELAY_BINARY" supervisor \
            --control-socket-path "$control_socket" \
            --config "$config_file" \
            --num-workers 1 \
            > "$log_file" 2>&1 &
    fi

    local pid=$!
    log_info "$name started with PID $pid"

    export "${name}_PID=$pid"
}

# Create a veth pair in a specific namespace
# Usage: create_veth_in_ns <netns> <name1> <name2> <ip1/prefix> <ip2/prefix>
create_veth_in_ns() {
    local netns="$1"
    local name1="$2"
    local name2="$3"
    local ip1="$4"
    local ip2="$5"

    log_info "Creating veth pair in $netns: $name1 ↔ $name2"
    sudo ip netns exec "$netns" ip link add "$name1" type veth peer name "$name2"
    sudo ip netns exec "$netns" ip addr add "$ip1" dev "$name1"
    sudo ip netns exec "$netns" ip addr add "$ip2" dev "$name2"
    sudo ip netns exec "$netns" ip link set "$name1" up
    sudo ip netns exec "$netns" ip link set "$name2" up
}

# Create linked network namespaces with veth connection
# Usage: create_linked_namespaces <ns1> <ns2> <veth1> <veth2> <ip1/prefix> <ip2/prefix>
create_linked_namespaces() {
    local ns1="$1"
    local ns2="$2"
    local veth1="$3"
    local veth2="$4"
    local ip1="$5"
    local ip2="$6"

    log_info "Linking namespaces $ns1 ↔ $ns2 via $veth1 ↔ $veth2"

    # Create veth pair in root namespace
    sudo ip link add "$veth1" type veth peer name "$veth2"

    # Move each end to respective namespace
    sudo ip link set "$veth1" netns "$ns1"
    sudo ip link set "$veth2" netns "$ns2"

    # Configure IPs and bring up
    sudo ip netns exec "$ns1" ip addr add "$ip1" dev "$veth1"
    sudo ip netns exec "$ns1" ip link set "$veth1" up

    sudo ip netns exec "$ns2" ip addr add "$ip2" dev "$veth2"
    sudo ip netns exec "$ns2" ip link set "$veth2" up
}

# Graceful cleanup for unshare contexts (ephemeral namespaces)
# Usage: graceful_cleanup_unshare <supervisor_pid_var_names...>
# Example: graceful_cleanup_unshare mcr1_PID mcr2_PID mcr3_PID
graceful_cleanup_unshare() {
    log_info "Running graceful cleanup"

    # Send SIGTERM to supervisor processes only (for graceful shutdown)
    # Workers are in their own process groups and will be shutdown via command
    for pid_var in "$@"; do
        local pid="${!pid_var}"
        if [ -n "$pid" ] && kill -0 "$pid" 2>/dev/null; then
            log_info "Sending SIGTERM to supervisor PID $pid ($pid_var)"
            kill -TERM "$pid" 2>/dev/null || true
        fi
    done

    # Wait for graceful shutdown (includes 500ms grace period + worker exit time)
    log_info "Waiting for graceful shutdown..."
    sleep "$TIMEOUT_GRACEFUL_SHUTDOWN"

    # Force-kill any remaining MCR processes
    log_info "Force-killing any remaining processes"
    killall -q -9 mcrd 2>/dev/null || true
    killall -q -9 mcrgen 2>/dev/null || true

    # Clean up socket files
    rm -f /tmp/mcr*.sock
    rm -f /tmp/mcr*_relay.sock

    log_info "Cleanup complete"
}

