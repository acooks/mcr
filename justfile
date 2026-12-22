# justfile for multicast_relay development
#
# Most useful tests require root for network namespaces. This justfile handles
# sudo internally where needed, so you can just run `just <target>`.
#
# Quick reference:
#   just dev  - Fast dev loop (format, lint, build, unit tests) - no root needed
#   just test - All tests with coverage report (calls sudo internally)

# Default recipe
default: dev

# =============================================================================
# DEVELOPMENT WORKFLOW
# =============================================================================

# Quick development loop - format, lint, build, unit tests (no root needed)
dev: fmt clippy build-release test-unit
    @echo ""
    @echo "✅ Development cycle complete!"
    @echo ""
    @echo "Run 'just test' for full test suite (integration tests)"

# Full test suite - all tests with coverage (calls sudo internally)
test: coverage
    @echo ""
    @echo "✅ All tests passed with coverage!"

# =============================================================================
# CODE QUALITY
# =============================================================================

# All checks of the source. CI and the pre-commit hook use these recipes.
lint: fmt clippy lint-docs unsafe-check lint-workflows lint-scripts
    @echo ""
    @echo "✅ Lint checks passed!"

# Check formatting
fmt:
    @echo "--- Checking formatting ---"
    cargo fmt --all -- --check

# Run clippy linter, without and with the feature that the tests use
clippy:
    @echo "--- Running clippy ---"
    cargo clippy --all-targets -- -D warnings
    cargo clippy --all-targets --features testing -- -D warnings

# Lint markdown documentation
lint-docs:
    @echo "--- Linting documentation ---"
    @just _need rumdl "cargo install --locked rumdl"
    rumdl check --config .markdownlint.json

# Lint the shell scripts
lint-scripts:
    @echo "--- Linting shell scripts ---"
    @just _need shellcheck "pipx install shellcheck-py"
    git ls-files '*.sh' scripts/pre-commit | xargs shellcheck --severity=warning

# Lint the GitHub workflows, with the shell commands in them
lint-workflows:
    @echo "--- Linting GitHub workflows ---"
    @just _need shellcheck "pipx install shellcheck-py"
    @just _need actionlint "pipx install actionlint-py"
    SHELLCHECK_OPTS="--severity=warning" actionlint

# Stop if TOOL is not installed
_need TOOL INSTALL:
    @command -v {{TOOL}} >/dev/null || { echo "Error: {{TOOL}} not installed. Run: {{INSTALL}}"; exit 1; }

# Auto-fix documentation formatting
fix-docs:
    @echo "--- Auto-fixing documentation ---"
    rumdl fmt --config .markdownlint.json
    @echo "✅ Done. Review changes with 'git diff'"

# Full code quality check (slow)
check: lint build-release test-unit
    @echo ""
    @echo "✅ Code quality checks passed!"

# =============================================================================
# BUILDING
# =============================================================================

# Build debug binaries
build:
    @echo "--- Building (debug) ---"
    cargo build --all-targets

# Build release binaries
build-release:
    @echo "--- Building (release) ---"
    @bash scripts/build_all.sh

# =============================================================================
# TESTING
# =============================================================================

# Run unit tests only (no root needed)
test-unit:
    @echo "--- Running unit tests (lib + bins) ---"
    cargo test --lib --bins

# Run integration tests (calls sudo internally)
test-integration: build-release
    #!/usr/bin/env bash
    set -euo pipefail
    echo "--- Running integration tests ---"

    # Use short stats interval for faster test execution
    export MCR_STATS_INTERVAL_MS=100

    cargo test --test integration --no-run --release 2>/dev/null

    TEST_BINARY=$(cargo test --test integration --no-run --release --message-format=json 2>/dev/null | jq -r 'select(.target.name == "integration" and .executable != null) | .executable' | tail -1)
    if [ -z "$TEST_BINARY" ]; then
        echo "ERROR: Integration test binary not found"
        exit 1
    fi

    sudo -E "$TEST_BINARY" --test-threads=1 --nocapture

# Run topology shell script tests (calls sudo internally)
test-topologies: build-release
    #!/usr/bin/env bash
    set -euo pipefail
    echo "--- Running topology tests ---"

    # Use short stats interval for faster test execution
    export MCR_STATS_INTERVAL_MS=100

    for test in tests/topologies/*.sh; do
        [ "$(basename "$test")" = "common.sh" ] && continue
        echo ""
        echo "=== Running $(basename "$test") ==="
        sudo -E "$test" || exit 1
    done
    echo ""
    echo "✅ All topology tests passed!"

# Run a specific topology test
test-topology NAME: build-release
    @echo "--- Running {{NAME}} topology test ---"
    @MCR_STATS_INTERVAL_MS=100 sudo -E tests/topologies/{{NAME}}.sh

# Run PIM protocol tests
test-topology-pim: build-release
    #!/usr/bin/env bash
    set -euo pipefail
    echo "--- Running PIM protocol tests ---"
    export MCR_STATS_INTERVAL_MS=100
    for test in pim_neighbor pim_join pim_transit; do
        echo ""
        echo "=== Running $test.sh ==="
        sudo -E tests/topologies/$test.sh || exit 1
    done
    echo ""
    echo "All PIM tests passed!"

# Run MSDP protocol tests
test-topology-msdp: build-release
    #!/usr/bin/env bash
    set -euo pipefail
    echo "--- Running MSDP protocol tests ---"
    export MCR_STATS_INTERVAL_MS=100
    for test in msdp_peer msdp_sa; do
        echo ""
        echo "=== Running $test.sh ==="
        sudo -E tests/topologies/$test.sh || exit 1
    done
    echo ""
    echo "All MSDP tests passed!"

# Run all protocol integration tests (PIM + MSDP)
test-topology-protocol: build-release
    #!/usr/bin/env bash
    set -euo pipefail
    echo "--- Running protocol integration tests ---"
    export MCR_STATS_INTERVAL_MS=100
    for test in pim_neighbor msdp_peer pim_join pim_transit msdp_sa protocol_e2e; do
        echo ""
        echo "=== Running $test.sh ==="
        sudo -E tests/topologies/$test.sh || exit 1
    done
    echo ""
    echo "All protocol integration tests passed!"

# Run every test that needs root: integration tests, then topology tests
test-root: test-integration test-topologies

# Run the baseline throughput test (calls sudo internally)
test-performance: build-release
    @echo "--- Running performance tests ---"
    @sudo -E bash tests/topologies/baseline_test.sh

# =============================================================================
# COVERAGE
# =============================================================================

# Run all tests with coverage (unit + integration + topology, calls sudo internally)
coverage:
    #!/usr/bin/env bash
    set -euo pipefail
    echo "=== Generating Coverage Report ==="
    echo ""

    # Use short stats interval for faster test execution
    # (default 10s is too slow for tests that validate stats reporting)
    export MCR_STATS_INTERVAL_MS=100

    # Fix permission issues from previous runs
    sudo chown -R "$(whoami):$(whoami)" target/ 2>/dev/null || true

    # Set up instrumentation
    source <(cargo llvm-cov show-env --export-prefix)
    cargo llvm-cov clean --workspace 2>/dev/null || true

    # Use /tmp so privilege-dropped workers can write profile data
    # IMPORTANT: Use the same filename pattern as cargo llvm-cov (mcr-%p-%m.profraw)
    # The pattern must match what 'cargo llvm-cov show-env' outputs, otherwise
    # cargo llvm-cov report won't find the worker profraw files!
    export LLVM_PROFILE_FILE="/tmp/mcr-%p-%m.profraw"
    # Clean up profraw files from previous runs (need sudo for root/nobody-owned files)
    sudo rm -f /tmp/mcr-*.profraw 2>/dev/null || true
    sudo rm -f target/mcr-*.profraw 2>/dev/null || true

    echo "Building instrumented binaries..."
    cargo build --release --all-targets

    echo ""
    echo "Running unit tests (lib + bins)..."
    cargo test --release --lib --bins

    echo ""
    echo "Running integration tests..."
    TEST_BINARY=$(cargo test --test integration --no-run --release --message-format=json 2>/dev/null | jq -r 'select(.target.name == "integration" and .executable != null) | .executable' | tail -1)
    if [ -z "$TEST_BINARY" ]; then
        echo "ERROR: Integration test binary not found"
        exit 1
    fi
    sudo -E LLVM_PROFILE_FILE="$LLVM_PROFILE_FILE" "$TEST_BINARY" --test-threads=1

    echo ""
    echo "Running topology tests..."
    for test in tests/topologies/*.sh; do
        [ "$(basename "$test")" = "common.sh" ] && continue
        testname="$(basename "$test")"
        echo "  $testname..."
        sudo -E LLVM_PROFILE_FILE="$LLVM_PROFILE_FILE" bash "$test" || exit 1
    done

    # Collect profile data from /tmp (where workers wrote them)
    # Need sudo because files are owned by root (supervisor) and nobody (workers)
    echo ""
    echo "Collecting profile data..."
    sudo cp /tmp/mcr-*.profraw target/ 2>/dev/null || true
    sudo chown "$(whoami):$(whoami)" target/mcr-*.profraw 2>/dev/null || true
    sudo rm -f /tmp/mcr-*.profraw 2>/dev/null || true

    # Remove corrupt profile files (from killed processes that didn't flush)
    # Find llvm-profdata from rustup toolchain or system PATH
    LLVM_PROFDATA=$(find ~/.rustup/toolchains -name llvm-profdata -type f 2>/dev/null | head -1)
    [ -z "$LLVM_PROFDATA" ] && LLVM_PROFDATA=$(command -v llvm-profdata 2>/dev/null || true)

    if [ -n "$LLVM_PROFDATA" ]; then
        echo "Validating profile data..."
        for prof in target/mcr-*.profraw; do
            [ -f "$prof" ] || continue
            if ! "$LLVM_PROFDATA" show "$prof" >/dev/null 2>&1; then
                echo "  Removing corrupt profile: $(basename "$prof")"
                rm -f "$prof"
            fi
        done
    else
        echo "Warning: llvm-profdata not found, skipping profile validation"
    fi

    echo ""
    echo "Generating report..."
    cargo llvm-cov report --release --html --output-dir target/coverage

    echo ""
    echo "=== Coverage Summary ==="
    cargo llvm-cov report --release

    echo ""
    echo "Report: target/coverage/html/index.html"

# Quick coverage (unit tests only, no root needed)
coverage-quick:
    #!/usr/bin/env bash
    set -euxo pipefail
    cargo llvm-cov --lib --html --output-dir target/coverage
    echo "Report: target/coverage/html/index.html"

# =============================================================================
# SECURITY & MAINTENANCE
# =============================================================================

# Check the dependencies: advisories, licences and sources (deny.toml)
audit:
    @echo "--- Checking the dependencies ---"
    @just _need cargo-deny "cargo install --locked cargo-deny"
    cargo deny check

# Check for outdated dependencies
outdated:
    @echo "--- Checking outdated dependencies ---"
    cargo outdated

# Check unsafe code usage
unsafe-check:
    @echo "--- Checking unsafe code ---"
    @./scripts/check_unsafe.sh

# Generate unsafe code report
unsafe-report:
    @echo "--- Generating unsafe code report ---"
    @command -v cargo-geiger >/dev/null || cargo install cargo-geiger
    @cargo geiger --all-features 2>&1 | tee target/geiger-report.txt || true
    @echo "Report: target/geiger-report.txt"

# Clean build artifacts
clean:
    @echo "--- Cleaning ---"
    cargo clean

# =============================================================================
# SETUP
# =============================================================================

# Install git hooks
setup-hooks:
    @echo "--- Installing git hooks ---"
    @cp scripts/pre-commit .git/hooks/pre-commit
    @chmod +x .git/hooks/pre-commit
    @echo "✅ Pre-commit hook installed"

# Setup kernel tuning for performance testing
setup-kernel:
    @echo "--- Setting up kernel tuning ---"
    @sudo bash scripts/setup_kernel_tuning.sh

# =============================================================================
# CAPABILITIES (Run without root)
# =============================================================================

# Set capabilities on release binary (one-time setup)
set-caps: build-release
    @echo "--- Setting capabilities on mcrd ---"
    sudo setcap 'cap_net_raw,cap_setuid,cap_setgid=eip' ./target/release/mcrd
    @getcap ./target/release/mcrd

# Clear capabilities from binary
clear-caps:
    @echo "--- Clearing capabilities ---"
    @sudo setcap -r ./target/release/mcrd 2>/dev/null || true
    @getcap ./target/release/mcrd || echo "(no capabilities set)"

# Build and set capabilities
build-with-caps: build-release set-caps
    @echo "✅ Binary ready to run without sudo"

# Run supervisor with capabilities (no sudo needed after set-caps)
run-caps *ARGS:
    ./target/release/mcrd supervisor {{ARGS}}

# Test that capabilities work (run after set-caps, no sudo needed)
test-caps:
    @./tests/capabilities_test.sh
