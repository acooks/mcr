// SPDX-License-Identifier: Apache-2.0 OR MIT
// Integration test utilities
//
// This module provides abstractions for integration testing of the multicast relay.
// All tests require root privileges to create network namespaces and veth interfaces.

/// Skip the test when the process is not root.
///
/// Integration tests require root privileges for creating network namespaces
/// and veth pairs (CAP_SYS_ADMIN). This is different from mcrd runtime which
/// only needs CAP_NET_RAW, CAP_SETUID, CAP_SETGID.
///
/// Without root, the macro writes a `SKIPPED` line to stderr and returns
/// from the test, so the test passes without running. The line goes to
/// the stderr file descriptor, not through `eprintln!`, so the test
/// harness does not capture it: each skip is visible.
///
/// Use this macro at the start of every test function. The function must
/// return `()` or `Result<(), E>`:
///
/// ```rust,ignore
/// #[test]
/// fn test_something() -> Result<()> {
///     require_root!();
///     // ... test code
/// }
/// ```
#[macro_export]
macro_rules! require_root {
    () => {
        if !nix::unistd::geteuid().is_root() {
            $crate::common::report_skip("needs root for network namespaces and veth pairs");
            return $crate::common::Skipped::skipped();
        }
    };
}

/// The value that a test function returns when `require_root!` skips it.
pub trait Skipped {
    fn skipped() -> Self;
}

impl Skipped for () {
    fn skipped() -> Self {}
}

impl<E> Skipped for Result<(), E> {
    fn skipped() -> Self {
        Ok(())
    }
}

/// Write a `SKIPPED` line for the current test to the stderr file
/// descriptor. The test harness captures `eprintln!` output, but not a
/// direct write to `std::io::stderr()`.
pub fn report_skip(reason: &str) {
    use std::io::Write;
    let thread = std::thread::current();
    let test = thread.name().unwrap_or("<unknown test>");
    let _ = writeln!(
        std::io::stderr(),
        "SKIPPED {test}: {reason}. Run: just test-integration"
    );
}

pub mod control_client;
pub mod mcr;
pub mod network;
pub mod packet;
pub mod stats;
pub mod traffic;

pub use control_client::ControlClient;
pub use mcr::{McrInstance, McrInstanceBuilder};
pub use network::{NetworkNamespace, VethPair};
pub use stats::Stats;

use std::path::PathBuf;

/// Get the path to a compiled binary
pub fn binary_path(name: &str) -> PathBuf {
    let mut path = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    path.push("target");

    // Use release binaries for tests (they're faster and closer to production)
    path.push("release");
    path.push(name);

    if !path.exists() {
        panic!(
            "Binary '{}' not found at {:?}. Run: cargo build --release --bins",
            name, path
        );
    }

    path
}

/// True while the process exists and is not a zombie (/proc/<pid>/stat
/// state `Z` means dead but not yet reaped).
pub fn is_process_running(pid: u32) -> bool {
    match std::fs::read_to_string(format!("/proc/{pid}/stat")) {
        Ok(stat) => !stat.contains(") Z"),
        Err(_) => false,
    }
}
