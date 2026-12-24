// SPDX-License-Identifier: Apache-2.0 OR MIT
//! **Integration Tests: Supervisor Death**
//!
//! A supervisor that dies without running its shutdown path (SIGKILL, a
//! panic) must not leave data-plane workers running. Workers sit in their
//! own process group, so nothing signals them: they have to notice the
//! command stream closing and exit on their own.
//!
//! The setup covers the conditions that made them outlive it:
//! - Two workers on two interfaces, so the later worker is spawned while the
//!   earlier worker's pipes are open in the supervisor and could inherit them.
//! - Optionally, a periodic ruleset sync after both workers exist. Each
//!   worker answers a sync with an acknowledgement that the periodic path
//!   never reads, so it stays in the supervisor's end of the command stream
//!   and the supervisor's death reaches the worker as ECONNRESET rather than
//!   EOF (a Unix stream socket closed with unread data resets its peer:
//!   net/unix/af_unix.c unix_release_sock). The sync period is shortened to
//!   1 s; in service it is 5 minutes, so any supervisor that has run that
//!   long is in this state. Without the sync the worker sees EOF.
//!
//! Nothing reads a worker's log pipe once the supervisor is gone, so every
//! log line the worker writes after the kill fails with EPIPE, as in
//! service.

use anyhow::{Context, Result};
use nix::sys::signal::{kill, Signal};
use nix::sys::wait::{waitpid, WaitPidFlag, WaitStatus};
use nix::unistd::Pid;
use std::collections::{HashMap, HashSet};
use std::time::{Duration, Instant};
use tokio::time::sleep;

use crate::common::{is_process_running, ControlClient, McrInstance, NetworkNamespace, VethPair};

/// Makes this process the child subreaper while alive, so workers orphaned
/// by the supervisor's death become its children and their exit status can
/// be read. SIGKILLs and reaps any listed worker still running on drop.
struct Subreaper(Vec<u32>);

impl Subreaper {
    fn new() -> Result<Self> {
        // SAFETY: prctl with integer arguments only.
        if unsafe { libc::prctl(libc::PR_SET_CHILD_SUBREAPER, 1) } != 0 {
            return Err(std::io::Error::last_os_error()).context("PR_SET_CHILD_SUBREAPER");
        }
        Ok(Self(Vec::new()))
    }
}

impl Drop for Subreaper {
    fn drop(&mut self) {
        for &pid in &self.0 {
            let pid = Pid::from_raw(pid as i32);
            if is_process_running(pid.as_raw() as u32) {
                let _ = kill(pid, Signal::SIGKILL);
            }
            // Reaps it if it is (or became) this process's child.
            let _ = waitpid(pid, None);
        }
        // SAFETY: as above.
        unsafe { libc::prctl(libc::PR_SET_CHILD_SUBREAPER, 0) };
    }
}

/// Starts a supervisor in a fresh netns with one worker on each of two
/// interfaces. With `unread_acks`, waits past a periodic ruleset sync so
/// both workers' acknowledgements sit unread. Returns the supervisor and
/// the worker pids.
async fn start_two_workers(unread_acks: bool) -> Result<(McrInstance, Vec<u32>)> {
    if !unread_acks {
        return start_two_workers_with(&[]).await;
    }
    let started = start_two_workers_with(&[("MCR_PERIODIC_SYNC_SECS", "1")]).await?;
    // At least one full sync period with both workers up.
    sleep(Duration::from_millis(2500)).await;
    Ok(started)
}

/// As [`start_two_workers`], with these environment variables.
async fn start_two_workers_with(env: &[(&str, &str)]) -> Result<(McrInstance, Vec<u32>)> {
    let ns = NetworkNamespace::enter()?;
    ns.enable_loopback().await?;
    VethPair::create("sdeath0a", "sdeath0b").await?.up().await?;
    VethPair::create("sdeath1a", "sdeath1b").await?.up().await?;

    let mut builder = McrInstance::builder().num_workers(1);
    for (key, value) in env {
        builder = builder.env(key, value);
    }
    let mcr = builder
        .start_async()
        .await
        .context("Failed to start supervisor")?;
    let client = ControlClient::new(mcr.control_socket());

    // Lazy spawn: the first rule on an interface spawns its worker, so the
    // second worker is spawned while the first one's pipes are open.
    for (i, iface) in ["sdeath0a", "sdeath1a"].iter().enumerate() {
        client
            .add_rule_with_name(
                format!("rule-{iface}"),
                None,
                iface.to_string(),
                format!("239.1.1.{}", i + 1).parse()?,
                5000,
                vec![],
            )
            .await?;
        sleep(Duration::from_millis(500)).await;
    }
    let workers = client.list_workers().await?;
    let dp: Vec<_> = workers
        .iter()
        .filter(|w| w.worker_type == "DataPlane")
        .collect();
    let ifaces: HashSet<_> = dp.iter().filter_map(|w| w.interface.as_deref()).collect();
    assert!(
        ifaces.contains("sdeath0a") && ifaces.contains("sdeath1a"),
        "expected a data-plane worker on each interface, got {dp:?}"
    );
    let pids = dp.iter().map(|w| w.pid).collect();
    Ok((mcr, pids))
}

/// SIGKILLs the supervisor and asserts every worker exits with status 0
/// within 5 s: gone through its own shutdown path, not killed by a signal
/// (an abort on a failed log write would show as SIGABRT).
async fn kill_supervisor_and_expect_clean_worker_exits(unread_acks: bool) -> Result<()> {
    let mut reaper = Subreaper::new()?;
    let (mcr, pids) = start_two_workers(unread_acks).await?;
    reaper.0 = pids.clone();
    for &pid in &pids {
        assert!(
            is_process_running(pid),
            "worker {pid} not running before the kill"
        );
    }

    kill(Pid::from_raw(mcr.pid() as i32), Signal::SIGKILL)?;

    let deadline = Instant::now() + Duration::from_secs(5);
    let mut exits: HashMap<u32, WaitStatus> = HashMap::new();
    while Instant::now() < deadline && exits.len() < pids.len() {
        for &pid in &pids {
            if exits.contains_key(&pid) {
                continue;
            }
            // ECHILD until the supervisor's death reparents the worker here.
            if let Ok(status) = waitpid(Pid::from_raw(pid as i32), Some(WaitPidFlag::WNOHANG)) {
                if status != WaitStatus::StillAlive {
                    exits.insert(pid, status);
                }
            }
        }
        sleep(Duration::from_millis(100)).await;
    }
    let alive: Vec<u32> = pids
        .iter()
        .copied()
        .filter(|pid| !exits.contains_key(pid))
        .collect();
    assert!(
        alive.is_empty(),
        "workers {alive:?} (of {pids:?}) still running 5 s after the supervisor was SIGKILLed"
    );
    for (pid, status) in &exits {
        assert!(
            matches!(status, WaitStatus::Exited(_, 0)),
            "worker {pid} ended with {status:?}, not a clean exit"
        );
    }
    Ok(())
}

/// Given a supervisor with two workers on two interfaces and unread sync
/// acknowledgements on both command streams (the workers see ECONNRESET),
/// SIGKILL of the supervisor leaves no worker running after 5 s, and each
/// worker exits 0.
#[tokio::test]
async fn test_workers_exit_when_supervisor_is_killed() -> Result<()> {
    require_root!();
    kill_supervisor_and_expect_clean_worker_exits(true).await
}

/// Given a supervisor with two workers on two interfaces and nothing unread
/// on their command streams (the workers see EOF), SIGKILL of the
/// supervisor leaves no worker running after 5 s, and each worker exits 0.
#[tokio::test]
async fn test_workers_exit_on_command_stream_eof() -> Result<()> {
    require_root!();
    kill_supervisor_and_expect_clean_worker_exits(false).await
}

/// Given a supervisor whose worker died and waits for its restart, SIGTERM
/// ends the supervisor with status 0 within 5 s, and no worker is left.
///
/// The restart comes due 250 ms after the death, while the shutdown waits for
/// the other worker. The supervisor gets one runtime thread: a task that
/// blocks this thread then always stops the timers of the shutdown, not only
/// when the blocked thread is the one that drives them.
#[tokio::test]
async fn test_sigterm_ends_a_supervisor_that_restarts_a_worker() -> Result<()> {
    require_root!();

    let mut reaper = Subreaper::new()?;
    let (mcr, pids) = start_two_workers_with(&[("TOKIO_WORKER_THREADS", "1")]).await?;
    reaper.0 = pids.clone();

    kill(Pid::from_raw(pids[0] as i32), Signal::SIGKILL)?;
    sleep(Duration::from_millis(100)).await;
    let supervisor = Pid::from_raw(mcr.pid() as i32);
    kill(supervisor, Signal::SIGTERM)?;

    let deadline = Instant::now() + Duration::from_secs(5);
    let mut status = WaitStatus::StillAlive;
    while status == WaitStatus::StillAlive && Instant::now() < deadline {
        sleep(Duration::from_millis(50)).await;
        status = waitpid(supervisor, Some(WaitPidFlag::WNOHANG))?;
    }
    assert_eq!(
        status,
        WaitStatus::Exited(supervisor, 0),
        "the supervisor did not exit after SIGTERM"
    );

    // A worker that outlives the supervisor becomes a child of this process.
    // One that started during the shutdown ends when its stream closes.
    sleep(Duration::from_secs(1)).await;
    let mut left = Vec::new();
    for task in std::fs::read_dir("/proc/self/task")? {
        let children = std::fs::read_to_string(task?.path().join("children"))?;
        left.extend(
            children
                .split_whitespace()
                .filter_map(|pid| pid.parse().ok())
                .filter(|&pid| is_process_running(pid)),
        );
    }
    reaper.0.extend(&left);
    assert!(left.is_empty(), "workers {left:?} are left");
    Ok(())
}

/// Every fd a process holds, as its /proc readlink target ("pipe:[N]" for a
/// pipe; both ends of a pipe share the inode).
fn fd_targets(pid: u32) -> Result<HashSet<String>> {
    let mut targets = HashSet::new();
    for entry in std::fs::read_dir(format!("/proc/{pid}/fd"))? {
        if let Ok(target) = std::fs::read_link(entry?.path()) {
            targets.insert(target.to_string_lossy().into_owned());
        }
    }
    Ok(targets)
}

/// A worker's own pipes: its stderr (the log pipe) and its stats pipe, whose
/// fd number the supervisor passes in MCR_STATS_PIPE_FD.
fn own_pipes(pid: u32) -> Result<Vec<String>> {
    let environ = std::fs::read(format!("/proc/{pid}/environ"))?;
    let stats_fd = environ
        .split(|&b| b == 0)
        .find_map(|kv| kv.strip_prefix(b"MCR_STATS_PIPE_FD="))
        .map(|v| String::from_utf8_lossy(v).into_owned())
        .with_context(|| format!("worker {pid} has no MCR_STATS_PIPE_FD"))?;
    let mut own = Vec::new();
    for fd in ["2", stats_fd.as_str()] {
        let target = std::fs::read_link(format!("/proc/{pid}/fd/{fd}"))?
            .to_string_lossy()
            .into_owned();
        assert!(
            target.starts_with("pipe:"),
            "worker {pid} fd {fd} is {target}, not a pipe"
        );
        own.push(target);
    }
    Ok(own)
}

/// Given a supervisor with two workers on two interfaces, no worker holds
/// either end of another worker's log pipe or stats pipe. A worker that
/// holds a sibling's read end keeps that pipe open after the supervisor
/// dies, so the sibling's writes neither fail nor drain and eventually
/// block it.
#[tokio::test]
async fn test_workers_do_not_inherit_sibling_pipes() -> Result<()> {
    require_root!();

    let mut reaper = Subreaper::new()?;
    let (mcr, pids) = start_two_workers(true).await?;
    reaper.0 = pids.clone();

    let mut own: HashMap<u32, Vec<String>> = HashMap::new();
    let mut held: HashMap<u32, HashSet<String>> = HashMap::new();
    for &pid in &pids {
        own.insert(pid, own_pipes(pid)?);
        held.insert(pid, fd_targets(pid)?);
    }

    let mut leaks = Vec::new();
    for (&owner, pipes) in &own {
        for (&holder, targets) in &held {
            if holder == owner {
                continue;
            }
            for pipe in pipes {
                if targets.contains(pipe) {
                    leaks.push(format!("worker {holder} holds worker {owner}'s {pipe}"));
                }
            }
        }
    }
    assert!(leaks.is_empty(), "inherited sibling pipes: {leaks:?}");

    drop(mcr);
    Ok(())
}
