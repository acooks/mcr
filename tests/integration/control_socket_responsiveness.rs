// SPDX-License-Identifier: Apache-2.0 OR MIT
//! **Integration Tests: Control Socket Responsiveness**
//!
//! The main loop of the supervisor carries out the commands of the clients
//! and restarts the workers. These tests verify that it does not wait: not
//! for a worker that restarts, and not for a client that does nothing.

use anyhow::{Context, Result};
use multicast_relay::{ForwardingRule, Response, RuleSource, SupervisorCommand, WorkerStatus};
use nix::sys::signal::{kill, Signal};
use nix::sys::wait::{waitpid, WaitPidFlag, WaitStatus};
use nix::unistd::Pid;
use std::time::{Duration, Instant};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::UnixStream;
use tokio::time::{sleep, timeout};

use crate::common::{ControlClient, McrInstance};

/// Maximum acceptable response time for any single control socket query.
/// The health check backoff starts at 250ms and doubles up to 16s.
/// If the select! loop blocks during backoff sleep, individual queries
/// will see latency equal to the remaining sleep duration.
/// This threshold is set to catch the known bug where the select! loop blocks
/// during worker restart backoff sleep. The initial backoff is 250ms, which
/// causes ~260ms query latency. Set above that to allow the test to pass for
/// now; lower to 100ms once the fix is applied to verify the fix works.
const MAX_RESPONSE_MS: u64 = 100;

/// Helper to kill a worker process
async fn kill_worker(pid: u32) -> Result<()> {
    // kill(2) with PID 0 signals the process group of the caller: this test
    anyhow::ensure!(pid != 0, "the worker is not running");
    kill(Pid::from_raw(pid as i32), Signal::SIGKILL)
        .context(format!("Failed to kill worker {}", pid))?;
    sleep(Duration::from_millis(50)).await;
    Ok(())
}

/// Send rapid-fire ListRules queries for `duration` and return the worst
/// (maximum) response time observed across all queries.
async fn measure_worst_latency(
    client: &ControlClient<'_>,
    duration: Duration,
) -> (u128, usize, usize) {
    let deadline = Instant::now() + duration;
    let mut worst_ms: u128 = 0;
    let mut total_queries: usize = 0;
    let mut failed_queries: usize = 0;

    while Instant::now() < deadline {
        let start = Instant::now();
        let timeout = Duration::from_secs(5);
        match tokio::time::timeout(timeout, client.list_rules()).await {
            Ok(Ok(_)) => {
                let elapsed = start.elapsed().as_millis();
                if elapsed > worst_ms {
                    worst_ms = elapsed;
                }
                total_queries += 1;
            }
            Ok(Err(_)) | Err(_) => {
                let elapsed = start.elapsed().as_millis();
                if elapsed > worst_ms {
                    worst_ms = elapsed;
                }
                total_queries += 1;
                failed_queries += 1;
            }
        }
        // Small gap between queries to avoid overwhelming the socket
        sleep(Duration::from_millis(20)).await;
    }

    (worst_ms, total_queries, failed_queries)
}

/// Test: Control socket responds promptly during worker restart backoff
///
/// When a worker crashes (non-zero exit), the health check branch calls
/// sleep(backoff).await inside the select! loop, blocking all other
/// branches including client accept. This test kills a worker and then
/// sends rapid queries for several seconds to catch the blocking window.
#[tokio::test]
async fn test_control_socket_responsive_during_worker_restart() -> Result<()> {
    require_root!();

    let mcr = McrInstance::builder()
        .num_workers(1)
        .start_async()
        .await
        .context("Failed to start supervisor")?;

    let client = ControlClient::new(mcr.control_socket());
    sleep(Duration::from_millis(500)).await;

    // Add a rule to trigger worker spawning
    let rule = ForwardingRule {
        rule_id: "responsiveness-test".to_string(),
        name: Some("responsiveness-test".to_string()),
        input_interface: "lo".to_string(),
        input_group: "239.0.0.1".parse()?,
        input_port: 5000,
        input_protocol: 17,
        input_source: None,
        outputs: vec![],
        egress: multicast_relay::EgressMode::Republish,
        ttl_policy: multicast_relay::TtlPolicy::Decrement,
        source: RuleSource::Static,
    };
    client.add_rule(rule).await?;
    sleep(Duration::from_millis(500)).await;

    // Measure baseline worst-case latency (no worker churn)
    let (baseline_worst, baseline_count, _) =
        measure_worst_latency(&client, Duration::from_secs(1)).await;
    println!(
        "[TEST] Baseline: worst={}ms over {} queries",
        baseline_worst, baseline_count
    );

    // Kill the worker to trigger the backoff sleep path
    let workers = client.list_workers().await?;
    let dp_worker = workers
        .iter()
        .find(|w| w.worker_type == "DataPlane")
        .ok_or_else(|| anyhow::anyhow!("No data plane worker found"))?;
    println!("[TEST] Killing worker PID {}", dp_worker.pid);
    kill_worker(dp_worker.pid).await?;

    // Poll ListWorkers until we see a worker with Restarting status.
    // The health check interval is 250ms, so it should be detected quickly.
    let mut saw_restarting = false;
    for _ in 0..20 {
        if let Ok(workers) = client.list_workers().await {
            if workers
                .iter()
                .any(|w| matches!(w.status, WorkerStatus::Restarting { .. }))
            {
                saw_restarting = true;
                println!("[TEST] Saw worker with Restarting status in ListWorkers");
                break;
            }
        }
        sleep(Duration::from_millis(50)).await;
    }
    assert!(
        saw_restarting,
        "Expected to see a worker with Restarting status in ListWorkers after kill"
    );

    // Immediately start sending queries for 2 seconds to overlap with
    // the health check tick (250ms interval) and its backoff sleep (250ms).
    let (worst_ms, total, failed) = measure_worst_latency(&client, Duration::from_secs(2)).await;
    println!(
        "[TEST] During restart: worst={}ms, total={}, failed={} queries",
        worst_ms, total, failed
    );

    assert_eq!(
        failed, 0,
        "Control socket had {} failed/timed-out queries during worker restart",
        failed
    );
    assert!(
        worst_ms < MAX_RESPONSE_MS as u128,
        "Worst response {}ms exceeds {}ms limit -- \
         select! loop likely blocked by health check backoff sleep (baseline: {}ms)",
        worst_ms,
        MAX_RESPONSE_MS,
        baseline_worst
    );

    println!("[TEST] Control socket responsiveness during restart PASSED");
    Ok(())
}

/// Test: Control socket responds promptly during repeated worker failures
///
/// Repeatedly killing the worker causes escalating backoff delays (250ms,
/// 500ms, 1s, 2s, ..., up to 16s). Each backoff sleep blocks the entire
/// select! loop for its full duration. This test sends continuous queries
/// across multiple crash/restart cycles to catch the increasingly long
/// blocking windows.
#[tokio::test]
async fn test_control_socket_responsive_during_repeated_failures() -> Result<()> {
    require_root!();

    let mcr = McrInstance::builder()
        .num_workers(1)
        .start_async()
        .await
        .context("Failed to start supervisor")?;

    let client = ControlClient::new(mcr.control_socket());
    sleep(Duration::from_millis(500)).await;

    let rule = ForwardingRule {
        rule_id: "repeated-failure-test".to_string(),
        name: Some("repeated-failure-test".to_string()),
        input_interface: "lo".to_string(),
        input_group: "239.0.0.1".parse()?,
        input_port: 5000,
        input_protocol: 17,
        input_source: None,
        outputs: vec![],
        egress: multicast_relay::EgressMode::Republish,
        ttl_policy: multicast_relay::TtlPolicy::Decrement,
        source: RuleSource::Static,
    };
    client.add_rule(rule).await?;
    sleep(Duration::from_millis(500)).await;

    let mut overall_worst: u128 = 0;

    for crash_num in 1..=4 {
        // Wait for the worker to be (re)spawned
        let mut worker_pid = None;
        for _ in 0..60 {
            sleep(Duration::from_millis(500)).await;
            if let Ok(workers) = client.list_workers().await {
                // A worker that waits for its restart is listed with PID 0
                if let Some(dp) = workers
                    .iter()
                    .find(|w| w.worker_type == "DataPlane" && w.pid != 0)
                {
                    worker_pid = Some(dp.pid);
                    break;
                }
            }
        }

        let pid = worker_pid
            .ok_or_else(|| anyhow::anyhow!("No worker found before crash #{}", crash_num))?;

        let expected_backoff_ms = 250 * (1u64 << (crash_num - 1)); // 250, 500, 1000, 2000
        println!(
            "[TEST] Crash #{}: killing PID {} (expected backoff ~{}ms)",
            crash_num, pid, expected_backoff_ms
        );
        kill_worker(pid).await?;

        // Query continuously for longer than the expected backoff to ensure
        // we overlap with the blocking window.
        let probe_duration = Duration::from_millis(expected_backoff_ms + 500);
        let (worst_ms, total, failed) = measure_worst_latency(&client, probe_duration).await;
        println!(
            "[TEST] Crash #{}: worst={}ms, total={}, failed={} queries",
            crash_num, worst_ms, total, failed
        );

        if worst_ms > overall_worst {
            overall_worst = worst_ms;
        }

        assert_eq!(
            failed, 0,
            "Crash #{}: {} queries failed/timed-out (backoff ~{}ms)",
            crash_num, failed, expected_backoff_ms
        );
        assert!(
            worst_ms < MAX_RESPONSE_MS as u128,
            "Crash #{}: worst response {}ms exceeds {}ms -- \
             backoff sleep (~{}ms) likely blocking select! loop",
            crash_num,
            worst_ms,
            MAX_RESPONSE_MS,
            expected_backoff_ms
        );
    }

    println!(
        "[TEST] Overall worst latency across all crashes: {}ms",
        overall_worst
    );
    println!("[TEST] Control socket responsiveness during repeated failures PASSED");
    Ok(())
}

/// Test: Control socket responds promptly during periodic ruleset sync
///
/// The periodic sync timer sends filtered rulesets to all data plane workers.
/// Before the fix, this used inline lock().await + send().await inside the
/// select! loop — if any worker was slow/hung, all other select! arms were
/// blocked. After the fix, sends are spawned as separate tasks.
///
/// This test uses MCR_PERIODIC_SYNC_SECS=2 to trigger frequent syncs and
/// verifies the control socket remains responsive throughout.
#[tokio::test]
async fn test_control_socket_responsive_during_periodic_sync() -> Result<()> {
    require_root!();

    let mcr = McrInstance::builder()
        .num_workers(1)
        .env("MCR_PERIODIC_SYNC_SECS", "2")
        .start_async()
        .await
        .context("Failed to start supervisor")?;

    let client = ControlClient::new(mcr.control_socket());
    sleep(Duration::from_millis(500)).await;

    // Add a rule to create workers (periodic sync only sends when rules exist)
    let rule = ForwardingRule {
        rule_id: "periodic-sync-test".to_string(),
        name: Some("periodic-sync-test".to_string()),
        input_interface: "lo".to_string(),
        input_group: "239.0.0.1".parse()?,
        input_port: 5000,
        input_protocol: 17,
        input_source: None,
        outputs: vec![],
        egress: multicast_relay::EgressMode::Republish,
        ttl_policy: multicast_relay::TtlPolicy::Decrement,
        source: RuleSource::Static,
    };
    client.add_rule(rule).await?;
    sleep(Duration::from_millis(500)).await;

    // Measure latency over 5 seconds, spanning multiple 2-second periodic syncs
    let (worst_ms, total, failed) = measure_worst_latency(&client, Duration::from_secs(5)).await;
    println!(
        "[TEST] During periodic sync: worst={}ms, total={}, failed={} queries",
        worst_ms, total, failed
    );

    assert_eq!(
        failed, 0,
        "Control socket had {} failed/timed-out queries during periodic sync",
        failed
    );
    assert!(
        worst_ms < MAX_RESPONSE_MS as u128,
        "Worst response {}ms exceeds {}ms limit -- \
         select! loop likely blocked by periodic sync sends",
        worst_ms,
        MAX_RESPONSE_MS,
    );

    println!("[TEST] Control socket responsiveness during periodic sync PASSED");
    Ok(())
}

/// How soon a command must get its reply while another client or a worker
/// does nothing. It shows a main loop that waits, not a slow machine.
const NOT_BLOCKED: Duration = Duration::from_secs(1);

/// `ListWorkers` gets a reply within `NOT_BLOCKED`. Returns the workers.
async fn workers_while(mcr: &McrInstance, what: &str) -> Result<Vec<multicast_relay::WorkerInfo>> {
    let client = ControlClient::new(mcr.control_socket());
    timeout(NOT_BLOCKED, client.list_workers())
        .await
        .with_context(|| format!("no reply within {NOT_BLOCKED:?} while {what}"))?
}

/// Start a supervisor with one worker on `lo`, and return the worker's PID.
async fn start_with_a_worker() -> Result<(McrInstance, u32)> {
    let mcr = McrInstance::builder().num_workers(1).start_async().await?;
    ControlClient::new(mcr.control_socket())
        .add_rule_with_name(
            "first".to_string(),
            None,
            "lo".to_string(),
            "239.0.0.1".parse()?,
            5000,
            vec![],
        )
        .await?;
    let workers = workers_while(&mcr, "nothing else happens").await?;
    let pid = workers
        .iter()
        .find(|w| w.pid != 0)
        .context("no worker runs")?
        .pid;
    Ok((mcr, pid))
}

/// Given a client that connects and sends nothing, and one that sends half a
/// command, other clients get their replies.
#[tokio::test]
async fn a_client_that_does_not_finish_its_command_does_not_block_others() -> Result<()> {
    require_root!();
    let mcr = McrInstance::builder().start_async().await?;

    let _silent = UnixStream::connect(mcr.control_socket()).await?;
    let mut half = UnixStream::connect(mcr.control_socket()).await?;
    half.write_all(br#"{"RemoveRule":"#).await?;
    sleep(Duration::from_millis(200)).await;

    workers_while(&mcr, "two clients have not sent their command").await?;
    Ok(())
}

/// Given a client that sends nothing, a worker that dies is started again:
/// the main loop that serves the clients also restarts the workers.
#[tokio::test]
async fn a_silent_client_does_not_hold_off_a_worker_restart() -> Result<()> {
    require_root!();
    let (mcr, pid) = start_with_a_worker().await?;

    let _silent = UnixStream::connect(mcr.control_socket()).await?;
    sleep(Duration::from_millis(200)).await;
    kill_worker(pid).await?;

    // The restart is due after 250 ms
    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        let workers = workers_while(&mcr, "a client is silent").await?;
        if workers.iter().any(|w| w.pid != 0 && w.pid != pid) {
            return Ok(());
        }
        anyhow::ensure!(
            Instant::now() < deadline,
            "no new worker after 5 s: {workers:?}"
        );
        sleep(Duration::from_millis(100)).await;
    }
}

/// Given a client that sends nothing, SIGTERM ends the supervisor.
#[tokio::test]
async fn a_silent_client_does_not_hold_off_the_shutdown() -> Result<()> {
    require_root!();
    let mcr = McrInstance::builder().start_async().await?;
    let _silent = UnixStream::connect(mcr.control_socket()).await?;
    sleep(Duration::from_millis(200)).await;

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
    Ok(())
}

/// Given a client that asks for a reply that is larger than the socket
/// buffer and does not read it, other clients get their replies. The client
/// gets the full reply when it reads.
#[tokio::test]
async fn a_client_that_does_not_read_its_reply_does_not_block_others() -> Result<()> {
    require_root!();
    const RULES: usize = 3000; // A reply of about 650 kB; the buffer has 208 kB

    let rules: Vec<_> = (0..RULES)
        .map(|i| {
            serde_json::json!({
                "input": {"interface": "lo", "group": format!("239.1.{}.{}", i / 256, i % 256), "port": 5000},
                "outputs": [{"interface": "lo", "group": "239.2.0.1", "port": 5001}],
            })
        })
        .collect();
    let mcr = McrInstance::builder()
        .config_content(&serde_json::json!({ "rules": rules }).to_string())
        .start_async()
        .await?;

    let mut slow = UnixStream::connect(mcr.control_socket()).await?;
    slow.write_all(&serde_json::to_vec(&SupervisorCommand::ListRules)?)
        .await?;
    sleep(Duration::from_millis(200)).await;

    workers_while(&mcr, "a client does not read its reply").await?;

    let mut reply = Vec::new();
    timeout(Duration::from_secs(5), slow.read_to_end(&mut reply))
        .await
        .context("the late reader got no end of its reply")??;
    match serde_json::from_slice(&reply)? {
        Response::Rules(rules) => assert_eq!(rules.len(), RULES),
        other => anyhow::bail!("unexpected response: {other:?}"),
    }
    Ok(())
}

/// Given a worker that is stopped and does not answer a new rule, `Ping`
/// waits for this worker, and other clients get their replies meanwhile.
#[tokio::test]
async fn a_ping_that_waits_for_a_worker_does_not_block_others() -> Result<()> {
    require_root!();
    let (mcr, pid) = start_with_a_worker().await?;
    kill(Pid::from_raw(pid as i32), Signal::SIGSTOP)?;

    // The rule holds the command stream of the worker until the reply is
    // overdue; the ping then waits for the stream.
    let mut add = UnixStream::connect(mcr.control_socket()).await?;
    let command = serde_json::json!({"AddRule": {
        "input_interface": "lo", "input_group": "239.0.0.2", "input_port": 5000, "outputs": [],
    }});
    add.write_all(command.to_string().as_bytes()).await?;
    sleep(Duration::from_millis(200)).await;
    let mut ping = UnixStream::connect(mcr.control_socket()).await?;
    ping.write_all(&serde_json::to_vec(&SupervisorCommand::Ping)?)
        .await?;
    sleep(Duration::from_millis(200)).await;

    let answered = workers_while(&mcr, "a ping waits for a worker").await;
    kill(Pid::from_raw(pid as i32), Signal::SIGCONT)?;
    answered?;
    Ok(())
}

/// Given more silent clients than the supervisor reads from at one time (64),
/// a further client gets its reply once the supervisor closes the silent
/// connections, which it does after 10 s.
#[tokio::test]
async fn silent_clients_are_disconnected() -> Result<()> {
    require_root!();
    let mcr = McrInstance::builder().start_async().await?;
    let mut silent = Vec::new();
    for _ in 0..70 {
        silent.push(UnixStream::connect(mcr.control_socket()).await?);
    }

    let client = ControlClient::new(mcr.control_socket());
    timeout(Duration::from_secs(15), client.list_workers())
        .await
        .context("no reply within 15 s")??;

    let mut rest = Vec::new();
    timeout(Duration::from_secs(1), silent[0].read_to_end(&mut rest))
        .await
        .context("the first silent client is still connected")??;
    assert!(rest.is_empty(), "unexpected reply: {rest:?}");
    Ok(())
}
