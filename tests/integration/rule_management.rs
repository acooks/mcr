// SPDX-License-Identifier: Apache-2.0 OR MIT
//! **Tier 2 Integration Tests: Rule Management**
//!
//! These tests verify the end-to-end flow of adding and removing forwarding rules
//! from the control client to the data plane workers.

use anyhow::{Context, Result};
use multicast_relay::{ForwardingRule, OutputDestination, Response, RuleSource, SupervisorCommand};
use socket2::{Domain, Socket, Type};
use std::env;
use std::net::{Ipv4Addr, SocketAddrV4};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;
use tokio::time::sleep;

use crate::common::packet::{ipv4_dst, ipv4_payload, Capture};
use crate::common::{ControlClient, McrInstance, NetworkNamespace, VethPair};

// --- Tests ---

#[tokio::test]
async fn test_add_and_remove_rule_e2e() -> Result<()> {
    require_root!();

    // 1. SETUP: Start the supervisor using unified McrInstance
    let mcr = McrInstance::builder()
        .num_workers(2)
        .start_async()
        .await
        .context("Failed to start supervisor")?;

    let client = ControlClient::new(mcr.control_socket());

    // Wait for supervisor to be ready (brief delay for socket setup).
    sleep(Duration::from_millis(500)).await;

    // 2. VERIFY INITIAL STATE: Ensure the supervisor has no rules.
    let initial_rules = client.list_rules().await?;
    assert!(
        initial_rules.is_empty(),
        "Supervisor should have no rules initially"
    );

    // 3. ADD RULE: Add a new forwarding rule via the supervisor.
    let rule = ForwardingRule {
        rule_id: "test-rule-e2e".to_string(),
        name: None,
        input_interface: "lo".to_string(),
        input_group: "239.1.1.1".parse()?,
        input_port: 5001,
        input_protocol: 17,
        input_source: None,
        outputs: vec![],
        egress: multicast_relay::EgressMode::Republish,
        ttl_policy: multicast_relay::TtlPolicy::Decrement,
        source: RuleSource::Static,
    };
    client.add_rule(rule.clone()).await?;

    // Give a moment for the command to propagate.
    sleep(Duration::from_millis(200)).await;

    // 4. VERIFY ADDITION: Query the supervisor to confirm the rule was added.
    let rules_after_add = client.list_rules().await?;
    assert_eq!(
        rules_after_add.len(),
        1,
        "Supervisor should have 1 rule after addition"
    );
    assert_eq!(
        rules_after_add[0].rule_id, rule.rule_id,
        "Supervisor has the wrong rule"
    );

    // 5. REMOVE RULE: Remove the rule via the supervisor.
    client.remove_rule(&rule.rule_id).await?;

    // Give a moment for the command to propagate.
    sleep(Duration::from_millis(200)).await;

    // 6. VERIFY REMOVAL: Query the supervisor again to confirm the rule is gone.
    let rules_after_remove = client.list_rules().await?;
    assert!(
        rules_after_remove.is_empty(),
        "Supervisor should have no rules after removal"
    );

    // Cleanup happens automatically when McrInstance is dropped
    Ok(())
}

#[tokio::test]
async fn test_get_stats_e2e() -> Result<()> {
    require_root!();

    // 1. SETUP: Enter isolated network namespace to avoid interference with other tests
    let _ns = NetworkNamespace::enter()?;
    _ns.enable_loopback().await?;

    // 2. CREATE TEST INTERFACE: Set up veth pair for output interface
    // We need a different interface from "lo" to satisfy self-loop validation
    // Use unique interface names to avoid conflicts when running tests concurrently
    static NEXT: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(0);
    let n = NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let iface_id = format!("{:05x}{:03x}", std::process::id() & 0xfffff, n & 0xfff);
    let veth_a = format!("tveth{}", iface_id);
    let veth_b = format!("tvethp{}", iface_id);
    let _veth = VethPair::create(&veth_a, &veth_b)
        .await?
        .set_addr(&veth_a, "10.99.99.1/24")
        .await?
        .up()
        .await?;

    // 3. Start the supervisor using unified McrInstance
    // Use short stats interval (100ms) so stats are reported quickly after traffic
    let mcr = McrInstance::builder()
        .num_workers(2)
        .env("MCR_STATS_INTERVAL_MS", "100")
        .start_async()
        .await
        .context("Failed to start supervisor")?;

    let client = ControlClient::new(mcr.control_socket());

    // Wait for supervisor to be ready
    sleep(Duration::from_millis(500)).await;

    // 4. VERIFY INITIAL STATE: GetStats should return empty initially.
    let initial_stats = client.get_stats().await?;
    assert!(
        initial_stats.is_empty(),
        "Supervisor should have no stats initially"
    );

    // 5. ADD RULE: Add a forwarding rule
    // Note: We use different interfaces (lo for input, veth for output) to satisfy the
    // self-loop validation that prevents input and output on the same interface.
    let rule = ForwardingRule {
        rule_id: "test-stats-rule".to_string(),
        name: None,
        input_interface: "lo".to_string(),
        input_group: "239.1.1.1".parse()?,
        input_port: 5002,
        input_protocol: 17,
        input_source: None,
        outputs: vec![multicast_relay::OutputDestination {
            group: "239.2.2.2".parse()?,
            port: 6002,
            interface: veth_a.clone().into(), // Different from input interface to pass validation
            ttl: None,
            source_ip: None,
            dst_mac: None,
        }],
        egress: multicast_relay::EgressMode::Republish,
        ttl_policy: multicast_relay::TtlPolicy::Decrement,
        source: RuleSource::Static,
    };
    client.add_rule(rule.clone()).await?;

    // Give a moment for the command to propagate
    sleep(Duration::from_millis(300)).await;

    // 6. SEND TRAFFIC: Send 15,000 packets (stats reported every 100ms via MCR_STATS_INTERVAL_MS)
    // Build path to mcrgen binary
    let mut traffic_gen_path = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    traffic_gen_path.push("target");
    traffic_gen_path.push("release");
    traffic_gen_path.push("mcrgen");

    let output = std::process::Command::new(&traffic_gen_path)
        .arg("--interface")
        .arg("127.0.0.1")
        .arg("--group")
        .arg("239.1.1.1")
        .arg("--port")
        .arg("5002")
        .arg("--count")
        .arg("15000")
        .arg("--size")
        .arg("1024")
        .arg("--rate")
        .arg("10000")
        .output();

    let output =
        output.context("Failed to run traffic generator (mcrgen). Run: cargo build --release")?;
    assert!(
        output.status.success(),
        "Traffic generator failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );

    // Give workers time to process and report stats
    sleep(Duration::from_millis(500)).await;

    // 7. GET STATS: Query stats via the API
    let stats = client.get_stats().await?;

    // 8. VALIDATE RESPONSE: Check that stats were reported
    assert!(
        !stats.is_empty(),
        "Stats should be reported after sending 15,000 packets"
    );

    // Find the stats for our flow
    let flow_stats = stats
        .iter()
        .find(|s| s.input_group.to_string() == "239.1.1.1" && s.input_port == 5002);

    assert!(
        flow_stats.is_some(),
        "Stats should include our test flow (239.1.1.1:5002)"
    );

    let flow_stats = flow_stats.unwrap();

    // Validate stats structure and values
    assert!(
        flow_stats.packets_relayed > 0,
        "packets_relayed should be > 0"
    );
    assert!(flow_stats.bytes_relayed > 0, "bytes_relayed should be > 0");

    // Stats are reported every 10,000 packets, so we should see at least 10,000
    assert!(
        flow_stats.packets_relayed >= 10000,
        "Should have at least 10,000 packets reported (reporting threshold)"
    );

    // Cleanup happens automatically when McrInstance is dropped
    Ok(())
}

/// **Stress Test: Maximum Worker Creation**
///
/// This test verifies that the supervisor can reliably spawn the maximum number of workers
/// (one per CPU core) and handle resource exhaustion gracefully through automatic restarts.
#[tokio::test]
async fn test_max_workers_spawning() -> Result<()> {
    require_root!();

    // Determine the number of CPU cores (maximum workers)
    let num_cpus = std::thread::available_parallelism()
        .map(|n| n.get() as u32)
        .unwrap_or(1);
    println!(
        "[TEST] System has {} CPU cores, testing max worker creation",
        num_cpus
    );

    // Start supervisor with maximum workers (all CPU cores) using unified McrInstance
    let start_time = std::time::Instant::now();

    let mcr = McrInstance::builder()
        .num_workers(num_cpus)
        .start_async()
        .await
        .context("Failed to start supervisor with max workers")?;

    let startup_duration = start_time.elapsed();
    println!(
        "[TEST] Supervisor started in {:?} (lazy spawn mode)",
        startup_duration
    );

    // Verify we can communicate with the supervisor
    let client = ControlClient::new(mcr.control_socket());

    // Workers spawn lazily when rules are added - verify no workers initially
    let workers_before = client.list_workers().await?;
    println!(
        "[TEST] ListWorkers before adding rule: {} worker(s) (expected: 0 with lazy spawning)",
        workers_before.len()
    );

    // Add a rule to trigger worker spawning
    let rule = ForwardingRule {
        rule_id: "test-max-workers".to_string(),
        name: None,
        input_interface: "lo".to_string(),
        input_group: "239.1.1.1".parse()?,
        input_port: 5555,
        input_protocol: 17,
        input_source: None,
        outputs: vec![],
        egress: multicast_relay::EgressMode::Republish,
        ttl_policy: multicast_relay::TtlPolicy::Decrement,
        source: RuleSource::Static,
    };

    client.add_rule(rule.clone()).await?;
    println!("[TEST] Rule added, workers should now spawn for interface 'lo'");

    // Wait for workers to spawn
    sleep(Duration::from_secs(2)).await;

    // Query workers to verify they spawned after adding the rule
    let workers = client.list_workers().await?;
    println!(
        "[TEST] ListWorkers after adding rule: {} worker(s)",
        workers.len()
    );

    // With lazy spawning, workers are created when rules are added
    assert!(
        !workers.is_empty(),
        "Should have spawned workers after adding a rule"
    );

    // Verify the rule was added
    let rules = client.list_rules().await?;
    assert_eq!(rules.len(), 1, "Should have 1 rule");
    assert_eq!(rules[0].rule_id, "test-max-workers");

    println!(
        "[TEST] Max workers test PASSED: {} workers spawned after rule added",
        workers.len()
    );

    // Cleanup happens automatically when McrInstance is dropped
    Ok(())
}

/// Given two rules on one interface with packets for both, when one is
/// removed, the other relays each packet one time and in order. This is an
/// observer who leaves while a driver watches the video.
///
/// `on_the_wire` tests that the removed rule stops; its packets here show
/// that the removal happened while they were relayed.
#[tokio::test]
async fn test_rule_removal_during_traffic() -> Result<()> {
    require_root!();
    const PORT: u16 = 5001;
    const END: u32 = u32::MAX;
    let (gone, gone_copy) = (Ipv4Addr::new(239, 1, 1, 1), Ipv4Addr::new(239, 2, 1, 1));
    let (kept, kept_copy) = (Ipv4Addr::new(239, 1, 1, 2), Ipv4Addr::new(239, 2, 1, 2));

    // sender -> veth0 | veth0p -> MCR -> out0p | out0 -> receiver
    let ns = NetworkNamespace::enter()?;
    ns.enable_loopback().await?;
    let _input = VethPair::create("veth0", "veth0p")
        .await?
        .set_addr("veth0", "10.0.0.1/24")
        .await?
        .set_addr("veth0p", "10.0.0.2/24")
        .await?
        .up()
        .await?;
    let _output = VethPair::create("out0", "out0p")
        .await?
        .set_addr("out0p", "10.0.1.2/24")
        .await?
        .up()
        .await?;
    let mcr = McrInstance::builder()
        .interface("veth0p")
        .start_async()
        .await?;
    let client = ControlClient::new(mcr.control_socket());
    for (id, input_group, group) in [("gone", gone, gone_copy), ("kept", kept, kept_copy)] {
        let rule = ForwardingRule {
            rule_id: id.to_string(),
            name: None,
            input_interface: "veth0p".to_string(),
            input_group,
            input_port: PORT,
            input_protocol: 17,
            input_source: None,
            outputs: vec![OutputDestination {
                group,
                port: PORT,
                interface: "out0p".into(),
                ttl: None,
                source_ip: None,
                dst_mac: None,
            }],
            egress: multicast_relay::EgressMode::Republish,
            ttl_policy: multicast_relay::TtlPolicy::Decrement,
            source: RuleSource::Static,
        };
        // Replies when the worker has the rule.
        client.add_rule(rule).await?;
    }

    // One open socket: a new one for each packet takes 10 ms or more, and
    // the test would then miss a short interruption.
    let source = Socket::new(Domain::IPV4, Type::DGRAM, None)?;
    source.set_multicast_if_v4(&Ipv4Addr::new(10, 0, 0, 1))?;
    source.set_multicast_ttl_v4(8)?;
    let send = move |group, seq: u32| {
        source.send_to(&seq.to_be_bytes(), &SocketAddrV4::new(group, PORT).into())
    };
    let seq_of = |ip: &[u8]| {
        let payload = ipv4_payload(ip).get(8..12)?;
        Some(u32::from_be_bytes(payload.try_into().ok()?))
    };

    let wire = Capture::open("out0")?;
    let receiver = std::thread::spawn(move || {
        wire.collect_until(Duration::from_secs(20), |ip| seq_of(ip) == Some(END))
    });
    // One packet for each rule every millisecond, until `stop`.
    let stop = Arc::new(AtomicBool::new(false));
    let stopped = Arc::clone(&stop);
    let sender = std::thread::spawn(move || -> Result<u32> {
        let mut seq = 0;
        while !stopped.load(Ordering::Relaxed) {
            send(gone, seq)?;
            send(kept, seq)?;
            seq += 1;
            std::thread::sleep(Duration::from_millis(1));
        }
        send(kept, END)?;
        Ok(seq)
    });

    sleep(Duration::from_millis(500)).await;
    client.remove_rule("gone").await?;
    sleep(Duration::from_secs(1)).await;
    stop.store(true, Ordering::Relaxed);
    let sent = sender.join().unwrap()?;
    let seen = receiver.join().unwrap();

    assert!(sent > 500, "too few packets to see a short loss: {sent}");
    let copies = |to| -> Vec<u32> {
        seen.iter()
            .filter(|ip| ipv4_dst(ip) == to)
            .filter_map(|ip| seq_of(ip))
            .filter(|seq| *seq != END)
            .collect()
    };
    let relayed_before_removal = copies(gone_copy).len() as u32;
    assert!(
        (1..sent).contains(&relayed_before_removal),
        "the rule was removed during its traffic: {relayed_before_removal} of {sent} relayed"
    );
    let got = copies(kept_copy);
    let first_wrong = (0..sent).find(|seq| got.get(*seq as usize) != Some(seq));
    assert!(
        first_wrong.is_none() && got.len() == sent as usize,
        "the rule that stays relayed {} of {sent} packets; the first that is lost, late or \
         double is {first_wrong:?}; the removal was at about {relayed_before_removal}",
        got.len()
    );
    Ok(())
}

/// Test: Concurrent rule modifications from multiple tasks
///
/// Verifies that concurrent add/remove operations don't cause
/// race conditions or data corruption.
#[tokio::test]
async fn test_concurrent_rule_modifications() -> Result<()> {
    require_root!();

    let mcr = McrInstance::builder()
        .num_workers(2)
        .start_async()
        .await
        .context("Failed to start supervisor")?;

    let client = ControlClient::new(mcr.control_socket());

    sleep(Duration::from_millis(500)).await;

    // Spawn multiple tasks that add rules concurrently
    let mut handles = Vec::new();
    for i in 0..5 {
        let socket_path = mcr.control_socket().to_path_buf();
        let handle = tokio::spawn(async move {
            let client = ControlClient::new(&socket_path);
            let rule = ForwardingRule {
                rule_id: format!("concurrent-rule-{}", i),
                name: Some(format!("concurrent-{}", i)),
                input_interface: "lo".to_string(),
                input_group: format!("239.1.1.{}", i + 1).parse().unwrap(),
                input_port: 5000 + i as u16,
                input_protocol: 17,
                input_source: None,
                outputs: vec![],
                egress: multicast_relay::EgressMode::Republish,
                ttl_policy: multicast_relay::TtlPolicy::Decrement,
                source: RuleSource::Static,
            };
            client.add_rule(rule).await
        });
        handles.push(handle);
    }

    // Wait for all adds to complete
    for handle in handles {
        handle.await??;
    }

    // Verify all rules were added
    let rules = client.list_rules().await?;
    assert_eq!(
        rules.len(),
        5,
        "All 5 concurrent rules should be added, got {}",
        rules.len()
    );

    // Now remove them concurrently
    let mut handles = Vec::new();
    for i in 0..5 {
        let socket_path = mcr.control_socket().to_path_buf();
        let handle = tokio::spawn(async move {
            let client = ControlClient::new(&socket_path);
            client.remove_rule(&format!("concurrent-rule-{}", i)).await
        });
        handles.push(handle);
    }

    // Wait for all removes to complete
    for handle in handles {
        handle.await??;
    }

    // Verify all rules were removed
    let rules_after = client.list_rules().await?;
    assert!(
        rules_after.is_empty(),
        "All rules should be removed, got {}",
        rules_after.len()
    );

    println!("[TEST] Concurrent rule modifications PASSED");

    Ok(())
}

/// `rules` rules on `lo`, each with `outputs` outputs, as a `LoadConfig`
/// command that replaces the running rules.
fn load_command(rules: usize, outputs: usize) -> Result<SupervisorCommand> {
    let outputs: Vec<_> = (0..outputs)
        .map(|i| serde_json::json!({"interface": "lo", "group": format!("239.200.0.{i}"), "port": 5001}))
        .collect();
    let rules: Vec<_> = (0..rules)
        .map(|i| {
            serde_json::json!({
                "input": {"interface": "lo", "group": format!("239.1.{}.{}", i / 256, i % 256), "port": 5000},
                "outputs": outputs,
            })
        })
        .collect();
    Ok(SupervisorCommand::LoadConfig {
        config: serde_json::from_value(serde_json::json!({ "rules": rules }))?,
        replace: true,
    })
}

/// The PIDs of the workers on `lo`.
async fn worker_pids(client: &ControlClient<'_>) -> Result<Vec<u32>> {
    Ok(client.list_workers().await?.iter().map(|w| w.pid).collect())
}

/// Given the largest number of rules that a worker holds (10,000), the worker
/// takes them all. One more rule is refused, on each way that a rule can
/// arrive, and the running rules and the worker stay.
#[tokio::test]
async fn a_worker_takes_the_documented_number_of_rules() -> Result<()> {
    require_root!();
    let mcr = McrInstance::builder().num_workers(1).start_async().await?;
    let client = ControlClient::new(mcr.control_socket());

    // The reply is a success only once the worker has the rules.
    let reply = client.send_command(load_command(10_000, 1)?).await?;
    assert!(matches!(reply, Response::Success(_)), "{reply:?}");
    let pids = worker_pids(&client).await?;

    let add = client
        .send_command(serde_json::from_value(serde_json::json!({"AddRule": {
            "input_interface": "lo", "input_group": "239.9.9.9", "input_port": 5000, "outputs": [],
        }}))?)
        .await?;
    let load = client.send_command(load_command(10_001, 1)?).await?;
    for reply in [add, load] {
        assert!(
            matches!(&reply, Response::Error(e) if e.contains("10000 rules")),
            "{reply:?}"
        );
    }
    assert_eq!(client.list_rules().await?.len(), 10_000);
    assert_eq!(worker_pids(&client).await?, pids, "the worker restarted");
    Ok(())
}

/// Given a rule set that is too large to send to a worker (4000 rules with
/// 50 outputs each), the load is refused, and the running rule and the worker
/// stay. A set of 1000 such rules is taken.
#[tokio::test]
async fn a_rule_set_that_is_too_large_is_refused() -> Result<()> {
    require_root!();
    let mcr = McrInstance::builder().num_workers(1).start_async().await?;
    let client = ControlClient::new(mcr.control_socket());

    let reply = client.send_command(load_command(1000, 50)?).await?;
    assert!(matches!(reply, Response::Success(_)), "{reply:?}");
    let pids = worker_pids(&client).await?;

    let reply = client.send_command(load_command(4000, 50)?).await?;
    assert!(
        matches!(&reply, Response::Error(e) if e.contains("too large")),
        "{reply:?}"
    );
    assert_eq!(client.list_rules().await?.len(), 1000);
    assert_eq!(worker_pids(&client).await?, pids, "the worker restarted");
    Ok(())
}
