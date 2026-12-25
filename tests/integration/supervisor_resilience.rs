// SPDX-License-Identifier: Apache-2.0 OR MIT
//! **Integration Tests: Supervisor Resilience**
//!
//! These tests verify that the supervisor correctly handles worker failures
//! and restarts them with proper state synchronization.

use anyhow::{Context, Result};
use multicast_relay::{ForwardingRule, OutputDestination, RuleSource, WorkerStatus};
use nix::sys::signal::{kill, Signal};
use nix::unistd::Pid;
use std::sync::Arc;
use std::time::Duration;
use tokio::time::sleep;

use crate::common::packet::{inject_multicast, ipv4_dst, ipv4_payload, udp_datagram, Capture};
use crate::common::{is_process_running, ControlClient, McrInstance, NetworkNamespace, VethPair};

/// Helper to forcibly kill a worker process by PID and wait for it to die
async fn kill_worker(pid: u32) -> Result<()> {
    // kill(2) with PID 0 signals the process group of the caller: this test
    anyhow::ensure!(pid != 0, "the worker is not running");
    kill(Pid::from_raw(pid as i32), Signal::SIGKILL)
        .context(format!("Failed to kill worker {}", pid))?;

    // Wait for process to actually die (supervisor will reap it)
    for _ in 0..50 {
        sleep(Duration::from_millis(50)).await;
        if !is_process_running(pid) {
            return Ok(());
        }
    }
    // Even if still zombie, that's ok - supervisor will reap and restart
    Ok(())
}

/// Test: Supervisor restarts a killed data plane worker
///
/// Verifies that when a data plane worker is killed, the supervisor
/// detects the failure and spawns a replacement worker.
#[tokio::test]
async fn test_supervisor_restarts_killed_worker() -> Result<()> {
    require_root!();

    let mcr = McrInstance::builder()
        .num_workers(1)
        .start_async()
        .await
        .context("Failed to start supervisor")?;

    let client = ControlClient::new(mcr.control_socket());

    sleep(Duration::from_millis(500)).await;

    // Add a rule first to trigger worker spawning (lazy spawn mode)
    let rule = ForwardingRule {
        rule_id: "restart-test-rule".to_string(),
        name: Some("restart-test".to_string()),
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
    println!("[TEST] Rule added to trigger worker spawning");

    sleep(Duration::from_millis(500)).await;

    // Get a data plane worker PID
    let workers = client.list_workers().await?;
    let dp_worker = workers
        .iter()
        .find(|w| w.worker_type == "DataPlane")
        .ok_or_else(|| anyhow::anyhow!("No data plane worker found (lazy spawn requires rules)"))?;
    let original_pid = dp_worker.pid;
    println!("[TEST] Original data plane worker PID: {}", original_pid);

    // Kill the worker and wait for it to die
    kill_worker(original_pid).await?;
    println!("[TEST] Worker {} killed successfully", original_pid);

    // Wait for supervisor to restart the worker (up to 10 seconds)
    let mut new_pid = None;
    for attempt in 0..100 {
        sleep(Duration::from_millis(100)).await;
        match client.list_workers().await {
            Ok(workers) => {
                let dp_workers: Vec<_> = workers
                    .iter()
                    .filter(|w| w.worker_type == "DataPlane")
                    .collect();
                if attempt % 10 == 0 {
                    println!(
                        "[TEST] Attempt {}: {} DP workers, PIDs: {:?}",
                        attempt,
                        dp_workers.len(),
                        dp_workers.iter().map(|w| w.pid).collect::<Vec<_>>()
                    );
                }
                if let Some(dp) = dp_workers
                    .iter()
                    .find(|w| w.pid != original_pid && is_process_running(w.pid))
                {
                    new_pid = Some(dp.pid);
                    println!("[TEST] Worker restarted with new PID: {}", dp.pid);
                    break;
                }
            }
            Err(e) => {
                println!("[TEST] Attempt {}: Error listing workers: {}", attempt, e);
            }
        }
    }

    // Verify restart succeeded
    let new_pid =
        new_pid.ok_or_else(|| anyhow::anyhow!("Worker was not restarted within timeout"))?;
    assert_ne!(
        new_pid, original_pid,
        "New worker should have different PID"
    );
    assert!(is_process_running(new_pid), "New worker should be running");

    println!("[TEST] Supervisor restart test PASSED");
    Ok(())
}

/// Test: SIGHUP does not stop the supervisor
///
/// The default action for SIGHUP ends the process. The supervisor has no
/// reload, so it must log the signal and keep running.
#[tokio::test]
async fn test_supervisor_survives_sighup() -> Result<()> {
    require_root!();

    let mut mcr = McrInstance::builder()
        .num_workers(1)
        .start_async()
        .await
        .context("Failed to start supervisor")?;

    kill(Pid::from_raw(mcr.pid() as i32), Signal::SIGHUP).context("Failed to send SIGHUP")?;
    sleep(Duration::from_millis(500)).await;

    mcr.wait_until_ready(5)
        .context("Supervisor did not answer after SIGHUP")?;
    let log = std::fs::read_to_string(mcr.log_path())?;
    assert!(
        log.contains("Received SIGHUP"),
        "Supervisor did not log SIGHUP:\n{log}"
    );
    Ok(())
}

/// Test: Rules persist after worker restart
///
/// Verifies that when a worker is restarted, the supervisor's rule state
/// is preserved and can still be queried.
#[tokio::test]
async fn test_rules_persist_after_worker_restart() -> Result<()> {
    require_root!();

    let mcr = McrInstance::builder()
        .num_workers(1)
        .start_async()
        .await
        .context("Failed to start supervisor")?;

    let client = ControlClient::new(mcr.control_socket());

    sleep(Duration::from_millis(500)).await;

    // Add a forwarding rule
    let rule = ForwardingRule {
        rule_id: "persist-test-rule".to_string(),
        name: Some("persistence-test".to_string()),
        input_interface: "lo".to_string(),
        input_group: "239.0.0.1".parse()?,
        input_port: 5001,
        input_protocol: 17,
        input_source: None,
        outputs: vec![],
        egress: multicast_relay::EgressMode::Republish,
        ttl_policy: multicast_relay::TtlPolicy::Decrement,
        source: RuleSource::Static,
    };
    client.add_rule(rule).await?;

    // Verify rule was added
    let rules_before = client.list_rules().await?;
    assert_eq!(rules_before.len(), 1);
    assert_eq!(rules_before[0].rule_id, "persist-test-rule");

    // Kill a data plane worker
    let workers = client.list_workers().await?;
    let dp_worker = workers
        .iter()
        .find(|w| w.worker_type == "DataPlane")
        .ok_or_else(|| anyhow::anyhow!("No data plane worker found"))?;
    kill_worker(dp_worker.pid).await?;

    // Wait for restart
    sleep(Duration::from_secs(1)).await;

    // Verify the supervisor still has the rule
    let rules_after = client.list_rules().await?;
    assert_eq!(
        rules_after.len(),
        1,
        "Rule should persist after worker restart"
    );
    assert_eq!(rules_after[0].rule_id, "persist-test-rule");

    // Verify we can still add new rules (system is functional)
    let new_rule = ForwardingRule {
        rule_id: "post-restart-rule".to_string(),
        name: None,
        input_interface: "lo".to_string(),
        input_group: "239.0.0.2".parse()?,
        input_port: 5002,
        input_protocol: 17,
        input_source: None,
        outputs: vec![],
        egress: multicast_relay::EgressMode::Republish,
        ttl_policy: multicast_relay::TtlPolicy::Decrement,
        source: RuleSource::Static,
    };
    client.add_rule(new_rule).await?;

    let final_rules = client.list_rules().await?;
    assert_eq!(final_rules.len(), 2, "Should have both rules after restart");

    println!("[TEST] Rules persist after restart PASSED");
    Ok(())
}

/// Purpose: when the workers of several interfaces die at the same moment,
/// MCR brings them all back, with their rules.
///
/// Two input interfaces have a rule and a worker each. Both workers are
/// killed. Within 10 s, both interfaces must have a new worker and relay
/// packets again. The 10 s only say that recovery happens: how fast it must
/// be is not decided here.
#[tokio::test]
async fn test_supervisor_handles_multiple_worker_failures() -> Result<()> {
    require_root!();
    const LIMIT: Duration = Duration::from_secs(10);
    let ns = NetworkNamespace::enter()?;
    ns.enable_loopback().await?;
    // MCR has the ends in0p, in1p and outp.
    let mut links = Vec::new();
    for (n, end) in ["in0", "in1", "out"].into_iter().enumerate() {
        let mcr_end = format!("{end}p");
        let link = VethPair::create(end, &mcr_end).await?;
        link.set_addr(end, &format!("10.0.{n}.1/24"))
            .await?
            .set_addr(&mcr_end, &format!("10.0.{n}.2/24"))
            .await?
            .up()
            .await?;
        links.push(link);
    }
    let mcr = McrInstance::builder().start_async().await?;
    let client = ControlClient::new(mcr.control_socket());

    // Input link, group of the packets, group of the copies
    let flows = [
        (
            "in0",
            Ipv4Addr::new(239, 1, 1, 1),
            Ipv4Addr::new(239, 2, 1, 1),
        ),
        (
            "in1",
            Ipv4Addr::new(239, 1, 1, 2),
            Ipv4Addr::new(239, 2, 1, 2),
        ),
    ];
    for (link, group, copy) in flows {
        let rule = ForwardingRule {
            rule_id: format!("rule-{link}"),
            name: None,
            input_interface: format!("{link}p"),
            input_group: group,
            input_port: 5000,
            input_protocol: 17,
            input_source: None,
            outputs: vec![OutputDestination {
                group: copy,
                port: 5000,
                interface: "outp".into(),
                ttl: None,
                source_ip: None,
                dst_mac: None,
            }],
            egress: multicast_relay::EgressMode::Republish,
            ttl_policy: multicast_relay::TtlPolicy::Decrement,
            source: RuleSource::Static,
        };
        client.add_rule(rule).await?;
    }

    let wire = Capture::open("out")?;
    // Send on each link until a copy arrives, or fail at the deadline.
    let all_relay = |when: &str, deadline: Instant| -> Result<()> {
        for (link, group, copy) in flows {
            let packet = udp_datagram(Ipv4Addr::new(10, 0, 9, 9), group, 5000, when.as_bytes());
            let is_copy = |ip: &[u8]| {
                ipv4_dst(ip) == copy && ipv4_payload(ip).get(8..) == Some(when.as_bytes())
            };
            loop {
                inject_multicast(link, &packet)?;
                let seen = wire.collect_until(Duration::from_millis(100), is_copy);
                if seen.last().is_some_and(|ip| is_copy(ip)) {
                    break;
                }
                anyhow::ensure!(
                    Instant::now() < deadline,
                    "{link} does not relay {when} the workers were killed"
                );
            }
        }
        Ok(())
    };
    all_relay("before", Instant::now() + LIMIT)?;

    let mut old = Vec::new();
    for (link, ..) in flows {
        let pid = worker_pid(&client, &format!("{link}p")).await;
        old.push(pid.with_context(|| format!("no worker for {link}p"))?);
    }
    assert_ne!(old[0], old[1], "each interface has a worker of its own");
    for pid in &old {
        kill(Pid::from_raw(*pid as i32), Signal::SIGKILL)?;
    }

    let deadline = Instant::now() + LIMIT;
    for (link, ..) in flows {
        while !worker_pid(&client, &format!("{link}p"))
            .await
            .is_some_and(|pid| !old.contains(&pid) && is_process_running(pid))
        {
            anyhow::ensure!(
                Instant::now() < deadline,
                "{link}p has no new worker {LIMIT:?} after both workers were killed"
            );
            sleep(Duration::from_millis(100)).await;
        }
    }
    all_relay("after", deadline)
}

/// Test: Worker spawns when interface appears after rule is added
///
/// This reproduces the original bug from docs/bug-worker-spawn-failure.md:
/// when a rule is added for a non-existent interface, the worker spawn fails.
/// The supervisor should queue the spawn and retry when the interface appears
/// (via netlink RTM_NEWLINK monitoring).
///
/// Sequence:
/// 1. Start supervisor in isolated network namespace
/// 2. Add rule for non-existent interface "veth-late"
/// 3. Verify worker is in Restarting state (spawn failed, queued for retry)
/// 4. Create "veth-late" interface
/// 5. Verify worker transitions to Running state (netlink event triggers retry)
#[tokio::test]
async fn test_worker_spawns_when_interface_appears() -> Result<()> {
    require_root!();

    // Enter isolated network namespace so we can create/destroy interfaces freely
    let _ns = NetworkNamespace::enter()?;
    _ns.enable_loopback().await?;

    // Start supervisor (default interface=lo, lazy worker spawning)
    let mcr = McrInstance::builder()
        .num_workers(1)
        .start_async()
        .await
        .context("Failed to start supervisor")?;

    let client = ControlClient::new(mcr.control_socket());
    sleep(Duration::from_millis(500)).await;

    // Add a rule for "veth-late" which doesn't exist yet.
    // The supervisor accepts the rule (stored in master_rules) but
    // spawn_data_plane_worker() fails because the interface doesn't exist.
    // The failed spawn is queued in pending_spawns for retry.
    let rule = ForwardingRule {
        rule_id: "late-iface-rule".to_string(),
        name: Some("late-interface-test".to_string()),
        input_interface: "veth-late".to_string(),
        input_group: "239.1.1.1".parse()?,
        input_port: 5000,
        input_protocol: 17,
        input_source: None,
        outputs: vec![OutputDestination {
            group: "239.2.2.2".parse()?,
            port: 6000,
            interface: Arc::from("lo"),
            ttl: None,
            source_ip: None,
            dst_mac: None,
        }],
        egress: multicast_relay::EgressMode::Republish,
        ttl_policy: multicast_relay::TtlPolicy::Decrement,
        source: RuleSource::Dynamic,
    };
    client.add_rule(rule).await?;
    println!("[TEST] Rule added for non-existent interface 'veth-late'");

    // Wait for the spawn attempt to fail and be queued
    sleep(Duration::from_millis(500)).await;

    // Verify the worker is in Restarting state (failed spawn, pending retry)
    let workers = client.list_workers().await?;
    let late_workers: Vec<_> = workers
        .iter()
        .filter(|w| w.interface.as_deref() == Some("veth-late"))
        .collect();
    println!(
        "[TEST] Workers for veth-late: {:?}",
        late_workers
            .iter()
            .map(|w| (&w.status, w.pid))
            .collect::<Vec<_>>()
    );
    assert!(
        !late_workers.is_empty(),
        "Should have a pending worker entry for veth-late"
    );
    assert!(
        late_workers
            .iter()
            .all(|w| matches!(w.status, WorkerStatus::Restarting { .. })),
        "Worker should be in Restarting state (spawn failed)"
    );

    // Now create the interface — this triggers RTM_NEWLINK via netlink monitor,
    // which calls drain_pending_spawns_for_interface("veth-late") and retries immediately.
    let _veth = VethPair::create("veth-late", "veth-late-p").await?;
    _veth.up().await?;
    println!("[TEST] Created veth-late interface");

    // Wait for netlink event to trigger retry and worker to spawn
    let mut found_running = false;
    for attempt in 0..50 {
        sleep(Duration::from_millis(200)).await;

        match client.list_workers().await {
            Ok(workers) => {
                let late_workers: Vec<_> = workers
                    .iter()
                    .filter(|w| w.interface.as_deref() == Some("veth-late"))
                    .collect();
                if attempt % 5 == 0 {
                    println!(
                        "[TEST] Attempt {}: veth-late workers: {:?}",
                        attempt,
                        late_workers
                            .iter()
                            .map(|w| (&w.status, w.pid))
                            .collect::<Vec<_>>()
                    );
                }
                if late_workers
                    .iter()
                    .any(|w| matches!(w.status, WorkerStatus::Running) && is_process_running(w.pid))
                {
                    found_running = true;
                    println!(
                        "[TEST] Worker for veth-late is now Running (PID {})",
                        late_workers
                            .iter()
                            .find(|w| matches!(w.status, WorkerStatus::Running))
                            .unwrap()
                            .pid
                    );
                    break;
                }
            }
            Err(e) => {
                println!("[TEST] Attempt {}: Error listing workers: {}", attempt, e);
            }
        }
    }

    assert!(
        found_running,
        "Worker for veth-late should transition to Running after interface creation"
    );

    // Verify the rule is still present
    let rules = client.list_rules().await?;
    assert!(
        rules.iter().any(|r| r.rule_id == "late-iface-rule"),
        "Rule should persist through the spawn retry cycle"
    );

    println!("[TEST] Late interface worker spawn test PASSED");
    Ok(())
}

// ============================================================================
// Interface re-create and admin-down
// ============================================================================
//
// A DataPlane worker captures on an AF_PACKET socket bound to an ifindex, and
// its egress sockets are bound to the output's ifindex (Forward) or device
// (Republish/Encap, SO_BINDTODEVICE). Deleting a device and re-creating it
// under the same name gives the name a new ifindex; every socket bound to the
// old one goes dead. These tests drive that on veth pairs and count the
// packets that reach the far side. Worker status is only used to report the
// PID; the verdict is the packet count.
//
// Expected values do not come from the implementation: before the fix,
// before workers re-bound on their own, a delete + re-create of the input
// forwarded 0/50 afterwards (with and without a rule re-add), and 50/50 once
// the stale worker was killed and respawned by name. Scenario labels: (A)
// input re-created, (B) the same with a rule re-add, (C) an output
// re-created, (D) admin-down then admin-up.

use std::collections::HashSet;
use std::net::Ipv4Addr;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::process::Command;
use std::time::Instant;

const RB_MAGIC: [u8; 4] = [0x7f, 0x4d, 0x0d, 0x79];
const RB_PEER: Ipv4Addr = Ipv4Addr::new(10, 9, 9, 2);
/// Unicast ESP endpoint: the rule captures ESP sent to one local address.
const RB_EP: Ipv4Addr = Ipv4Addr::new(10, 9, 9, 1);
/// Group for the encap (Republish) rule.
const RB_GROUP: Ipv4Addr = Ipv4Addr::new(239, 9, 9, 9);
const RB_ENCAP_SRC: &str = "10.77.0.1/24";
const RB_ENCAP_DST: Ipv4Addr = Ipv4Addr::new(10, 77, 0, 2);
const RB_ENCAP_PORT: u16 = 45000;

const MAC_SRC: &str = "02:00:00:00:0d:01";
const MAC_IN0: &str = "02:00:00:00:0d:02";
const MAC_OUT0: &str = "02:00:00:00:0d:03";
const MAC_SINK: &str = "02:00:00:00:0d:04";
const MAC_OUT1: &str = "02:00:00:00:0d:05";
const MAC_SINK1: &str = "02:00:00:00:0d:06";

/// Wait after a re-create before measuring. The respawn backoff starts at
/// 250 ms and doubles per failed spawn (worker_manager INITIAL_BACKOFF_MS);
/// with the device absent for 1 s the first spawn that can succeed starts
/// at most ~1.5 s after the re-create. 4 s covers that with margin.
const RB_SETTLE: Duration = Duration::from_secs(4);

fn ip(args: &[&str]) -> Result<()> {
    let out = Command::new("ip").args(args).output().context("run ip")?;
    if !out.status.success() {
        anyhow::bail!(
            "ip {}: {}",
            args.join(" "),
            String::from_utf8_lossy(&out.stderr)
        );
    }
    Ok(())
}

/// Create a veth pair with fixed MACs and bring both ends up.
fn rb_veth(a: &str, a_mac: &str, b: &str, b_mac: &str) -> Result<()> {
    ip(&[
        "link", "add", a, "address", a_mac, "type", "veth", "peer", "name", b, "address", b_mac,
    ])?;
    ip(&["link", "set", a, "up"])?;
    ip(&["link", "set", b, "up"])
}

fn rb_encap_leg() -> Result<()> {
    rb_veth("out1", MAC_OUT1, "sink1", MAC_SINK1)?;
    ip(&["addr", "add", RB_ENCAP_SRC, "dev", "out1"])?;
    ip(&[
        "neigh",
        "replace",
        &RB_ENCAP_DST.to_string(),
        "lladdr",
        MAC_SINK1,
        "dev",
        "out1",
        "nud",
        "permanent",
    ])
}

fn mac(s: &str) -> [u8; 6] {
    let mut m = [0u8; 6];
    for (i, part) in s.split(':').enumerate() {
        m[i] = u8::from_str_radix(part, 16).unwrap();
    }
    m
}

fn ifindex(name: &str) -> Result<i32> {
    let c = std::ffi::CString::new(name)?;
    // SAFETY: the name is a C string that outlives the call.
    let i = unsafe { libc::if_nametoindex(c.as_ptr()) };
    if i == 0 {
        anyhow::bail!("no interface {}", name);
    }
    Ok(i as i32)
}

/// AF_PACKET socket bound to `name`, receiving ETH_P_ALL.
fn packet_socket(name: &str) -> Result<OwnedFd> {
    let proto = (libc::ETH_P_ALL as u16).to_be();
    // SAFETY: `socket` takes no pointers.
    let fd = unsafe { libc::socket(libc::AF_PACKET, libc::SOCK_RAW, proto as i32) };
    if fd < 0 {
        return Err(std::io::Error::last_os_error()).context("AF_PACKET socket");
    }
    // SAFETY: the socket was opened above, and nothing else owns it.
    let fd = unsafe { OwnedFd::from_raw_fd(fd) };
    // SAFETY: all-zero bytes are a valid `sockaddr_ll`.
    let mut sll: libc::sockaddr_ll = unsafe { std::mem::zeroed() };
    sll.sll_family = libc::AF_PACKET as u16;
    sll.sll_protocol = proto;
    sll.sll_ifindex = ifindex(name)?;
    // SAFETY: the address is a valid `sockaddr_ll` that outlives the call, and
    // its size is passed.
    let r = unsafe {
        libc::bind(
            fd.as_raw_fd(),
            &sll as *const _ as *const libc::sockaddr,
            std::mem::size_of::<libc::sockaddr_ll>() as libc::socklen_t,
        )
    };
    if r < 0 {
        return Err(std::io::Error::last_os_error()).context("bind AF_PACKET");
    }
    let tv = libc::timeval {
        tv_sec: 0,
        tv_usec: 100_000,
    };
    // SAFETY: the kernel only reads `tv`, which outlives the call, and its size
    // is passed.
    unsafe {
        libc::setsockopt(
            fd.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_RCVTIMEO,
            &tv as *const _ as *const libc::c_void,
            std::mem::size_of::<libc::timeval>() as libc::socklen_t,
        );
    }
    Ok(fd)
}

/// Ethernet + IPv4 + ESP frame whose ESP body is MAGIC | seq | filler.
fn esp_frame(dst_mac: [u8; 6], dst_ip: Ipv4Addr, seq: u32) -> Vec<u8> {
    let mut payload = RB_MAGIC.to_vec();
    payload.extend_from_slice(&seq.to_be_bytes());
    payload.extend_from_slice(&[b'x'; 64]);
    let total = (20 + payload.len()) as u16;
    let mut iph = vec![0x45, 0];
    iph.extend_from_slice(&total.to_be_bytes());
    iph.extend_from_slice(&(seq as u16).to_be_bytes());
    iph.extend_from_slice(&[0, 0, 64, 50, 0, 0]);
    iph.extend_from_slice(&RB_PEER.octets());
    iph.extend_from_slice(&dst_ip.octets());
    let mut sum: u32 = iph
        .chunks(2)
        .map(|c| u16::from_be_bytes([c[0], c[1]]) as u32)
        .sum();
    while sum > 0xffff {
        sum = (sum >> 16) + (sum & 0xffff);
    }
    let csum = !(sum as u16);
    iph[10..12].copy_from_slice(&csum.to_be_bytes());
    let mut f = dst_mac.to_vec();
    f.extend_from_slice(&mac(MAC_SRC));
    f.extend_from_slice(&[0x08, 0x00]);
    f.extend_from_slice(&iph);
    f.extend_from_slice(&payload);
    f
}

/// What the sender aims at: the unicast EP (Forward rule) or the group
/// (Encap rule).
#[derive(Clone, Copy)]
enum Flow {
    Unicast,
    Group,
}

impl Flow {
    fn frame(self, seq: u32) -> Vec<u8> {
        match self {
            Flow::Unicast => esp_frame(mac(MAC_IN0), RB_EP, seq),
            Flow::Group => {
                let o = RB_GROUP.octets();
                esp_frame([0x01, 0x00, 0x5e, o[1] & 0x7f, o[2], o[3]], RB_GROUP, seq)
            }
        }
    }
}

/// Send `count` frames on `src` starting at `seq`, `gap` apart. Send errors
/// are ignored: a down peer is part of some scenarios.
fn send_frames(src: &str, flow: Flow, seq: u32, count: u32, gap: Duration) -> Result<()> {
    let fd = packet_socket(src)?;
    for s in seq..seq + count {
        let f = flow.frame(s);
        // SAFETY: the kernel reads `f.len()` bytes of `f`.
        unsafe {
            libc::send(
                fd.as_raw_fd(),
                f.as_ptr() as *const libc::c_void,
                f.len(),
                0,
            );
        }
        std::thread::sleep(gap);
    }
    Ok(())
}

/// Collect the sequence numbers of MAGIC-tagged frames arriving on `sink`
/// (the forwarded ESP, or the ESP inside an encap UDP payload) until
/// `stop` is dropped or set.
fn start_counter(
    sink: &str,
    stop: Arc<std::sync::atomic::AtomicBool>,
) -> Result<std::thread::JoinHandle<HashSet<u32>>> {
    let fd = packet_socket(sink)?;
    Ok(std::thread::spawn(move || {
        let mut seen = HashSet::new();
        let mut buf = [0u8; 2048];
        while !stop.load(std::sync::atomic::Ordering::Relaxed) {
            // SAFETY: all-zero bytes are a valid `sockaddr_ll`.
            let mut sll: libc::sockaddr_ll = unsafe { std::mem::zeroed() };
            let mut len = std::mem::size_of::<libc::sockaddr_ll>() as libc::socklen_t;
            // SAFETY: the kernel writes at most `buf.len()` bytes into `buf` and at most
            // `len` bytes, the size of `sll`, into `sll`.
            let n = unsafe {
                libc::recvfrom(
                    fd.as_raw_fd(),
                    buf.as_mut_ptr() as *mut libc::c_void,
                    buf.len(),
                    0,
                    &mut sll as *mut _ as *mut libc::sockaddr,
                    &mut len,
                )
            };
            if n <= 0 || sll.sll_pkttype == libc::PACKET_OUTGOING {
                continue;
            }
            let f = &buf[..n as usize];
            if let Some(p) = f.windows(4).position(|w| w == RB_MAGIC) {
                if f.len() >= p + 8 {
                    seen.insert(u32::from_be_bytes([f[p + 4], f[p + 5], f[p + 6], f[p + 7]]));
                }
            }
        }
        seen
    }))
}

/// Send 50 frames on `src` and count how many of them arrive on `sink`.
fn trial(src: &str, sink: &str, flow: Flow, seq: u32) -> Result<usize> {
    let stop = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let counter = start_counter(sink, Arc::clone(&stop))?;
    send_frames(src, flow, seq, 50, Duration::from_millis(10))?;
    std::thread::sleep(Duration::from_millis(1000));
    stop.store(true, std::sync::atomic::Ordering::Relaxed);
    let seen = counter.join().unwrap();
    Ok(seen.iter().filter(|s| (seq..seq + 50).contains(*s)).count())
}

fn forward_rule() -> ForwardingRule {
    forward_rule_on("in0", "out0")
}

/// The Forward rule with the interfaces named by `input` and `output`, which
/// may be altnames of in0 and out0.
fn forward_rule_on(input: &str, output: &str) -> ForwardingRule {
    ForwardingRule {
        rule_id: "esp-ep-in0".to_string(),
        name: Some("esp-ep-in0".to_string()),
        input_interface: input.to_string(),
        input_group: RB_EP,
        input_port: 0,
        input_protocol: 50,
        input_source: None,
        outputs: vec![OutputDestination {
            group: RB_EP,
            port: 0,
            interface: Arc::from(output),
            ttl: None,
            source_ip: None,
            dst_mac: Some(mac(MAC_SINK)),
        }],
        egress: multicast_relay::EgressMode::Forward,
        ttl_policy: multicast_relay::TtlPolicy::Preserve,
        source: RuleSource::Dynamic,
    }
}

async fn add_encap_rule(client: &ControlClient<'_>) -> Result<()> {
    let resp = client
        .send_command(multicast_relay::SupervisorCommand::AddEncapRule {
            rule_id: "encap-in0".to_string(),
            name: Some("encap-in0".to_string()),
            input_interface: "in0".to_string(),
            input_group: RB_GROUP,
            input_protocol: 50,
            input_source: None,
            vni: 7,
            outputs: vec![multicast_relay::EncapOutput {
                dst: RB_ENCAP_DST,
                port: RB_ENCAP_PORT,
                interface: "out1".to_string(),
                source_ip: None,
            }],
        })
        .await?;
    match resp {
        multicast_relay::Response::Success(_) => Ok(()),
        other => anyhow::bail!("AddEncapRule: {:?}", other),
    }
}

async fn worker_pid(client: &ControlClient<'_>, iface: &str) -> Option<u32> {
    client.list_workers().await.ok()?.into_iter().find_map(|w| {
        (w.worker_type == "DataPlane"
            && w.interface.as_deref() == Some(iface)
            && matches!(w.status, WorkerStatus::Running))
        .then_some(w.pid)
    })
}

/// Worker (re)spawns for `iface` after the first one, from the supervisor's
/// own log lines (health-tick restart or netlink-triggered spawn).
fn respawns(mcr: &McrInstance, iface: &str) -> usize {
    let log = std::fs::read_to_string(mcr.log_path()).unwrap_or_default();
    let tag = format!("for interface '{}' core", iface);
    log.lines()
        .filter(|l| {
            l.contains(&tag) && (l.contains("restarted") || l.contains("netlink triggered"))
        })
        .count()
}

/// Workers the supervisor stopped for a re-bind, from its log.
fn stops(mcr: &McrInstance) -> usize {
    let log = std::fs::read_to_string(mcr.log_path()).unwrap_or_default();
    log.lines()
        .filter(|l| l.contains("stopping worker PID"))
        .count()
}

/// Give `dev` the alternative name `alt` (as systemd does, e.g. enx<MAC>).
fn altname(dev: &str, alt: &str) -> Result<()> {
    ip(&["link", "property", "add", "dev", dev, "altname", alt])
}

/// One namespace, one mcrd, and the in0 -> out0 Forward rule (plus, with
/// `encap`, the in0 -> out1 Encap rule). Returns the baseline in0 worker PID
/// after checking that the fresh rule forwards.
struct Rig {
    mcr: McrInstance,
    /// Name the rule uses for in0 (in0 itself or an altname of it)
    input: &'static str,
    _ns: NetworkNamespace,
}

impl Rig {
    async fn start(encap: bool) -> Result<(Self, u32)> {
        Self::start_with(encap, "in0", "out0").await
    }

    /// As `start`, with the rule naming in0 and out0 by `input` and
    /// `output`; a name other than in0/out0 is added to it as an altname.
    async fn start_with(
        encap: bool,
        input: &'static str,
        output: &'static str,
    ) -> Result<(Self, u32)> {
        let ns = NetworkNamespace::enter()?;
        ns.enable_loopback().await?;
        rb_veth("src", MAC_SRC, "in0", MAC_IN0)?;
        rb_veth("out0", MAC_OUT0, "sink", MAC_SINK)?;
        if input != "in0" {
            altname("in0", input)?;
        }
        if output != "out0" {
            altname("out0", output)?;
        }
        if encap {
            rb_encap_leg()?;
        }
        let mcr = McrInstance::builder()
            .num_workers(1)
            .start_async()
            .await
            .context("Failed to start supervisor")?;
        let rig = Rig {
            mcr,
            input,
            _ns: ns,
        };
        let client = ControlClient::new(rig.mcr.control_socket());
        client.add_rule(forward_rule_on(input, output)).await?;
        if encap {
            add_encap_rule(&client).await?;
        }
        sleep(Duration::from_millis(1000)).await;
        let pid = worker_pid(&client, input)
            .await
            .ok_or_else(|| anyhow::anyhow!("no in0 worker"))?;
        let flow = if encap { Flow::Group } else { Flow::Unicast };
        let sink = if encap { "sink1" } else { "sink" };
        let fresh = trial("src", sink, flow, 1_000)?;
        println!("[TEST] fresh rule: {fresh}/50");
        anyhow::ensure!(fresh >= 49, "fresh rule forwarded only {fresh}/50");
        Ok((rig, pid))
    }

    fn client(&self) -> ControlClient<'_> {
        ControlClient::new(self.mcr.control_socket())
    }

    /// Final checks shared by the re-create tests: traffic recovered and the
    /// in0 worker was respawned exactly once.
    async fn expect_one_respawn(&self, got: usize, pid0: u32) -> Result<()> {
        let pid1 = worker_pid(&self.client(), self.input).await;
        let n = respawns(&self.mcr, self.input);
        println!("[TEST] after re-create: {got}/50 forwarded; in0 worker {pid0} -> {pid1:?}; respawns={n}");
        assert!(got >= 49, "after re-create only {got}/50 forwarded");
        assert!(
            pid1.is_some_and(|p| p != pid0),
            "in0 worker PID did not change ({pid0} -> {pid1:?})"
        );
        assert_eq!(n, 1, "in0 worker respawned {n} times, want exactly 1");
        Ok(())
    }

    /// Final checks for a re-created output: traffic recovered, and the in0
    /// worker, which also serves the other outputs, kept running.
    async fn expect_no_respawn(&self, got: usize, pid0: u32) -> Result<()> {
        let pid1 = worker_pid(&self.client(), self.input).await;
        let n = respawns(&self.mcr, self.input);
        println!("[TEST] after re-create: {got}/50 forwarded; in0 worker {pid0} -> {pid1:?}; respawns={n}");
        assert!(got >= 49, "after re-create only {got}/50 forwarded");
        assert_eq!(pid1, Some(pid0), "the in0 worker was replaced");
        assert_eq!(n, 0, "in0 worker respawned {n} times, want 0");
        Ok(())
    }
}

/// (A) Delete and re-create the capture device, no rule re-add: the worker
/// must re-bind on its own. 0/50 before the fix.
#[tokio::test]
async fn test_ingress_recreate_without_readd_recovers() -> Result<()> {
    require_root!();
    let (rig, pid0) = Rig::start(false).await?;
    ip(&["link", "del", "src"])?;
    sleep(Duration::from_secs(1)).await;
    rb_veth("src", MAC_SRC, "in0", MAC_IN0)?;
    sleep(RB_SETTLE).await;
    let got = trial("src", "sink", Flow::Unicast, 2_000)?;
    rig.expect_one_respawn(got, pid0).await
}

/// (B) As (A), with an idempotent rule re-add right after the re-create, as
/// a control plane that re-installs its rules periodically sends. 0/50
/// before the fix.
#[tokio::test]
async fn test_ingress_recreate_with_readd_recovers() -> Result<()> {
    require_root!();
    let (rig, pid0) = Rig::start(false).await?;
    ip(&["link", "del", "src"])?;
    sleep(Duration::from_secs(1)).await;
    rb_veth("src", MAC_SRC, "in0", MAC_IN0)?;
    rig.client().add_rule(forward_rule()).await?;
    sleep(RB_SETTLE).await;
    let got = trial("src", "sink", Flow::Unicast, 2_000)?;
    rig.expect_one_respawn(got, pid0).await
}

/// (A, interface away for longer) The input returns 5 s after it was deleted.
/// By then the supervisor has tried several times to start a worker, and its
/// next try is 2.7 s away. The return of the interface starts the worker, so
/// packets flow again within 1 s.
#[tokio::test]
async fn test_ingress_away_for_5_s_recovers_when_it_returns() -> Result<()> {
    require_root!();
    let (rig, pid0) = Rig::start(false).await?;
    ip(&["link", "del", "src"])?;
    sleep(Duration::from_secs(5)).await;
    rb_veth("src", MAC_SRC, "in0", MAC_IN0)?;
    sleep(Duration::from_secs(1)).await;
    let got = trial("src", "sink", Flow::Unicast, 2_000)?;
    rig.expect_one_respawn(got, pid0).await
}

/// (C, Forward) Delete and re-create a Forward output. The worker's
/// AF_PACKET send socket is bound to the old ifindex; the worker must open a
/// new one on the new device, and must not restart for it.
#[tokio::test]
async fn test_forward_output_recreate_recovers() -> Result<()> {
    require_root!();
    let (rig, pid0) = Rig::start(false).await?;
    ip(&["link", "del", "sink"])?;
    sleep(Duration::from_secs(1)).await;
    rb_veth("out0", MAC_OUT0, "sink", MAC_SINK)?;
    // Traffic is what exposes a stale egress socket; these frames may be lost.
    send_frames("src", Flow::Unicast, 1_500, 10, Duration::from_millis(10))?;
    sleep(RB_SETTLE).await;
    let got = trial("src", "sink", Flow::Unicast, 2_000)?;
    rig.expect_no_respawn(got, pid0).await
}

/// (C, Encap) Delete and re-create an encap output (Republish UDP
/// socket with SO_BINDTODEVICE). Same expectation as the Forward case.
#[tokio::test]
async fn test_encap_output_recreate_recovers() -> Result<()> {
    require_root!();
    let (rig, pid0) = Rig::start(true).await?;
    ip(&["link", "del", "sink1"])?;
    sleep(Duration::from_secs(1)).await;
    rb_encap_leg()?;
    send_frames("src", Flow::Group, 1_500, 10, Duration::from_millis(10))?;
    sleep(RB_SETTLE).await;
    let got = trial("src", "sink1", Flow::Group, 2_000)?;
    rig.expect_no_respawn(got, pid0).await
}

/// (C, several outputs) One worker sends to three outputs, a packet each
/// millisecond or so. The middle one is deleted and made again three times,
/// the last time with the ifindex it had before. The other two outputs lose
/// nothing, the output gets the traffic again each time, and the worker is
/// the same one.
async fn one_of_three_outputs_recreated(egress: multicast_relay::EgressMode) -> Result<()> {
    let ns = NetworkNamespace::enter()?;
    ns.enable_loopback().await?;
    rb_veth("src", MAC_SRC, "in0", MAC_IN0)?;
    // Fixed ifindexes, so that the last re-create can use an old one.
    let make = |n: u8, index: u32| -> Result<()> {
        let (out, sink) = (format!("o{n}"), format!("s{n}"));
        let index = index.to_string();
        ip(&[
            "link", "add", &out, "index", &index, "type", "veth", "peer", "name", &sink,
        ])?;
        ip(&["addr", "add", &format!("10.78.{n}.1/24"), "dev", &out])?;
        ip(&["link", "set", &sink, "up"])?;
        ip(&["link", "set", &out, "up"])
    };
    for n in 0..3u8 {
        make(n, 100 + u32::from(n))?;
    }
    let mcr = McrInstance::builder().num_workers(1).start_async().await?;
    let client = ControlClient::new(mcr.control_socket());
    let mut rule = forward_rule();
    rule.input_group = RB_GROUP;
    rule.egress = egress;
    rule.outputs = (0..3)
        .map(|n| OutputDestination {
            group: RB_GROUP,
            port: 0,
            interface: Arc::from(format!("o{n}")),
            ttl: None,
            source_ip: None,
            dst_mac: None,
        })
        .collect();
    client.add_rule(rule).await?;
    sleep(Duration::from_millis(1000)).await;
    let pid0 = worker_pid(&client, "in0").await;
    assert!(pid0.is_some(), "no in0 worker");

    let stop = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let others = [
        start_counter("s0", Arc::clone(&stop))?,
        start_counter("s2", Arc::clone(&stop))?,
    ];
    const SENT: u32 = 5_000;
    let sender =
        std::thread::spawn(|| send_frames("src", Flow::Group, 0, SENT, Duration::from_millis(1)));
    let mut back = Vec::new();
    for index in [201, 202, 202] {
        sleep(Duration::from_millis(300)).await;
        ip(&["link", "del", "o1"])?;
        sleep(Duration::from_millis(300)).await;
        make(1, index)?;
        let seen_stop = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let counter = start_counter("s1", Arc::clone(&seen_stop))?;
        // The worker looks for a missing output four times a second.
        sleep(Duration::from_millis(700)).await;
        seen_stop.store(true, std::sync::atomic::Ordering::Relaxed);
        back.push(counter.join().unwrap().len());
    }
    assert!(!sender.is_finished(), "the traffic ended before the faults");
    sender.join().unwrap()?;
    sleep(Duration::from_millis(500)).await;
    stop.store(true, std::sync::atomic::Ordering::Relaxed);
    let lost = others.map(|c| SENT as usize - c.join().unwrap().len());
    let (pid1, n) = (worker_pid(&client, "in0").await, respawns(&mcr, "in0"));
    println!("[TEST] {egress:?}: other outputs lost {lost:?} of {SENT}; the output got {back:?}; in0 worker {pid0:?} -> {pid1:?}");
    assert_eq!(lost, [0, 0], "the other outputs lost packets");
    assert!(
        back.iter().all(|&got| got > 0),
        "no traffic after a re-create: {back:?}"
    );
    assert_eq!((pid1, n), (pid0, 0), "the in0 worker was replaced");
    let log = std::fs::read_to_string(mcr.log_path())?;
    let lines = log.lines().filter(|l| l.contains("'o1'")).count();
    assert!(lines < 20, "{lines} log lines about the missing output");
    Ok(())
}

#[tokio::test]
async fn test_a_recreated_forward_output_does_not_disturb_the_others() -> Result<()> {
    require_root!();
    one_of_three_outputs_recreated(multicast_relay::EgressMode::Forward).await
}

#[tokio::test]
async fn test_a_recreated_republish_output_does_not_disturb_the_others() -> Result<()> {
    require_root!();
    one_of_three_outputs_recreated(multicast_relay::EgressMode::Republish).await
}

/// A worker that has run for a while and is then killed is replaced at once:
/// few packets are lost. When its replacements are killed soon after their
/// start, the supervisor waits longer each time, so that a worker that
/// always fails does not take all the CPU.
#[tokio::test]
async fn test_a_killed_worker_is_replaced_at_once_but_not_in_a_loop() -> Result<()> {
    require_root!();
    let (rig, pid0) = Rig::start(false).await?;
    // Longer than STABLE_RUN in worker_manager.rs (10 s)
    sleep(Duration::from_secs(10)).await;

    let stop = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let counter = start_counter("sink", Arc::clone(&stop))?;
    const SENT: u32 = 1_000;
    let sender = std::thread::spawn(|| {
        send_frames("src", Flow::Unicast, 10_000, SENT, Duration::from_millis(1))
    });
    sleep(Duration::from_millis(200)).await;
    kill(Pid::from_raw(pid0 as i32), Signal::SIGKILL)?;
    sender.join().unwrap()?;
    sleep(Duration::from_millis(500)).await;
    stop.store(true, std::sync::atomic::Ordering::Relaxed);
    let lost = SENT as usize - counter.join().unwrap().len();

    let mut last = pid0;
    for _ in 0..3 {
        let mut next = None;
        for _ in 0..100 {
            next = worker_pid(&rig.client(), "in0")
                .await
                .filter(|p| *p != last);
            if next.is_some() {
                break;
            }
            sleep(Duration::from_millis(50)).await;
        }
        last = next.context("no new worker")?;
        kill(Pid::from_raw(last as i32), Signal::SIGKILL)?;
    }
    sleep(Duration::from_millis(300)).await;
    let log = std::fs::read_to_string(rig.mcr.log_path())?;
    let waits: Vec<&str> = log
        .lines()
        .filter(|l| l.contains("failed (status"))
        .filter_map(|l| l.split("restarting ").nth(1))
        .collect();
    println!("[TEST] lost {lost} of {SENT} packets, about 1 each ms; restarts: {waits:?}");
    // With the wait for the health check and 250 ms of backoff, 250 or more.
    assert!(lost < 200, "lost {lost} packets while the worker restarted");
    assert_eq!(
        waits,
        ["immediately", "after 250ms", "after 500ms", "after 1000ms"]
    );
    Ok(())
}

/// (D) Admin-down then admin-up of `dev` under 5 s of continuous input: the
/// ifindex never changes, so no worker may be respawned, and forwarding
/// resumes once the device is up again.
async fn admin_down_up(dev: &str, output: &'static str) -> Result<()> {
    let (rig, pid0) = Rig::start_with(false, "in0", output).await?;
    let stop = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let counter = start_counter("sink", Arc::clone(&stop))?;
    // 500 frames, 10 ms apart: seq 10_000 + i is sent at ~i * 10 ms.
    let sender = std::thread::spawn(|| {
        send_frames("src", Flow::Unicast, 10_000, 500, Duration::from_millis(10))
    });
    let t0 = Instant::now();
    sleep(Duration::from_millis(1000)).await;
    ip(&["link", "set", dev, "down"])?;
    sleep(Duration::from_millis(1500)).await;
    ip(&["link", "set", dev, "up"])?;
    let up_at = t0.elapsed();
    sender.join().unwrap()?;
    sleep(Duration::from_millis(1000)).await;
    stop.store(true, std::sync::atomic::Ordering::Relaxed);
    let seen = counter.join().unwrap();

    // Frames sent from 0.5 s after the up to the end of the stream.
    let first = 10_000 + ((up_at.as_millis() as u32 + 500) / 10);
    let window: Vec<u32> = (first..10_500).collect();
    let resumed = window.iter().filter(|s| seen.contains(s)).count();
    let after = trial("src", "sink", Flow::Unicast, 20_000)?;
    let pid1 = worker_pid(&rig.client(), "in0").await;
    let n = respawns(&rig.mcr, "in0");
    println!(
        "[TEST] {dev} down/up: stream {}/500, after-up window {resumed}/{}, trial {after}/50, in0 worker {pid0} -> {pid1:?}, respawns={n}",
        seen.len(),
        window.len()
    );
    assert_eq!(
        n, 0,
        "admin down/up of {dev} respawned the in0 worker {n} times"
    );
    assert_eq!(
        pid1,
        Some(pid0),
        "in0 worker PID changed across admin down/up of {dev}"
    );
    assert!(
        resumed * 10 >= window.len() * 9,
        "only {resumed}/{} frames forwarded after {dev} came back up",
        window.len()
    );
    assert!(after >= 49, "after {dev} down/up only {after}/50 forwarded");
    Ok(())
}

/// (D, input) Admin-down/up of the capture device.
#[tokio::test]
async fn test_input_admin_down_up_keeps_worker() -> Result<()> {
    require_root!();
    admin_down_up("in0", "out0").await
}

/// (D, output) Admin-down/up of a Forward output: sends fail ENETDOWN while
/// it is down, which must not be read as a re-created device.
#[tokio::test]
async fn test_output_admin_down_up_keeps_worker() -> Result<()> {
    require_root!();
    admin_down_up("out0", "out0").await
}

/// (Link failures in the log) Purpose: an operator who finds a gap in the
/// received packets can see in the log which interface failed, and for how
/// long. Each way an interface can fail gives one warning when it goes and
/// one line when it returns, for an input and for an output, and also when
/// the rule has an altname. An interface that no rule uses gives none.
#[tokio::test]
async fn test_link_failures_are_logged() -> Result<()> {
    require_root!();
    const AWAY: Duration = Duration::from_millis(1500);
    // The input is an altname of in0; the output is out0.
    let (rig, _) = Rig::start_with(false, "lan0", "out0").await?;
    // The lines about link failures since the last call.
    let mut read = 0;
    let mut new_lines = || -> Result<Vec<String>> {
        let log = std::fs::read_to_string(rig.mcr.log_path())?;
        let all: Vec<String> = log
            .lines()
            .filter(|l| l.contains("is down: no packets") || l.contains("is up again after"))
            .map(String::from)
            .collect();
        let new = all[read..].to_vec();
        read = all.len();
        Ok(new)
    };
    assert_eq!(new_lines()?, [""; 0], "no link failed yet");

    let check = |what: &str, name: &str, lines: Vec<String>| {
        println!("[TEST] {what}: {lines:#?}");
        assert_eq!(lines.len(), 2, "{what}: want one line for each change");
        let [down, up] = [&lines[0], &lines[1]];
        assert!(
            down.contains("[Warning]") && down.contains(&format!("Interface '{name}' is down")),
            "{what}: {down}"
        );
        let seconds: f64 = up
            .split_once(&format!("Interface '{name}' is up again after "))
            .and_then(|(_, rest)| rest.split(' ').next()?.parse().ok())
            .unwrap_or_else(|| panic!("{what}: {up}"));
        // The kernel can hold back a change of the carrier for a second.
        assert!((0.4..3.5).contains(&seconds), "{what}: {seconds} s");
    };
    // The peer of a veth takes its carrier away, as a pulled cable does.
    for (what, dev, name) in [
        ("input set down", "in0", "lan0"),
        ("input loses its carrier", "src", "lan0"),
        ("output set down", "out0", "out0"),
        ("output loses its carrier", "sink", "out0"),
    ] {
        ip(&["link", "set", dev, "down"])?;
        sleep(AWAY).await;
        ip(&["link", "set", dev, "up"])?;
        sleep(AWAY).await;
        check(what, name, new_lines()?);
    }
    ip(&["link", "del", "sink"])?;
    sleep(AWAY).await;
    rb_veth("out0", MAC_OUT0, "sink", MAC_SINK)?;
    sleep(AWAY).await;
    check("output deleted and made again", "out0", new_lines()?);

    rb_encap_leg()?;
    ip(&["link", "del", "out1"])?;
    sleep(AWAY).await;
    assert_eq!(new_lines()?, [""; 0], "no rule uses out1");
    Ok(())
}

/// (Link failures in the log, lost events) Purpose: a link failure is in the
/// log also when the kernel had to drop the event that reported it, as when
/// many links change at once. The supervisor is stopped while changes of
/// another link fill its netlink queue; then the output goes down.
#[tokio::test]
async fn test_a_link_failure_is_logged_when_its_event_was_lost() -> Result<()> {
    require_root!();
    let (rig, _) = Rig::start(false).await?;
    ip(&["link", "add", "other", "type", "dummy"])?;
    let supervisor = Pid::from_raw(rig.mcr.pid() as i32);
    kill(supervisor, Signal::SIGSTOP)?;
    for _ in 0..300 {
        ip(&["link", "set", "other", "up"])?;
        ip(&["link", "set", "other", "down"])?;
    }
    ip(&["link", "set", "out0", "down"])?;
    kill(supervisor, Signal::SIGCONT)?;
    sleep(Duration::from_secs(1)).await;
    let log = std::fs::read_to_string(rig.mcr.log_path())?;
    assert!(log.contains("link events lost"), "no event was lost");
    assert_eq!(log.matches("Interface 'out0' is down").count(), 1);

    ip(&["link", "set", "out0", "up"])?;
    sleep(Duration::from_secs(1)).await;
    let log = std::fs::read_to_string(rig.mcr.log_path())?;
    assert_eq!(log.matches("Interface 'out0' is up again after").count(), 1);
    assert_eq!(
        log.matches("Interface 'in0' is").count(),
        0,
        "in0 stayed up"
    );
    Ok(())
}

/// Capture device renamed away while alive and a new device created under
/// its name, then the rule re-added: no ENETDOWN names the change (the old
/// device lives on), so only the supervisor's ifindex comparison on the
/// re-add can move the worker to the new device.
#[tokio::test]
async fn test_ingress_renamed_away_readd_rebinds() -> Result<()> {
    require_root!();
    let (rig, pid0) = Rig::start(false).await?;
    ip(&["link", "set", "in0", "down"])?;
    // Let the worker take its admin-down ENETDOWN while the name still
    // matches, so the rename below is not what it sees.
    sleep(Duration::from_millis(300)).await;
    ip(&["link", "set", "in0", "name", "in0old"])?;
    ip(&["link", "set", "in0old", "up"])?;
    ip(&["link", "set", "src", "name", "srcold"])?;
    rb_veth("src", MAC_SRC, "in0", MAC_IN0)?;
    rig.client().add_rule(forward_rule()).await?;
    sleep(RB_SETTLE).await;
    let got = trial("src", "sink", Flow::Unicast, 2_000)?;
    rig.expect_one_respawn(got, pid0).await
}

/// Capture device set admin-down and then deleted, re-created, no re-add.
/// The kernel reports ENETDOWN to the capture socket only at the admin-down
/// (when the ifindex still names the device); the later unregister raises
/// no second error. Only the netlink RTM_DELLINK, matched by ifindex, can
/// tell the supervisor the worker's device is gone.
#[tokio::test]
async fn test_ingress_down_then_delete_recovers() -> Result<()> {
    require_root!();
    let (rig, pid0) = Rig::start(false).await?;
    ip(&["link", "set", "in0", "down"])?;
    sleep(Duration::from_millis(300)).await;
    ip(&["link", "del", "src"])?;
    sleep(Duration::from_secs(1)).await;
    rb_veth("src", MAC_SRC, "in0", MAC_IN0)?;
    sleep(RB_SETTLE).await;
    let got = trial("src", "sink", Flow::Unicast, 2_000)?;
    rig.expect_one_respawn(got, pid0).await
}

/// (Link comes up as a worker starts) A rule is added for an input that is
/// down, and the input comes up 0 to 45 ms later, while its worker starts.
/// Whatever the moment, the worker receives. A capture socket that got its
/// ring after its bind stayed deaf when the link came up in the ~10 ms the
/// kernel takes to make the ring: the worker ran, relayed nothing and
/// reported no error.
#[tokio::test]
async fn test_ingress_up_while_its_worker_starts_is_received() -> Result<()> {
    const INPUTS: u32 = 16;
    const FRAMES: u32 = 20;
    require_root!();
    let _ns = NetworkNamespace::enter()?;
    _ns.enable_loopback().await?;
    rb_veth("out0", MAC_OUT0, "sink", MAC_SINK)?;
    let mcr = McrInstance::builder().num_workers(1).start_async().await?;
    let client = ControlClient::new(mcr.control_socket());
    for i in 0..INPUTS {
        let input = format!("in{i}");
        rb_veth(&format!("src{i}"), MAC_SRC, &input, MAC_IN0)?;
        ip(&["link", "set", &input, "down"])?;
        let mut rule = forward_rule_on(&input, "out0");
        rule.rule_id = format!("esp-{input}");
        let (added, up) = tokio::join!(client.add_rule(rule), async {
            sleep(Duration::from_millis(3 * u64::from(i))).await;
            ip(&["link", "set", &input, "up"])
        });
        added?;
        up?;
    }
    sleep(Duration::from_secs(1)).await;

    let stop = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let counter = start_counter("sink", Arc::clone(&stop))?;
    for i in 0..INPUTS {
        let gap = Duration::from_millis(5);
        send_frames(&format!("src{i}"), Flow::Unicast, 1_000 * i, FRAMES, gap)?;
    }
    sleep(Duration::from_secs(1)).await;
    stop.store(true, std::sync::atomic::Ordering::Relaxed);
    let seen = counter.join().unwrap();

    let short: Vec<_> = (0..INPUTS)
        .map(|i| {
            let mine = 1_000 * i..1_000 * i + FRAMES;
            (format!("in{i}"), mine.filter(|n| seen.contains(n)).count())
        })
        .filter(|(_, got)| *got < FRAMES as usize)
        .collect();
    assert!(short.is_empty(), "(input, relayed of {FRAMES}): {short:?}");
    Ok(())
}

/// Sends 20 packets to `group` on `src` and gives how many arrive at `sink`
/// for `out_group`.
fn relayed(src: &str, group: [u8; 4], sink: &str, out_group: [u8; 4]) -> Result<usize> {
    let capture = Capture::open(sink)?;
    for _ in 0..20 {
        let packet = udp_datagram(RB_PEER, group.into(), 5000, b"feed");
        inject_multicast(src, &packet)?;
        std::thread::sleep(Duration::from_millis(5));
    }
    let got = capture.collect(Duration::from_millis(500));
    let out_group = Ipv4Addr::from(out_group);
    Ok(got.iter().filter(|p| ipv4_dst(p) == out_group).count())
}

/// Given a configuration file that names an absent input, an absent output
/// and an absent interface in `pinning`, `mcrd` starts and relays the feed
/// whose interfaces exist. When the absent input and output appear, their
/// feeds start too, and the input gets the number of workers that
/// --num-workers gives.
///
/// While an interface is absent, `list-workers` names it for each worker that
/// waits for it, and for no other worker.
///
/// Authority: developer_docs/decisions/003_absent_interfaces.md
#[tokio::test]
async fn test_an_absent_interface_in_the_startup_file_stops_only_its_feeds() -> Result<()> {
    require_root!();
    let _ns = NetworkNamespace::enter()?;
    _ns.enable_loopback().await?;
    rb_veth("src0", MAC_SRC, "in0", MAC_IN0)?;
    rb_veth("out0", MAC_OUT0, "sink0", MAC_SINK)?;
    ip(&["addr", "add", "10.8.0.1/24", "dev", "out0"])?;
    let mcr = McrInstance::builder()
        .config_content(
            r#"{ pinning: { gone0: [0] }, rules: [
                { input: { interface: "in0", group: "239.1.1.1", port: 5000 },
                  outputs: [ { interface: "out0", group: "239.2.2.1", port: 5000 } ] },
                { input: { interface: "late_in", group: "239.1.1.2", port: 5000 },
                  outputs: [ { interface: "out0", group: "239.2.2.2", port: 5000 } ] },
                { input: { interface: "in0", group: "239.1.1.3", port: 5000 },
                  outputs: [ { interface: "late_out", group: "239.2.2.3", port: 5000 } ] },
            ] }"#,
        )
        .num_workers(2)
        .start_async()
        .await
        .context("mcrd did not start")?;
    sleep(Duration::from_secs(1)).await;

    let first = || relayed("src0", [239, 1, 1, 1], "sink0", [239, 2, 2, 1]);
    assert_eq!(first()?, 20, "the feed whose interfaces exist");
    let log = std::fs::read_to_string(mcr.log_path())?;
    for name in ["late_in", "late_out", "gone0"] {
        let line = format!("Interface '{name}' does not exist");
        assert_eq!(log.matches(&line).count(), 1, "{line}\n{log}");
    }

    let client = ControlClient::new(mcr.control_socket());
    let waiting = |workers: Vec<multicast_relay::WorkerInfo>| {
        let mut names: Vec<_> = workers
            .into_iter()
            .filter_map(|w| match w.status {
                WorkerStatus::Restarting {
                    waiting_for_interface: name @ Some(_),
                    ..
                } => {
                    assert_eq!(name, w.interface);
                    name
                }
                _ => None,
            })
            .collect();
        names.sort();
        names
    };
    assert_eq!(
        waiting(client.list_workers().await?),
        ["gone0", "late_in", "late_in", "late_out", "late_out"]
    );

    rb_veth("late_src", MAC_SRC, "late_in", MAC_IN0)?;
    rb_veth("late_out", MAC_OUT1, "late_sink", MAC_SINK1)?;
    ip(&["addr", "add", "10.8.1.1/24", "dev", "late_out"])?;
    sleep(Duration::from_secs(2)).await;

    let late_in = relayed("late_src", [239, 1, 1, 2], "sink0", [239, 2, 2, 2])?;
    assert_eq!(late_in, 20, "the feed whose input appeared");
    let late_out = relayed("src0", [239, 1, 1, 3], "late_sink", [239, 2, 2, 3])?;
    assert_eq!(late_out, 20, "the feed whose output appeared");
    assert_eq!(first()?, 20, "the first feed, after the others appeared");
    let workers = client.list_workers().await?;
    let running = workers
        .iter()
        .filter(|w| w.interface.as_deref() == Some("late_in"))
        .filter(|w| matches!(w.status, WorkerStatus::Running))
        .count();
    assert_eq!(running, 2, "workers of the input that appeared");
    assert_eq!(waiting(workers), ["gone0"]);
    Ok(())
}

/// (D, output by altname) As the output case, with the rule naming out0 by
/// an altname. if_indextoname returns the primary name only, so a check that
/// compares it with the rule's name would call every altname-named output
/// re-created and respawn the worker on each ENETDOWN.
#[tokio::test]
async fn test_output_by_altname_admin_down_up_keeps_worker() -> Result<()> {
    require_root!();
    admin_down_up("out0", "outalt0").await
}

/// Input named by an altname: repeated rule re-adds (as from a control plane
/// that re-installs its rules periodically) must not stop the worker, and a
/// delete + re-create
/// (the altname re-added to the new device) must still recover.
#[tokio::test]
async fn test_input_by_altname_readd_keeps_worker_recreate_recovers() -> Result<()> {
    require_root!();
    let (rig, pid0) = Rig::start_with(false, "inalt0", "out0").await?;
    for _ in 0..5 {
        rig.client()
            .add_rule(forward_rule_on("inalt0", "out0"))
            .await?;
        sleep(Duration::from_millis(300)).await;
    }
    sleep(Duration::from_millis(500)).await;
    let steady = trial("src", "sink", Flow::Unicast, 1_500)?;
    let pid_steady = worker_pid(&rig.client(), "inalt0").await;
    let n_stops = stops(&rig.mcr);
    println!("[TEST] altname input, 5 re-adds: {steady}/50, worker {pid0} -> {pid_steady:?}, stops={n_stops}");
    assert_eq!(
        n_stops, 0,
        "rule re-adds stopped the altname-named worker {n_stops} times"
    );
    assert_eq!(
        pid_steady,
        Some(pid0),
        "rule re-adds changed the worker PID"
    );
    assert!(steady >= 49, "with re-adds only {steady}/50 forwarded");

    ip(&["link", "del", "src"])?;
    sleep(Duration::from_secs(1)).await;
    rb_veth("src", MAC_SRC, "in0", MAC_IN0)?;
    altname("in0", "inalt0")?;
    sleep(RB_SETTLE).await;
    let got = trial("src", "sink", Flow::Unicast, 2_000)?;
    rig.expect_one_respawn(got, pid0).await
}

/// (A) with the supervisor unable to act on the removal, so the worker's own
/// capture-ENETDOWN exit is the only path that can recover (no rule re-add,
/// so EnsureWorkers never runs). The supervisor is stopped across the
/// replacement, which re-creates `in0` at its old ifindex: when it resumes,
/// the removal it reads names an ifindex the interface has again, so its
/// check finds nothing stale. (This test used to kill the supervisor's link
/// monitor with a receive-queue overrun; the monitor now survives one.)
#[tokio::test]
async fn test_ingress_recreate_worker_path_alone_recovers() -> Result<()> {
    require_root!();
    let (rig, pid0) = Rig::start(false).await?;
    let in0_index = nix::net::if_::if_nametoindex("in0")?.to_string();
    let sup = Pid::from_raw(rig.mcr.pid() as i32);
    kill(sup, Signal::SIGSTOP)?;
    let replaced = (|| {
        ip(&["link", "del", "src"])?;
        std::thread::sleep(Duration::from_secs(1));
        ip(&[
            "link", "add", "src", "address", MAC_SRC, "type", "veth", "peer", "name", "in0",
            "address", MAC_IN0, "index", &in0_index,
        ])?;
        ip(&["link", "set", "src", "up"])?;
        ip(&["link", "set", "in0", "up"])
    })();
    kill(sup, Signal::SIGCONT)?;
    replaced?;
    sleep(RB_SETTLE).await;
    let got = trial("src", "sink", Flow::Unicast, 2_000)?;
    let n_stops = stops(&rig.mcr);
    println!("[TEST] supervisor stops across the replacement: {n_stops}");
    assert_eq!(
        n_stops, 0,
        "a supervisor stop fired, so the worker path was not alone"
    );
    rig.expect_one_respawn(got, pid0).await
}

/// Admin-down then delete (as `test_ingress_down_then_delete_recovers`) of
/// an input the rule names by an altname. RTM_DELLINK carries the primary
/// name only, so the supervisor must find the worker by the removed ifindex.
#[tokio::test]
async fn test_input_by_altname_down_then_delete_recovers() -> Result<()> {
    require_root!();
    let (rig, pid0) = Rig::start_with(false, "inalt0", "out0").await?;
    ip(&["link", "set", "in0", "down"])?;
    sleep(Duration::from_millis(300)).await;
    ip(&["link", "del", "src"])?;
    sleep(Duration::from_secs(1)).await;
    rb_veth("src", MAC_SRC, "in0", MAC_IN0)?;
    altname("in0", "inalt0")?;
    sleep(RB_SETTLE).await;
    let got = trial("src", "sink", Flow::Unicast, 2_000)?;
    rig.expect_one_respawn(got, pid0).await
}

/// Number of sockets the process holds, from /proc/<pid>/fd.
fn socket_fd_count(pid: u32) -> Result<usize> {
    let mut count = 0;
    for entry in std::fs::read_dir(format!("/proc/{pid}/fd"))? {
        if let Ok(target) = std::fs::read_link(entry?.path()) {
            if target.to_string_lossy().starts_with("socket:") {
                count += 1;
            }
        }
    }
    Ok(count)
}

/// Given one data-plane worker killed and restarted 5 times, the
/// supervisor's socket count does not grow with the restarts.
///
/// Each spawn creates two socket pairs whose worker ends are handed to the
/// worker: the start-up socket (the worker's fd 3) and the command stream
/// (passed over the start-up socket). The supervisor must close its copies
/// of those ends, or it leaks two sockets per spawn and keeps each
/// worker's command stream open from both sides.
#[tokio::test]
async fn test_worker_restarts_do_not_leak_supervisor_sockets() -> Result<()> {
    require_root!();
    const RESTARTS: usize = 5;

    let mcr = McrInstance::builder()
        .num_workers(1)
        .start_async()
        .await
        .context("Failed to start supervisor")?;
    let client = ControlClient::new(mcr.control_socket());
    sleep(Duration::from_millis(500)).await;

    client
        .add_rule_with_name(
            "fd-leak-rule".to_string(),
            None,
            "lo".to_string(),
            "239.0.0.1".parse()?,
            5000,
            vec![],
        )
        .await?;

    // Waits for a running data-plane worker other than `old`.
    async fn running_worker(client: &ControlClient<'_>, old: Option<u32>) -> Result<u32> {
        for _ in 0..200 {
            if let Ok(workers) = client.list_workers().await {
                if let Some(w) = workers.iter().find(|w| {
                    w.worker_type == "DataPlane" && Some(w.pid) != old && is_process_running(w.pid)
                }) {
                    return Ok(w.pid);
                }
            }
            sleep(Duration::from_millis(100)).await;
        }
        anyhow::bail!("no running data-plane worker (previous {old:?})")
    }

    let mut pid = running_worker(&client, None).await?;
    sleep(Duration::from_millis(500)).await;
    let before = socket_fd_count(mcr.pid())?;

    for _ in 0..RESTARTS {
        kill_worker(pid).await?;
        pid = running_worker(&client, Some(pid)).await?;
    }
    sleep(Duration::from_millis(500)).await;
    let after = socket_fd_count(mcr.pid())?;

    println!("[TEST] supervisor sockets: {before} before, {after} after {RESTARTS} restarts");
    assert!(
        after < before + RESTARTS,
        "supervisor sockets grew from {before} to {after} over {RESTARTS} worker restarts"
    );
    Ok(())
}
