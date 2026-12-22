// SPDX-License-Identifier: Apache-2.0 OR MIT
//! **Integration Tests: worker acknowledgements of SyncRules and AddRule**
//!
//! A worker answers every `SyncRules` with one frame on its command socket.
//! A reply the supervisor never reads stays queued there. Once enough are
//! queued, the socket's send buffer is full, and the worker's next reply
//! fails with EAGAIN ("Failed to send SyncRulesAck").

use anyhow::{Context, Result};
use multicast_relay::{ForwardingRule, Response, RuleSource, SupervisorCommand};
use std::time::Duration;
use tokio::time::sleep;

use crate::common::packet::{inject_multicast, ipv4_payload, udp_datagram, Capture};
use crate::common::{ControlClient, McrInstance, NetworkNamespace, VethPair};

/// More syncs than a Unix stream socket's default send buffer holds
/// replies for. Each reply is two small writes, and the kernel charges each
/// write's full skb size against the buffer, so a few hundred unread
/// replies are enough to fill it.
const SYNCS: usize = 2000;

/// Given one worker and many `LoadConfig` syncs in a row, the worker sends
/// every reply without EAGAIN.
#[tokio::test]
async fn repeated_syncs_never_fill_the_worker_reply_socket() -> Result<()> {
    require_root!();

    let mcr = McrInstance::builder()
        .num_workers(1)
        .start_async()
        .await
        .context("Failed to start supervisor")?;
    let client = ControlClient::new(mcr.control_socket());
    sleep(Duration::from_millis(500)).await;

    client
        .add_rule(ForwardingRule {
            rule_id: "sync-ack-test".to_string(),
            name: Some("sync-ack-test".to_string()),
            input_interface: "lo".to_string(),
            input_group: "239.0.0.1".parse()?,
            input_port: 5000,
            input_protocol: 17,
            input_source: None,
            outputs: vec![],
            egress: multicast_relay::EgressMode::Republish,
            ttl_policy: multicast_relay::TtlPolicy::Decrement,
            source: RuleSource::Static,
        })
        .await?;
    sleep(Duration::from_millis(500)).await;
    let config = client.get_config().await?;

    // LoadConfig broadcasts a SyncRules to every worker.
    for i in 0..SYNCS {
        match client
            .send_command(SupervisorCommand::LoadConfig {
                config: config.clone(),
                replace: true,
            })
            .await?
        {
            Response::Success(_) => {}
            other => anyhow::bail!("LoadConfig {} failed: {:?}", i, other),
        }
    }
    sleep(Duration::from_secs(2)).await;

    let log = std::fs::read_to_string(mcr.log_path())?;
    let failures = log
        .lines()
        .filter(|l| l.contains("Failed to send SyncRulesAck"))
        .count();
    assert_eq!(
        failures, 0,
        "the worker failed to send {} of {} SyncRules replies",
        failures, SYNCS
    );
    Ok(())
}

fn rule(id: &str, interface: &str, port: u16) -> SupervisorCommand {
    SupervisorCommand::AddRule {
        rule_id: id.to_string(),
        name: None,
        input_interface: interface.to_string(),
        input_group: "239.0.0.2".parse().unwrap(),
        input_port: port,
        input_protocol: 17,
        input_source: None,
        outputs: vec![],
        egress: multicast_relay::EgressMode::Republish,
        ttl_policy: multicast_relay::TtlPolicy::Decrement,
    }
}

/// A rule for an interface that does not exist is stored, and the reply says
/// that it is not active. No worker can confirm it, so there is no wait.
#[tokio::test]
async fn add_says_that_a_rule_for_an_absent_interface_is_not_active() -> Result<()> {
    require_root!();
    let mcr = McrInstance::builder().num_workers(1).start_async().await?;
    let client = ControlClient::new(mcr.control_socket());
    sleep(Duration::from_millis(500)).await;

    let start = std::time::Instant::now();
    match client
        .send_command(rule("absent", "mcr-none0", 5000))
        .await?
    {
        Response::Success(text) => assert!(text.contains("not active"), "{text}"),
        other => panic!("expected Success, got {other:?}"),
    }
    assert!(start.elapsed() < Duration::from_secs(2));
    Ok(())
}

/// A worker that does not answer makes `add` fail, and the supervisor serves
/// other clients during the wait.
#[tokio::test]
async fn add_fails_when_the_worker_does_not_answer() -> Result<()> {
    require_root!();
    let mcr = McrInstance::builder().num_workers(1).start_async().await?;
    let client = ControlClient::new(mcr.control_socket());
    let socket = mcr.control_socket().to_path_buf();
    sleep(Duration::from_millis(500)).await;

    match client.send_command(rule("first", "lo", 5000)).await? {
        Response::Success(text) => assert_eq!(text, "Rule first added"),
        other => panic!("expected Success, got {other:?}"),
    }
    let Response::Workers(workers) = client.send_command(SupervisorCommand::ListWorkers).await?
    else {
        panic!("expected Workers");
    };
    let pid = nix::unistd::Pid::from_raw(workers[0].pid as i32);
    nix::sys::signal::kill(pid, nix::sys::signal::Signal::SIGSTOP)?;

    let add = tokio::spawn(async move {
        ControlClient::new(&socket)
            .send_command(rule("second", "lo", 5001))
            .await
    });
    sleep(Duration::from_millis(300)).await;
    let start = std::time::Instant::now();
    client.send_command(SupervisorCommand::ListRules).await?;
    let list_time = start.elapsed();
    let reply = add.await??;
    nix::sys::signal::kill(pid, nix::sys::signal::Signal::SIGCONT)?;

    assert!(
        list_time < Duration::from_secs(1),
        "list took {list_time:?}"
    );
    match reply {
        Response::Error(text) => assert!(text.contains("not active"), "{text}"),
        other => panic!("expected Error, got {other:?}"),
    }

    // The late reply to "second" must not be taken for the reply to "third".
    match client.send_command(rule("third", "lo", 5002)).await? {
        Response::Success(text) => assert_eq!(text, "Rule third added"),
        other => panic!("expected Success, got {other:?}"),
    }
    Ok(())
}

fn load(rules: &str) -> SupervisorCommand {
    SupervisorCommand::LoadConfig {
        config: multicast_relay::Config::parse(&format!("{{ rules: [{rules}] }}")).unwrap(),
        replace: true,
    }
}

fn config_rule(interface: &str) -> String {
    format!(
        r#"{{ input: {{ interface: "{interface}", group: "239.0.0.2", port: 5000 }},
             outputs: [ {{ interface: "out0", group: "239.0.0.3", port: 6000 }} ] }}"#
    )
}

/// `config load` names the interfaces that do not exist, and the other rules
/// are active.
#[tokio::test]
async fn load_names_the_interfaces_that_do_not_exist() -> Result<()> {
    require_root!();
    let mcr = McrInstance::builder().num_workers(1).start_async().await?;
    let client = ControlClient::new(mcr.control_socket());
    let rules = [config_rule("lo"), config_rule("mcr-none0")].join(",");
    match client.send_command(load(&rules)).await? {
        Response::Success(text) => {
            assert!(text.contains("Not active"), "{text}");
            assert!(text.ends_with("the rules of mcr-none0"), "{text}");
        }
        other => panic!("expected Success, got {other:?}"),
    }
    Ok(())
}

/// A worker that does not answer makes `config load` fail.
#[tokio::test]
async fn load_fails_when_a_worker_does_not_answer() -> Result<()> {
    require_root!();
    let mcr = McrInstance::builder().num_workers(1).start_async().await?;
    let client = ControlClient::new(mcr.control_socket());
    client.send_command(rule("first", "lo", 5001)).await?;
    let pid = nix::unistd::Pid::from_raw(client.list_workers().await?[0].pid as i32);
    nix::sys::signal::kill(pid, nix::sys::signal::Signal::SIGSTOP)?;
    let reply = client.send_command(load(&config_rule("lo"))).await?;
    nix::sys::signal::kill(pid, nix::sys::signal::Signal::SIGCONT)?;
    match reply {
        Response::Error(text) => assert!(text.contains("not all are active"), "{text}"),
        other => panic!("expected Error, got {other:?}"),
    }
    Ok(())
}

/// The first packet after a successful reply is relayed, for a rule that
/// starts a new worker.
async fn first_packet_after(command: SupervisorCommand) -> Result<()> {
    let ns = NetworkNamespace::enter()?;
    ns.enable_loopback().await?;
    let input = VethPair::create("in0", "in0p").await?;
    input.set_addr("in0", "10.9.3.1/24").await?.up().await?;
    let output = VethPair::create("out0", "out0p").await?;
    output.set_addr("out0", "10.9.4.1/24").await?.up().await?;
    let mcr = McrInstance::builder().num_workers(1).start_async().await?;
    let client = ControlClient::new(mcr.control_socket());
    let capture = Capture::open("out0p")?;
    let packet = udp_datagram(
        "10.9.3.2".parse()?,
        "239.0.0.2".parse()?,
        5000,
        b"first packet",
    );

    match client.send_command(command).await? {
        Response::Success(_) => inject_multicast("in0p", &packet)?,
        other => anyhow::bail!("expected Success, got {other:?}"),
    }
    let relayed = |p: &[u8]| ipv4_payload(p).ends_with(b"first packet");
    let seen = capture.collect_until(Duration::from_secs(2), relayed);
    assert!(seen.iter().any(|p| relayed(p)), "the packet was lost");
    Ok(())
}

#[tokio::test]
async fn the_first_packet_after_add_is_relayed() -> Result<()> {
    require_root!();
    let mut command = rule("first-packet", "in0", 5000);
    if let SupervisorCommand::AddRule { outputs, .. } = &mut command {
        outputs.push(multicast_relay::OutputDestination {
            group: "239.0.0.3".parse()?,
            port: 6000,
            interface: "out0".into(),
            ttl: None,
            source_ip: None,
            dst_mac: None,
        });
    }
    first_packet_after(command).await
}

#[tokio::test]
async fn the_first_packet_after_config_load_is_relayed() -> Result<()> {
    require_root!();
    first_packet_after(load(&config_rule("in0"))).await
}
