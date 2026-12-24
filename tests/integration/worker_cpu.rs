// SPDX-License-Identifier: Apache-2.0 OR MIT
//! **Integration Tests: worker CPU placement**
//!
//! Only the config file's `pinning` section pins workers to cores. A worker
//! for any other interface is left to the scheduler; pinning them all to the
//! same core serialises every interface's forwarding on it.

use anyhow::{Context, Result};
use multicast_relay::{ForwardingRule, RuleSource};
use std::time::Duration;
use tokio::time::sleep;

use crate::common::{ControlClient, McrInstance};

/// `Cpus_allowed_list` of every thread of `pid`, deduplicated.
fn allowed_cpus(pid: u32) -> Result<Vec<String>> {
    let mut lists = Vec::new();
    for task in std::fs::read_dir(format!("/proc/{pid}/task"))? {
        let status = std::fs::read_to_string(task?.path().join("status"))?;
        let list = status
            .lines()
            .find_map(|l| l.strip_prefix("Cpus_allowed_list:"))
            .context("no Cpus_allowed_list")?
            .trim()
            .to_string();
        if !lists.contains(&list) {
            lists.push(list);
        }
    }
    Ok(lists)
}

async fn lo_worker_pid(client: &ControlClient<'_>) -> Result<u32> {
    client
        .list_workers()
        .await?
        .into_iter()
        .find(|w| w.interface.as_deref() == Some("lo"))
        .map(|w| w.pid)
        .context("no worker for lo")
}

const LO_RULE: &str = r#"
    rules: [
        {
            input: { interface: "lo", group: "239.1.1.1", port: 5000 },
            outputs: [{ interface: "lo", group: "239.2.2.2", port: 6000 }]
        }
    ]"#;

/// Given a rule added at runtime and no pinning entry, the worker may run on
/// every CPU the supervisor may.
#[tokio::test]
async fn a_runtime_rule_worker_is_not_pinned() -> Result<()> {
    require_root!();

    let mcr = McrInstance::builder().start_async().await?;
    let client = ControlClient::new(mcr.control_socket());
    sleep(Duration::from_millis(300)).await;
    client
        .add_rule(ForwardingRule {
            rule_id: "cpu-test".to_string(),
            name: None,
            input_interface: "lo".to_string(),
            input_group: "239.1.1.1".parse()?,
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

    let worker = lo_worker_pid(&client).await?;
    assert_eq!(allowed_cpus(worker)?, allowed_cpus(mcr.pid())?);
    Ok(())
}

/// Given a config rule and no pinning entry, the worker may run on every CPU
/// the supervisor may.
#[tokio::test]
async fn a_config_rule_worker_without_a_pinning_entry_is_not_pinned() -> Result<()> {
    require_root!();

    let mcr = McrInstance::builder()
        .config_content(&format!("{{{LO_RULE}}}"))
        .start_async()
        .await?;
    let client = ControlClient::new(mcr.control_socket());
    sleep(Duration::from_millis(500)).await;

    let worker = lo_worker_pid(&client).await?;
    assert_eq!(allowed_cpus(worker)?, allowed_cpus(mcr.pid())?);
    Ok(())
}

/// Given a pinning entry for the interface, its worker runs only on that core.
#[tokio::test]
async fn a_worker_with_a_pinning_entry_runs_only_on_its_core() -> Result<()> {
    require_root!();

    let mcr = McrInstance::builder()
        .config_content(&format!("{{ pinning: {{ lo: [1] }},{LO_RULE}}}"))
        .start_async()
        .await?;
    let client = ControlClient::new(mcr.control_socket());
    sleep(Duration::from_millis(500)).await;

    let worker = lo_worker_pid(&client).await?;
    assert_eq!(allowed_cpus(worker)?, vec!["1".to_string()]);
    Ok(())
}

/// An interface that the configuration file names has one worker, on every
/// host, and more only if the operator asks for them. More workers cost more
/// CPU time for each packet, and a process and a receive ring each.
#[tokio::test]
async fn an_interface_has_one_worker_unless_more_are_asked_for() -> Result<()> {
    require_root!();
    for (asked, want) in [(None, 1), (Some(3), 3)] {
        let mut builder = McrInstance::builder().config_content(&format!("{{ {LO_RULE} }}"));
        if let Some(n) = asked {
            builder = builder.num_workers(n);
        }
        let mcr = builder.start_async().await?;
        sleep(Duration::from_millis(500)).await;
        let workers = ControlClient::new(mcr.control_socket())
            .list_workers()
            .await?;
        assert_eq!(workers.len(), want, "--num-workers {asked:?}: {workers:?}");
    }
    Ok(())
}
