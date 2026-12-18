// SPDX-License-Identifier: Apache-2.0 OR MIT
//! **Integration Tests: SyncRules acknowledgements**
//!
//! A worker answers every `SyncRules` with one frame on its command socket.
//! A reply the supervisor never reads stays queued there. Once enough are
//! queued, the socket's send buffer is full, and the worker's next reply
//! fails with EAGAIN ("Failed to send SyncRulesAck").

use anyhow::{Context, Result};
use multicast_relay::{ForwardingRule, Response, RuleSource, SupervisorCommand};
use std::time::Duration;
use tokio::time::sleep;

use crate::common::{ControlClient, McrInstance};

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
