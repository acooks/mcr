// SPDX-License-Identifier: Apache-2.0 OR MIT
//! **Integration Tests: event subscriptions and the control socket**
//!
//! A subscription holds its connection open to stream events. The
//! supervisor must confirm it and keep answering every other control
//! connection while it is open.

use anyhow::{Context, Result};
use multicast_relay::{EventType, Response, SupervisorCommand};
use std::time::Duration;
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::UnixStream;
use tokio::time::timeout;

use crate::common::{ControlClient, McrInstance};

/// Open a subscription, half-closing the write side or not, and return the
/// connection once the supervisor has confirmed it.
async fn subscribe(mcr: &McrInstance, half_close: bool) -> Result<BufReader<UnixStream>> {
    let mut stream = UnixStream::connect(mcr.control_socket()).await?;
    let command = SupervisorCommand::Subscribe {
        events: vec![EventType::IgmpMembership],
    };
    stream.write_all(&serde_json::to_vec(&command)?).await?;
    if half_close {
        stream.shutdown().await?;
    }
    let mut reader = BufReader::new(stream);
    let mut line = String::new();
    timeout(Duration::from_secs(2), reader.read_line(&mut line))
        .await
        .context("no subscription confirmation within 2 s")??;
    match serde_json::from_str(line.trim())? {
        Response::Subscribed { .. } => Ok(reader),
        other => anyhow::bail!("unexpected response: {:?}", other),
    }
}

/// `ping` answers within 1 s.
async fn ping_answers(mcr: &McrInstance) -> Result<()> {
    let client = ControlClient::new(mcr.control_socket());
    match timeout(
        Duration::from_secs(1),
        client.send_command(SupervisorCommand::Ping),
    )
    .await
    {
        Ok(Ok(_)) => Ok(()),
        Ok(Err(e)) => Err(e),
        Err(_) => anyhow::bail!("ping got no reply within 1 s while a subscriber is connected"),
    }
}

/// Given a subscriber that keeps its write side open (as `mcrctl subscribe`
/// did), the subscription is confirmed and the control socket still answers.
#[tokio::test]
async fn a_subscriber_that_keeps_writing_open_does_not_block_the_control_socket() -> Result<()> {
    require_root!();
    let mcr = McrInstance::builder().start_async().await?;
    tokio::time::sleep(Duration::from_millis(300)).await;

    let _subscription = subscribe(&mcr, false).await?;
    ping_answers(&mcr).await
}

/// Given a subscriber that half-closes after its request, the subscription
/// is confirmed and the control socket still answers while it streams.
#[tokio::test]
async fn a_streaming_subscription_does_not_block_the_control_socket() -> Result<()> {
    require_root!();
    let mcr = McrInstance::builder().start_async().await?;
    tokio::time::sleep(Duration::from_millis(300)).await;

    let _subscription = subscribe(&mcr, true).await?;
    ping_answers(&mcr).await
}
