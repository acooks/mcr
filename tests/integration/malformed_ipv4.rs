// SPDX-License-Identifier: Apache-2.0 OR MIT
//! **Integration Tests: a malformed IPv4 frame reaches a live worker**
//!
//! A capture socket sees frames before the kernel checks their IP header,
//! so a worker must reject a total length that does not fit (RFC 791) as
//! the kernel would, without stopping.

use anyhow::{Context, Result};
use std::net::Ipv4Addr;
use std::thread;
use std::time::Duration;

use crate::common::packet::{inject_multicast, udp_datagram, Capture};
use crate::common::{ControlClient, McrInstance, NetworkNamespace, VethPair};

const SRC: Ipv4Addr = Ipv4Addr::new(10, 0, 0, 1);
const GROUP: Ipv4Addr = Ipv4Addr::new(239, 1, 1, 1);

/// Rewrite the total length of an IPv4 datagram and its header checksum.
fn with_total_length(mut dgram: Vec<u8>, total: u16) -> Vec<u8> {
    dgram[2..4].copy_from_slice(&total.to_be_bytes());
    dgram[10..12].copy_from_slice(&[0, 0]);
    let csum = crate::common::packet::internet_checksum(&dgram[..20]);
    dgram[10..12].copy_from_slice(&csum.to_be_bytes());
    dgram
}

async fn worker_pid(client: &ControlClient<'_>, interface: &str) -> Result<u32> {
    client
        .list_workers()
        .await?
        .into_iter()
        .find(|w| w.interface.as_deref() == Some(interface))
        .map(|w| w.pid)
        .with_context(|| format!("no worker for {interface}"))
}

/// Given a Forward rule and a UDP frame on its input whose IPv4 total
/// length runs past the frame, the worker drops it and keeps running: its
/// PID is unchanged and it relays the next valid datagram.
#[tokio::test]
async fn a_total_length_past_the_frame_leaves_the_worker_running() -> Result<()> {
    require_root!();
    let ns = NetworkNamespace::enter()?;
    ns.enable_loopback().await?;
    let input = VethPair::create("veth0", "veth0p").await?;
    input
        .set_addr("veth0", "10.0.0.1/24")
        .await?
        .set_addr("veth0p", "10.0.0.2/24")
        .await?
        .up()
        .await?;
    let output = VethPair::create("out0", "out0p").await?;
    output
        .set_addr("out0", "10.0.1.1/24")
        .await?
        .set_addr("out0p", "10.0.1.2/24")
        .await?
        .up()
        .await?;

    let mut mcr = McrInstance::builder().interface("veth0p").core(0).start()?;
    mcr.add_rule_forward("239.1.1.1:5001", vec!["239.2.2.2:5001:out0p"], "preserve")?;
    thread::sleep(Duration::from_millis(500));
    let client = ControlClient::new(mcr.control_socket());
    let before = worker_pid(&client, "veth0p").await?;

    let relayed = Capture::open("out0")?;
    let good = udp_datagram(SRC, GROUP, 5001, &[0xA5; 64]);
    inject_multicast("veth0", &with_total_length(good.clone(), 1500))?;
    thread::sleep(Duration::from_millis(300));
    inject_multicast("veth0", &good)?;

    let seen = relayed.collect_until(Duration::from_secs(2), |d| d == good.as_slice());
    assert!(
        seen.iter().any(|d| d == &good),
        "the valid datagram after the malformed one is relayed"
    );
    assert!(
        seen.iter().all(|d| d.len() == good.len()),
        "nothing else is relayed"
    );
    assert_eq!(worker_pid(&client, "veth0p").await?, before, "same worker");
    Ok(())
}
