// SPDX-License-Identifier: Apache-2.0 OR MIT
//! PIM and the IGMP querier on an interface that changes.
//!
//! Purpose: an operator does not have to restart `mcrd` when an interface or
//! its address appears late, is made again, or changes. See ADR 003.

use std::net::Ipv4Addr;
use std::process::Command;
use std::time::Duration;

use anyhow::{ensure, Result};
use tokio::time::sleep;

use crate::common::packet::{
    igmpv1_report, inject_multicast, internet_checksum, ipv4_datagram, ipv4_payload, ipv4_src,
    is_query_from, Capture,
};
use crate::common::{ControlClient, McrInstance, NetworkNamespace};

const FIRST: Ipv4Addr = Ipv4Addr::new(10, 5, 0, 1);
const SECOND: Ipv4Addr = Ipv4Addr::new(10, 5, 0, 2);
const ALL_PIM_ROUTERS: Ipv4Addr = Ipv4Addr::new(224, 0, 0, 13);
const GROUP: Ipv4Addr = Ipv4Addr::new(239, 9, 9, 9);

fn ip(args: &str) -> Result<String> {
    let out = Command::new("ip").args(args.split(' ')).output()?;
    ensure!(
        out.status.success(),
        "ip {args}: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    Ok(String::from_utf8(out.stdout)?)
}

/// `m0` is the interface of `mcrd`. The test is the network at `p0`.
fn add_link() -> Result<()> {
    ip("link add m0 type veth peer name p0")?;
    ip("link set p0 up")?;
    ip("link set m0 up")?;
    Ok(())
}

fn change_address(action: &str, address: Ipv4Addr) -> Result<()> {
    ip(&format!("addr {action} {address}/24 dev m0"))?;
    Ok(())
}

async fn start() -> Result<McrInstance> {
    let config = r#"{
        rules: [],
        pim: { enabled: true, interfaces: [{ name: "m0", hello_period: 1 }] },
        igmp: { querier_interfaces: ["m0"], query_interval: 20, query_response_interval: 1 }
    }"#;
    let mcr = McrInstance::builder()
        .config_content(config)
        .start_async()
        .await?;
    // Past the start, so that what follows is a change.
    sleep(Duration::from_millis(500)).await;
    Ok(mcr)
}

/// A Hello of a neighbor, valid for 100 s.
fn hello(neighbor: Ipv4Addr) -> Vec<u8> {
    let mut pim = vec![0x20, 0, 0, 0, 0, 1, 0, 2, 0, 100];
    let checksum = internet_checksum(&pim);
    pim[2..4].copy_from_slice(&checksum.to_be_bytes());
    ipv4_datagram(neighbor, ALL_PIM_ROUTERS, 103, 1, false, &pim)
}

fn is_hello(datagram: &[u8]) -> bool {
    datagram[9] == 103 && ipv4_payload(datagram).first() == Some(&0x20)
}

async fn has_neighbor(mcr: &McrInstance, neighbor: Ipv4Addr) -> Result<bool> {
    let neighbors = ControlClient::new(mcr.control_socket())
        .get_pim_neighbors()
        .await?;
    Ok(neighbors.iter().any(|n| n.address == neighbor))
}

/// Both protocols send from `address`, and `mcrd` hears a neighbor that it did
/// not know. The link must have existed for less than a query interval.
async fn assert_runs(mcr: &McrInstance, address: Ipv4Addr, neighbor: Ipv4Addr) -> Result<()> {
    let capture = Capture::open("p0")?;
    let mut seen = capture.collect_until(Duration::from_secs(8), |d| is_query_from(d, address));
    ensure!(
        seen.iter().any(|d| is_query_from(d, address)),
        "no IGMP query from {address}"
    );
    seen.extend(capture.collect_until(Duration::from_secs(3), |d| {
        is_hello(d) && ipv4_src(d) == address
    }));
    ensure!(
        seen.iter().any(|d| is_hello(d) && ipv4_src(d) == address),
        "no PIM Hello from {address}"
    );

    inject_multicast("p0", &hello(neighbor))?;
    sleep(Duration::from_millis(500)).await;
    ensure!(
        has_neighbor(mcr, neighbor).await?,
        "the Hello of {neighbor} did not arrive"
    );
    let groups = ip("maddr show dev m0")?;
    ensure!(
        groups.contains("224.0.0.22"),
        "IGMPv3 reports cannot arrive"
    );
    Ok(())
}

fn count_in_log(mcr: &McrInstance, text: &str) -> Result<usize> {
    Ok(std::fs::read_to_string(mcr.log_path())?
        .lines()
        .filter(|line| line.contains(text))
        .count())
}

fn neighbor(last: u8) -> Ipv4Addr {
    Ipv4Addr::new(10, 5, 0, last)
}

/// The interface, and then its address, appear after the start. The log has
/// one warning for each protocol, not one for each Hello.
#[tokio::test]
async fn protocols_start_when_an_absent_interface_appears() -> Result<()> {
    require_root!();
    let ns = NetworkNamespace::enter()?;
    ns.enable_loopback().await?;
    let mcr = start().await?;
    for protocol in ["PIM", "IGMP"] {
        let text = format!("{protocol} does not run on m0: the interface does not exist");
        assert_eq!(count_in_log(&mcr, &text)?, 1);
    }

    add_link()?;
    sleep(Duration::from_millis(500)).await;
    change_address("add", FIRST)?;
    assert_runs(&mcr, FIRST, neighbor(9)).await?;
    assert_eq!(count_in_log(&mcr, "does not run on m0")?, 2);
    Ok(())
}

#[tokio::test]
async fn protocols_start_when_an_address_appears() -> Result<()> {
    require_root!();
    let ns = NetworkNamespace::enter()?;
    ns.enable_loopback().await?;
    add_link()?;
    let mcr = start().await?;
    for protocol in ["PIM", "IGMP"] {
        let text = format!("{protocol} does not run on m0: the interface has no IPv4 address");
        assert_eq!(count_in_log(&mcr, &text)?, 1);
    }

    change_address("add", FIRST)?;
    assert_runs(&mcr, FIRST, neighbor(9)).await
}

/// `mcrd` hears new neighbors on the new interface, and still knows the
/// neighbor and the group of before.
#[tokio::test]
async fn protocols_continue_on_an_interface_that_is_made_again() -> Result<()> {
    require_root!();
    let ns = NetworkNamespace::enter()?;
    ns.enable_loopback().await?;
    add_link()?;
    change_address("add", FIRST)?;
    let mcr = start().await?;
    assert_runs(&mcr, FIRST, neighbor(9)).await?;
    inject_multicast("p0", &igmpv1_report(neighbor(9), GROUP))?;
    sleep(Duration::from_millis(500)).await;

    ip("link del m0")?;
    sleep(Duration::from_millis(1500)).await;
    assert_eq!(count_in_log(&mcr, "Failed to send")?, 0);
    add_link()?;
    change_address("add", FIRST)?;

    assert_runs(&mcr, FIRST, neighbor(10)).await?;
    assert!(has_neighbor(&mcr, neighbor(9)).await?);
    let groups = ControlClient::new(mcr.control_socket())
        .get_igmp_groups()
        .await?;
    assert!(groups.iter().any(|g| g.group == GROUP), "{groups:?}");
    Ok(())
}

/// A second address changes nothing. When the first address goes, the
/// protocols use the second one.
#[tokio::test]
async fn protocols_follow_the_address_of_the_interface() -> Result<()> {
    require_root!();
    let ns = NetworkNamespace::enter()?;
    ns.enable_loopback().await?;
    add_link()?;
    change_address("add", FIRST)?;
    // Without this, the kernel removes the second address with the first.
    std::fs::write("/proc/sys/net/ipv4/conf/m0/promote_secondaries", "1")?;
    let mcr = start().await?;
    assert_runs(&mcr, FIRST, neighbor(9)).await?;

    change_address("add", SECOND)?;
    sleep(Duration::from_millis(500)).await;
    let seen = Capture::open("p0")?.collect(Duration::from_millis(2500));
    let hellos: Vec<_> = seen.iter().filter(|d| is_hello(d)).collect();
    assert!(hellos.len() >= 2, "{} Hellos", hellos.len());
    assert!(hellos.iter().all(|d| ipv4_src(d) == FIRST));
    assert_eq!(count_in_log(&mcr, "PIM enabled on interface m0")?, 1);

    change_address("del", FIRST)?;
    assert_runs(&mcr, SECOND, neighbor(10)).await?;
    let seen = Capture::open("p0")?.collect(Duration::from_millis(2500));
    let hellos: Vec<_> = seen.iter().filter(|d| is_hello(d)).collect();
    assert!(hellos.len() >= 2, "{} Hellos", hellos.len());
    assert!(hellos.iter().all(|d| ipv4_src(d) == SECOND));
    Ok(())
}

/// The same recovery for PIM and a querier that `mcrctl` started, and none
/// after `mcrctl` stopped them.
#[tokio::test]
async fn protocols_from_mcrctl_continue_until_mcrctl_stops_them() -> Result<()> {
    require_root!();
    let ns = NetworkNamespace::enter()?;
    ns.enable_loopback().await?;
    let mcr = McrInstance::builder()
        .config_content("{ rules: [] }")
        .start_async()
        .await?;
    let client = ControlClient::new(mcr.control_socket());
    assert!(client.enable_pim("m0", None).await.is_err());
    assert!(client.enable_igmp_querier("m0").await.is_err());

    add_link()?;
    change_address("add", FIRST)?;
    client.enable_pim("m0", None).await?;
    client.enable_igmp_querier("m0").await?;
    sleep(Duration::from_millis(500)).await;
    ip("link del m0")?;
    add_link()?;
    let capture = Capture::open("p0")?;
    change_address("add", FIRST)?;
    // The Hello period is 30 s here, so capture from before the start.
    let mut seen = capture.collect(Duration::from_secs(2));
    assert!(seen.iter().any(|d| is_hello(d) && ipv4_src(d) == FIRST));
    assert!(seen.iter().any(|d| is_query_from(d, FIRST)));
    inject_multicast("p0", &hello(neighbor(9)))?;
    sleep(Duration::from_millis(500)).await;
    assert!(has_neighbor(&mcr, neighbor(9)).await?);

    client.disable_pim("m0").await?;
    client.disable_igmp_querier("m0").await?;
    assert!(!ip("maddr show dev m0")?.contains("224.0.0.13"));
    ip("link del m0")?;
    add_link()?;
    let capture = Capture::open("p0")?;
    change_address("add", FIRST)?;
    seen = capture.collect(Duration::from_secs(2));
    assert!(!seen.iter().any(|d| is_hello(d) || is_query_from(d, FIRST)));
    Ok(())
}
