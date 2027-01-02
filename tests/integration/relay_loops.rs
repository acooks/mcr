// SPDX-License-Identifier: Apache-2.0 OR MIT
//! **Integration Tests: copies that come back to the RP**
//!
//! An RP takes a group from every PIM interface, and a copy has the address of
//! its relay and a new TTL. Before, an RP relayed a copy that came back to it
//! again, without end. See ADR 006.

use anyhow::{ensure, Result};
use std::net::Ipv4Addr;
use std::time::Duration;
use tokio::process::Command;
use tokio::time::sleep;

use crate::common::packet::{
    igmpv3_report, inject_multicast, ipv4_datagram, ipv4_dst, ipv4_payload, udp_datagram, Capture,
    CHANGE_TO_EXCLUDE_MODE,
};
use crate::common::{McrInstance, NetworkNamespace, VethPair};
use multicast_relay::protocols::pim::{JoinPruneGroup, PimHelloBuilder, PimJoinPruneBuilder};
use multicast_relay::protocols::PacketBuilder;

const GROUP: Ipv4Addr = Ipv4Addr::new(239, 1, 1, 1);
const ALL_PIM_ROUTERS: Ipv4Addr = Ipv4Addr::new(224, 0, 0, 13);
const SENDER: Ipv4Addr = Ipv4Addr::new(10, 0, 0, 1);
const HOST: Ipv4Addr = Ipv4Addr::new(10, 0, 0, 9);

/// The cable `NAME` | `NAMEp`, with MCR on `NAMEp`.
async fn cable(name: &str, mcr_address: Ipv4Addr) -> Result<VethPair> {
    let mcr_end = format!("{name}p");
    let link = VethPair::create(name, &mcr_end).await?;
    link.set_addr(&mcr_end, &format!("{mcr_address}/24"))
        .await?
        .up()
        .await?;
    Ok(link)
}

/// MCR with PIM on both interfaces, and the RP of the group.
async fn start_rp(interfaces: [&str; 2], rp: Ipv4Addr) -> Result<McrInstance> {
    let [a, b] = interfaces;
    let config = format!(
        r#"{{
            rules: [],
            pim: {{
                enabled: true,
                rp_address: "{rp}",
                interfaces: [{{ name: "{a}" }}, {{ name: "{b}" }}],
                static_rp: [{{ rp: "{rp}", group: "239.0.0.0/8" }}]
            }}
        }}"#
    );
    McrInstance::builder()
        .config_content(&config)
        .start_async()
        .await
}

fn host_joins(interface: &str) -> Result<()> {
    let report = igmpv3_report(HOST, &[(CHANGE_TO_EXCLUDE_MODE, GROUP, &[])]);
    inject_multicast(interface, &report)
}

fn send_from(sender: Ipv4Addr, interface: &str, payload: &[u8]) -> Result<()> {
    inject_multicast(interface, &udp_datagram(sender, GROUP, 5001, payload))
}

/// The sender address of each datagram to the group with this payload.
fn senders_of(seen: &[Vec<u8>], payload: &[u8]) -> Vec<Ipv4Addr> {
    seen.iter()
        .filter(|ip| ipv4_dst(ip) == GROUP && ipv4_payload(ip).get(8..) == Some(payload))
        .map(|ip| Ipv4Addr::new(ip[12], ip[13], ip[14], ip[15]))
        .collect()
}

/// Two interfaces of the RP are in one network, a bridge, with the sender and
/// a host. Each interface takes each packet and sends it on the other one, so
/// there are two copies of it, and no more.
#[tokio::test]
async fn a_copy_does_not_go_round_through_two_interfaces_of_the_rp() -> Result<()> {
    require_root!();
    let ns = NetworkNamespace::enter()?;
    ns.enable_loopback().await?;
    let own = [Ipv4Addr::new(10, 0, 0, 2), Ipv4Addr::new(10, 0, 0, 3)];
    let _links = (cable("lan0", own[0]).await?, cable("lan1", own[1]).await?);
    for command in [
        "link add br0 type bridge mcast_snooping 0",
        "link set lan0 master br0",
        "link set lan1 master br0",
        "link set br0 up",
    ] {
        let status = Command::new("ip").args(command.split(' ')).status().await?;
        ensure!(status.success(), "ip {command}");
    }
    let _mcr = start_rp(["lan0p", "lan1p"], own[0]).await?;
    let lan = Capture::open("br0")?;

    let copies = |seen: &[Vec<u8>], payload: &[u8]| {
        let mut senders = senders_of(seen, payload);
        senders.retain(|sender| *sender != SENDER);
        senders.sort();
        senders
    };
    let mut ready = false;
    for _ in 0..50 {
        host_joins("br0")?;
        send_from(SENDER, "br0", b"probe")?;
        let seen = lan.collect(Duration::from_millis(100));
        ready = own.iter().all(|a| copies(&seen, b"probe").contains(a));
        if ready {
            break;
        }
    }
    ensure!(ready, "no copies of MCR within 5 s");

    for n in 0..10 {
        send_from(SENDER, "br0", &[n; 9])?;
        let seen = lan.collect(Duration::from_millis(50));
        let got = copies(&seen, &[n; 9]);
        ensure!(
            got == own,
            "{} copies of packet {n}, want one from each of {own:?}",
            got.len()
        );
    }
    Ok(())
}

/// A PIM neighbor of the RP on `lan` sends to the group, and a router behind
/// `far` joined it. The neighbor can be the relay that brings a sender to the
/// RP, so its packets are relayed. When the RP has hosts on `lan`, the
/// neighbor can be that router, which serves the same hosts with copies of
/// what the RP sent, so its packets are not relayed. Those of a sender are.
#[tokio::test]
async fn the_rp_ignores_a_neighbor_that_can_serve_the_same_hosts() -> Result<()> {
    require_root!();
    const NEIGHBOR: Ipv4Addr = Ipv4Addr::new(10, 0, 0, 3);
    const FAR_ROUTER: Ipv4Addr = Ipv4Addr::new(10, 0, 1, 3);
    const RP: Ipv4Addr = Ipv4Addr::new(10, 0, 1, 2);
    let ns = NetworkNamespace::enter()?;
    ns.enable_loopback().await?;
    let _links = (
        cable("lan", Ipv4Addr::new(10, 0, 0, 2)).await?,
        cable("far", RP).await?,
    );
    let _mcr = start_rp(["lanp", "farp"], RP).await?;
    let wire = Capture::open("far")?;

    let pim =
        |from, message: Vec<u8>| ipv4_datagram(from, ALL_PIM_ROUTERS, 103, 1, false, &message);
    let hello = pim(NEIGHBOR, PimHelloBuilder::new(105, 1, 1).build());
    let mut join = PimJoinPruneBuilder::new(RP, 210);
    join.add_group(JoinPruneGroup::star_g_join(GROUP, RP));
    let join = pim(FAR_ROUTER, join.build());

    // Whether a packet of `sender` arrives behind `far`.
    let relayed = |sender, payload: &[u8]| -> Result<bool> {
        send_from(sender, "lan", payload)?;
        let arrived = |ip: &[u8]| ipv4_payload(ip).get(8..) == Some(payload);
        let seen = wire.collect_until(Duration::from_millis(100), arrived);
        Ok(!senders_of(&seen, payload).is_empty())
    };
    let mut ready = false;
    for n in 0..50u8 {
        inject_multicast("lan", &hello)?;
        inject_multicast("far", &join)?;
        ready = relayed(NEIGHBOR, &[b'n', n])?;
        if ready {
            break;
        }
    }
    ensure!(ready, "a neighbor without hosts is not relayed within 5 s");
    // The neighbor is known by now, and the rules have it.
    sleep(Duration::from_millis(500)).await;
    ensure!(relayed(NEIGHBOR, b"before")?, "the neighbor, before");

    let mut stopped = false;
    for n in 0..50u8 {
        host_joins("lan")?;
        sleep(Duration::from_millis(50)).await;
        stopped = !relayed(NEIGHBOR, &[b'h', n])?;
        if stopped {
            break;
        }
    }
    ensure!(stopped, "the neighbor is still relayed after 5 s");
    for n in 0..10 {
        ensure!(relayed(SENDER, &[b's', n])?, "packet {n} of the sender");
        ensure!(
            !relayed(NEIGHBOR, &[b'x', n])?,
            "packet {n} of the neighbor"
        );
    }
    Ok(())
}
