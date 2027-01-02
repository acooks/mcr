// SPDX-License-Identifier: Apache-2.0 OR MIT
//! **Integration Tests: copies that come back**
//!
//! The RP of a group takes it from every PIM interface, and a copy has the
//! address of its relay. Before, the RP took a copy that came back for the
//! packet of one more sender, and relayed it again, without end. Now the TTL
//! of a copy marks it, and the RP relays no copy. See ADR 006.

use anyhow::{ensure, Result};
use nix::sched::{setns, CloneFlags};
use std::cell::Cell;
use std::fs::File;
use std::net::Ipv4Addr;
use std::os::fd::AsRawFd;
use std::process::Command;
use std::time::Duration;
use tokio::time::sleep;

use crate::common::packet::{
    igmpv3_report, inject_multicast, internet_checksum, ipv4_payload, udp_datagram, Capture,
    CHANGE_TO_EXCLUDE_MODE,
};
use crate::common::{McrInstance, NetworkNamespace};

const GROUP: Ipv4Addr = Ipv4Addr::new(239, 1, 1, 1);
const PORT: u16 = 5001;
const SENDER: Ipv4Addr = Ipv4Addr::new(10, 0, 0, 1);

fn ip(arguments: &str) -> Result<()> {
    let out = Command::new("ip").args(arguments.split(' ')).output()?;
    let error = String::from_utf8_lossy(&out.stderr);
    ensure!(out.status.success(), "ip {arguments}: {error}");
    Ok(())
}

/// A LAN: a bridge without IGMP snooping.
fn lan(name: &str) -> Result<()> {
    ip(&format!("link add {name} type bridge mcast_snooping 0"))?;
    ip(&format!("link set {name} up"))
}

/// Configuration for a router with PIM on `interfaces`. 10.0.0.2 is the RP.
fn router(interfaces: &[&str], is_rp: bool, rules: &str) -> String {
    let rp_address = if is_rp {
        r#"rp_address: "10.0.0.2","#
    } else {
        ""
    };
    let pim = interfaces.iter();
    let pim = pim.map(|name| format!(r#"{{ name: "{name}", hello_period: 1 }}"#));
    let pim = pim.collect::<Vec<_>>().join(", ");
    format!(
        r#"{{
            rules: [{rules}],
            pim: {{
                enabled: true,
                {rp_address}
                interfaces: [{pim}],
                static_rp: [{{ rp: "10.0.0.2", group: "239.0.0.0/8" }}]
            }}
        }}"#
    )
}

fn host_joins(interface: &str, host: Ipv4Addr) -> Result<()> {
    let report = igmpv3_report(host, &[(CHANGE_TO_EXCLUDE_MODE, GROUP, &[])]);
    inject_multicast(interface, &report)
}

/// A packet of the sender.
fn packet(group: Ipv4Addr, port: u16, ttl: u8, payload: &[u8]) -> Vec<u8> {
    let mut packet = udp_datagram(SENDER, group, port, payload);
    packet[8] = ttl;
    packet[10..12].fill(0);
    let checksum = internet_checksum(&packet[..20]);
    packet[10..12].copy_from_slice(&checksum.to_be_bytes());
    packet
}

fn send(ttl: u8, payload: &[u8]) -> Result<()> {
    inject_multicast("lan0", &packet(GROUP, PORT, ttl, payload))
}

/// The sender address and the TTL of each copy with this payload, in order.
fn copies(seen: &[Vec<u8>], payload: &[u8]) -> Vec<(Ipv4Addr, u8)> {
    seen.iter()
        .filter(|ip| ipv4_payload(ip).get(8..) == Some(payload))
        .map(|ip| (Ipv4Addr::new(ip[12], ip[13], ip[14], ip[15]), ip[8]))
        .filter(|(sender, _)| *sender != SENDER)
        .collect()
}

/// What arrives until `count` copies with this payload did, or 5 s are over.
fn collect_copies(lan: &Capture, payload: &[u8], count: usize) -> Vec<Vec<u8>> {
    let seen = Cell::new(0);
    lan.collect_until(Duration::from_secs(5), |ip| {
        seen.set(seen.get() + copies(&[ip.to_vec()], payload).len());
        seen.get() >= count
    })
}

/// A sender in `lan0` and a host in `lan1`. Returns when copies of a packet
/// come from each address in `relays`, which are in `lan1`.
fn wait_for_relays(lan1: &Capture, relays: &[Ipv4Addr]) -> Result<()> {
    for _ in 0..100 {
        host_joins("lan1", Ipv4Addr::new(10, 0, 1, 9))?;
        send(1, b"probe")?;
        let seen = copies(&lan1.collect(Duration::from_millis(100)), b"probe");
        if relays.iter().all(|r| seen.iter().any(|(s, _)| s == r)) {
            return Ok(());
        }
    }
    anyhow::bail!("no copies from each of {relays:?} within 10 s")
}

/// A router with the interface `in0` in `lan0`, and the interfaces `in_lan1`.
/// The RP 10.0.0.2 is this router, or a different one in `lan0`.
async fn router_between_lans(
    is_rp: bool,
    in_lan1: &[(&str, Ipv4Addr)],
    rules: &str,
) -> Result<(NetworkNamespace, McrInstance)> {
    let ns = NetworkNamespace::enter()?;
    ns.enable_loopback().await?;
    lan("lan0")?;
    lan("lan1")?;
    let mut ports = vec![(
        "lan0",
        "in0",
        Ipv4Addr::new(10, 0, 0, if is_rp { 2 } else { 4 }),
    )];
    ports.extend(
        in_lan1
            .iter()
            .map(|(name, address)| ("lan1", *name, *address)),
    );
    for (lan, name, address) in &ports {
        ip(&format!("link add {name} type veth peer name {name}p"))?;
        ip(&format!("link set {name}p master {lan} up"))?;
        ip(&format!("addr add {address}/24 dev {name}"))?;
        ip(&format!("link set {name} up"))?;
    }
    let names: Vec<&str> = ports.iter().map(|(_, name, _)| *name).collect();
    let mcr = McrInstance::builder()
        .config_content(&router(&names, is_rp, rules))
        .start_async()
        .await?;
    Ok((ns, mcr))
}

/// What an RP and a different router do with the TTL. Each marks the copies of
/// a sender's packet. The RP relays no copy, and the other router relays it
/// with one less, until the last one. A static rule sends with its own TTL,
/// but does not start the count of a copy again. A copy to a unicast address
/// has the default TTL of the kernel.
#[tokio::test]
async fn the_ttl_of_a_copy_counts_its_relays() -> Result<()> {
    require_root!();
    let learned = [
        // TTL that arrives, sent by the RP, sent by a different router
        (1, Some(208), Some(207)),
        (64, Some(208), Some(207)),
        (255, Some(208), Some(207)),
        (208, None, Some(207)),
        (207, None, Some(206)),
        (201, None, Some(200)),
        (200, None, None),
        (195, None, None),
    ];
    let by_rp = learned.map(|(ttl, rp, _)| (ttl, rp));
    let by_router = learned.map(|(ttl, _, router)| (ttl, router));
    ttls_of_copies(true, &by_rp).await?;
    ttls_of_copies(false, &by_router).await
}

async fn ttls_of_copies(is_rp: bool, learned: &[(u8, Option<u8>)]) -> Result<()> {
    let out0 = Ipv4Addr::new(10, 0, 1, 2);
    let host = Ipv4Addr::new(10, 0, 1, 9);
    let rule = |port: u16, to: Ipv4Addr, ttl: &str| {
        format!(
            r#"{{ input: {{ interface: "in0", group: "239.1.1.2", port: {port} }},
                 outputs: [{{ interface: "out0", group: "{to}", port: {port} {ttl} }}] }}"#
        )
    };
    let rules = [
        rule(6000, GROUP, ""),
        rule(6001, GROUP, ", ttl: 5"),
        rule(6002, host, ""),
    ]
    .join(",");
    let (_ns, _mcr) = router_between_lans(is_rp, &[("out0", out0)], &rules).await?;
    ip("link set lan1 address 02:00:00:00:00:09")?;
    ip(&format!(
        "neigh add {host} lladdr 02:00:00:00:00:09 dev out0"
    ))?;
    let lan1 = Capture::open("lan1")?;
    wait_for_relays(&lan1, &[out0])?;

    // One worker relays the packets in order, so the copy of a later packet
    // shows that there is no copy of the first one.
    let ttl_of_copy = |group, port, ttl: u8| -> Result<Option<u8>> {
        let payload = format!("{port} {ttl}").into_bytes();
        let later = [&payload[..], b" later"].concat();
        inject_multicast("lan0", &packet(group, port, ttl, &payload))?;
        send(64, &later)?;
        let seen = collect_copies(&lan1, &later, 1);
        ensure!(!copies(&seen, &later).is_empty(), "no copies within 5 s");
        Ok(copies(&seen, &payload).first().map(|(_, ttl)| *ttl))
    };
    for &(ttl, want) in learned {
        let got = ttl_of_copy(GROUP, PORT, ttl)?;
        ensure!(
            got == want,
            "RP: {is_rp}, learned rule: TTL {ttl} became {got:?}, want {want:?}"
        );
    }
    let other = Ipv4Addr::new(239, 1, 1, 2);
    for (port, ttl, want) in [
        (6000, 64, Some(1)),
        (6000, 207, Some(206)),
        (6000, 200, None),
        (6001, 64, Some(5)),
        (6001, 207, Some(5)),
        (6002, 30, Some(64)),
        (6002, 207, Some(64)),
        (6002, 200, Some(64)),
    ] {
        let got = ttl_of_copy(other, port, ttl)?;
        ensure!(
            got == want,
            "static rule {port}: TTL {ttl} became {got:?}, want {want:?}"
        );
    }
    Ok(())
}

/// The copies of 20 packets to `lan1`: one from each of `relays`, and no more.
async fn one_copy_from_each(lan1: &Capture, relays: [Ipv4Addr; 2]) -> Result<()> {
    wait_for_relays(lan1, &relays)?;
    let mut seen = Vec::new();
    // Longer than the time between two Hellos: each makes new rules.
    for n in 0..20 {
        send(1, &[n; 9])?;
        seen.extend(collect_copies(lan1, &[n; 9], relays.len()));
        sleep(Duration::from_millis(100)).await;
    }
    seen.extend(lan1.collect(Duration::from_millis(500)));
    let mut complete = 0;
    for n in 0..20 {
        let got = copies(&seen, &[n; 9]);
        let mut from: Vec<Ipv4Addr> = got.iter().map(|(from, _)| *from).collect();
        from.sort();
        from.dedup();
        let count = got.len();
        ensure!(
            count == from.len() && from.iter().all(|relay| relays.contains(relay)),
            "{count} copies of packet {n}, want one from each of {relays:?}"
        );
        complete += usize::from(count == 2);
    }
    // A busy host can lose a packet, which is not what these tests are about.
    ensure!(
        complete >= 15,
        "both copies of only {complete} of 20 packets"
    );
    Ok(())
}

/// The RP has two interfaces in the network of the host, so each takes the
/// copies of the other one.
#[tokio::test]
async fn two_interfaces_of_the_rp_in_one_network_make_no_loop() -> Result<()> {
    require_root!();
    let own = [Ipv4Addr::new(10, 0, 1, 2), Ipv4Addr::new(10, 0, 1, 3)];
    let (_ns, _mcr) = router_between_lans(true, &[("out0", own[0]), ("out1", own[1])], "").await?;
    let lan1 = Capture::open("lan1")?;
    one_copy_from_each(&lan1, own).await
}

/// A second router connects the same two networks as the RP, so the RP gets
/// the copies of that router.
#[tokio::test]
async fn a_second_router_between_the_networks_of_the_rp_makes_no_loop() -> Result<()> {
    require_root!();
    let lans = NetworkNamespace::enter()?;
    let lans_ns = File::open("/proc/thread-self/ns/net")?;
    lans.enable_loopback().await?;
    lan("lan0")?;
    lan("lan1")?;
    let lans_path = format!("/proc/{}/fd/{}", std::process::id(), lans_ns.as_raw_fd());

    let mut routers = Vec::new();
    for n in [2, 3] {
        let ns = NetworkNamespace::enter()?;
        ns.enable_loopback().await?;
        for side in [0, 1] {
            ip(&format!(
                "link add if{side} type veth peer name r{n}if{side} netns {lans_path}"
            ))?;
            ip(&format!("addr add 10.0.{side}.{n}/24 dev if{side}"))?;
            ip(&format!("link set if{side} up"))?;
        }
        routers.push((ns, File::open("/proc/thread-self/ns/net")?));
        setns(&lans_ns, CloneFlags::CLONE_NEWNET)?;
        for side in [0, 1] {
            ip(&format!("link set r{n}if{side} master lan{side} up"))?;
        }
    }
    let mut instances = Vec::new();
    for ((_, ns), is_rp) in routers.iter().zip([true, false]) {
        setns(ns, CloneFlags::CLONE_NEWNET)?;
        let mcr = McrInstance::builder()
            .config_content(&router(&["if0", "if1"], is_rp, ""))
            .start_async()
            .await?;
        instances.push(mcr);
    }
    setns(&lans_ns, CloneFlags::CLONE_NEWNET)?;

    let lan1 = Capture::open("lan1")?;
    let (rp, router) = (Ipv4Addr::new(10, 0, 1, 2), Ipv4Addr::new(10, 0, 1, 3));
    one_copy_from_each(&lan1, [rp, router]).await
}
