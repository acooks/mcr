// SPDX-License-Identifier: Apache-2.0 OR MIT
//! **Integration Tests: what a neighbour of a running `mcrd` sees**
//!
//! Each test examines packets on a wire, or the reply of `mcrd` to them.
//! None examines counters or logs. Each test was written for a fault that
//! was put into MCR on purpose and that no other test found.
//! The rates are low, so these tests say nothing about speed.

use anyhow::{Context, Result};
use std::cell::Cell;
use std::io::{ErrorKind, Read, Write};
use std::net::{Ipv4Addr, SocketAddrV4};
use std::process::Command;
use std::time::{Duration, Instant};

use crate::common::packet::{
    igmpv3_report, inject_multicast, internet_checksum, ipv4_datagram, ipv4_dst, ipv4_payload,
    udp_datagram, Capture, CHANGE_TO_EXCLUDE_MODE,
};
use crate::common::{ControlClient, McrInstance, NetworkNamespace, VethPair};
use multicast_relay::{EgressMode, ForwardingRule, OutputDestination, RuleSource, TtlPolicy};

const SENDER: Ipv4Addr = Ipv4Addr::new(10, 0, 0, 1);
const PORT: u16 = 5001;

/// Sender -> veth0 | veth0p -> MCR -> out0p | out0 -> receiver.
async fn two_links() -> Result<(NetworkNamespace, VethPair, VethPair)> {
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
    Ok((ns, input, output))
}

fn output(group: Ipv4Addr, ttl: Option<u8>) -> OutputDestination {
    OutputDestination {
        group,
        port: PORT,
        interface: "out0p".into(),
        ttl,
        source_ip: None,
        dst_mac: None,
    }
}

fn rule(
    id: &str,
    group: Ipv4Addr,
    egress: EgressMode,
    outputs: Vec<OutputDestination>,
) -> ForwardingRule {
    ForwardingRule {
        rule_id: id.to_string(),
        name: None,
        input_interface: "veth0p".to_string(),
        input_group: group,
        input_port: PORT,
        input_protocol: 17,
        input_source: None,
        outputs,
        egress,
        ttl_policy: TtlPolicy::Decrement,
        source: RuleSource::Static,
    }
}

/// The UDP payload of an IPv4 datagram.
fn udp_payload(ip: &[u8]) -> &[u8] {
    ipv4_payload(ip).get(8..).unwrap_or_default()
}

fn send(group: Ipv4Addr, payload: &[u8]) -> Result<()> {
    inject_multicast("veth0", &udp_datagram(SENDER, group, PORT, payload))
}

/// Send to `group` until a copy arrives at `copy`, so that a test starts
/// when the worker has the rule.
fn wait_until_relayed(wire: &Capture, group: Ipv4Addr, copy: Ipv4Addr) -> Result<()> {
    for _ in 0..50 {
        send(group, b"probe")?;
        let is_copy = |ip: &[u8]| ipv4_dst(ip) == copy && udp_payload(ip) == b"probe";
        let seen = wire.collect_until(Duration::from_millis(100), is_copy);
        if seen.last().is_some_and(|ip| is_copy(ip)) {
            return Ok(());
        }
    }
    anyhow::bail!("nothing sent to {group} arrived at {copy} within 5 s")
}

/// Given two rules on one interface, when one is removed, packets for it
/// stop and packets for the other rule do not.
#[tokio::test]
async fn a_removed_rule_stops_relaying_and_the_other_rule_does_not() -> Result<()> {
    require_root!();
    let _links = two_links().await?;
    let mcr = McrInstance::builder()
        .interface("veth0p")
        .start_async()
        .await?;
    let client = ControlClient::new(mcr.control_socket());
    let (gone, gone_copy) = (Ipv4Addr::new(239, 1, 1, 1), Ipv4Addr::new(239, 2, 1, 1));
    let (kept, kept_copy) = (Ipv4Addr::new(239, 1, 1, 2), Ipv4Addr::new(239, 2, 1, 2));
    for (id, group, copy) in [("gone", gone, gone_copy), ("kept", kept, kept_copy)] {
        let outputs = vec![output(copy, None)];
        client
            .add_rule(rule(id, group, EgressMode::Republish, outputs))
            .await?;
    }
    let wire = Capture::open("out0")?;
    wait_until_relayed(&wire, gone, gone_copy)?;
    wait_until_relayed(&wire, kept, kept_copy)?;

    client.remove_rule("gone").await?;
    // `remove` replies before the workers act on it. This test is about
    // whether the relay stops, not about how fast.
    tokio::time::sleep(Duration::from_millis(500)).await;

    for _ in 0..10 {
        send(gone, b"after")?;
        send(kept, b"after")?;
    }
    let seen = wire.collect(Duration::from_secs(1));
    let copies = |to| {
        seen.iter()
            .filter(|ip| ipv4_dst(ip) == to && udp_payload(ip) == b"after")
            .count()
    };
    assert_eq!(copies(kept_copy), 10, "copies of the rule that stays");
    assert_eq!(copies(gone_copy), 0, "copies of the removed rule");
    Ok(())
}

/// A rule for one sender relays only that sender, also after the rules are
/// saved to a file and loaded from it. If the file lost the sender, the
/// rule would relay every sender.
#[tokio::test]
async fn a_rule_for_one_sender_is_the_same_after_save_and_load() -> Result<()> {
    require_root!();
    let _links = two_links().await?;
    let mcr = McrInstance::builder()
        .interface("veth0p")
        .start_async()
        .await?;
    let other = Ipv4Addr::new(10, 0, 0, 9);
    let (group, copy) = (Ipv4Addr::new(239, 1, 1, 1), Ipv4Addr::new(239, 2, 1, 1));
    let mut for_sender = rule(
        "one-sender",
        group,
        EgressMode::Republish,
        vec![output(copy, None)],
    );
    for_sender.input_source = Some(SENDER);
    ControlClient::new(mcr.control_socket())
        .add_rule(for_sender)
        .await?;

    let wire = Capture::open("out0")?;
    let relayed = |payload: &[u8]| -> Result<Vec<Ipv4Addr>> {
        // The payload names the sender: a Republish copy has another source.
        for sender in [other, SENDER] {
            let payload = [&sender.octets(), payload].concat();
            inject_multicast("veth0", &udp_datagram(sender, group, PORT, &payload))?;
        }
        let seen = wire.collect(Duration::from_millis(500));
        let copies = seen.iter().filter(|ip| ipv4_dst(ip) == copy);
        Ok(copies
            .filter_map(|ip| udp_payload(ip).split_at_checked(4))
            .filter(|(_, rest)| *rest == payload)
            .map(|(s, _)| Ipv4Addr::new(s[0], s[1], s[2], s[3]))
            .collect())
    };
    wait_until_relayed(&wire, group, copy)?;
    assert_eq!(relayed(b"before")?, [SENDER], "senders before the save");

    let dir = tempfile::tempdir()?;
    let file = dir.path().join("rules.json5");
    let file = file.to_str().context("path")?;
    mcr.run_mcrctl(&["config", "save", "--file", file])?;
    // Replies when the worker has the loaded rules.
    mcr.run_mcrctl(&["config", "load", "--file", file, "--replace"])?;
    assert_eq!(relayed(b"after")?, [SENDER], "senders after save and load");
    Ok(())
}

/// The marking (DSCP and ECN) of a packet is on its copy, in both modes.
#[tokio::test]
async fn a_copy_keeps_the_marking_of_the_packet() -> Result<()> {
    require_root!();
    let _links = two_links().await?;
    let mcr = McrInstance::builder()
        .interface("veth0p")
        .start_async()
        .await?;
    let client = ControlClient::new(mcr.control_socket());
    let wire = Capture::open("out0")?;

    // A Forward copy keeps the group of the packet.
    let forward = Ipv4Addr::new(239, 1, 1, 1);
    let (republish, republish_copy) = (Ipv4Addr::new(239, 1, 1, 2), Ipv4Addr::new(239, 2, 1, 2));
    for (id, group, copy, egress) in [
        ("forward", forward, forward, EgressMode::Forward),
        (
            "republish",
            republish,
            republish_copy,
            EgressMode::Republish,
        ),
    ] {
        client
            .add_rule(rule(id, group, egress, vec![output(copy, None)]))
            .await?;
        wait_until_relayed(&wire, group, copy)?;

        // EF, AF41, and no marking
        for tos in [0xb8, 0x88, 0x00] {
            let mut packet = udp_datagram(SENDER, group, PORT, &[tos; 32]);
            packet[1] = tos;
            packet[10..12].fill(0);
            let checksum = internet_checksum(&packet[..20]);
            packet[10..12].copy_from_slice(&checksum.to_be_bytes());
            inject_multicast("veth0", &packet)?;

            let is_copy = |ip: &[u8]| ipv4_dst(ip) == copy && udp_payload(ip) == [tos; 32];
            let seen = wire.collect_until(Duration::from_secs(2), is_copy);
            let ip = seen
                .last()
                .filter(|ip| is_copy(ip))
                .with_context(|| format!("{id}: no copy of the packet with TOS {tos:#04x}"))?;
            assert_eq!(ip[1], tos, "{id}: TOS byte of the copy");
            assert_eq!(internet_checksum(&ip[..20]), 0, "{id}: header checksum");
        }
    }
    Ok(())
}

/// Each Republish output sends with its own configured TTL.
#[tokio::test]
async fn each_output_sends_with_its_configured_ttl() -> Result<()> {
    require_root!();
    let _links = two_links().await?;
    let mcr = McrInstance::builder()
        .interface("veth0p")
        .start_async()
        .await?;
    let client = ControlClient::new(mcr.control_socket());
    let group = Ipv4Addr::new(239, 1, 1, 1);
    let want = [
        (Ipv4Addr::new(239, 2, 1, 1), 9),
        (Ipv4Addr::new(239, 2, 1, 2), 23),
    ];
    let outputs = want.map(|(to, ttl)| output(to, Some(ttl))).to_vec();
    client
        .add_rule(rule("ttl", group, EgressMode::Republish, outputs))
        .await?;
    let wire = Capture::open("out0")?;
    wait_until_relayed(&wire, group, want[1].0)?;

    send(group, b"ttl")?;
    let seen = wire.collect(Duration::from_millis(500));
    for (to, ttl) in want {
        let got: Vec<u8> = seen
            .iter()
            .filter(|ip| ipv4_dst(ip) == to && udp_payload(ip) == b"ttl")
            .map(|ip| ip[8])
            .collect();
        assert_eq!(got, [ttl], "TTL of the copies to {to}");
    }
    Ok(())
}

/// MCR is the RP, and a host joins a group that has two senders on one
/// interface. The host gets each packet of both, one time, in order.
#[tokio::test]
async fn a_host_gets_each_sender_of_its_group_from_the_rp() -> Result<()> {
    require_root!();
    the_rp_relays_two_senders(r#"rp_address: "10.0.1.2","#).await
}

/// The same without `rp_address`: the RP address of the group is an address
/// of MCR, here on the interface of the host.
#[tokio::test]
async fn mcr_is_the_rp_when_it_has_the_rp_address() -> Result<()> {
    require_root!();
    the_rp_relays_two_senders("").await
}

async fn the_rp_relays_two_senders(rp_address: &str) -> Result<()> {
    const PACKETS: u8 = 50;
    let _links = two_links().await?;
    let config = format!(
        r#"{{
        rules: [],
        pim: {{
            enabled: true, {rp_address}
            interfaces: [{{ name: "veth0p" }}, {{ name: "out0p" }}],
            static_rp: [{{ rp: "10.0.1.2", group: "239.0.0.0/8" }}]
        }}
    }}"#
    );
    let mcr = McrInstance::builder()
        .interface("veth0p")
        .config_content(&config)
        .start_async()
        .await?;
    let group = Ipv4Addr::new(239, 1, 1, 1);
    let wire = Capture::open("out0")?;
    // Not an address of this machine: the kernel drops packets from its own.
    let host = Ipv4Addr::new(10, 0, 1, 9);
    let join = igmpv3_report(host, &[(CHANGE_TO_EXCLUDE_MODE, group, &[])]);
    inject_multicast("out0", &join)?;

    let senders = [SENDER, Ipv4Addr::new(10, 0, 0, 3)];
    let send = |sender: usize, n: u8| {
        let packet = udp_datagram(senders[sender], group, PORT, &[b'#', sender as u8, n]);
        inject_multicast("veth0", &packet)
    };
    // The first packet of a sender makes its (S,G) route.
    let client = ControlClient::new(mcr.control_socket());
    let mut routes = Vec::new();
    for _ in 0..50 {
        send(0, u8::MAX)?;
        send(1, u8::MAX)?;
        tokio::time::sleep(Duration::from_millis(100)).await;
        routes = client.get_mroute().await?;
        if routes.len() == 3 {
            break;
        }
    }
    assert_eq!(routes.len(), 3, "not one (*,G) and two (S,G): {routes:?}");
    // The workers get the rules after the next 100 ms tick.
    tokio::time::sleep(Duration::from_millis(500)).await;
    wire.collect(Duration::from_millis(200));

    let sent: Vec<(u8, u8)> = (0..PACKETS).flat_map(|n| [(0, n), (1, n)]).collect();
    let mut got = Vec::new();
    for &(sender, n) in &sent {
        send(sender.into(), n)?;
        got.extend(wire.collect_until(Duration::from_millis(100), |ip| {
            udp_payload(ip) == [b'#', sender, n]
        }));
    }
    got.extend(wire.collect(Duration::from_millis(300)));
    let got: Vec<(u8, u8)> = got
        .iter()
        .filter(|ip| ipv4_dst(ip) == group)
        .filter_map(|ip| match *udp_payload(ip) {
            [b'#', sender, n] => Some((sender, n)),
            _ => None,
        })
        .collect();
    assert_eq!(got, sent, "what the host got, as (sender, number)");
    Ok(())
}

/// MCR becomes the RP when it gets the RP address, also after a host joined,
/// and stops when the address goes. PIM is off on the interface of the
/// address, as for an address that moves between two routers.
#[tokio::test]
async fn mcr_is_the_rp_only_while_it_has_the_rp_address() -> Result<()> {
    require_root!();
    let _links = two_links().await?;
    let config = r#"{
        rules: [],
        pim: {
            enabled: true,
            interfaces: [{ name: "veth0p" }],
            static_rp: [{ rp: "10.9.9.9", group: "239.0.0.0/8" }]
        },
        igmp: { querier_interfaces: ["out0p"] }
    }"#;
    let _mcr = McrInstance::builder()
        .interface("veth0p")
        .config_content(config)
        .start_async()
        .await?;
    let group = Ipv4Addr::new(239, 1, 1, 1);
    let wire = Capture::open("out0")?;
    let host = Ipv4Addr::new(10, 0, 1, 9);
    let join = igmpv3_report(host, &[(CHANGE_TO_EXCLUDE_MODE, group, &[])]);
    inject_multicast("out0", &join)?;

    // Whether the host gets the group, 500 ms after the last change.
    let relays = || async {
        tokio::time::sleep(Duration::from_millis(500)).await;
        send(group, b"now")?;
        let seen = wire.collect(Duration::from_millis(300));
        anyhow::Ok(seen.iter().any(|ip| ipv4_dst(ip) == group))
    };
    let address = |action: &str| {
        let status = Command::new("ip")
            .args(["address", action, "10.9.9.9/32", "dev", "out0p"])
            .status()?;
        anyhow::ensure!(status.success(), "ip address {action}: {status}");
        Ok(())
    };
    assert!(!relays().await?, "relayed without a route to the RP");
    address("add")?;
    assert!(relays().await?, "not relayed with the RP address");
    address("del")?;
    assert!(!relays().await?, "relayed after the RP address went");
    Ok(())
}

/// Each of 50 outputs gets each packet, one time, in order. The rate is
/// low on purpose: `high_fanout_50.sh` is the test of the rate.
#[tokio::test]
async fn each_of_50_outputs_gets_each_packet_one_time() -> Result<()> {
    require_root!();
    const OUTPUTS: u8 = 50;
    const PACKETS: u8 = 20;
    let _links = two_links().await?;
    let mcr = McrInstance::builder()
        .interface("veth0p")
        .start_async()
        .await?;
    let client = ControlClient::new(mcr.control_socket());
    let group = Ipv4Addr::new(239, 1, 1, 1);
    let copy = |n| Ipv4Addr::new(239, 2, 1, n);
    let outputs = (1..=OUTPUTS).map(|n| output(copy(n), None)).collect();
    client
        .add_rule(rule("fanout", group, EgressMode::Republish, outputs))
        .await?;
    let wire = Capture::open("out0")?;
    wait_until_relayed(&wire, group, copy(1))?;

    let is_ours = |ip: &[u8]| udp_payload(ip).starts_with(b"packet");
    let mut seen = Vec::new();
    for n in 0..PACKETS {
        send(group, &[b"packet".as_slice(), &[n]].concat())?;
        let left = Cell::new(OUTPUTS);
        seen.extend(wire.collect_until(Duration::from_secs(1), |ip| {
            left.set(left.get() - u8::from(is_ours(ip)));
            left.get() == 0
        }));
    }
    // Copies that should not be there
    seen.extend(wire.collect(Duration::from_millis(300)));

    let want: Vec<u8> = (0..PACKETS).collect();
    let wrong: Vec<_> = (1..=OUTPUTS)
        .map(|n| {
            let got: Vec<u8> = seen
                .iter()
                .filter(|ip| ipv4_dst(ip) == copy(n) && is_ours(ip))
                .map(|ip| udp_payload(ip)[6])
                .collect();
            (n, got)
        })
        .filter(|(_, got)| *got != want)
        .collect();
    assert!(
        wrong.is_empty(),
        "{} of {OUTPUTS} outputs did not get packets 0 to {} one time each: {wrong:?}",
        wrong.len(),
        PACKETS - 1
    );
    Ok(())
}

/// An MSDP peer that is connected and gets no other message gets a
/// Keepalive in each keepalive interval (RFC 3618, section 5.4). The peer
/// here is the test, not a second `mcrd`.
#[tokio::test]
async fn an_msdp_peer_gets_keepalives() -> Result<()> {
    require_root!();
    const KEEPALIVE: [u8; 3] = [4, 0, 3];
    let _links = two_links().await?;
    let config = r#"{
        rules: [],
        msdp: {
            enabled: true,
            local_address: "10.0.0.2",
            keepalive_interval: 1,
            hold_time: 30,
            peers: [{ address: "10.0.0.1" }]
        }
    }"#;
    let _mcr = McrInstance::builder()
        .interface("veth0p")
        .config_content(config)
        .start_async()
        .await?;

    // The peer with the higher address listens, so the test connects.
    let socket = socket2::Socket::new(socket2::Domain::IPV4, socket2::Type::STREAM, None)?;
    socket.bind(&SocketAddrV4::new(SENDER, 0).into())?;
    socket
        .connect(&SocketAddrV4::new(Ipv4Addr::new(10, 0, 0, 2), 639).into())
        .context("connect to the MSDP port of mcrd")?;
    let mut peer: std::net::TcpStream = socket.into();
    peer.set_read_timeout(Some(Duration::from_millis(100)))?;
    peer.write_all(&KEEPALIVE)?;

    let (mut got, mut buf) = (Vec::new(), [0; 64]);
    let end = Instant::now() + Duration::from_secs(10);
    while Instant::now() < end && got.len() < 3 * KEEPALIVE.len() {
        match peer.read(&mut buf) {
            Ok(0) => anyhow::bail!("mcrd closed the connection after {got:?}"),
            Ok(n) => got.extend_from_slice(&buf[..n]),
            Err(e) if matches!(e.kind(), ErrorKind::WouldBlock | ErrorKind::TimedOut) => {}
            Err(e) => return Err(e.into()),
        }
    }
    assert_eq!(
        got,
        KEEPALIVE.repeat(3),
        "what the peer got in 10 s, with a keepalive interval of 1 s"
    );
    Ok(())
}

/// A PIM neighbour that sends no more Hellos is gone when the Holdtime of
/// its last Hello ends, and not before (RFC 7761, section 4.3.2).
#[tokio::test]
async fn a_silent_pim_neighbour_expires() -> Result<()> {
    require_root!();
    const HOLDTIME: u8 = 3;
    let _links = two_links().await?;
    let mcr = McrInstance::builder()
        .interface("veth0p")
        .start_async()
        .await?;
    let client = ControlClient::new(mcr.control_socket());
    client.enable_pim("veth0p", None).await?;
    tokio::time::sleep(Duration::from_millis(500)).await;

    // Not an address of this host: the kernel drops packets from its own.
    let neighbour = Ipv4Addr::new(10, 0, 0, 9);
    // Version 2, Hello, checksum, then option 1 (Holdtime) of 2 bytes
    let mut hello = [0x20, 0, 0, 0, 0, 1, 0, 2, 0, HOLDTIME];
    let checksum = internet_checksum(&hello);
    hello[2..4].copy_from_slice(&checksum.to_be_bytes());
    let all_pim_routers = Ipv4Addr::new(224, 0, 0, 13);
    let packet = ipv4_datagram(neighbour, all_pim_routers, 103, 1, false, &hello);
    inject_multicast("veth0", &packet)?;
    let sent = Instant::now();

    let (mut first, mut last) = (None, None);
    while sent.elapsed() < Duration::from_secs(u64::from(HOLDTIME) + 5) {
        let neighbours = client.get_pim_neighbors().await?;
        if neighbours.iter().any(|n| n.address == neighbour) {
            first.get_or_insert(sent.elapsed());
            last = Some(sent.elapsed());
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    first.context("the neighbour never appeared")?;
    let last = last.context("the neighbour never appeared")?.as_secs_f64();
    let holdtime = f64::from(HOLDTIME);
    assert!(
        (holdtime - 0.5..holdtime + 2.0).contains(&last),
        "the neighbour was there until {last:.1} s after its Hello, with a Holdtime of {holdtime} s"
    );
    Ok(())
}
