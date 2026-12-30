// SPDX-License-Identifier: Apache-2.0 OR MIT
//! The input groups of the rules are joined, so that the network sends their
//! packets to this host. See ADR 005.

use std::net::Ipv4Addr;
use std::process::Command;
use std::time::Duration;

use anyhow::{ensure, Context, Result};
use tokio::time::sleep;

use crate::common::packet::{inject_multicast, ipv4_dst, udp_datagram, Capture};
use crate::common::{McrInstance, NetworkNamespace, VethPair};

const SENDER: Ipv4Addr = Ipv4Addr::new(10, 9, 3, 7);
const GROUP: Ipv4Addr = Ipv4Addr::new(239, 1, 1, 1);
const PORT: u16 = 5001;

fn ip(args: &str) -> Result<String> {
    let out = Command::new("ip").args(args.split(' ')).output()?;
    ensure!(
        out.status.success(),
        "ip {args}: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    Ok(String::from_utf8(out.stdout)?)
}

fn joined(interface: &str, group: &str) -> Result<bool> {
    let groups = ip(&format!("maddr show dev {interface}"))?;
    Ok(groups.split_whitespace().any(|word| word == group))
}

/// Wait up to 5 s for `group` to be joined, or to be left.
async fn wait_joined(interface: &str, group: &str, want: bool) -> Result<()> {
    for _ in 0..100 {
        if joined(interface, group)? == want {
            return Ok(());
        }
        sleep(Duration::from_millis(50)).await;
    }
    anyhow::bail!("{group} on {interface}: joined is not {want} after 5 s")
}

/// Send 20 packets into `from`. Returns how many datagrams to `group` arrive
/// at `at`.
fn send_and_count(from: &str, to: Ipv4Addr, at: &str, group: Ipv4Addr) -> Result<usize> {
    let capture = Capture::open(at)?;
    for _ in 0..20 {
        inject_multicast(from, &udp_datagram(SENDER, to, PORT, b"feed"))?;
        std::thread::sleep(Duration::from_millis(2));
    }
    let seen = capture.collect(Duration::from_millis(500));
    Ok(seen.iter().filter(|d| ipv4_dst(d) == group).count())
}

fn rule(input: &str, output: &str) -> String {
    format!(
        r#"{{ input: {{ interface: "{input}", group: "{GROUP}", port: {PORT} }},
             outputs: [{{ interface: "{output}", group: "{GROUP}", port: {PORT} }}] }}"#
    )
}

/// in0 (relay) and in0p, out0 (relay) and out0p (receiver)
async fn network_links() -> Result<(NetworkNamespace, VethPair, VethPair)> {
    let ns = NetworkNamespace::enter()?;
    ns.enable_loopback().await?;
    let input = VethPair::create("in0", "in0p").await?;
    input.set_addr("in0", "10.9.3.1/24").await?.up().await?;
    let output = VethPair::create("out0", "out0p").await?;
    output.set_addr("out0", "10.9.4.1/24").await?.up().await?;
    Ok((ns, input, output))
}

/// Given a sender and the relay on a switch with IGMP snooping: with
/// `join_groups: false` the switch sends the relay nothing. By default it
/// sends the feed, still does so after the membership time of the switch, and
/// stops when the rule is removed.
#[tokio::test]
async fn a_snooping_switch_sends_the_feed_of_a_rule() -> Result<()> {
    require_root!();
    let (_ns, _input, _output) = network_links().await?;
    let _sender = VethPair::create("snd0", "snd0p").await?.up().await?;
    // The membership time is 4 s. The querier starts last, so that it uses
    // these times.
    let times = "mcast_query_response_interval 100 mcast_startup_query_interval 100";
    let more = "mcast_query_interval 150 mcast_membership_interval 400";
    ip(&format!(
        "link add sw0 type bridge mcast_snooping 1 {times} {more}"
    ))?;
    for port in ["in0p", "snd0p"] {
        ip(&format!("link set {port} master sw0"))?;
    }
    ip("addr add 10.9.3.254/24 dev sw0")?;
    ip("link set sw0 up")?;
    ip("link set sw0 type bridge mcast_querier 1")?;

    // The switch floods until its querier is in operation.
    let nobody = Ipv4Addr::new(239, 7, 7, 7);
    let mut tries = 0;
    while send_and_count("snd0", nobody, "in0", nobody)? > 0 {
        tries += 1;
        ensure!(tries < 20, "the switch never blocked an unwanted group");
        sleep(Duration::from_millis(500)).await;
    }

    let rules = rule("in0", "out0");
    let off = McrInstance::builder()
        .num_workers(1)
        .config_content(&format!("{{ rules: [{rules}], join_groups: false }}"))
        .start_async()
        .await?;
    sleep(Duration::from_millis(500)).await;
    assert_eq!(send_and_count("snd0", GROUP, "out0p", GROUP)?, 0);
    assert!(!joined("in0", "239.1.1.1")?);
    drop(off);

    let mcr = McrInstance::builder()
        .num_workers(1)
        .config_content(&format!("{{ rules: [{rules}] }}"))
        .start_async()
        .await?;
    wait_joined("in0", "239.1.1.1", true).await?;
    sleep(Duration::from_millis(200)).await;
    assert_eq!(send_and_count("snd0", GROUP, "out0p", GROUP)?, 20);
    sleep(Duration::from_secs(6)).await;
    assert_eq!(send_and_count("snd0", GROUP, "out0p", GROUP)?, 20);

    let rules: serde_json::Value = serde_json::from_str(&mcr.run_mcrctl(&["list"])?)?;
    let id = rules.pointer("/Rules/0/rule_id").and_then(|id| id.as_str());
    mcr.run_mcrctl(&["remove", "--rule-id", id.context("rule_id")?])?;
    wait_joined("in0", "239.1.1.1", false).await?;
    sleep(Duration::from_secs(3)).await;
    assert_eq!(send_and_count("snd0", GROUP, "in0", GROUP)?, 0);
    Ok(())
}

/// Rules added at run time: two rules for one group share the membership, and
/// it ends with the second. A rule with a source joins for that source only.
#[tokio::test]
async fn a_group_is_joined_while_a_rule_needs_it() -> Result<()> {
    require_root!();
    let (_ns, _input, _output) = network_links().await?;
    let mcr = McrInstance::builder()
        .interface("in0")
        .num_workers(1)
        .start_async()
        .await?;
    let add = |id: &str, group: &str, port: &str, source: &[&str]| {
        let mut args = vec!["add", "--rule-id", id, "--input-interface", "in0"];
        args.extend(["--input-group", group, "--input-port", port]);
        args.extend(["--outputs", "239.2.2.2:5002:out0"]);
        args.extend(source);
        mcr.run_mcrctl(&args)
    };
    let network = Capture::open("in0p")?;
    add("a", "239.1.1.1", "5001", &[])?;
    add("b", "239.1.1.1", "5002", &[])?;
    add("c", "232.1.1.1", "5001", &["--input-source", "10.9.3.7"])?;
    wait_joined("in0", "239.1.1.1", true).await?;
    wait_joined("in0", "232.1.1.1", true).await?;
    // An IGMPv3 group record holds the group and then its sources.
    let record = [232, 1, 1, 1, 10, 9, 3, 7];
    let is_record = |d: &[u8]| d.windows(record.len()).any(|w| w == record);
    let reports = network.collect_until(Duration::from_secs(5), is_record);
    assert!(
        reports.last().is_some_and(|d| is_record(d)),
        "{reports:02x?}"
    );

    mcr.run_mcrctl(&["remove", "--rule-id", "a"])?;
    sleep(Duration::from_millis(500)).await;
    assert!(joined("in0", "239.1.1.1")?, "rule b still needs the group");
    mcr.run_mcrctl(&["remove", "--rule-id", "b"])?;
    mcr.run_mcrctl(&["remove", "--rule-id", "c"])?;
    wait_joined("in0", "239.1.1.1", false).await?;
    wait_joined("in0", "232.1.1.1", false).await
}

/// An interface that is deleted and made again with the same index and name
/// is joined again.
#[tokio::test]
async fn a_new_interface_is_joined_again() -> Result<()> {
    require_root!();
    let (_ns, _input, _output) = network_links().await?;
    let _mcr = McrInstance::builder()
        .num_workers(1)
        .config_content(&format!("{{ rules: [{}] }}", rule("in0", "out0")))
        .start_async()
        .await?;
    wait_joined("in0", "239.1.1.1", true).await?;

    let index = std::fs::read_to_string("/proc/thread-self/net/igmp")?
        .lines()
        .find_map(|l| {
            l.contains("in0")
                .then(|| l.split_whitespace().next()?.parse::<u32>().ok())?
        })
        .context("the index of in0")?;
    ip("link del in0")?;
    ip(&format!(
        "link add in0 index {index} type veth peer name in0p"
    ))?;
    ip("link set in0p up")?;
    ip("link set in0 up")?;
    wait_joined("in0", "239.1.1.1", true).await
}

/// Two rules relay one group in both directions between two interfaces, both
/// of them joined. Each packet crosses once: the copies that `mcrd` sends do
/// not come back as input.
#[tokio::test]
async fn a_relay_in_two_directions_does_not_loop() -> Result<()> {
    require_root!();
    let (_ns, _input, _output) = network_links().await?;
    let _mcr = McrInstance::builder()
        .num_workers(1)
        .config_content(&format!(
            "{{ rules: [{}, {}] }}",
            rule("in0", "out0"),
            rule("out0", "in0")
        ))
        .start_async()
        .await?;
    wait_joined("in0", "239.1.1.1", true).await?;
    wait_joined("out0", "239.1.1.1", true).await?;

    let back = Capture::open("in0p")?;
    assert_eq!(send_and_count("in0p", GROUP, "out0p", GROUP)?, 20);
    let back = back.collect(Duration::from_millis(200));
    assert_eq!(back.iter().filter(|d| ipv4_dst(d) == GROUP).count(), 0);
    Ok(())
}
