// SPDX-License-Identifier: Apache-2.0 OR MIT
//! Source-specific (S,G) and source-agnostic (*,G) rules on one input
//! interface.
//!
//! The worker's rule lookup (`lookup_rule`, src/worker/unified_loop.rs:363-394)
//! returns at most one rule per packet, trying the source-specific key
//! (Some(src), group, proto, port) before the source-agnostic key
//! (None, group, proto, port) at every tier. A rule with no outputs is an
//! intentional drop (src/worker/unified_loop.rs:1633-1638).
//!
//! Each test injects UDP datagrams onto the input interface from two
//! sources and captures what mcrd sends on the output interface. Every
//! payload names its source and sequence number, and each rule sends to its
//! own output group, so a capture says which rule forwarded which packet.

use anyhow::{bail, Result};
use multicast_relay::{EgressMode, OutputDestination, Response, SupervisorCommand, TtlPolicy};
use std::net::Ipv4Addr;
use std::time::Duration;

use crate::common::packet::{inject_multicast, ipv4_dst, ipv4_payload, udp_datagram, Capture};
use crate::common::{ControlClient, McrInstance, NetworkNamespace, VethPair};

const GROUP: Ipv4Addr = Ipv4Addr::new(239, 1, 1, 1);
const PORT: u16 = 5000;
/// The source the (S,G) rule names.
const S1: Ipv4Addr = Ipv4Addr::new(10, 9, 3, 10);
/// Another source of the same group, which only the (*,G) rule covers.
const S2: Ipv4Addr = Ipv4Addr::new(10, 9, 3, 20);
/// Output group of the (S,G) rule.
const SG_OUT: Ipv4Addr = Ipv4Addr::new(239, 10, 10, 1);
/// Output group of the (*,G) rule.
const STAR_G_OUT: Ipv4Addr = Ipv4Addr::new(239, 10, 10, 2);
const OUT_PORT: u16 = 6000;
/// Packets injected from each source in the measured phase.
const COUNT: u8 = 5;

/// The network: in0p -> in0 (mcrd's input) and out0 (mcrd's output) ->
/// out0p (captured). Returns the guards and mcrd.
async fn relay() -> Result<(NetworkNamespace, VethPair, VethPair, McrInstance)> {
    let ns = NetworkNamespace::enter()?;
    ns.enable_loopback().await?;
    let input = VethPair::create("in0", "in0p").await?;
    input.set_addr("in0", "10.9.3.1/24").await?.up().await?;
    let output = VethPair::create("out0", "out0p").await?;
    output.set_addr("out0", "10.9.4.1/24").await?.up().await?;
    let mcr = McrInstance::builder()
        .interface("in0")
        .num_workers(1)
        .start_async()
        .await?;
    Ok((ns, input, output, mcr))
}

/// Add a rule on in0 for GROUP:PORT, restricted to `source` when given,
/// forwarding to `out_group` on out0 (or dropping, when `None`).
async fn add_rule(
    client: &ControlClient<'_>,
    rule_id: &str,
    source: Option<Ipv4Addr>,
    out_group: Option<Ipv4Addr>,
) -> Result<()> {
    let outputs = out_group
        .map(|group| OutputDestination {
            group,
            port: OUT_PORT,
            interface: "out0".into(),
            ttl: None,
            source_ip: None,
            dst_mac: None,
        })
        .into_iter()
        .collect();
    match client
        .send_command(SupervisorCommand::AddRule {
            rule_id: rule_id.to_string(),
            name: None,
            input_interface: "in0".to_string(),
            input_group: GROUP,
            input_port: PORT,
            input_protocol: 17,
            input_source: source,
            outputs,
            egress: EgressMode::Republish,
            ttl_policy: TtlPolicy::Decrement,
        })
        .await?
    {
        Response::Success(_) => Ok(()),
        other => bail!("AddRule {rule_id} failed: {other:?}"),
    }
}

/// Inject one datagram from `src` whose payload is `tag` + `seq`.
fn send(src: Ipv4Addr, tag: u8, seq: u8) -> Result<()> {
    inject_multicast("in0p", &udp_datagram(src, GROUP, PORT, &[tag, seq, 0, 0]))
}

/// (output group, tag, seq) of every UDP datagram in `pkts` sent to OUT_PORT.
fn forwarded(pkts: &[Vec<u8>]) -> Vec<(Ipv4Addr, u8, u8)> {
    pkts.iter()
        .filter(|p| p[9] == 17)
        .filter_map(|p| {
            let udp = ipv4_payload(p);
            (udp.len() >= 10 && u16::from_be_bytes([udp[2], udp[3]]) == OUT_PORT)
                .then(|| (ipv4_dst(p), udp[8], udp[9]))
        })
        .collect()
}

/// Wait until the worker forwards: inject probes from `src` (tag 0xff)
/// until one reaches `expect_group` on out0p. The rules are synced to the
/// worker as a whole set on every add, so once the last-added rule forwards,
/// all of them are installed.
async fn wait_until_forwarding(
    capture: &Capture,
    src: Ipv4Addr,
    expect_group: Ipv4Addr,
) -> Result<()> {
    for seq in 0..50u8 {
        send(src, 0xff, seq)?;
        let pkts = capture.collect(Duration::from_millis(100));
        if forwarded(&pkts)
            .iter()
            .any(|&(g, tag, _)| g == expect_group && tag == 0xff)
        {
            // Let any probe still in flight arrive before the measured phase.
            capture.collect(Duration::from_millis(200));
            return Ok(());
        }
    }
    bail!("no probe from {src} reached {expect_group} within 5 s")
}

/// Inject COUNT packets from each of S1 (tag 1) and S2 (tag 2) and return
/// what reached out0p.
fn measure(capture: &Capture) -> Result<Vec<(Ipv4Addr, u8, u8)>> {
    for seq in 0..COUNT {
        send(S1, 1, seq)?;
        send(S2, 2, seq)?;
    }
    Ok(forwarded(&capture.collect(Duration::from_millis(500))))
}

/// Packets tagged `tag` that reached `group`, by sequence number.
fn seqs(out: &[(Ipv4Addr, u8, u8)], group: Ipv4Addr, tag: u8) -> Vec<u8> {
    let mut v: Vec<u8> = out
        .iter()
        .filter(|&&(g, t, _)| g == group && t == tag)
        .map(|&(_, _, s)| s)
        .collect();
    v.sort_unstable();
    v
}

/// With (S1,G) and (*,G) rules on one input interface, each packet fires
/// exactly one rule: S1's packets go out once, through the (S1,G) rule
/// only; other sources' packets go out once, through (*,G).
///
/// Authority: mcr's rule-lookup contract, `lookup_rule`
/// (src/worker/unified_loop.rs:363-394): one rule per packet, the
/// source-specific key before the source-agnostic key.
#[tokio::test]
async fn test_sg_rule_wins_over_star_g_and_fires_once() -> Result<()> {
    require_root!();
    let (_ns, _in, _out, mcr) = relay().await?;
    let client = ControlClient::new(mcr.control_socket());
    let capture = Capture::open("out0p")?;

    add_rule(&client, "s1-g", Some(S1), Some(SG_OUT)).await?;
    add_rule(&client, "star-g", None, Some(STAR_G_OUT)).await?;
    wait_until_forwarding(&capture, S2, STAR_G_OUT).await?;

    let out = measure(&capture)?;
    let all: Vec<u8> = (0..COUNT).collect();
    assert_eq!(seqs(&out, SG_OUT, 1), all, "S1 via (S1,G); out: {out:?}");
    assert_eq!(
        seqs(&out, STAR_G_OUT, 1),
        Vec::<u8>::new(),
        "S1 via (*,G); out: {out:?}"
    );
    assert_eq!(seqs(&out, STAR_G_OUT, 2), all, "S2 via (*,G); out: {out:?}");
    assert_eq!(
        seqs(&out, SG_OUT, 2),
        Vec::<u8>::new(),
        "S2 via (S1,G); out: {out:?}"
    );
    Ok(())
}

/// An (S1,G) rule with no outputs drops S1's packets only; (*,G) still
/// forwards every other source of G.
///
/// Authority: mcr's rule-lookup contract (`lookup_rule`,
/// src/worker/unified_loop.rs:363-394) picks (S1,G) for S1's packets, and a
/// matched rule with no outputs is an intentional drop
/// (src/worker/unified_loop.rs:1633-1638), not a miss that falls through to
/// (*,G).
#[tokio::test]
async fn test_empty_output_sg_rule_drops_only_that_source() -> Result<()> {
    require_root!();
    let (_ns, _in, _out, mcr) = relay().await?;
    let client = ControlClient::new(mcr.control_socket());
    let capture = Capture::open("out0p")?;

    add_rule(&client, "s1-g-drop", Some(S1), None).await?;
    add_rule(&client, "star-g", None, Some(STAR_G_OUT)).await?;
    wait_until_forwarding(&capture, S2, STAR_G_OUT).await?;

    let out = measure(&capture)?;
    let all: Vec<u8> = (0..COUNT).collect();
    assert_eq!(
        seqs(&out, STAR_G_OUT, 1),
        Vec::<u8>::new(),
        "S1 not dropped; out: {out:?}"
    );
    assert_eq!(seqs(&out, STAR_G_OUT, 2), all, "S2 via (*,G); out: {out:?}");
    Ok(())
}
