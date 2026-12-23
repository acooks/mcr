// SPDX-License-Identifier: Apache-2.0 OR MIT
//! **Integration Test: a feed through a real WireGuard tunnel**
//!
//! Two network namespaces, each with its own `mcrd`, joined by a WireGuard
//! tunnel. The first relays a group to the unicast address of the second,
//! which relays it to a group again. Needs `wg` (package wireguard-tools).

use anyhow::{Context, Result};
use nix::sched::{setns, CloneFlags};
use std::collections::BTreeSet;
use std::fs::File;
use std::io::Write;
use std::net::{Ipv4Addr, UdpSocket};
use std::os::fd::AsRawFd;
use std::process::{Command, Stdio};
use std::time::Duration;

use crate::common::packet::{ipv4_dst, ipv4_payload, Capture};
use crate::common::{ControlClient, McrInstance, NetworkNamespace};
use multicast_relay::{EgressMode, ForwardingRule, OutputDestination, RuleSource, TtlPolicy};

const GROUP: Ipv4Addr = Ipv4Addr::new(239, 20, 0, 1);
const FAR_END: Ipv4Addr = Ipv4Addr::new(10, 100, 0, 2);
/// The most that fits in the tunnel: MTU 1420, less 20 bytes of IPv4 header
/// and 8 of UDP.
const PAYLOAD: usize = 1392;

/// Run a command line, with `input` on its standard input.
fn sh(command: &str, input: &str) -> Result<String> {
    let mut child = Command::new("sh")
        .args(["-c", command])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()?;
    child.stdin.take().unwrap().write_all(input.as_bytes())?;
    let out = child.wait_with_output()?;
    anyhow::ensure!(
        out.status.success(),
        "{command}: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    Ok(String::from_utf8(out.stdout)?.trim().to_string())
}

/// This end of the tunnel, as `wg-quick up` makes it.
fn tunnel(n: u8, private_key: &str, peer_key: &str) -> Result<()> {
    let peer = 3 - n;
    sh("ip link add wg0 type wireguard", "")?;
    sh(
        &format!(
            "wg set wg0 private-key /dev/stdin listen-port 51820 peer {peer_key} \
             allowed-ips 10.100.0.0/24 endpoint 192.0.2.{peer}:51820"
        ),
        private_key,
    )?;
    sh(&format!("ip addr add 10.100.0.{n}/24 dev wg0"), "")?;
    sh("ip link set wg0 mtu 1420 up", "")?;
    Ok(())
}

fn rule(input: (&str, Ipv4Addr, u16), output: (&str, Ipv4Addr, u16)) -> ForwardingRule {
    ForwardingRule {
        rule_id: "tunnel".to_string(),
        name: None,
        input_interface: input.0.to_string(),
        input_group: input.1,
        input_port: input.2,
        input_protocol: 17,
        input_source: None,
        outputs: vec![OutputDestination {
            group: output.1,
            port: output.2,
            interface: output.0.into(),
            ttl: None,
            source_ip: None,
            dst_mac: None,
        }],
        egress: EgressMode::Republish,
        ttl_policy: TtlPolicy::Decrement,
        source: RuleSource::Dynamic,
    }
}

/// Each packet of a feed arrives at the far end of the tunnel, unchanged.
///
/// No program at the far end listens on the port: the `mcrd` there captures
/// on the interface. So the kernel there answers "port unreachable", at most
/// one time each second, and each answer makes the next send of the first
/// `mcrd` fail. That send must not cost a packet. The feed lasts 3 s so that
/// several answers come.
#[tokio::test]
async fn every_packet_of_a_feed_crosses_a_tunnel() -> Result<()> {
    require_root!();
    feed_crosses_a_tunnel(PAYLOAD, 1).await
}

/// Packets that are too large for the tunnel arrive whole. The kernel at the
/// near end splits each one, and the `mcrd` at the far end joins the parts.
#[tokio::test]
async fn packets_too_large_for_the_tunnel_arrive_whole() -> Result<()> {
    require_root!();
    feed_crosses_a_tunnel(PAYLOAD + 8, 1).await
}

/// As above, with four workers on the tunnel at the far end, which share the
/// packets. WireGuard rarely delivers the parts of one packet on two CPUs at
/// this rate; `fragments_go_to_one_worker_whole_packets_go_by_cpu` in
/// `worker_manager.rs` makes that occur.
#[tokio::test]
async fn split_packets_arrive_whole_with_several_workers() -> Result<()> {
    require_root!();
    feed_crosses_a_tunnel(PAYLOAD + 8, 4).await
}

/// Relay packets with `size` bytes of payload through a tunnel to an `mcrd`
/// with `workers` workers on it. Fail if one is lost or changed.
async fn feed_crosses_a_tunnel(size: usize, workers: u32) -> Result<()> {
    const PACKETS: u32 = 1_000;

    let keys = [sh("wg genkey", "")?, sh("wg genkey", "")?];
    let public = [sh("wg pubkey", &keys[0])?, sh("wg pubkey", &keys[1])?];

    let far = NetworkNamespace::enter()?;
    let far_ns = File::open("/proc/thread-self/ns/net")?;
    far.enable_loopback().await?;
    sh("ip link add lan type veth peer name lanrx", "")?;
    sh("ip addr add 10.2.0.1/24 dev lan", "")?;
    sh("ip link set lan up && ip link set lanrx up", "")?;

    let near = NetworkNamespace::enter()?;
    let near_ns = File::open("/proc/thread-self/ns/net")?;
    near.enable_loopback().await?;
    sh("ip link add gen type veth peer name in0", "")?;
    sh("ip addr add 10.0.0.1/24 dev gen", "")?;
    sh("ip link set gen up && ip link set in0 up", "")?;
    let far_path = format!("/proc/{}/fd/{}", std::process::id(), far_ns.as_raw_fd());
    sh(
        &format!("ip link add wan type veth peer name wan netns {far_path}"),
        "",
    )?;
    sh("ip addr add 192.0.2.1/24 dev wan && ip link set wan up", "")?;
    tunnel(1, &keys[0], &public[1])?;
    let near_mcr = McrInstance::builder().num_workers(1).start_async().await?;
    ControlClient::new(near_mcr.control_socket())
        .add_rule(rule(("in0", GROUP, 5000), ("wg0", FAR_END, 6000)))
        .await?;

    setns(&far_ns, CloneFlags::CLONE_NEWNET)?;
    sh("ip addr add 192.0.2.2/24 dev wan && ip link set wan up", "")?;
    tunnel(2, &keys[1], &public[0])?;
    // In the configuration file: a rule that is added later gets one worker.
    let _far_mcr = McrInstance::builder()
        .num_workers(workers)
        .config_content(&format!(
            r#"{{ rules: [{{
                input: {{ interface: "wg0", group: "{FAR_END}", port: 6000 }},
                outputs: [{{ interface: "lan", group: "{GROUP}", port: 5000 }}],
            }}] }}"#
        ))
        .start_async()
        .await?;
    sh("ping -c 1 -W 5 10.100.0.1", "").context("the tunnel does not work")?;
    let capture = Capture::open("lanrx")?;

    setns(&near_ns, CloneFlags::CLONE_NEWNET)?;
    let socket = UdpSocket::bind("10.0.0.1:0")?;
    tokio::time::sleep(Duration::from_millis(500)).await;
    let sender = std::thread::spawn(move || -> Result<()> {
        for seq in 0..PACKETS {
            let mut payload = vec![0x5a; size];
            payload[..4].copy_from_slice(&seq.to_be_bytes());
            socket.send_to(&payload, (GROUP, 5000))?;
            std::thread::sleep(Duration::from_millis(3));
        }
        Ok(())
    });
    let mut arrived = BTreeSet::new();
    for dgram in capture.collect(Duration::from_secs(6)) {
        if ipv4_dst(&dgram) != GROUP {
            continue;
        }
        let payload = &ipv4_payload(&dgram)[8..];
        assert_eq!(payload.len(), size);
        assert!(payload[4..].iter().all(|&b| b == 0x5a), "payload changed");
        arrived.insert(u32::from_be_bytes(payload[..4].try_into()?));
    }
    sender.join().unwrap()?;
    let lost: Vec<u32> = (0..PACKETS).filter(|s| !arrived.contains(s)).collect();
    println!("[TEST] lost {} of {PACKETS}: {lost:?}", lost.len());
    assert!(lost.is_empty(), "lost {lost:?} of {PACKETS} packets");
    Ok(())
}
