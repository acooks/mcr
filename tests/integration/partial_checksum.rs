// SPDX-License-Identifier: Apache-2.0 OR MIT
//! **Integration Tests: frames whose checksum the sender left unfinished**
//!
//! A local sender with TX checksum offload hands the kernel a packet whose
//! L4 checksum is still to be computed (CHECKSUM_PARTIAL): the field holds
//! only the pseudo-header sum. A veth passes it on unfinished, and an
//! AF_PACKET tap on the peer sees it that way. A relayed copy must carry a
//! finished checksum, or its receiver drops it.

use anyhow::Result;
use std::net::UdpSocket;
use std::process::Command;
use std::thread;
use std::time::Duration;

use crate::common::packet::{internet_checksum, Capture};
use crate::common::{McrInstance, NetworkNamespace, VethPair};

/// Whether the UDP checksum of the IPv4 datagram at `ip` verifies (RFC 768:
/// the one's complement sum over the pseudo-header and the datagram is all
/// ones; a zero field means no checksum).
fn udp_checksum_ok(ip: &[u8]) -> bool {
    let ihl = (ip[0] & 0x0f) as usize * 4;
    let total = u16::from_be_bytes([ip[2], ip[3]]) as usize;
    let udp = &ip[ihl..total];
    if udp[6..8] == [0, 0] {
        return true;
    }
    let mut pseudo = Vec::with_capacity(12 + udp.len());
    pseudo.extend_from_slice(&ip[12..20]);
    pseudo.extend_from_slice(&[0, 17]);
    pseudo.extend_from_slice(&(udp.len() as u16).to_be_bytes());
    pseudo.extend_from_slice(udp);
    internet_checksum(&pseudo) == 0
}

/// The IP datagrams of those `frames` that carry IPv4 UDP to `group:port`.
fn udp_to(frames: &[Vec<u8>], group: [u8; 4], port: u16) -> Vec<Vec<u8>> {
    frames
        .iter()
        .filter(|f| f.len() >= 42 && f[12..14] == [0x08, 0x00] && f[23] == 17)
        .map(|f| f[14..].to_vec())
        .filter(|ip| {
            let ihl = (ip[0] & 0x0f) as usize * 4;
            ip[16..20] == group && ip[ihl + 2..ihl + 4] == port.to_be_bytes()
        })
        .collect()
}

fn ip(args: &[&str]) -> Result<()> {
    let status = Command::new("ip").args(args).status()?;
    anyhow::ensure!(status.success(), "ip {:?} failed", args);
    Ok(())
}

/// veth0 (10.0.0.1) / veth0p (10.0.0.2) for input, out0 / out0p for output.
async fn two_pairs() -> Result<(NetworkNamespace, VethPair, VethPair)> {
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
    // A veth's TX checksum offload is on by default; say so, since the
    // tests depend on it.
    Command::new("ethtool")
        .args(["-K", "veth0", "tx-checksumming", "on"])
        .status()
        .ok();
    Ok((ns, input, output))
}

/// Given UDP from a local socket over a veth with TX checksum offload, a
/// Forward rule's copy carries a finished UDP checksum.
#[tokio::test]
async fn forward_finishes_an_unfinished_checksum() -> Result<()> {
    require_root!();
    let (_ns, _input, _output) = two_pairs().await?;

    let mut mcr = McrInstance::builder().interface("veth0p").core(0).start()?;
    mcr.add_rule_forward("239.1.1.1:5001", vec!["239.2.2.2:5001:out0p"], "preserve")?;
    thread::sleep(Duration::from_millis(500));

    let input = Capture::open_frames("veth0p")?;
    let output = Capture::open_frames("out0")?;
    let socket = UdpSocket::bind("10.0.0.1:0")?;
    socket.set_multicast_ttl_v4(8)?;
    for _ in 0..5 {
        socket.send_to(&[0xA5; 200], "239.1.1.1:5001")?;
        thread::sleep(Duration::from_millis(10));
    }

    let sent = udp_to(
        &input.collect(Duration::from_millis(500)),
        [239, 1, 1, 1],
        5001,
    );
    assert!(!sent.is_empty(), "positive control: nothing seen on veth0p");
    assert!(
        sent.iter().all(|ip| !udp_checksum_ok(ip)),
        "precondition: the input checksum is unfinished (TX offload on veth0)"
    );

    let relayed = udp_to(
        &output.collect(Duration::from_secs(1)),
        [239, 1, 1, 1],
        5001,
    );
    assert_eq!(relayed.len(), sent.len(), "every datagram relayed");
    for ip in &relayed {
        assert!(udp_checksum_ok(ip), "relayed UDP checksum does not verify");
    }
    Ok(())
}

/// Given a VXLAN device with TX checksum offload sending over a veth, the
/// inner UDP checksum is the unfinished one. A Republish rule sends the
/// VXLAN payload on, and the inner checksum in its copy is finished.
#[tokio::test]
async fn republish_finishes_an_unfinished_inner_checksum() -> Result<()> {
    require_root!();
    let (_ns, _input, _output) = two_pairs().await?;
    ip(&[
        "link",
        "add",
        "vx0",
        "type",
        "vxlan",
        "id",
        "42",
        "dstport",
        "4789",
        "group",
        "239.1.1.1",
        "dev",
        "veth0",
        "ttl",
        "8",
    ])?;
    ip(&["addr", "add", "192.168.50.1/24", "dev", "vx0"])?;
    ip(&["link", "set", "vx0", "up"])?;

    let mut mcr = McrInstance::builder().interface("veth0p").core(0).start()?;
    mcr.add_rule("239.1.1.1:4789", vec!["239.2.2.2:4789:out0p"])?;
    thread::sleep(Duration::from_millis(500));

    let input = Capture::open_frames("veth0p")?;
    let output = Capture::open_frames("out0")?;
    let socket = UdpSocket::bind("192.168.50.1:0")?;
    socket.set_broadcast(true)?;
    for _ in 0..5 {
        socket.send_to(&[0x5A; 200], "192.168.50.255:9000")?;
        thread::sleep(Duration::from_millis(10));
    }

    // Outer IP + UDP (8) + VXLAN (8) + inner Ethernet (14), then the inner
    // IP datagram, when the inner frame is IPv4 UDP to port 9000.
    let inner = |outer: &Vec<u8>| -> Option<Vec<u8>> {
        let ihl = (outer[0] & 0x0f) as usize * 4;
        let frame = outer.get(ihl + 16..)?;
        let inner_ip = frame.get(14..)?;
        let inner_ihl = (inner_ip[0] & 0x0f) as usize * 4;
        (frame[12..14] == [0x08, 0x00]
            && inner_ip[9] == 17
            && inner_ip[inner_ihl + 2..inner_ihl + 4] == 9000u16.to_be_bytes())
        .then(|| inner_ip.to_vec())
    };

    let sent: Vec<_> = udp_to(
        &input.collect(Duration::from_millis(500)),
        [239, 1, 1, 1],
        4789,
    )
    .iter()
    .filter_map(inner)
    .collect();
    assert!(
        !sent.is_empty(),
        "positive control: no VXLAN seen on veth0p"
    );
    assert!(
        sent.iter().all(|ip| !udp_checksum_ok(ip)),
        "precondition: the inner checksum is unfinished (TX offload on vx0)"
    );

    let relayed: Vec<_> = udp_to(
        &output.collect(Duration::from_secs(1)),
        [239, 2, 2, 2],
        4789,
    )
    .iter()
    .filter_map(inner)
    .collect();
    assert_eq!(relayed.len(), sent.len(), "every datagram relayed");
    for ip in &relayed {
        assert!(
            udp_checksum_ok(ip),
            "relayed inner UDP checksum does not verify"
        );
    }
    Ok(())
}
