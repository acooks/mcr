// SPDX-License-Identifier: Apache-2.0 OR MIT
//! **Integration Tests: which wrapped datagrams a decap rule unwraps**
//!
//! A wrapper is a one-hop unicast UDP datagram addressed to the neighbour
//! that unwraps it. These tests send wrappers on a cleartext (Ethernet)
//! input and count the inner datagrams re-emitted on the decap rule's
//! output: one per wrapper addressed to this host, none for a wrapper in
//! transit to another host, and none for one the kernel would not deliver.
//! With two inputs, each wrapper is unwrapped by its own input's rule. The
//! listener's receive queue holds a burst that arrives while the worker is
//! stopped (counted as the namespace's `RcvbufErrors`). The listener
//! closes with its rule, and a rule on a port below 1024 unwraps.

use anyhow::{Context, Result};
use multicast_relay::{Response, SupervisorCommand, ENCAP_SHIM_MAGIC, ENCAP_SHIM_VERSION};
use std::net::Ipv4Addr;
use std::process::Command;
use std::thread;
use std::time::Duration;

use crate::common::packet::{inject_ipv4_frame, ipv4_dst, udp_datagram, Capture};
use crate::common::{ControlClient, McrInstance, NetworkNamespace, VethPair};

const PORT: u16 = 45000;
/// A port that only a process with CAP_NET_BIND_SERVICE can bind.
const LOW_PORT: u16 = 639;
const INNER_GROUP: Ipv4Addr = Ipv4Addr::new(239, 5, 5, 5);
const MARK: &[u8] = b"decap-paths-inner";

fn sysctl(key: &str, value: &str) -> Result<()> {
    let status = Command::new("sysctl")
        .args(["-qw", &format!("{key}={value}")])
        .status()?;
    anyhow::ensure!(status.success(), "sysctl {key}={value} failed");
    Ok(())
}

/// The MAC of `interface`, from `ip -br link` (a netns does not remount
/// /sys, so /sys/class/net shows the host's interfaces).
fn mac_of(interface: &str) -> Result<[u8; 6]> {
    let out = Command::new("ip")
        .args(["-br", "link", "show", interface])
        .output()?;
    let text = String::from_utf8(out.stdout)?;
    let field = text.split_whitespace().nth(2).context("no MAC field")?;
    let mut mac = [0u8; 6];
    for (b, part) in mac.iter_mut().zip(field.split(':')) {
        *b = u8::from_str_radix(part, 16)?;
    }
    Ok(mac)
}

/// in0 (no address) / in0p (10.0.0.2) carry the wrappers in; out0p
/// (10.0.1.2) / out0 carry the re-emitted inner datagrams out. mcrd runs on
/// in0p with a decap rule at PORT re-emitting on out0p.
async fn setup() -> Result<(NetworkNamespace, VethPair, VethPair, McrInstance, Capture)> {
    setup_with(McrInstance::builder()).await
}

async fn setup_with(
    builder: crate::common::McrInstanceBuilder,
) -> Result<(NetworkNamespace, VethPair, VethPair, McrInstance, Capture)> {
    let ns = NetworkNamespace::enter()?;
    ns.enable_loopback().await?;
    let input = VethPair::create("in0", "in0p").await?;
    input.set_addr("in0p", "10.0.0.2/24").await?.up().await?;
    let output = VethPair::create("out0", "out0p").await?;
    output.set_addr("out0p", "10.0.1.2/24").await?.up().await?;

    let mcr = builder.interface("in0p").core(0).start()?;
    thread::sleep(Duration::from_millis(300));
    let client = ControlClient::new(mcr.control_socket());
    let resp = client
        .send_command(SupervisorCommand::AddDecapRule {
            rule_id: String::new(),
            name: None,
            input_interface: "in0p".into(),
            port: PORT,
            outputs: vec!["out0p".into()],
        })
        .await?;
    anyhow::ensure!(
        !matches!(resp, Response::Error(_)),
        "AddDecapRule: {resp:?}"
    );
    thread::sleep(Duration::from_millis(500));
    let capture = Capture::open("out0")?;
    Ok((ns, input, output, mcr, capture))
}

/// A wrapper from `src` to `dst:PORT` whose inner datagram to the group
/// carries `payload`.
fn wrapper(src: Ipv4Addr, dst: Ipv4Addr, payload: &[u8]) -> Vec<u8> {
    wrapper_to(PORT, src, dst, payload)
}

/// A wrapper from `src` to `dst:port` whose inner datagram to the group
/// carries `payload`.
fn wrapper_to(port: u16, src: Ipv4Addr, dst: Ipv4Addr, payload: &[u8]) -> Vec<u8> {
    let inner = udp_datagram(Ipv4Addr::new(10, 9, 0, 1), INNER_GROUP, 6000, payload);
    let mut shim = ENCAP_SHIM_MAGIC.to_be_bytes().to_vec();
    shim.extend_from_slice(&[ENCAP_SHIM_VERSION, 0]);
    shim.extend_from_slice(&42u32.to_be_bytes());
    shim.extend_from_slice(&inner);
    udp_datagram(src, dst, port, &shim)
}

/// Send `n` wrappers from `src` to `dst:PORT` into in0p, addressed at L2 to
/// in0p, and count the inner datagrams that come out of out0p.
fn wrapped_through(capture: &Capture, src: Ipv4Addr, dst: Ipv4Addr, n: usize) -> Result<usize> {
    wrapped_through_to(PORT, capture, src, dst, n)
}

/// As [`wrapped_through`], with the wrappers sent to `port`.
fn wrapped_through_to(
    port: u16,
    capture: &Capture,
    src: Ipv4Addr,
    dst: Ipv4Addr,
    n: usize,
) -> Result<usize> {
    let wrapper = wrapper_to(port, src, dst, MARK);
    let mac = mac_of("in0p")?;
    for _ in 0..n {
        inject_ipv4_frame("in0", mac, &wrapper)?;
        thread::sleep(Duration::from_millis(20));
    }
    Ok(capture
        .collect(Duration::from_secs(1))
        .iter()
        .filter(|d| ipv4_dst(d) == INNER_GROUP && d.ends_with(MARK))
        .count())
}

/// Given wrappers addressed to this host on a cleartext input, each is
/// unwrapped once.
#[tokio::test]
async fn a_wrapper_addressed_here_is_unwrapped_once() -> Result<()> {
    require_root!();
    let (_ns, _i, _o, _mcr, capture) = setup().await?;
    let copies = wrapped_through(
        &capture,
        Ipv4Addr::new(10, 0, 0, 7),
        Ipv4Addr::new(10, 0, 0, 2),
        5,
    )?;
    assert_eq!(copies, 5, "one inner datagram per wrapper");
    Ok(())
}

/// Given this host forwarding, a wrapper addressed to another host passes
/// through and is not unwrapped here: that host unwraps it. Wrappers
/// addressed here, sent next, show the worker is unwrapping.
#[tokio::test]
async fn a_wrapper_in_transit_is_not_unwrapped() -> Result<()> {
    require_root!();
    let (_ns, _i, _o, _mcr, capture) = setup().await?;
    sysctl("net.ipv4.ip_forward", "1")?;
    let copies = wrapped_through(
        &capture,
        Ipv4Addr::new(10, 0, 0, 7),
        Ipv4Addr::new(10, 0, 1, 9),
        5,
    )?;
    assert_eq!(copies, 0, "the addressee unwraps it, not this host");
    let here = wrapped_through(
        &capture,
        Ipv4Addr::new(10, 0, 0, 7),
        Ipv4Addr::new(10, 0, 0, 2),
        5,
    )?;
    assert_eq!(here, 5, "positive control: wrappers addressed here");
    Ok(())
}

/// Given a wrapper from a source with no route back, it is unwrapped where
/// the kernel delivers it (reverse-path filtering off) and not where the
/// kernel drops it (strict, RFC 3704).
#[tokio::test]
async fn a_wrapper_the_kernel_drops_is_not_unwrapped() -> Result<()> {
    require_root!();
    let (_ns, _i, _o, _mcr, capture) = setup().await?;
    let src = Ipv4Addr::new(192, 0, 2, 7);
    let here = Ipv4Addr::new(10, 0, 0, 2);
    sysctl("net.ipv4.conf.all.rp_filter", "0")?;
    sysctl("net.ipv4.conf.in0p.rp_filter", "0")?;
    assert_eq!(wrapped_through(&capture, src, here, 5)?, 5, "delivered");
    sysctl("net.ipv4.conf.in0p.rp_filter", "1")?;
    assert_eq!(wrapped_through(&capture, src, here, 5)?, 0, "dropped");
    Ok(())
}

/// Given a decap rule that is added again with another port, only wrappers to
/// the new port are unwrapped, and the listener of the old port is closed.
#[tokio::test]
async fn a_decap_rule_with_a_new_port_leaves_the_old_port() -> Result<()> {
    require_root!();
    let (_ns, _i, _o, mcr, capture) = setup().await?;
    let client = ControlClient::new(mcr.control_socket());
    let move_to = |port| {
        client.send_command(SupervisorCommand::AddDecapRule {
            rule_id: "moves".into(),
            name: None,
            input_interface: "in0p".into(),
            port,
            outputs: vec!["out0p".into()],
        })
    };
    let from = Ipv4Addr::new(10, 0, 0, 7);
    let here = Ipv4Addr::new(10, 0, 0, 2);
    // The first replaces the rule of `setup`, which has the same port.
    for (port, old) in [(PORT, LOW_PORT), (LOW_PORT, PORT), (PORT, LOW_PORT)] {
        let reply = move_to(port).await?;
        assert!(matches!(reply, Response::Success(_)), "{reply:?}");
        assert_eq!(wrapped_through_to(port, &capture, from, here, 5)?, 5);
        assert_eq!(wrapped_through_to(old, &capture, from, here, 5)?, 0);
        assert!(listener_column(old, 7).is_err(), "port {old} is still open");
    }
    Ok(())
}

/// Datagrams this thread's namespace dropped on a full UDP receive buffer
/// (`RcvbufErrors` on the `Udp:` lines of `/proc/net/snmp`).
fn udp_rcvbuf_errors() -> Result<u64> {
    let snmp = std::fs::read_to_string("/proc/thread-self/net/snmp")?;
    let mut rows = snmp.lines().filter(|l| l.starts_with("Udp: "));
    let (header, values) = (
        rows.next().context("Udp header")?,
        rows.next().context("Udp values")?,
    );
    let (_, v) = header
        .split_whitespace()
        .zip(values.split_whitespace())
        .find(|(k, _)| *k == "RcvbufErrors")
        .context("RcvbufErrors column")?;
    Ok(v.parse()?)
}

/// Given the worker off its CPU (stopped) while a back-to-back burst of
/// 500 full-size wrappers arrives (about 5 ms of a 1 Gbit/s link), the
/// decap listener holds the burst until the worker runs again: the
/// namespace drops none on a full receive buffer. The kernel's default
/// queue holds about 90 such frames. The burst is below a full 10 ms stall
/// at line rate (about 960 frames), and the expectation moves if the
/// worker's receive-queue size is re-derived. The worker's own count shows
/// it unwrapped all 500.
///
/// Where `net.core.rmem_max` is below the queue size (212992 before Linux
/// 6.18), only a forced size holds the burst, and forcing needs the
/// privileges the worker drops. This host's `rmem_max` may hide an unforced
/// size, so the listener's creating uid stands in: 0 means the supervisor
/// created it, not the worker, which runs as `nobody`.
#[tokio::test]
async fn the_decap_listener_holds_a_burst_that_arrives_while_the_worker_is_stopped() -> Result<()> {
    require_root!();
    let (_ns, _i, _o, mcr, _capture) =
        setup_with(McrInstance::builder().env("MCR_STATS_INTERVAL_MS", "200")).await?;
    assert_eq!(
        listener_column(PORT, 7)?,
        0,
        "the supervisor created the listener"
    );
    let client = ControlClient::new(mcr.control_socket());
    let pid = client
        .list_workers()
        .await?
        .into_iter()
        .find(|w| w.interface.as_deref() == Some("in0p"))
        .map(|w| w.pid)
        .context("no worker for in0p")?;

    let wrapper = wrapper(
        Ipv4Addr::new(10, 0, 0, 7),
        Ipv4Addr::new(10, 0, 0, 2),
        &[MARK, &[0u8; 1200]].concat(),
    );
    let mac = mac_of("in0p")?;

    let before = udp_rcvbuf_errors()?;
    anyhow::ensure!(
        // SAFETY: `kill` takes no pointers. The PID is that of a worker of this test.
        unsafe { libc::kill(pid as i32, libc::SIGSTOP) } == 0,
        "SIGSTOP"
    );
    for _ in 0..500 {
        inject_ipv4_frame("in0", mac, &wrapper)?;
    }
    // Read once the count has settled: the veth backlog may still be
    // delivering while the worker is stopped.
    let mut dropped = udp_rcvbuf_errors()? - before;
    loop {
        thread::sleep(Duration::from_millis(100));
        let now = udp_rcvbuf_errors()? - before;
        if now == dropped {
            break;
        }
        dropped = now;
    }
    anyhow::ensure!(
        // SAFETY: as above.
        unsafe { libc::kill(pid as i32, libc::SIGCONT) } == 0,
        "SIGCONT"
    );

    thread::sleep(Duration::from_secs(1));
    assert_eq!(
        dropped, 0,
        "wrappers dropped on the decap listener's full buffer"
    );
    assert_eq!(
        logged_decap_count(&mcr, "in0p")?,
        500,
        "the worker unwrapped every wrapper after it resumed"
    );
    Ok(())
}

/// Send `n` wrappers carrying `mark` into `link` (its peer `peer` at
/// `dst`), back to back.
fn send_wrappers(link: &str, peer: &str, dst: Ipv4Addr, mark: &[u8], n: usize) -> Result<()> {
    let wrapper = wrapper(Ipv4Addr::new(10, 0, 0, 7), dst, mark);
    let mac = mac_of(peer)?;
    for _ in 0..n {
        inject_ipv4_frame(link, mac, &wrapper)?;
        thread::sleep(Duration::from_millis(20));
    }
    Ok(())
}

/// Given two inputs, each with a decap rule re-emitting on its own output,
/// a wrapper is unwrapped by the rule of the input it arrived on: each
/// output carries only its own input's wrappers.
#[tokio::test]
async fn a_wrapper_is_unwrapped_by_the_rule_of_the_input_it_arrived_on() -> Result<()> {
    require_root!();
    let ns = NetworkNamespace::enter()?;
    ns.enable_loopback().await?;
    let mut links = Vec::new();
    for (a, b, addr) in [
        ("in0", "in0p", "10.0.0.2/24"),
        ("in1", "in1p", "10.0.2.2/24"),
        ("out0", "out0p", "10.0.1.2/24"),
        ("out1", "out1p", "10.0.3.2/24"),
    ] {
        let pair = VethPair::create(a, b).await?;
        pair.set_addr(b, addr).await?.up().await?;
        links.push(pair);
    }
    let mcr = McrInstance::builder().interface("in0p").core(0).start()?;
    thread::sleep(Duration::from_millis(300));
    let client = ControlClient::new(mcr.control_socket());
    for (input, output) in [("in0p", "out0p"), ("in1p", "out1p")] {
        let resp = client
            .send_command(SupervisorCommand::AddDecapRule {
                rule_id: String::new(),
                name: None,
                input_interface: input.into(),
                port: PORT,
                outputs: vec![output.into()],
            })
            .await?;
        anyhow::ensure!(
            !matches!(resp, Response::Error(_)),
            "AddDecapRule {input}: {resp:?}"
        );
    }
    thread::sleep(Duration::from_millis(800));
    let out0 = Capture::open("out0")?;
    let out1 = Capture::open("out1")?;

    send_wrappers("in0", "in0p", Ipv4Addr::new(10, 0, 0, 2), b"via-in0", 5)?;
    send_wrappers("in1", "in1p", Ipv4Addr::new(10, 0, 2, 2), b"via-in1", 5)?;
    let on0 = out0.collect(Duration::from_secs(1));
    let on1 = out1.collect(Duration::from_secs(1));
    let tally = |frames: &[Vec<u8>], mark: &[u8]| {
        frames
            .iter()
            .filter(|d| ipv4_dst(d) == INNER_GROUP && d.ends_with(mark))
            .count()
    };
    assert_eq!(
        (tally(&on0, b"via-in0"), tally(&on0, b"via-in1")),
        (5, 0),
        "out0p carries in0p's wrappers only"
    );
    assert_eq!(
        (tally(&on1, b"via-in1"), tally(&on1, b"via-in0")),
        (5, 0),
        "out1p carries in1p's wrappers only"
    );
    drop(links);
    Ok(())
}

/// Column `column` of the UDP socket bound to `port` in this thread's
/// namespace, from `/proc/net/udp` (7 is the creating uid, 9 the inode).
fn listener_column(port: u16, column: usize) -> Result<u64> {
    let table = std::fs::read_to_string("/proc/thread-self/net/udp")?;
    let port_hex = format!(":{port:04X}");
    table
        .lines()
        .skip(1)
        .map(|l| l.split_whitespace().collect::<Vec<_>>())
        .find(|f| f.len() > 9 && f[1].ends_with(&port_hex))
        .context("no listener on the port")?[column]
        .parse()
        .context("column")
}

fn listener_inode(port: u16) -> Result<u64> {
    listener_column(port, 9)
}

/// The last `decap=` count the worker on `interface` logged.
fn logged_decap_count(mcr: &McrInstance, interface: &str) -> Result<u64> {
    let log = std::fs::read_to_string(mcr.log_path())?;
    let prefix = format!("[STATS:ENCAP] if={interface} ");
    let line = log
        .lines()
        .rev()
        .find_map(|l| l.find(&prefix).map(|i| &l[i..]))
        .context("no [STATS:ENCAP] line")?;
    line.split_whitespace()
        .find_map(|f| f.strip_prefix("decap="))
        .context("no decap= field")?
        .parse()
        .context("decap count")
}

/// Given a decap rule removed, its listener closes with it and frees the
/// port. Given a rule on a port below 1024 added next, it unwraps: the
/// supervisor binds the port, which the worker cannot.
#[tokio::test]
async fn a_decap_listener_closes_with_its_rule_and_a_port_below_1024_unwraps() -> Result<()> {
    require_root!();
    let (_ns, _i, _o, mcr, capture) = setup().await?;
    let client = ControlClient::new(mcr.control_socket());
    listener_inode(PORT)?;
    let rule = client
        .list_rules()
        .await?
        .into_iter()
        .find(|r| matches!(r.egress, multicast_relay::EgressMode::Decap))
        .context("decap rule")?;
    client.remove_rule(&rule.rule_id).await?;
    thread::sleep(Duration::from_millis(300));
    assert!(
        listener_inode(PORT).is_err(),
        "the listener closed with its rule"
    );

    let resp = client
        .send_command(SupervisorCommand::AddDecapRule {
            rule_id: String::new(),
            name: None,
            input_interface: "in0p".into(),
            port: LOW_PORT,
            outputs: vec!["out0p".into()],
        })
        .await?;
    anyhow::ensure!(
        !matches!(resp, Response::Error(_)),
        "AddDecapRule: {resp:?}"
    );
    thread::sleep(Duration::from_millis(500));

    let copies = wrapped_through_to(
        LOW_PORT,
        &capture,
        Ipv4Addr::new(10, 0, 0, 7),
        Ipv4Addr::new(10, 0, 0, 2),
        5,
    )?;
    assert_eq!(copies, 5, "the rule on port {LOW_PORT} unwraps");
    Ok(())
}
