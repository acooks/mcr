// SPDX-License-Identifier: Apache-2.0 OR MIT
//! An input has one rule. A new rule for the input replaces the rule that was
//! there, in the supervisor as in the workers, although its ID is different. A
//! rule that gets a new input leaves the old one.

use std::net::Ipv4Addr;
use std::time::Duration;

use anyhow::{Context, Result};
use tokio::time::sleep;

use crate::common::packet::{inject_multicast, ipv4_dst, udp_datagram, Capture};
use crate::common::{McrInstance, NetworkNamespace, VethPair};

const GROUP: Ipv4Addr = Ipv4Addr::new(239, 1, 1, 1);
const PORT: u16 = 5001;
const COUNT: usize = 20;

/// Send COUNT packets into in0. Returns how many arrive behind out0 and out1.
fn relayed() -> Result<[usize; 2]> {
    relayed_from("in0p", PORT)
}

/// The same for packets to `port` that go into `from`
fn relayed_from(from: &str, port: u16) -> Result<[usize; 2]> {
    let captures = [Capture::open("out0p")?, Capture::open("out1p")?];
    let sender = Ipv4Addr::new(10, 9, 3, 7);
    for _ in 0..COUNT {
        inject_multicast(from, &udp_datagram(sender, GROUP, port, b"feed"))?;
        std::thread::sleep(Duration::from_millis(2));
    }
    Ok(captures.map(|capture| {
        let seen = capture.collect(Duration::from_millis(300));
        seen.iter().filter(|d| ipv4_dst(d) == GROUP).count()
    }))
}

/// Links in0, in1, out0 and out1, each with its other end (in0p, ...)
async fn network() -> Result<(NetworkNamespace, Vec<VethPair>)> {
    let ns = NetworkNamespace::enter()?;
    ns.enable_loopback().await?;
    let mut links = Vec::new();
    for (name, address) in [
        ("in0", "10.9.3.1/24"),
        ("in1", "10.9.6.1/24"),
        ("out0", "10.9.4.1/24"),
        ("out1", "10.9.5.1/24"),
    ] {
        let link = VethPair::create(name, &format!("{name}p")).await?;
        link.set_addr(name, address).await?.up().await?;
        links.push(link);
    }
    Ok((ns, links))
}

/// Given rule `x`, when it is added again with another port and then with
/// another input interface: at each reply only the new input is relayed, and
/// nothing is relayed after the rule is removed.
#[tokio::test]
async fn a_rule_with_a_new_input_leaves_the_old_input() -> Result<()> {
    require_root!();
    let _network = network().await?;
    let mcr = McrInstance::builder()
        .interface("in0")
        .num_workers(1)
        .start_async()
        .await?;
    let add = |interface: &str, port: &str, output: &str| {
        let mut args = vec!["add", "--rule-id", "x", "--input-interface", interface];
        args.extend(["--input-group", "239.1.1.1", "--input-port", port]);
        let output = format!("{GROUP}:{PORT}:{output}");
        args.extend(["--outputs", &output]);
        mcr.run_mcrctl(&args)
    };

    add("in0", "5001", "out0")?;
    assert_eq!(relayed_from("in0p", 5001)?, [COUNT, 0]);

    add("in0", "5002", "out1")?;
    assert_eq!(relayed_from("in0p", 5001)?, [0, 0]);
    assert_eq!(relayed_from("in0p", 5002)?, [0, COUNT]);

    add("in1", "5002", "out0")?;
    assert_eq!(relayed_from("in0p", 5002)?, [0, 0]);
    assert_eq!(relayed_from("in1p", 5002)?, [COUNT, 0]);

    mcr.run_mcrctl(&["remove", "--rule-id", "x"])?;
    sleep(Duration::from_millis(200)).await;
    assert_eq!(relayed_from("in1p", 5002)?, [0, 0]);
    Ok(())
}

/// Given rule `one` to out0, when rule `two` for the same input goes to out1:
/// the reply names `one`, only `two` is in the list and in use, the removal
/// of `one` changes nothing, `two` is in use after each worker restart, and
/// the configuration can be saved.
#[tokio::test]
async fn a_rule_with_another_id_replaces_the_rule_of_the_input() -> Result<()> {
    require_root!();
    let _network = network().await?;
    let mcr = McrInstance::builder()
        .interface("in0")
        .num_workers(1)
        .start_async()
        .await?;
    let add = |id: &str, output: &str| {
        let mut args = vec!["add", "--rule-id", id, "--input-interface", "in0"];
        args.extend(["--input-group", "239.1.1.1", "--input-port", "5001"]);
        let output = format!("{GROUP}:{PORT}:{output}");
        args.extend(["--outputs", &output]);
        mcr.run_mcrctl(&args)
    };
    let list = || -> Result<Vec<String>> {
        let reply: serde_json::Value = serde_json::from_str(&mcr.run_mcrctl(&["list"])?)?;
        let rules = reply["Rules"].as_array().context("Rules")?;
        Ok(rules.iter().map(|r| r["rule_id"].to_string()).collect())
    };

    add("one", "out0")?;
    assert_eq!(relayed()?, [COUNT, 0]);

    let reply = add("two", "out1")?;
    assert!(reply.contains("It replaces rule one"), "{reply}");
    assert_eq!(list()?, ["\"two\""]);
    assert_eq!(relayed()?, [0, COUNT]);

    // How a feed moves to a rule with a new ID
    mcr.run_mcrctl(&["remove", "--rule-id", "one"])?;
    sleep(Duration::from_millis(200)).await;
    assert_eq!(relayed()?, [0, COUNT]);

    // With both rules in the supervisor, chance selected one at each restart.
    for _ in 0..4 {
        kill_worker(&mcr).await?;
        assert_eq!(relayed()?, [0, COUNT], "after a worker restart");
    }

    let file = tempfile::NamedTempFile::new()?;
    let path = file.path().to_str().context("path")?;
    mcr.run_mcrctl(&["config", "save", "--file", path])?;

    mcr.run_mcrctl(&["remove", "--rule-id", "two"])?;
    sleep(Duration::from_millis(200)).await;
    assert!(list()?.is_empty());
    assert_eq!(relayed()?, [0, 0]);
    Ok(())
}

/// Kill the worker of in0 and wait until another one runs.
async fn kill_worker(mcr: &McrInstance) -> Result<()> {
    let running = || -> Result<Option<i32>> {
        let reply: serde_json::Value = serde_json::from_str(&mcr.run_mcrctl(&["list-workers"])?)?;
        let workers = reply["Workers"].as_array().context("Workers")?;
        let worker = workers.iter().find(|w| w["status"] == "Running");
        // A worker that starts has PID 0.
        Ok(worker
            .and_then(|w| w["pid"].as_i64())
            .filter(|pid| *pid > 1)
            .map(|pid| pid as i32))
    };
    let old = running()?.context("no worker runs")?;
    nix::sys::signal::kill(
        nix::unistd::Pid::from_raw(old),
        nix::sys::signal::Signal::SIGKILL,
    )?;
    for _ in 0..100 {
        sleep(Duration::from_millis(100)).await;
        if running()?.is_some_and(|pid| pid != old) {
            // It gets its rules after it starts.
            sleep(Duration::from_millis(500)).await;
            return Ok(());
        }
    }
    anyhow::bail!("no new worker after 10 s")
}
