// SPDX-License-Identifier: Apache-2.0 OR MIT
use anyhow::Result;

// Non-privileged tests can go here at the top level.

mod privileged {
    use super::*;
    use crate::common::{McrInstance, NetworkNamespace, VethPair};
    use std::thread;
    use std::time::Duration;

    #[tokio::test]
    async fn test_single_hop_1000_packets() -> Result<()> {
        require_root!();
        println!("\n=== Test: Single-hop forwarding with 1000 packets ===\n");

        // Enter isolated network namespace
        let _ns = NetworkNamespace::enter()?;
        _ns.enable_loopback().await?;

        // Create veth pair
        let _veth = VethPair::create("veth0", "veth0p")
            .await?
            .set_addr("veth0", "10.0.0.1/24")
            .await?
            .set_addr("veth0p", "10.0.0.2/24")
            .await?
            .up()
            .await?;

        println!("Network setup complete");

        // Start MCR instance
        let mut mcr = McrInstance::builder().interface("veth0p").core(0).start()?;
        println!("MCR started, log: {:?}", mcr.log_path());

        // Add forwarding rule: 239.1.1.1:5001 -> 239.2.2.2:5002:lo
        mcr.add_rule("239.1.1.1:5001", vec!["239.2.2.2:5002:lo"])?;
        println!("Rule added");

        // Send 1000 packets
        println!("Sending 1000 packets...");
        crate::common::traffic::send_packets("10.0.0.1", "239.1.1.1", 5001, 1000)?;

        // Wait for packets to be processed
        println!("Waiting for pipeline to drain...");
        thread::sleep(Duration::from_secs(3));

        // Shutdown and get stats
        println!("Shutting down MCR...");
        let stats = mcr.shutdown_and_get_stats()?;

        // Validate results
        println!("\n=== Results ===");
        println!(
            "Ingress: recv={} matched={} egr_sent={} filtered={} no_match={} buf_exhaust={}",
            stats.ingress.recv,
            stats.ingress.matched,
            stats.ingress.egr_sent,
            stats.ingress.filtered,
            stats.ingress.no_match,
            stats.ingress.buf_exhaust
        );
        println!(
            "Egress: sent={} submitted={} ch_recv={} errors={} bytes={}",
            stats.egress.sent,
            stats.egress.submitted,
            stats.egress.ch_recv,
            stats.egress.errors,
            stats.egress.bytes
        );

        // Validate packet matching - should receive close to 1000 packets
        // (some OS-level packet loss is acceptable under load, but not orders of magnitude)
        assert!(
            stats.ingress.matched >= 900,
            "Should match at least 90% of 1000 packets, got {}",
            stats.ingress.matched
        );

        // Validate 1:1 forwarding through the pipeline
        assert_eq!(
            stats.ingress.matched, stats.ingress.egr_sent,
            "Ingress matched ({}) should equal egr_sent ({})",
            stats.ingress.matched, stats.ingress.egr_sent
        );

        assert_eq!(
            stats.egress.ch_recv, stats.ingress.egr_sent,
            "Egress ch_recv ({}) should equal ingress egr_sent ({})",
            stats.egress.ch_recv, stats.ingress.egr_sent
        );

        assert_eq!(
            stats.egress.sent, stats.egress.ch_recv,
            "Egress sent ({}) should equal ch_recv ({})",
            stats.egress.sent, stats.egress.ch_recv
        );

        assert_eq!(
            stats.egress.sent, stats.egress.submitted,
            "Egress sent ({}) should equal submitted ({})",
            stats.egress.sent, stats.egress.submitted
        );

        // Validate no errors
        assert_eq!(
            stats.ingress.buf_exhaust, 0,
            "Should have no buffer exhaustion"
        );
        assert_eq!(stats.egress.errors, 0, "Should have no egress errors");

        println!("\n=== ✅ Test passed ===\n");

        Ok(())
    }

    /// Test: Single packet forwarding (edge case - minimum traffic)
    ///
    /// Verifies that even a single packet is correctly forwarded through
    /// the entire pipeline without loss.
    #[tokio::test]
    async fn test_single_packet_forwarding() -> Result<()> {
        require_root!();
        println!("\n=== Test: Single packet forwarding ===\n");

        let _ns = NetworkNamespace::enter()?;
        _ns.enable_loopback().await?;

        let _veth = VethPair::create("veth0", "veth0p")
            .await?
            .set_addr("veth0", "10.0.0.1/24")
            .await?
            .set_addr("veth0p", "10.0.0.2/24")
            .await?
            .up()
            .await?;

        let mut mcr = McrInstance::builder().interface("veth0p").core(0).start()?;
        mcr.add_rule("239.1.1.1:5001", vec!["239.2.2.2:5002:lo"])?;

        // Send exactly 1 packet
        crate::common::traffic::send_packets_with_options(
            "10.0.0.1",
            "239.1.1.1",
            5001,
            1,
            100,
            1,
        )?;

        thread::sleep(Duration::from_secs(2));

        let stats = mcr.shutdown_and_get_stats()?;

        println!(
            "Ingress: matched={} egr_sent={}",
            stats.ingress.matched, stats.ingress.egr_sent
        );
        println!(
            "Egress: sent={} ch_recv={}",
            stats.egress.sent, stats.egress.ch_recv
        );

        // Must match exactly 1 packet
        assert_eq!(
            stats.ingress.matched, 1,
            "Should match exactly 1 packet, got {}",
            stats.ingress.matched
        );

        // Validate 1:1 forwarding
        assert_eq!(stats.ingress.matched, stats.ingress.egr_sent);
        assert_eq!(stats.egress.ch_recv, stats.ingress.egr_sent);
        assert_eq!(stats.egress.sent, stats.egress.ch_recv);

        // No errors
        assert_eq!(stats.ingress.buf_exhaust, 0);
        assert_eq!(stats.egress.errors, 0);

        println!("\n=== ✅ Test passed ===\n");
        Ok(())
    }

    /// Test: Large packet forwarding (near MTU size)
    ///
    /// Verifies that packets close to the MTU size (1500 bytes for Ethernet)
    /// are correctly forwarded without fragmentation issues.
    #[tokio::test]
    async fn test_large_packet_forwarding() -> Result<()> {
        require_root!();
        println!("\n=== Test: Large packet forwarding (1400 byte payload) ===\n");

        let _ns = NetworkNamespace::enter()?;
        _ns.enable_loopback().await?;

        let _veth = VethPair::create("veth0", "veth0p")
            .await?
            .set_addr("veth0", "10.0.0.1/24")
            .await?
            .set_addr("veth0p", "10.0.0.2/24")
            .await?
            .up()
            .await?;

        let mut mcr = McrInstance::builder().interface("veth0p").core(0).start()?;
        mcr.add_rule("239.1.1.1:5001", vec!["239.2.2.2:5002:lo"])?;

        // Send 100 large packets (1400 byte payload, close to MTU)
        crate::common::traffic::send_packets_with_options(
            "10.0.0.1",
            "239.1.1.1",
            5001,
            100,
            1400,
            100,
        )?;

        thread::sleep(Duration::from_secs(2));

        let stats = mcr.shutdown_and_get_stats()?;

        println!(
            "Ingress: matched={} egr_sent={} bytes={}",
            stats.ingress.matched, stats.ingress.egr_sent, stats.egress.bytes
        );

        // Should match all 100 packets
        assert!(
            stats.ingress.matched >= 95,
            "Should match at least 95 of 100 large packets, got {}",
            stats.ingress.matched
        );

        // Validate 1:1 forwarding
        assert_eq!(stats.ingress.matched, stats.ingress.egr_sent);
        assert_eq!(stats.egress.ch_recv, stats.ingress.egr_sent);
        assert_eq!(stats.egress.sent, stats.egress.ch_recv);

        // Verify byte count (each packet should be ~1400 bytes payload)
        let expected_bytes = stats.egress.sent * 1400;
        assert!(
            stats.egress.bytes >= expected_bytes * 9 / 10,
            "Byte count should be close to {} (got {})",
            expected_bytes,
            stats.egress.bytes
        );

        // No errors
        assert_eq!(stats.ingress.buf_exhaust, 0);
        assert_eq!(stats.egress.errors, 0);

        println!("\n=== ✅ Test passed ===\n");
        Ok(())
    }

    /// Given datagrams larger than the input link's MTU, the worker counts
    /// every IPv4 fragment it drops as a fragment, not with ARP and IPv6.
    ///
    /// Each 3000-byte payload is 3008 bytes of IP payload. With the veth's
    /// 1500-byte MTU (1480 bytes of fragment data per packet, RFC 791) that is
    /// three fragments: 1480, 1480 and 48 bytes.
    #[tokio::test]
    async fn test_dropped_fragments_are_counted_as_fragments() -> Result<()> {
        require_root!();

        let _ns = NetworkNamespace::enter()?;
        _ns.enable_loopback().await?;

        let _veth = VethPair::create("veth0", "veth0p")
            .await?
            .set_addr("veth0", "10.0.0.1/24")
            .await?
            .set_addr("veth0p", "10.0.0.2/24")
            .await?
            .up()
            .await?;

        let mut mcr = McrInstance::builder().interface("veth0p").core(0).start()?;
        mcr.add_rule("239.1.1.1:5001", vec!["239.2.2.2:5002:lo"])?;

        crate::common::traffic::send_packets_with_options(
            "10.0.0.1",
            "239.1.1.1",
            5001,
            5,
            3000,
            100,
        )?;
        thread::sleep(Duration::from_secs(2));

        let log_path = mcr.log_path().to_path_buf();
        let stats = mcr.shutdown_and_get_stats()?;
        let log = std::fs::read_to_string(log_path)?;
        let fragments: u64 = regex::Regex::new(r"\[STATS:Drop FINAL\] total: fragments=(\d+)")?
            .captures_iter(&log)
            .last()
            .map(|c| c[1].parse().unwrap())
            .expect("no [STATS:Drop FINAL] line");

        assert_eq!(fragments, 15);
        assert_eq!(stats.ingress.matched, 0);
        Ok(())
    }

    /// Given a worker that receives a burst and then nothing at all, the
    /// burst's counts still reach the supervisor within a stats interval.
    /// IPv6 is off on both ends so no neighbour or listener traffic arrives
    /// after the burst to carry the report.
    #[tokio::test]
    async fn test_worker_stats_report_after_traffic_stops() -> Result<()> {
        require_root!();

        let _ns = NetworkNamespace::enter()?;
        _ns.enable_loopback().await?;
        let veth = VethPair::create("veth0", "veth0p").await?;
        for interface in ["veth0", "veth0p"] {
            std::fs::write(
                format!("/proc/sys/net/ipv6/conf/{interface}/disable_ipv6"),
                "1",
            )?;
        }
        veth.set_addr("veth0", "10.0.0.1/24")
            .await?
            .set_addr("veth0p", "10.0.0.2/24")
            .await?
            .up()
            .await?;

        let mut mcr = McrInstance::builder()
            .interface("veth0p")
            .core(0)
            .env("MCR_STATS_INTERVAL_MS", "100")
            .start()?;
        mcr.add_rule("239.1.1.1:5001", vec!["239.2.2.2:5002:lo"])?;
        thread::sleep(Duration::from_millis(500));

        // Seven datagrams 10 ms apart: the burst ends inside one interval.
        crate::common::traffic::send_packets_with_options(
            "10.0.0.1",
            "239.9.9.9",
            5009,
            7,
            100,
            100,
        )?;
        thread::sleep(Duration::from_secs(1));

        let client = crate::common::ControlClient::new(mcr.control_socket());
        let rows = match client
            .send_command(multicast_relay::SupervisorCommand::GetWorkerStats)
            .await?
        {
            multicast_relay::Response::WorkerStats(rows) => rows,
            other => anyhow::bail!("unexpected response: {:?}", other),
        };
        let counters = &rows
            .iter()
            .find(|r| r.interface.as_deref() == Some("veth0p"))
            .expect("no worker row for veth0p")
            .counters;
        assert_eq!(counters.rules_not_matched, 7);
        Ok(())
    }

    /// Given traffic that matched a rule, traffic that matched none, and
    /// fragments, `GetWorkerStats` reports each in its own counter for the
    /// input interface's worker. A flow row appears only for relayed traffic,
    /// so `GetStats` alone cannot tell the latter two from silence.
    #[tokio::test]
    async fn test_worker_stats_separate_matched_unmatched_and_fragments() -> Result<()> {
        require_root!();

        let _ns = NetworkNamespace::enter()?;
        _ns.enable_loopback().await?;

        let _veth = VethPair::create("veth0", "veth0p")
            .await?
            .set_addr("veth0", "10.0.0.1/24")
            .await?
            .set_addr("veth0p", "10.0.0.2/24")
            .await?
            .up()
            .await?;

        let mut mcr = McrInstance::builder()
            .interface("veth0p")
            .core(0)
            .env("MCR_STATS_INTERVAL_MS", "100")
            .start()?;
        mcr.add_rule("239.1.1.1:5001", vec!["239.2.2.2:5002:lo"])?;

        use crate::common::traffic::send_packets_with_options as send;
        send("10.0.0.1", "239.1.1.1", 5001, 20, 100, 100)?; // matches the rule
        send("10.0.0.1", "239.9.9.9", 5009, 7, 100, 100)?; // matches no rule
        send("10.0.0.1", "239.1.1.1", 5001, 2, 3000, 100)?; // 3 fragments each
        thread::sleep(Duration::from_secs(2));

        let client = crate::common::ControlClient::new(mcr.control_socket());
        let rows = match client
            .send_command(multicast_relay::SupervisorCommand::GetWorkerStats)
            .await?
        {
            multicast_relay::Response::WorkerStats(rows) => rows,
            other => anyhow::bail!("unexpected response: {:?}", other),
        };
        let counters = &rows
            .iter()
            .find(|r| r.interface.as_deref() == Some("veth0p"))
            .expect("no worker row for veth0p")
            .counters;

        assert_eq!(counters.rules_matched, 20);
        assert_eq!(counters.rules_not_matched, 7);
        assert_eq!(counters.fragments_dropped, 6);
        Ok(())
    }

    /// Given a Forward rule whose output names another group, the packet
    /// goes out unchanged (IP destination 239.1.1.1), so its Ethernet
    /// destination is 239.1.1.1's MAC, not the output group's.
    ///
    /// Authority: RFC 1112 §6.4: an IP multicast datagram's Ethernet
    /// destination is 01-00-5E plus the low 23 bits of its IP destination.
    #[tokio::test]
    async fn test_forward_frame_mac_follows_its_ip_destination() -> Result<()> {
        use crate::common::packet::{multicast_mac, Capture};
        require_root!();

        let _ns = NetworkNamespace::enter()?;
        _ns.enable_loopback().await?;
        let _veth_in = VethPair::create("veth0", "veth0p")
            .await?
            .set_addr("veth0", "10.0.0.1/24")
            .await?
            .set_addr("veth0p", "10.0.0.2/24")
            .await?
            .up()
            .await?;
        let _veth_out = VethPair::create("out0", "out0p")
            .await?
            .set_addr("out0", "10.0.1.1/24")
            .await?
            .set_addr("out0p", "10.0.1.2/24")
            .await?
            .up()
            .await?;

        let mut mcr = McrInstance::builder().interface("veth0p").core(0).start()?;
        mcr.add_rule_forward("239.1.1.1:5001", vec!["239.2.2.2:5001:out0p"], "preserve")?;
        thread::sleep(Duration::from_millis(500));

        let capture = Capture::open_frames("out0")?;
        crate::common::traffic::send_packets_with_options(
            "10.0.0.1",
            "239.1.1.1",
            5001,
            5,
            100,
            100,
        )?;
        let group = "239.1.1.1".parse().unwrap();
        let frames = capture.collect(Duration::from_secs(2));
        let forwarded: Vec<_> = frames
            .iter()
            .filter(|f| f.len() >= 34 && f[12..14] == [0x08, 0x00] && f[30..34] == [239, 1, 1, 1])
            .collect();
        assert!(
            !forwarded.is_empty(),
            "positive control: nothing forwarded to out0p"
        );
        for frame in forwarded {
            assert_eq!(frame[0..6], multicast_mac(group));
        }
        Ok(())
    }
}
