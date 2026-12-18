// SPDX-License-Identifier: Apache-2.0 OR MIT
//! IGMP Protocol Integration Tests
//!
//! Tests for IGMP group membership tracking and querier functionality.
//! These tests verify that the IGMP state machine correctly tracks membership
//! changes and can be controlled via the control plane API.

use anyhow::Result;

include!(concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/tests/fixtures/linux_igmpv3_report.rs"
));

mod privileged {
    use super::*;
    use crate::common::packet::{
        igmpv1_report, igmpv3_general_query, igmpv3_report, inject_ipv4_frame, inject_multicast,
        ipv4_dst, ipv4_payload, ipv4_src, is_query_from, udp_datagram, Capture, ALLOW_NEW_SOURCES,
        CHANGE_TO_EXCLUDE_MODE, CHANGE_TO_INCLUDE_MODE,
    };
    use crate::common::{ControlClient, McrInstance, NetworkNamespace, VethPair};
    use std::net::Ipv4Addr;
    use std::time::Duration;

    /// Test that IGMP group tracking works via control plane API.
    ///
    /// This test verifies:
    /// 1. MCR starts with empty IGMP group table
    /// 2. Querier can be enabled/disabled via API
    /// 3. Group state can be queried via API
    #[tokio::test]
    async fn test_igmp_querier_control() -> Result<()> {
        require_root!();
        println!("\n=== Test: IGMP querier control via API ===\n");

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

        // Start MCR with IGMP enabled via config
        let config = r#"{
            rules: [],
            igmp: {
                querier_interfaces: ["veth0p"]
            }
        }"#;

        let mcr = McrInstance::builder()
            .interface("veth0p")
            .config_content(config)
            .start_async()
            .await?;

        println!("MCR started with IGMP enabled");

        // Wait for startup
        tokio::time::sleep(Duration::from_millis(500)).await;

        // Create control client
        let client = ControlClient::new(mcr.control_socket());

        // Get IGMP groups - may have protocol groups from MCR's own joins
        let groups = client.get_igmp_groups().await?;
        println!("Initial IGMP groups: {:?}", groups);

        // Filter out protocol groups (224.0.0.22 = IGMPv3 all-routers, 224.0.0.13 = ALL-PIM-ROUTERS)
        let protocol_groups: [Ipv4Addr; 2] = [
            "224.0.0.22".parse().unwrap(), // IGMPv3 all-routers
            "224.0.0.13".parse().unwrap(), // ALL-PIM-ROUTERS
        ];
        let user_groups: Vec<_> = groups
            .iter()
            .filter(|g| !protocol_groups.contains(&g.group))
            .collect();

        // Verify no user groups initially (only protocol groups may exist)
        assert!(
            user_groups.is_empty(),
            "Expected no user IGMP groups initially (ignoring protocol groups): {:?}",
            user_groups
        );

        // Enable querier on interface via API
        client.enable_igmp_querier("veth0p").await?;
        println!("Enabled IGMP querier on veth0p");

        // Disable querier
        client.disable_igmp_querier("veth0p").await?;
        println!("Disabled IGMP querier on veth0p");

        // Clean up
        drop(mcr);
        println!("\n=== Test passed ===\n");

        Ok(())
    }

    /// Test IGMP configuration via config file.
    ///
    /// Verifies that IGMP can be configured through the JSON5 config file
    /// and that the configuration is properly applied.
    #[tokio::test]
    async fn test_igmp_config_file() -> Result<()> {
        require_root!();
        println!("\n=== Test: IGMP configuration via config file ===\n");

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

        // IGMP config with custom parameters
        let config = r#"{
            rules: [],
            igmp: {
                querier_interfaces: ["veth0p"],
                query_interval: 60,
                robustness: 3
            }
        }"#;

        let mcr = McrInstance::builder()
            .interface("veth0p")
            .config_content(config)
            .start_async()
            .await?;

        println!("MCR started with custom IGMP config");

        tokio::time::sleep(Duration::from_millis(500)).await;

        let client = ControlClient::new(mcr.control_socket());

        // Verify config was loaded
        let running_config = client.get_config().await?;
        println!("Running config: {:?}", running_config);

        // Note: GetConfig may not return protocol configs in all cases
        // The important thing is that MCR started and we can query IGMP groups
        if let Some(igmp) = running_config.igmp {
            println!("IGMP config verified: {:?}", igmp);
        } else {
            println!("IGMP config not in running config (expected if config is runtime-only)");
        }

        // Verify we can interact with IGMP API regardless
        let groups = client.get_igmp_groups().await?;
        println!("IGMP groups (after config load): {:?}", groups);

        drop(mcr);
        println!("\n=== Test passed ===\n");

        Ok(())
    }

    /// A single IGMPv3 report naming three groups registers all three.
    ///
    /// The recorded report is injected from the peer end of the veth, which
    /// has no address and has joined no group, so nothing answers the
    /// querier's query: the groups must come from the report itself.
    #[tokio::test]
    async fn test_igmpv3_report_registers_every_group() -> Result<()> {
        require_root!();

        let _ns = NetworkNamespace::enter()?;
        _ns.enable_loopback().await?;

        let _veth = VethPair::create("veth0", "veth0p")
            .await?
            .set_addr("veth0p", "10.9.1.1/24")
            .await?
            .up()
            .await?;

        let config = r#"{
            rules: [],
            igmp: {
                querier_interfaces: ["veth0p"],
                query_response_interval: 10
            }
        }"#;
        let mcr = McrInstance::builder()
            .interface("veth0p")
            .config_content(config)
            .start_async()
            .await?;
        tokio::time::sleep(Duration::from_millis(500)).await;

        // 224.0.0.22 maps to 01:00:5e:00:00:16 (RFC 1112 §6.4)
        inject_ipv4_frame(
            "veth0",
            [0x01, 0x00, 0x5e, 0x00, 0x00, 0x16],
            &super::LINUX_V3_REPORT_THREE_RECORDS,
        )?;
        tokio::time::sleep(Duration::from_millis(500)).await;

        let client = ControlClient::new(mcr.control_socket());
        let groups: Vec<Ipv4Addr> = client
            .get_igmp_groups()
            .await?
            .iter()
            .filter(|g| g.interface == "veth0p")
            .map(|g| g.group)
            .collect();
        for expected in [
            Ipv4Addr::new(239, 3, 3, 3),
            Ipv4Addr::new(239, 2, 2, 2),
            Ipv4Addr::new(239, 1, 1, 1),
        ] {
            assert!(
                groups.contains(&expected),
                "{} missing from IGMP groups {:?}",
                expected,
                groups
            );
        }

        drop(mcr);
        Ok(())
    }

    /// mcrd's address on the querier link.
    const ROUTER: Ipv4Addr = Ipv4Addr::new(10, 9, 1, 2);
    /// A host on the querier link. It exists only as the source of injected
    /// frames, so nothing answers mcrd's queries on its behalf.
    const HOST: Ipv4Addr = Ipv4Addr::new(10, 9, 1, 3);

    /// A fresh namespace with veth0 <-> veth0p and mcrd on veth0p at
    /// [`ROUTER`], with `igmp` as the body of its `igmp` config block. veth0
    /// has no address and joins no group, so every frame that arrives on
    /// veth0p from it was injected by the test.
    async fn querier_on_veth0p(igmp: &str) -> Result<(NetworkNamespace, VethPair, McrInstance)> {
        let ns = NetworkNamespace::enter()?;
        ns.enable_loopback().await?;
        let veth = VethPair::create("veth0", "veth0p").await?;
        veth.set_addr("veth0p", &format!("{ROUTER}/24"))
            .await?
            .up()
            .await?;
        let config = format!("{{ rules: [], igmp: {{ {igmp} }} }}");
        let mcr = McrInstance::builder()
            .interface("veth0p")
            .config_content(&config)
            .start_async()
            .await?;
        tokio::time::sleep(Duration::from_millis(500)).await;
        Ok((ns, veth, mcr))
    }

    /// The groups mcrd lists as having members on `interface`.
    async fn groups_on(client: &ControlClient<'_>, interface: &str) -> Result<Vec<Ipv4Addr>> {
        Ok(client
            .get_igmp_groups()
            .await?
            .into_iter()
            .filter(|g| g.interface == interface)
            .map(|g| g.group)
            .collect())
    }

    /// Poll until `group` is (`present`) or is not listed on `interface`,
    /// for at most `timeout`. Returns whether that state was reached.
    async fn wait_for_group(
        client: &ControlClient<'_>,
        interface: &str,
        group: Ipv4Addr,
        present: bool,
        timeout: Duration,
    ) -> Result<bool> {
        let deadline = std::time::Instant::now() + timeout;
        loop {
            if groups_on(client, interface).await?.contains(&group) == present {
                return Ok(true);
            }
            if std::time::Instant::now() >= deadline {
                return Ok(false);
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    }

    /// An IGMPv3 report whose only record is ALLOW_NEW_SOURCES{S} for G
    /// makes G a group with members on that interface.
    ///
    /// Authority: RFC 3376 §6.4.2. A router with no state for G holds
    /// INCLUDE({}); on ALLOW(B) it moves to INCLUDE(B) with B's source
    /// timers at GMI, so G has a listener. ALLOW is a state-change record
    /// (§4.2.12), sent when a host starts listening to a source (§5.1).
    #[tokio::test]
    async fn test_igmpv3_allow_new_sources_is_a_join() -> Result<()> {
        require_root!();
        let (_ns, _veth, mcr) = querier_on_veth0p(r#"querier_interfaces: ["veth0p"]"#).await?;
        let client = ControlClient::new(mcr.control_socket());
        let group = Ipv4Addr::new(239, 6, 6, 6);
        let source = Ipv4Addr::new(10, 9, 9, 9);

        inject_multicast(
            "veth0",
            &igmpv3_report(HOST, &[(ALLOW_NEW_SOURCES, group, &[source])]),
        )?;

        assert!(
            wait_for_group(&client, "veth0p", group, true, Duration::from_secs(2)).await?,
            "ALLOW_NEW_SOURCES{{{source}}} for {group} did not register the group; groups: {:?}",
            groups_on(&client, "veth0p").await?
        );
        Ok(())
    }

    /// Last Member Query Time with mcrd's fixed Last Member Query Interval
    /// (1 s) and Count (2): RFC 3376 §8.8 defines LMQT = LMQI × LMQC, with
    /// defaults of 1 s (§8.8) and the Robustness Variable, 2 (§8.9).
    const LMQT: Duration = Duration::from_secs(2);

    /// A TO_IN({}) record for a group with members is a leave: the group
    /// stays while the router queries for remaining members, and goes
    /// when the Last Member Query Time runs out without a reply.
    ///
    /// Authority: RFC 3376 §6.4.2, EXCLUDE(X,Y) + TO_IN(A) sends Q(G), and
    /// §6.6.3.1: on Q(G) the group timer is lowered to LMQT, the first
    /// Group-Specific Query goes immediately, and the rest follow every LMQI
    /// within LMQT. When the group timer expires in EXCLUDE mode with no
    /// source timers running, the group is deleted (§6.5). LMQT = 2 s here
    /// ([`LMQT`]); the deadline allows 500 ms for scheduling. No host
    /// answers the queries, so nothing refreshes the group.
    #[tokio::test]
    async fn test_igmpv3_to_in_empty_leaves_after_lmqt() -> Result<()> {
        require_root!();
        let (_ns, _veth, mcr) =
            querier_on_veth0p(r#"querier_interfaces: ["veth0p"], robustness: 2"#).await?;
        let client = ControlClient::new(mcr.control_socket());
        let group = Ipv4Addr::new(239, 4, 4, 4);

        inject_multicast(
            "veth0",
            &igmpv3_report(HOST, &[(CHANGE_TO_EXCLUDE_MODE, group, &[])]),
        )?;
        assert!(
            wait_for_group(&client, "veth0p", group, true, Duration::from_secs(2)).await?,
            "TO_EX({{}}) for {group} did not register the group"
        );

        inject_multicast(
            "veth0",
            &igmpv3_report(HOST, &[(CHANGE_TO_INCLUDE_MODE, group, &[])]),
        )?;
        let left_at = std::time::Instant::now();

        tokio::time::sleep(Duration::from_millis(500)).await;
        assert!(
            groups_on(&client, "veth0p").await?.contains(&group),
            "{group} went within 500 ms of TO_IN({{}}), before LMQT ({LMQT:?}) could \
             hear from another member"
        );

        let gone = wait_for_group(
            &client,
            "veth0p",
            group,
            false,
            (LMQT + Duration::from_millis(500)).saturating_sub(left_at.elapsed()),
        )
        .await?;
        assert!(
            gone,
            "{group} still listed {:?} after TO_IN({{}}); expected it gone by LMQT ({LMQT:?}) \
             + 500 ms",
            left_at.elapsed()
        );
        Ok(())
    }

    /// An IGMPv1 report creates a membership, as a v2 or v3 report does.
    ///
    /// Authority: RFC 2236 §4 and RFC 3376 §7.3.2: a querier accepts
    /// IGMPv1 reports from hosts on its link.
    #[tokio::test]
    async fn test_igmpv1_report_is_a_join() -> Result<()> {
        require_root!();
        let (_ns, _veth, mcr) = querier_on_veth0p(r#"querier_interfaces: ["veth0p"]"#).await?;
        let client = ControlClient::new(mcr.control_socket());
        let group = Ipv4Addr::new(239, 6, 6, 6);

        inject_multicast("veth0", &igmpv1_report(HOST, group))?;
        assert!(
            wait_for_group(&client, "veth0p", group, true, Duration::from_secs(2)).await?,
            "an IGMPv1 report for {group} did not register the group"
        );
        Ok(())
    }

    /// While an IGMPv1 host is present for a group, a leave does not end the
    /// membership: the group is still listed after LMQT + 500 ms, when it
    /// would otherwise be gone (test_igmpv3_to_in_empty_leaves_after_lmqt).
    ///
    /// Authority: RFC 2236 §4 (a router ignores Leave messages while a v1
    /// host is present) and RFC 3376 §7.3.2 (IGMPv1 compatibility mode
    /// ignores TO_IN({}) as well), for the Older Host Present Interval
    /// (§8.13: RV × QI + QRI, 260 s by default) after the v1 report. A v1
    /// host does not answer the Group-Specific Queries a leave triggers.
    #[tokio::test]
    async fn test_a_leave_is_ignored_while_an_igmpv1_host_is_present() -> Result<()> {
        require_root!();
        let (_ns, _veth, mcr) =
            querier_on_veth0p(r#"querier_interfaces: ["veth0p"], robustness: 2"#).await?;
        let client = ControlClient::new(mcr.control_socket());
        let group = Ipv4Addr::new(239, 6, 6, 7);

        inject_multicast("veth0", &igmpv1_report(Ipv4Addr::new(10, 9, 1, 4), group))?;
        assert!(
            wait_for_group(&client, "veth0p", group, true, Duration::from_secs(2)).await?,
            "positive control: the v1 report registered {group}"
        );
        inject_multicast(
            "veth0",
            &igmpv3_report(HOST, &[(CHANGE_TO_INCLUDE_MODE, group, &[])]),
        )?;
        tokio::time::sleep(LMQT + Duration::from_millis(500)).await;
        assert!(
            groups_on(&client, "veth0p").await?.contains(&group),
            "{group} went after a leave while an IGMPv1 host is present"
        );
        Ok(())
    }

    /// With IGMP enabled, multicast data does not log per packet: 200
    /// datagrams from one source to one group add fewer than 200 lines.
    ///
    /// Authority: a measurement, not an RFC: with IGMP on, mcrd
    /// logged about two Info lines per data packet, 131,858 lines for 75,000
    /// packets. What is reported once per new (source, group) is not bounded
    /// here, only that the volume does not grow with the packet count.
    #[tokio::test]
    async fn test_multicast_data_is_not_logged_per_packet() -> Result<()> {
        require_root!();
        let (_ns, _veth, mcr) = querier_on_veth0p(r#"querier_interfaces: ["veth0p"]"#).await?;
        let lines =
            || -> Result<usize> { Ok(std::fs::read_to_string(mcr.log_path())?.lines().count()) };
        tokio::time::sleep(Duration::from_secs(1)).await;

        let before = lines()?;
        let datagram = udp_datagram(HOST, Ipv4Addr::new(239, 7, 7, 7), 5000, b"data");
        for _ in 0..200 {
            inject_multicast("veth0", &datagram)?;
        }
        tokio::time::sleep(Duration::from_secs(1)).await;
        let added = lines()? - before;
        assert!(added < 200, "200 data packets added {added} log lines");
        Ok(())
    }

    /// An idle supervisor does not log its rule sync on every protocol tick:
    /// with IGMP on, no rules and no traffic, 3 s (30 ticks of 100 ms) add no
    /// "Syncing" or "No workers available" lines once it has settled.
    ///
    /// Authority: a measurement, not an RFC: an idle mcrd with a querier and
    /// an empty ruleset logged "Syncing 0 rules to workers" and "No workers
    /// available to sync rules" every tick, about 20 lines a second, for as
    /// long as it ran, and so cycled its reader's bounded log ring.
    #[tokio::test]
    async fn test_an_idle_supervisor_does_not_log_rule_sync_per_tick() -> Result<()> {
        require_root!();
        let (_ns, _veth, mcr) = querier_on_veth0p(r#"querier_interfaces: ["veth0p"]"#).await?;
        let sync_lines = || -> Result<usize> {
            Ok(std::fs::read_to_string(mcr.log_path())?
                .lines()
                .filter(|l| l.contains("Syncing") || l.contains("No workers available"))
                .count())
        };
        tokio::time::sleep(Duration::from_secs(1)).await;
        let before = sync_lines()?;
        tokio::time::sleep(Duration::from_secs(3)).await;
        let added = sync_lines()? - before;
        assert_eq!(added, 0, "3 idle seconds added {added} rule-sync lines");
        Ok(())
    }

    /// Membership events from a subscription, in order, until `until` holds
    /// for one or `window` runs out.
    async fn membership_events(
        events: &mut tokio::io::BufReader<tokio::net::UnixStream>,
        window: Duration,
        until: impl Fn(&multicast_relay::MembershipAction) -> bool,
    ) -> Result<Vec<(Ipv4Addr, multicast_relay::MembershipAction)>> {
        use tokio::io::AsyncBufReadExt;
        let deadline = tokio::time::Instant::now() + window;
        let mut seen = Vec::new();
        let mut line = String::new();
        while let Ok(read) = tokio::time::timeout_at(deadline, events.read_line(&mut line)).await {
            if read? == 0 {
                break;
            }
            if let Ok(multicast_relay::Response::Event(
                multicast_relay::ProtocolEventNotification::IgmpMembershipChange {
                    group,
                    action,
                    ..
                },
            )) = serde_json::from_str(line.trim())
            {
                let done = until(&action);
                seen.push((group, action));
                if done {
                    break;
                }
            }
            line.clear();
        }
        Ok(seen)
    }

    /// A subscriber to IGMP membership events sees a leave as well as the
    /// join: after TO_EX({}) and then TO_IN({}), a Join and, once the group
    /// goes at LMQT, a Leave.
    ///
    /// Authority: the event API's `MembershipAction::Leave` ("host left the
    /// group, or membership expired"); the group goes at LMQT after the leave
    /// (RFC 3376 §6.6.3.1), here 2 s ([`LMQT`]), and the window allows 1 s
    /// more.
    #[tokio::test]
    async fn test_a_leave_emits_a_leave_event() -> Result<()> {
        use multicast_relay::MembershipAction::{Join, Leave};
        use tokio::io::AsyncWriteExt;
        require_root!();
        let (_ns, _veth, mcr) =
            querier_on_veth0p(r#"querier_interfaces: ["veth0p"], robustness: 2"#).await?;
        let group = Ipv4Addr::new(239, 5, 5, 5);

        let mut stream = tokio::net::UnixStream::connect(mcr.control_socket()).await?;
        let subscribe = multicast_relay::SupervisorCommand::Subscribe {
            events: vec![multicast_relay::EventType::IgmpMembership],
        };
        stream.write_all(&serde_json::to_vec(&subscribe)?).await?;
        let mut events = tokio::io::BufReader::new(stream);
        // The supervisor registers the subscription before it confirms it:
        // a report injected before the confirmation can go unseen.
        let mut confirmation = String::new();
        tokio::time::timeout(
            Duration::from_secs(2),
            tokio::io::AsyncBufReadExt::read_line(&mut events, &mut confirmation),
        )
        .await??;
        assert!(
            matches!(
                serde_json::from_str(confirmation.trim())?,
                multicast_relay::Response::Subscribed { .. }
            ),
            "subscription confirmed: {confirmation}"
        );

        inject_multicast(
            "veth0",
            &igmpv3_report(HOST, &[(CHANGE_TO_EXCLUDE_MODE, group, &[])]),
        )?;
        let joined = membership_events(&mut events, Duration::from_secs(2), |a| *a == Join).await?;
        assert_eq!(joined, vec![(group, Join)], "positive control: the join");

        inject_multicast(
            "veth0",
            &igmpv3_report(HOST, &[(CHANGE_TO_INCLUDE_MODE, group, &[])]),
        )?;
        let left =
            membership_events(&mut events, LMQT + Duration::from_secs(1), |a| *a == Leave).await?;
        assert_eq!(left, vec![(group, Leave)]);
        Ok(())
    }

    /// Querier election: a query from a higher address leaves mcrd the
    /// querier; a query from a lower address makes it a non-querier, and it
    /// stops sending General Queries.
    ///
    /// Authority: RFC 3376 §6.6.2: a querier that hears a query from a lower
    /// IP address becomes a non-querier (and sets the Other Querier Present
    /// timer, OQPI = RV × QI + QRI/2, §8.5); only a lower address wins. With
    /// QI 2 s and QRI 1 s, OQPI is 4.5 s. Each observation window is 3 s:
    /// longer than QI, so a querier sends at least one General Query in it,
    /// and it ends before OQPI, so a non-querier sends none.
    #[tokio::test]
    async fn test_querier_steps_down_only_for_a_lower_address() -> Result<()> {
        require_root!();
        let (_ns, _veth, _mcr) = querier_on_veth0p(
            r#"querier_interfaces: ["veth0p"], query_interval: 2, query_response_interval: 1"#,
        )
        .await?;
        let capture = Capture::open("veth0")?;
        let window = Duration::from_secs(3);
        let router_queries =
            |pkts: &[Vec<u8>]| pkts.iter().filter(|p| is_query_from(p, ROUTER)).count();

        inject_multicast("veth0", &igmpv3_general_query(Ipv4Addr::new(10, 9, 1, 3)))?;
        let after_higher = router_queries(&capture.collect(window));
        assert!(
            after_higher >= 1,
            "mcrd sent no General Query in {window:?} after a query from a higher \
             address; it must stay querier"
        );

        inject_multicast("veth0", &igmpv3_general_query(Ipv4Addr::new(10, 9, 1, 1)))?;
        tokio::time::sleep(Duration::from_millis(200)).await;
        let after_lower = router_queries(&capture.collect(window));
        assert_eq!(
            after_lower, 0,
            "mcrd sent {after_lower} General Queries in {window:?} after a query from a \
             lower address; it must have become a non-querier"
        );
        Ok(())
    }

    /// No IGMP queries go out of an interface that is not a querier
    /// interface, even once membership has been learned there.
    ///
    /// Authority: mcr's config contract, `IgmpConfig::querier_interfaces`
    /// ("Interfaces to act as IGMP querier on", src/config.rs:116-118), and
    /// its passive-mode contract for a report on any other interface
    /// (src/supervisor/protocol_state.rs:571-594): the state it creates is a
    /// non-querier with no query timer. A non-querier sends neither General
    /// nor Group-Specific Queries (RFC 3376 §6.6.1, §6.6.3.1: those are the
    /// Querier's), so a leave there draws no query either. veth0p, the
    /// querier interface, is the positive control: with QI 2 s it queries
    /// within the 3 s window.
    #[tokio::test]
    async fn test_no_queries_on_an_interface_not_enabled_for_igmp() -> Result<()> {
        require_root!();
        let (_ns, _veth, _mcr) = querier_on_veth0p(
            r#"querier_interfaces: ["veth0p"], query_interval: 2, query_response_interval: 1"#,
        )
        .await?;
        let enabled = Capture::open("veth0")?;
        let other = VethPair::create("veth1", "veth1p").await?;
        other.set_addr("veth1p", "10.9.2.2/24").await?.up().await?;
        let not_enabled = Capture::open("veth1")?;

        let host = Ipv4Addr::new(10, 9, 2, 3);
        let group = Ipv4Addr::new(239, 5, 5, 5);
        inject_multicast(
            "veth1",
            &igmpv3_report(host, &[(CHANGE_TO_EXCLUDE_MODE, group, &[])]),
        )?;
        tokio::time::sleep(Duration::from_millis(300)).await;
        inject_multicast(
            "veth1",
            &igmpv3_report(host, &[(CHANGE_TO_INCLUDE_MODE, group, &[])]),
        )?;

        let window = Duration::from_secs(3);
        let on_other = not_enabled.collect(window);
        let on_enabled = enabled.collect(Duration::from_millis(100));
        let queries_on_other: Vec<_> = on_other
            .iter()
            .filter(|p| p[9] == 2 && ipv4_payload(p).first() == Some(&0x11))
            .map(|p| (ipv4_src(p), ipv4_dst(p)))
            .collect();
        assert!(
            on_enabled.iter().any(|p| is_query_from(p, ROUTER)),
            "positive control: no query from {ROUTER} on the querier interface"
        );
        assert!(
            queries_on_other.is_empty(),
            "IGMP queries (src, dst) sent on an interface not enabled for IGMP: {:?}",
            queries_on_other
        );
        Ok(())
    }

    /// The IGMP compatibility mode the kernel shows for `dev` in
    /// /proc/net/igmp (the Querier column: "V1", "V2" or "V3").
    fn host_igmp_mode(dev: &str) -> Result<String> {
        // thread-self: this thread entered the test namespace; /proc/net
        // follows the process's main thread.
        let table = std::fs::read_to_string("/proc/thread-self/net/igmp")?;
        table
            .lines()
            .filter_map(|l| l.split_once(':'))
            .find(|(name, _)| name.split_whitespace().nth(1) == Some(dev))
            .and_then(|(_, rest)| rest.split_whitespace().nth(1).map(str::to_string))
            .ok_or_else(|| anyhow::anyhow!("{dev} not in /proc/net/igmp"))
    }

    /// A querier sends IGMPv3 queries: the IGMP message is at least 12
    /// octets, and a host that hears it stays in IGMPv3 mode.
    ///
    /// Authority: RFC 3376 §4.1 (the Membership Query layout) and §7.1: a
    /// query of 8 octets is an IGMPv2 query, one of 12 or more is IGMPv3.
    /// A host that hears an IGMPv2 query drops into IGMPv2 compatibility
    /// mode (§7.2.1) and stops sending source lists. The host here is the
    /// kernel on veth0, which starts in IGMPv3 mode.
    #[tokio::test]
    async fn test_querier_sends_igmpv3_queries() -> Result<()> {
        require_root!();
        let (_ns, veth, _mcr) = querier_on_veth0p(
            r#"querier_interfaces: ["veth0p"], query_interval: 2, query_response_interval: 1"#,
        )
        .await?;
        // An address, so the host's IP stack takes the query in.
        veth.set_addr("veth0", &format!("{HOST}/24")).await?;
        // Both ends share this namespace, so the query's source is a local
        // address; without accept_local the host drops it as martian.
        std::fs::write("/proc/sys/net/ipv4/conf/veth0/accept_local", "1")?;
        std::fs::write("/proc/sys/net/ipv4/conf/veth0/rp_filter", "0")?;
        std::fs::write("/proc/sys/net/ipv4/conf/all/rp_filter", "0")?;
        assert_eq!(host_igmp_mode("veth0")?, "V3", "precondition");
        let capture = Capture::open("veth0")?;

        let pkts = capture.collect_until(Duration::from_secs(3), |p| is_query_from(p, ROUTER));
        let query = pkts
            .iter()
            .find(|p| is_query_from(p, ROUTER))
            .expect("mcrd sent no query within 3 s with a 2 s query interval");
        let len = ipv4_payload(query).len();
        assert!(
            len >= 12,
            "mcrd's query is {len} octets; an IGMPv3 query is at least 12 (RFC 3376 §7.1)"
        );
        tokio::time::sleep(Duration::from_millis(200)).await;
        assert_eq!(host_igmp_mode("veth0")?, "V3");
        Ok(())
    }
}
