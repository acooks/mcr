// SPDX-License-Identifier: Apache-2.0 OR MIT
//! Statistics: the worker's counters, its per-flow counters, and the
//! periodic and final reports to the log and the supervisor.

use std::os::fd::AsRawFd;
use std::time::Instant;

use io_uring::{opcode, types};

use super::{FlowKey, SeededMap, UnifiedDataPlane, PACKET_STATISTICS, STATS_TIMER_USER_DATA};
use crate::logging::Facility;

#[derive(Debug, Clone, Default, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(default)]
pub struct UnifiedStats {
    pub packets_received: u64,
    pub packets_sent: u64,
    pub recv_errors: u64,
    pub send_errors: u64,
    pub bytes_received: u64,
    pub bytes_sent: u64,
    pub rules_matched: u64,
    pub rules_not_matched: u64,
    pub packets_filtered: u64,  // Non-UDP packets (ARP, IPv6, TCP, etc.)
    pub fragments_dropped: u64, // IPv4 fragments: not reassembled or relayed
    pub stats_pipe_errors: u64, // Stats reports not delivered: write error, or the reader lagged
    // Capacity metrics
    pub rules_rejected: u64,         // Rules rejected due to max_rules limit
    pub flow_counters_evicted: u64,  // Flow counters evicted due to max_flow_counters limit
    pub egress_sockets_evicted: u64, // Egress sockets evicted due to max_egress_sockets limit
    pub esp_not_matched_logged: u64, // Diagnostic: count of logged not-matched ESP packets
    pub rules_default_dropped: u64,  // Packets matched by empty-output rules (intentional drops)
    pub ttl_expired_dropped: u64, // Packets dropped because TTL reached 0 (Forward mode + Decrement)
    // Encap/decap (D27: every drop counted)
    pub encap_packets: u64,       // Captured packets matched by an encap rule
    pub encap_mtu_dropped: u64,   // Encap outputs skipped: shim+frame exceeds egress MTU
    pub decap_packets: u64,       // Shim datagrams successfully decapsulated
    pub decap_bad_shim: u64,      // Shim datagrams dropped: bad magic/version/length
    pub egress_full_dropped: u64, // Copies dropped: send buffer full, or (Forward) the qdisc dropped it
    pub oversize_dropped: u64,    // Received frames dropped: longer than a receive buffer
    pub capture_dropped: u64,     // Frames the kernel dropped: the capture socket's queue was full
}

/// Per-flow counters for stats reporting
#[derive(Debug, Clone, Default)]
pub(super) struct FlowCounters {
    packets_relayed: u64,
    bytes_relayed: u64,
    // Snapshot values for rate calculation
    last_packets: u64,
    last_bytes: u64,
    last_snapshot_time: Option<Instant>,
}

/// Add to a flow's counters. When the table holds `max` flows (0: no
/// limit), a new flow first evicts the tenth of the flows with the fewest
/// packets. One scan frees room for many new flows, so the cost for each
/// new flow is constant.
pub(super) fn add_flow(
    flows: &mut SeededMap<FlowKey, FlowCounters>,
    evicted: &mut u64,
    max: usize,
    key: FlowKey,
    packets: u64,
    bytes: u64,
) {
    if max > 0 && flows.len() >= max && !flows.contains_key(&key) {
        *evicted += evict_fewest_packets(flows, (flows.len() / 10).max(1));
    }
    let counter = flows.entry(key).or_default();
    counter.packets_relayed += packets;
    counter.bytes_relayed += bytes;
}

/// Remove `n` flows with the fewest packets. Returns the number removed.
fn evict_fewest_packets(flows: &mut SeededMap<FlowKey, FlowCounters>, n: usize) -> u64 {
    let n = n.min(flows.len());
    if n == 0 {
        return 0;
    }
    let mut counts: Vec<u64> = flows.values().map(|c| c.packets_relayed).collect();
    let (_, &mut threshold, _) = counts.select_nth_unstable(n - 1);
    // Remove the flows below the threshold first, then flows at it, so that
    // exactly `n` go when several flows share the threshold count.
    let below = counts.iter().filter(|&&c| c < threshold).count();
    let mut at_threshold = n - below;
    flows.retain(|_, c| {
        if c.packets_relayed < threshold {
            false
        } else if c.packets_relayed == threshold && at_threshold > 0 {
            at_threshold -= 1;
            false
        } else {
            true
        }
    });
    n as u64
}

impl UnifiedDataPlane {
    /// Get current flow stats with calculated rates
    /// This method is mutable because it updates rate calculation snapshots
    pub fn get_flow_stats(&mut self) -> Vec<crate::FlowStats> {
        if let Some((key, packets, bytes)) = self.flow_pending.take() {
            add_flow(
                &mut self.flow_counters,
                &mut self.stats.flow_counters_evicted,
                self.config.max_flow_counters,
                key,
                packets,
                bytes,
            );
        }
        let now = Instant::now();

        self.flow_counters
            .iter_mut()
            .map(|(key, counters)| {
                // Calculate rates based on time since last snapshot
                let (packets_per_second, bits_per_second) = if let Some(last_time) =
                    counters.last_snapshot_time
                {
                    let elapsed = now.duration_since(last_time).as_secs_f64();

                    if elapsed > 0.0 {
                        let packet_delta = counters
                            .packets_relayed
                            .saturating_sub(counters.last_packets);
                        let byte_delta = counters.bytes_relayed.saturating_sub(counters.last_bytes);

                        let pps = packet_delta as f64 / elapsed;
                        let bps = (byte_delta * 8) as f64 / elapsed; // bits per second

                        // Update snapshots for next calculation
                        counters.last_packets = counters.packets_relayed;
                        counters.last_bytes = counters.bytes_relayed;
                        counters.last_snapshot_time = Some(now);

                        (pps, bps)
                    } else {
                        // Too soon since last snapshot
                        (0.0, 0.0)
                    }
                } else {
                    // First snapshot - initialize
                    counters.last_packets = counters.packets_relayed;
                    counters.last_bytes = counters.bytes_relayed;
                    counters.last_snapshot_time = Some(now);
                    (0.0, 0.0)
                };

                crate::FlowStats {
                    input_group: key.1,
                    input_port: key.3,
                    input_protocol: key.2,
                    input_source: Some(key.0),
                    input_interface: Some(self.interface_name.clone()),
                    packets_relayed: counters.packets_relayed,
                    bytes_relayed: counters.bytes_relayed,
                    packets_per_second,
                    bits_per_second,
                }
            })
            .collect()
    }

    /// While there are counters not yet pushed, queue a timeout for when
    /// the next push is due, unless one is queued. A timeout armed once per
    /// interval, not a bound on every wait: a timed wait starts a kernel
    /// timer each time, about 400 ns per packet at 50k evenly spaced packets
    /// a second (2026-10 measurements).
    pub(super) fn arm_stats_timer(&mut self) {
        if self.config.stats_interval_ms == 0
            || self.stats_timer_armed
            || self.stats == self.pushed_stats
        {
            return;
        }
        let interval = std::time::Duration::from_millis(self.config.stats_interval_ms);
        let due = interval.saturating_sub(self.last_stats_time.elapsed());
        // One extra millisecond so the push is due when the timeout fires.
        self.stats_timer_ts = types::Timespec::from(due + std::time::Duration::from_millis(1));
        let timeout = opcode::Timeout::new(&self.stats_timer_ts)
            .build()
            .user_data(STATS_TIMER_USER_DATA);
        // SAFETY: the timespec lives in `self`, is not rewritten while the
        // timeout is queued, and the kernel reads it at submission, in this
        // loop pass.
        self.stats_timer_armed = unsafe { self.ring.submission().push(&timeout) }.is_ok();
    }

    /// Add the frames the kernel dropped from the capture socket's full
    /// queue since the last call: reading PACKET_STATISTICS resets the
    /// kernel's counts (packet(7)). A socket that is not AF_PACKET has none.
    fn count_capture_drops(&mut self) {
        // struct tpacket_stats { tp_packets, tp_drops }
        let mut counts = [0u32; 2];
        let mut len = std::mem::size_of_val(&counts) as libc::socklen_t;
        // SAFETY: `counts` and `len` outlive the call, and `len` is its size.
        let r = unsafe {
            libc::getsockopt(
                self.recv_socket.as_raw_fd(),
                libc::SOL_PACKET,
                PACKET_STATISTICS,
                counts.as_mut_ptr().cast(),
                &mut len,
            )
        };
        if r == 0 {
            self.stats.capture_dropped += u64::from(counts[1]);
        }
    }

    /// With no stats interval, stats are pushed by packet count, checked
    /// here per packet. With one, the stats timeout pushes them (see
    /// `arm_stats_timer`), and a packet reads no clock.
    pub(super) fn push_stats_by_count(&mut self) {
        if self.config.stats_interval_ms == 0 {
            self.maybe_push_stats();
        }
    }

    /// Periodic stats push: log summary + per-flow stats and write to supervisor pipe.
    pub(super) fn maybe_push_stats(&mut self) {
        let now = Instant::now();
        let should_log_stats = if self.config.stats_interval_ms > 0 {
            let elapsed_ms = now.duration_since(self.last_stats_time).as_millis() as u64;
            if elapsed_ms >= self.config.stats_interval_ms {
                self.last_stats_time = now;
                true
            } else {
                false
            }
        } else {
            self.stats.packets_sent.is_multiple_of(10000)
        };

        if !should_log_stats {
            return;
        }

        self.count_capture_drops();
        self.reassembly.sweep(now);
        self.count_dropped_fragments();
        let elapsed_ms = now.duration_since(self.start_time).as_millis();
        self.logger.info(
            Facility::DataPlane,
            &format!(
                "[STATS] if={} t_ms={} rx={} tx={} matched={} not_matched={} filtered={} rx_err={} tx_err={} oversize={} default_dropped={}",
                self.interface_name,
                elapsed_ms,
                self.stats.packets_received,
                self.stats.packets_sent,
                self.stats.rules_matched,
                self.stats.rules_not_matched,
                self.stats.packets_filtered,
                self.stats.recv_errors,
                self.stats.send_errors,
                self.stats.oversize_dropped,
                self.stats.rules_default_dropped,
            ),
        );
        self.logger.info(
            Facility::DataPlane,
            &format!(
                "[STATS:DROP] if={} t_ms={} fragments={} capture={} oversize={} egress_full={}",
                self.interface_name,
                elapsed_ms,
                self.stats.fragments_dropped,
                self.stats.capture_dropped,
                self.stats.oversize_dropped,
                self.stats.egress_full_dropped,
            ),
        );
        // Separate line: LogEntry messages cap at 160 bytes, and appending
        // these to [STATS] truncated exactly where the decap counters land.
        self.logger.info(
            Facility::DataPlane,
            &format!(
                "[STATS:ENCAP] if={} t_ms={} encap={} encap_mtu_drop={} decap={} decap_bad_shim={}",
                self.interface_name,
                elapsed_ms,
                self.stats.encap_packets,
                self.stats.encap_mtu_dropped,
                self.stats.decap_packets,
                self.stats.decap_bad_shim
            ),
        );

        // DEBUG, not INFO: one line per flow per interval floods shared log
        // sinks and pushes older lines out of a small log buffer. The [STATS]/
        // [STATS:ENCAP] aggregate lines above stay at INFO.
        let flow_stats = self.get_flow_stats();
        for stats in &flow_stats {
            self.logger.debug(
                Facility::DataPlane,
                &format!(
                    "[FLOW_STATS] {}:{} packets={} bytes={} pps={:.0} bps={:.0}",
                    stats.input_group,
                    stats.input_port,
                    stats.packets_relayed,
                    stats.bytes_relayed,
                    stats.packets_per_second,
                    stats.bits_per_second
                ),
            );
        }

        // Dump Forward ESP SPI counters then clear for next interval.
        self.settle_forward_esp_counts();
        for ((spi, src_ip, dst_ip), count) in &self.forward_esp_counts {
            let s = src_ip.to_be_bytes();
            let d = dst_ip.to_be_bytes();
            self.logger.info(
                Facility::DataPlane,
                &format!(
                    "[FWD_ESP] SPI={:08x} src={}.{}.{}.{} dst={}.{}.{}.{} pkts={}",
                    spi, s[0], s[1], s[2], s[3], d[0], d[1], d[2], d[3], count,
                ),
            );
        }
        self.forward_esp_counts.clear();

        self.pushed_stats = self.stats.clone();
        let report = crate::WorkerReport {
            flows: flow_stats,
            counters: self.stats.clone(),
        };
        if let Some(ref mut pipe) = self.stats_pipe {
            if let Ok(json) = serde_json::to_string(&report) {
                self.stats.stats_pipe_errors += pipe.push(&json);
            }
        }
    }

    /// Flush final stats to supervisor via pipe before shutdown.
    /// This ensures the supervisor has up-to-date stats even if the periodic
    /// reporting interval hasn't elapsed yet.
    pub(super) fn flush_stats_to_pipe(&mut self) {
        self.count_capture_drops();
        // Get flow stats first to avoid borrow conflict with stats_pipe
        let report = crate::WorkerReport {
            flows: self.get_flow_stats(),
            counters: self.stats.clone(),
        };
        if let Some(ref mut pipe) = self.stats_pipe {
            if let Ok(json) = serde_json::to_string(&report) {
                // Best effort: shutdown does not wait for the reader either.
                pipe.push(&json);
            }
        }
    }

    pub(super) fn print_final_stats(&self) {
        // Log in format expected by test framework:
        // [STATS:Ingress FINAL] total: recv=X matched=X egr_sent=X filtered=X no_match=X oversize=X
        self.logger.info(
            Facility::DataPlane,
            &format!(
                "[STATS:Ingress FINAL] total: recv={} matched={} egr_sent={} filtered={} no_match={} oversize={} default_dropped={} ttl_dropped={}",
                self.stats.packets_received,
                self.stats.rules_matched,
                self.stats.packets_sent,
                self.stats.packets_filtered,
                self.stats.rules_not_matched,
                self.stats.oversize_dropped,
                self.stats.rules_default_dropped,
                self.stats.ttl_expired_dropped
            ),
        );
        self.logger.info(
            Facility::DataPlane,
            &format!(
                "[STATS:Drop FINAL] total: fragments={} capture={} oversize={} egress_full={}",
                self.stats.fragments_dropped,
                self.stats.capture_dropped,
                self.stats.oversize_dropped,
                self.stats.egress_full_dropped,
            ),
        );
        // Sends are synchronous, so `submitted` and `ch_recv` always equal
        // `sent`; they stay in the line for the parsers that read it.
        self.logger.info(
            Facility::DataPlane,
            &format!(
                "[STATS:Egress FINAL] total: sent={} submitted={} ch_recv={} errors={} bytes={}",
                self.stats.packets_sent,
                self.stats.packets_sent,
                self.stats.packets_sent,
                self.stats.send_errors,
                self.stats.bytes_sent
            ),
        );
    }
}

#[cfg(test)]
mod tests {
    use super::super::tests::*;
    use super::super::RECV_BATCH;
    use super::*;
    use crate::supervisor::socket_helpers;
    use socket2::Socket;
    use std::net::Ipv4Addr;
    use std::os::fd::{FromRawFd, IntoRawFd};

    #[test]
    fn test_stats_capacity_metrics_default() {
        let stats = UnifiedStats::default();

        // Verify capacity metrics start at zero
        assert_eq!(stats.rules_rejected, 0);
        assert_eq!(stats.flow_counters_evicted, 0);
        assert_eq!(stats.egress_sockets_evicted, 0);
    }

    #[test]
    fn a_full_flow_table_evicts_a_tenth_with_the_fewest_packets() {
        let mut flows: SeededMap<FlowKey, FlowCounters> = SeededMap::default();
        let mut evicted = 0;
        let key = |i: u16| {
            (
                Ipv4Addr::new(10, 0, 0, 1),
                Ipv4Addr::new(239, 1, 1, 1),
                17,
                i,
            )
        };
        // Flow i has i + 1 packets.
        for i in 0..100u16 {
            add_flow(&mut flows, &mut evicted, 100, key(i), u64::from(i) + 1, 0);
        }
        assert_eq!((flows.len(), evicted), (100, 0));

        // An existing flow does not evict.
        add_flow(&mut flows, &mut evicted, 100, key(50), 1, 0);
        assert_eq!((flows.len(), evicted), (100, 0));

        // A new flow evicts the 10 flows with the fewest packets.
        add_flow(&mut flows, &mut evicted, 100, key(1000), 1, 0);
        assert_eq!((flows.len(), evicted), (91, 10));
        assert!((0..10).all(|i| !flows.contains_key(&key(i))));
        assert!((10..100).all(|i| flows.contains_key(&key(i))));

        // The next 9 new flows fit without a scan.
        for i in 1001..1010 {
            add_flow(&mut flows, &mut evicted, 100, key(i), 1, 0);
        }
        assert_eq!((flows.len(), evicted), (100, 10));
    }

    #[test]
    fn eviction_removes_exactly_n_when_counts_tie() {
        let mut flows: SeededMap<FlowKey, FlowCounters> = SeededMap::default();
        let mut evicted = 0;
        for i in 0..20u16 {
            let k = (
                Ipv4Addr::new(10, 0, 0, 1),
                Ipv4Addr::new(239, 1, 1, 1),
                17,
                i,
            );
            add_flow(&mut flows, &mut evicted, 0, k, 7, 0);
        }
        assert_eq!(evict_fewest_packets(&mut flows, 3), 3);
        assert_eq!(flows.len(), 17);
    }

    /// A worker that falls quiet with counters not yet pushed pushes them
    /// once the stats interval is due, though no packet arrives to trigger
    /// it. A ping at 1 s ends the last wait if nothing else does.
    #[test]
    fn a_quiet_worker_still_pushes_its_last_counters() {
        let (mut dp, sup) = create_test_data_plane();
        dp.config.stats_interval_ms = 50;
        dp.last_stats_time = Instant::now();
        recv_frame(&mut dp, &[0u8; 64]).unwrap();
        assert_ne!(dp.stats, dp.pushed_stats, "a frame not yet pushed");
        let ping = std::thread::spawn(move || {
            use std::io::Write;
            std::thread::sleep(std::time::Duration::from_secs(1));
            let mut sup = sup;
            let _ = sup.write_all(&frame_command(&crate::RelayCommand::Ping));
            sup
        });
        let start = Instant::now();
        while dp.stats != dp.pushed_stats && start.elapsed() < std::time::Duration::from_millis(900)
        {
            assert!(dp.run_pass().unwrap());
        }
        drop(ping.join());
        // The push sets last_stats_time; the pass that pushed then waits on.
        let pushed_after = dp.last_stats_time.duration_since(start);
        assert_eq!(dp.stats, dp.pushed_stats, "never pushed");
        assert!(
            pushed_after < std::time::Duration::from_millis(500),
            "pushed after {pushed_after:?}"
        );
    }

    /// A worker kept busy, every pass reading a full batch so it never
    /// waits, still pushes its counters each stats interval: the stats
    /// timeout is armed on a busy pass too, and no packet reads the clock.
    #[test]
    fn a_worker_that_never_waits_still_pushes_its_counters() {
        let (mut dp, _sup) = create_test_data_plane();
        dp.config.stats_interval_ms = 20;
        dp.last_stats_time = Instant::now();
        let tx = loopback_capture(&dp);
        // The first pass arms the capture poll and waits for it.
        tx.send(&[0u8; 20]).unwrap();
        assert!(dp.run_pass().unwrap());
        let mut pushes = 0;
        let mut last = dp.last_stats_time;
        let start = Instant::now();
        while start.elapsed() < std::time::Duration::from_millis(300) {
            for _ in 0..RECV_BATCH + 1 {
                tx.send(&[0u8; 20]).unwrap();
            }
            assert!(dp.run_pass().unwrap());
            assert!(dp.capture_readable, "the pass read a full batch");
            if dp.last_stats_time != last {
                last = dp.last_stats_time;
                pushes += 1;
            }
        }
        assert!(pushes >= 5, "{pushes} pushes in 300 ms at a 20 ms interval");
    }

    /// Given packets of two flows interleaved, and the flow stats read
    /// between them, every packet is counted once in its own flow: the
    /// count kept for the last flow is added before the stats are read and
    /// when the flow changes.
    #[test]
    fn interleaved_flows_are_each_counted_once() {
        let (mut dp, _sup) = create_test_data_plane();
        dp.add_rule(create_esp_rule("esp-any", "239.0.0.42"))
            .unwrap();
        let a = make_esp_packet([239, 0, 0, 42], [10, 0, 0, 1]);
        let b = make_esp_packet([239, 0, 0, 42], [10, 0, 0, 2]);
        let count = |dp: &mut UnifiedDataPlane| {
            let mut flows: Vec<(Option<Ipv4Addr>, u64)> = dp
                .get_flow_stats()
                .into_iter()
                .map(|f| (f.input_source, f.packets_relayed))
                .collect();
            flows.sort();
            flows
        };

        for frame in [&a, &a, &b, &a] {
            recv_frame(&mut dp, frame).unwrap();
        }
        let (src_a, src_b) = (
            Some(Ipv4Addr::new(10, 0, 0, 1)),
            Some(Ipv4Addr::new(10, 0, 0, 2)),
        );
        assert_eq!(count(&mut dp), vec![(src_a, 3), (src_b, 1)]);

        for frame in [&a, &b, &b] {
            recv_frame(&mut dp, frame).unwrap();
        }
        assert_eq!(count(&mut dp), vec![(src_a, 4), (src_b, 3)]);
    }

    /// Given one any-source rule for a group and packets to that group from
    /// two sources, the flow stats count each source apart and name the
    /// interface the packets arrived on. A reader can then tell that one
    /// source stopped arriving while the other did not.
    #[test]
    fn flow_stats_count_each_source_apart() {
        let (mut dp, _sup) = create_test_data_plane();
        dp.add_rule(create_esp_rule("esp-any", "239.0.0.42"))
            .unwrap();

        for _ in 0..3 {
            recv_frame(&mut dp, &make_esp_packet([239, 0, 0, 42], [10, 0, 0, 1])).unwrap();
        }
        recv_frame(&mut dp, &make_esp_packet([239, 0, 0, 42], [10, 0, 0, 2])).unwrap();

        let mut flows: Vec<(Option<Ipv4Addr>, Option<String>, u64)> = dp
            .get_flow_stats()
            .into_iter()
            .map(|f| (f.input_source, f.input_interface, f.packets_relayed))
            .collect();
        flows.sort();
        let iface = Some(dp.interface_name.clone());
        assert_eq!(
            flows,
            vec![
                (Some(Ipv4Addr::new(10, 0, 0, 1)), iface.clone(), 3),
                (Some(Ipv4Addr::new(10, 0, 0, 2)), iface, 1),
            ]
        );
    }

    /// No frame reaches the capture socket before its filter is on: with a
    /// flood of frames that the filter refuses, each new socket is empty.
    #[test]
    #[ignore]
    fn a_new_capture_socket_never_holds_an_unfiltered_frame() {
        use std::io::Read;
        use std::sync::atomic::{AtomicBool, Ordering};
        let unfiltered = in_netns(
            &[
                "ip link add nf0 type veth peer name nf1",
                "ip link set nf0 up",
                "ip link set nf1 up",
            ],
            || {
                let logger = crate::logging::Logger::stderr_json();
                let sender = Socket::from(witness_tap("nf1"));
                let mut frame = [0xffu8; 64];
                frame[12..14].copy_from_slice(&[0x88, 0xb5]);
                let stop = AtomicBool::new(false);
                std::thread::scope(|scope| {
                    scope.spawn(|| {
                        while !stop.load(Ordering::Relaxed) {
                            let _ = sender.send(&frame);
                        }
                    });
                    let mut unfiltered = 0;
                    for _ in 0..100 {
                        let (capture, _, _) =
                            socket_helpers::create_af_packet_socket("nf0", None, &logger).unwrap();
                        // The socket does not block: with no frame, this is an error.
                        let got = Socket::from(capture).read(&mut [0u8; 2048]);
                        unfiltered += usize::from(got.is_ok());
                    }
                    stop.store(true, Ordering::Relaxed);
                    unfiltered
                })
            },
        );
        assert_eq!(unfiltered, 0, "sockets of 100 with an unfiltered frame");
    }

    /// Frames the kernel drops from a full capture queue are counted. The
    /// capture socket's buffer is cut to the kernel's minimum, so most of
    /// 200 frames sent into its veth without reading are dropped there.
    /// The count balances: dropped plus still queued is 200. (The kernel's
    /// `tp_packets` would not: it includes the drops.) A second read adds
    /// nothing because the first reset the kernel's count. The filter takes
    /// only the test's ethertype: a new link also carries the kernel's own
    /// IPv6 frames, which would land in either count.
    #[test]
    #[ignore]
    fn frames_dropped_from_a_full_capture_queue_are_counted() {
        let (dropped, again, queued) = in_netns(
            &[
                "ip link add cq0 type veth peer name cq1",
                "ip link set cq0 up",
                "ip link set cq1 up",
            ],
            || {
                let logger = crate::logging::Logger::stderr_json();
                let (capture, _, _) =
                    socket_helpers::create_af_packet_socket("cq0", None, &logger).unwrap();
                // ld skb->protocol; jeq 0x88b5 ? accept : drop
                let only_test_frames = [
                    libc::sock_filter {
                        code: 0x28,
                        jt: 0,
                        jf: 0,
                        k: 0xffff_f000,
                    },
                    libc::sock_filter {
                        code: 0x15,
                        jt: 0,
                        jf: 1,
                        k: 0x88b5,
                    },
                    libc::sock_filter {
                        code: 0x06,
                        jt: 0,
                        jf: 0,
                        k: u32::MAX,
                    },
                    libc::sock_filter {
                        code: 0x06,
                        jt: 0,
                        jf: 0,
                        k: 0,
                    },
                ];
                crate::worker::tap_filter::attach(capture.as_raw_fd(), &only_test_frames).unwrap();
                // SAFETY: the fd was just made and is owned by nothing else.
                let capture = unsafe { Socket::from_raw_fd(capture.into_raw_fd()) };
                capture.set_recv_buffer_size(0).unwrap();
                let (mut dp, _sup) = create_test_data_plane();
                dp.recv_socket = capture;
                let sender = witness_tap("cq1");
                let frame = [
                    [0xffu8; 6].as_slice(),
                    &[2, 0, 0, 0, 0, 1],
                    &[0x88, 0xb5],
                    &[0xab; 1000],
                ]
                .concat();
                for _ in 0..200 {
                    // SAFETY: send reads frame.len() bytes from frame.
                    unsafe {
                        libc::send(sender.as_raw_fd(), frame.as_ptr().cast(), frame.len(), 0)
                    };
                }
                dp.count_capture_drops();
                let dropped = dp.stats.capture_dropped;
                dp.count_capture_drops();
                let mut queued = 0;
                let mut buf = [0u8; 2048];
                // SAFETY: recv writes at most buf.len() bytes into buf.
                while unsafe {
                    libc::recv(
                        dp.recv_socket.as_raw_fd(),
                        buf.as_mut_ptr().cast(),
                        buf.len(),
                        libc::MSG_DONTWAIT,
                    )
                } > 0
                {
                    queued += 1;
                }
                (dropped, dp.stats.capture_dropped, queued)
            },
        );
        assert!(dropped > 150, "dropped {dropped} of 200");
        assert_eq!(dropped + queued, 200, "dropped {dropped}, queued {queued}");
        assert_eq!(again, dropped, "a second read adds nothing");
    }
}
