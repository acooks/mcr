// SPDX-License-Identifier: Apache-2.0 OR MIT
//! IGMPv2 State Machine Implementation (RFC 2236)
//!
//! This module implements the IGMP querier functionality for tracking
//! multicast group membership on each interface.
//!
//! ## Key Features
//!
//! - **Querier Election**: Lower IP address wins
//! - **General Queries**: Periodic queries to all hosts
//! - **Group-Specific Queries**: Sent on Leave to verify no remaining members
//! - **Membership Tracking**: Learn which groups have active receivers
//!
//! ## Timers (RFC 2236 Defaults)
//!
//! | Timer | Default Value | Purpose |
//! |-------|--------------|---------|
//! | Query Interval | 125s | Time between General Queries |
//! | Query Response Interval | 10s | Max response time in queries |
//! | Group Membership Interval | 260s | Time to consider group inactive |
//! | Other Querier Present Interval | 255s | Time before assuming querier role |
//! | Last Member Query Interval | 1s | Time between group-specific queries |
//! | Startup Query Interval | 31.25s | Time between General Queries at startup |
//! | Startup Query Count | 2 | General Queries sent at startup |
//!
//! ## IGMP Message Types
//!
//! | Type | Value | Description |
//! |------|-------|-------------|
//! | Membership Query | 0x11 | Sent by querier |
//! | V1 Membership Report | 0x12 | Host joined group; leaves ignored while a v1 host is present |
//! | V2 Membership Report | 0x16 | Host joined group |
//! | Leave Group | 0x17 | Host left group |
//!
//! IGMPv3 reports (0x22) are translated into 0x16/0x17 events by the packet
//! receiver in `supervisor/protocol_state.rs`, keeping group-level membership
//! only (RFC 3376 §7.3.2).

use std::collections::HashMap;
use std::net::Ipv4Addr;
use std::time::{Duration, Instant};

use super::{PacketBuilder, TimerRequest, TimerType};

// IGMP message types
pub const IGMP_MEMBERSHIP_QUERY: u8 = 0x11;
pub const IGMP_V1_MEMBERSHIP_REPORT: u8 = 0x12;
pub const IGMP_V2_MEMBERSHIP_REPORT: u8 = 0x16;
pub const IGMP_LEAVE_GROUP: u8 = 0x17;

// Default timer values (RFC 2236)
pub const DEFAULT_QUERY_INTERVAL: Duration = Duration::from_secs(125);
pub const DEFAULT_QUERY_RESPONSE_INTERVAL: Duration = Duration::from_secs(10);
pub const DEFAULT_ROBUSTNESS_VARIABLE: u8 = 2;
pub const DEFAULT_LAST_MEMBER_QUERY_INTERVAL: Duration = Duration::from_secs(1);

/// All IGMP routers multicast address (224.0.0.1)
pub const ALL_HOSTS_GROUP: Ipv4Addr = Ipv4Addr::new(224, 0, 0, 1);

/// All IGMP routers address for Leave messages (224.0.0.2)
pub const ALL_ROUTERS_GROUP: Ipv4Addr = Ipv4Addr::new(224, 0, 0, 2);

/// Compute Group Membership Interval (GMI)
/// GMI = (Robustness Variable * Query Interval) + Query Response Interval
pub fn group_membership_interval(
    robustness: u8,
    query_interval: Duration,
    query_response: Duration,
) -> Duration {
    query_interval * robustness as u32 + query_response
}

/// Compute Other Querier Present Interval
/// OQPI = (Robustness Variable * Query Interval) + (Query Response Interval / 2)
pub fn other_querier_present_interval(
    robustness: u8,
    query_interval: Duration,
    query_response: Duration,
) -> Duration {
    query_interval * robustness as u32 + query_response / 2
}

/// Configuration for IGMP on an interface
#[derive(Debug, Clone)]
pub struct IgmpConfig {
    /// Time between general queries when we are the querier
    pub query_interval: Duration,
    /// Maximum response time advertised in queries
    pub query_response_interval: Duration,
    /// Robustness variable (number of retransmissions)
    pub robustness_variable: u8,
    /// Time between group-specific queries after Leave
    pub last_member_query_interval: Duration,
}

impl Default for IgmpConfig {
    fn default() -> Self {
        Self {
            query_interval: DEFAULT_QUERY_INTERVAL,
            query_response_interval: DEFAULT_QUERY_RESPONSE_INTERVAL,
            robustness_variable: DEFAULT_ROBUSTNESS_VARIABLE,
            last_member_query_interval: DEFAULT_LAST_MEMBER_QUERY_INTERVAL,
        }
    }
}

impl IgmpConfig {
    /// Last Member Query Count: the Robustness Variable (RFC 3376 §8.9)
    pub fn last_member_query_count(&self) -> u8 {
        self.robustness_variable
    }

    /// Last Member Query Time, LMQI × LMQC (RFC 3376 §8.8)
    pub fn last_member_query_time(&self) -> Duration {
        self.last_member_query_interval * self.last_member_query_count() as u32
    }

    /// Startup Query Interval: 1/4 of the Query Interval (RFC 3376 §8.6)
    pub fn startup_query_interval(&self) -> Duration {
        self.query_interval / 4
    }

    /// Startup Query Count: the Robustness Variable (RFC 3376 §8.7)
    pub fn startup_query_count(&self) -> u8 {
        self.robustness_variable
    }

    /// Compute the Group Membership Interval for this config
    pub fn group_membership_interval(&self) -> Duration {
        group_membership_interval(
            self.robustness_variable,
            self.query_interval,
            self.query_response_interval,
        )
    }

    /// Compute the Other Querier Present Interval for this config
    pub fn other_querier_present_interval(&self) -> Duration {
        other_querier_present_interval(
            self.robustness_variable,
            self.query_interval,
            self.query_response_interval,
        )
    }
}

/// Events that can occur in the IGMP state machine
#[derive(Debug, Clone)]
pub enum IgmpEvent {
    /// Enable IGMP querier on an interface
    EnableQuerier {
        interface: String,
        interface_ip: Ipv4Addr,
    },
    /// Disable IGMP querier on an interface
    DisableQuerier { interface: String },
    /// Received an IGMP packet
    PacketReceived {
        interface: String,
        src_ip: Ipv4Addr,
        msg_type: u8,
        max_resp_time: u8,
        group: Ipv4Addr,
    },
    /// Query timer expired - time to send a General Query
    QueryTimerExpired { interface: String },
    /// Other querier present timer expired - we become querier
    OtherQuerierExpired { interface: String },
    /// Group membership expired
    GroupExpired { interface: String, group: Ipv4Addr },
    /// Time to send the next Group-Specific Query after a Leave
    /// (RFC 3376 6.6.3.1). It does not mean that the group expired.
    SendGroupQuery { interface: String, group: Ipv4Addr },
}

/// Group membership state on an interface
#[derive(Debug, Clone)]
pub struct GroupState {
    /// Multicast group address
    pub group: Ipv4Addr,
    /// When the membership expires
    pub expires_at: Instant,
    /// Last host to report membership
    pub last_reporter: Option<Ipv4Addr>,
    /// Pending group-specific queries remaining
    pub pending_queries: u8,
    /// Timer for group-specific query
    pub query_timer: Option<Instant>,
    /// Older Host Present timer: until then, an IGMPv1 host is a member and
    /// leaves are ignored (RFC 2236 §4, RFC 3376 §7.3.2)
    pub v1_host_until: Option<Instant>,
}

impl GroupState {
    /// Create new group state with the given expiry time
    pub fn new(group: Ipv4Addr, expires_at: Instant) -> Self {
        Self {
            group,
            expires_at,
            last_reporter: None,
            pending_queries: 0,
            query_timer: None,
            v1_host_until: None,
        }
    }

    /// Check if membership has expired
    pub fn is_expired(&self, now: Instant) -> bool {
        now >= self.expires_at
    }

    /// Refresh the membership expiry time
    pub fn refresh(&mut self, expires_at: Instant, reporter: Option<Ipv4Addr>) {
        self.expires_at = expires_at;
        if reporter.is_some() {
            self.last_reporter = reporter;
        }
        // The pending Group-Specific Queries still go (RFC 3376 6.6.3.1).
        // The group timer is now above LMQT, so they carry the S flag.
    }
}

/// Per-interface IGMP state
#[derive(Debug)]
pub struct InterfaceIgmpState {
    /// Interface name
    pub interface: String,
    /// Our IP address on this interface
    pub interface_ip: Ipv4Addr,
    /// Configuration
    pub config: IgmpConfig,
    /// Whether we are the elected querier
    pub is_querier: bool,
    /// Other querier's IP and when it expires
    pub other_querier: Option<(Ipv4Addr, Instant)>,
    /// Active group memberships on this interface
    pub groups: HashMap<Ipv4Addr, GroupState>,
    /// When the next general query should be sent (if we're querier)
    pub next_query_time: Option<Instant>,
    /// General Queries of the startup burst not yet sent: a querier starts
    /// with Startup Query Count queries, Startup Query Interval apart
    /// (RFC 3376 §8.6, §8.7), so a host that misses the first one answers
    /// the next within seconds instead of a full Query Interval later.
    pub startup_queries_remaining: u8,
}

impl InterfaceIgmpState {
    /// Create new IGMP state for an interface
    pub fn new(interface: String, interface_ip: Ipv4Addr, config: IgmpConfig) -> Self {
        Self {
            interface,
            interface_ip,
            is_querier: true, // Assume querier until we hear from another
            other_querier: None,
            startup_queries_remaining: config.startup_query_count(),
            groups: HashMap::new(),
            next_query_time: None,
            config,
        }
    }

    /// Get the current querier IP (us or other)
    pub fn querier_ip(&self) -> Ipv4Addr {
        if let Some((ip, _)) = self.other_querier {
            ip
        } else {
            self.interface_ip
        }
    }

    /// Check if we should be querier (lower IP wins)
    fn should_be_querier(&self, other_ip: Ipv4Addr) -> bool {
        // Lower IP address wins the election
        self.interface_ip < other_ip
    }

    /// Handle receiving a query from another querier
    pub fn received_query(&mut self, src_ip: Ipv4Addr, now: Instant) -> Vec<TimerRequest> {
        let mut timers = Vec::new();

        // Ignore a query from our own address: our own looped back, or
        // another router's that holds the same address (an anycast gateway
        // on each end of a bridged segment). Neither is a lower-addressed
        // querier, so both routers keep querying, and hosts answer the
        // duplicate queries as they would any other.
        // Ignore a query from 0.0.0.0 too: it comes from a snooping switch
        // or bridge querying without an address, not from a multicast
        // router (RFC 4541 §2.1.1), and would win every lowest-address
        // election while no host treats it as a router.
        if src_ip == self.interface_ip || src_ip.is_unspecified() {
            return timers;
        }

        // Querier election: lower IP wins
        if !self.should_be_querier(src_ip) {
            // Other querier has lower IP - step down. A querier that later
            // takes the role back sends one query, not a startup burst.
            self.is_querier = false;
            self.startup_queries_remaining = 0;
            let expiry = now + self.config.other_querier_present_interval();
            self.other_querier = Some((src_ip, expiry));

            // Schedule timer to reclaim querier role if other goes silent
            timers.push(TimerRequest {
                timer_type: TimerType::IgmpOtherQuerierPresent {
                    interface: self.interface.clone(),
                },
                fire_at: expiry,
                replace_existing: true,
            });
        }

        timers
    }

    /// Handle receiving a membership report
    pub fn received_report(
        &mut self,
        src_ip: Ipv4Addr,
        group: Ipv4Addr,
        now: Instant,
    ) -> Vec<TimerRequest> {
        let mut timers = Vec::new();

        // Ignore reports for all-hosts group or router groups
        if group == ALL_HOSTS_GROUP || group == ALL_ROUTERS_GROUP {
            return timers;
        }

        // Ignore non-multicast groups
        if !group.is_multicast() {
            return timers;
        }

        let expiry = now + self.config.group_membership_interval();

        if let Some(state) = self.groups.get_mut(&group) {
            // Refresh existing membership
            state.refresh(expiry, Some(src_ip));
        } else {
            // New group membership
            let mut state = GroupState::new(group, expiry);
            state.last_reporter = Some(src_ip);
            self.groups.insert(group, state);
        }

        // Schedule expiry timer
        timers.push(TimerRequest {
            timer_type: TimerType::IgmpGroupExpiry {
                interface: self.interface.clone(),
                group,
            },
            fire_at: expiry,
            replace_existing: true,
        });

        timers
    }

    /// Handle receiving an IGMPv1 report: a membership report that also
    /// starts the group's Older Host Present timer, the Older Host Present
    /// Interval (RFC 3376 §8.13) being the Group Membership Interval.
    pub fn received_v1_report(
        &mut self,
        src_ip: Ipv4Addr,
        group: Ipv4Addr,
        now: Instant,
    ) -> Vec<TimerRequest> {
        let timers = self.received_report(src_ip, group, now);
        if let Some(state) = self.groups.get_mut(&group) {
            state.v1_host_until = Some(now + self.config.group_membership_interval());
        }
        timers
    }

    /// Handle receiving a Leave message
    pub fn received_leave(&mut self, group: Ipv4Addr, now: Instant) -> Vec<TimerRequest> {
        let mut timers = Vec::new();

        // Only the querier sends group-specific queries
        if !self.is_querier {
            return timers;
        }

        // A v1 host does not answer the queries a leave triggers, so the
        // leave is ignored while one is present (RFC 2236 §4)
        if self
            .groups
            .get(&group)
            .and_then(|g| g.v1_host_until)
            .is_some_and(|until| now < until)
        {
            return timers;
        }

        // RFC 3376 §6.6.3.1: lower the group timer to LMQT, send the first
        // Group-Specific Query now and the rest every LMQI. The group goes
        // at LMQT unless a report refreshes it.
        if let Some(state) = self.groups.get_mut(&group) {
            state.pending_queries = self.config.last_member_query_count();
            state.query_timer = Some(now);
            state.expires_at = now + self.config.last_member_query_time();

            timers.push(TimerRequest {
                timer_type: TimerType::IgmpGroupQuery {
                    interface: self.interface.clone(),
                    group,
                },
                fire_at: now,
                replace_existing: true,
            });
            timers.push(TimerRequest {
                timer_type: TimerType::IgmpGroupExpiry {
                    interface: self.interface.clone(),
                    group,
                },
                fire_at: state.expires_at,
                replace_existing: true,
            });
        }

        timers
    }

    /// Handle group-specific query timer expiry
    pub fn group_query_expired(
        &mut self,
        group: Ipv4Addr,
        now: Instant,
    ) -> (Vec<TimerRequest>, bool) {
        let mut timers = Vec::new();
        let mut send_query = false;

        if let Some(state) = self.groups.get_mut(&group) {
            if state.pending_queries > 0 {
                state.pending_queries -= 1;
                send_query = true;

                // The group timer was lowered to LMQT at the leave; only the
                // remaining queries are scheduled here.
                if state.pending_queries > 0 {
                    let query_time = now + self.config.last_member_query_interval;
                    state.query_timer = Some(query_time);

                    timers.push(TimerRequest {
                        timer_type: TimerType::IgmpGroupQuery {
                            interface: self.interface.clone(),
                            group,
                        },
                        fire_at: query_time,
                        replace_existing: true,
                    });
                }
            }
        }

        (timers, send_query)
    }

    /// Handle other querier present timer expiry
    pub fn other_querier_expired(&mut self, now: Instant) -> Vec<TimerRequest> {
        let mut timers = Vec::new();

        // Become querier again
        self.is_querier = true;
        self.other_querier = None;

        // Schedule first general query
        let query_time = now; // Send immediately
        self.next_query_time = Some(query_time);

        timers.push(TimerRequest {
            timer_type: TimerType::IgmpGeneralQuery {
                interface: self.interface.clone(),
            },
            fire_at: query_time,
            replace_existing: true,
        });

        timers
    }

    /// Handle general query timer expiry
    pub fn query_timer_expired(&mut self, now: Instant) -> Vec<TimerRequest> {
        let mut timers = Vec::new();

        if !self.is_querier {
            return timers;
        }

        // Schedule next general query: the startup burst's spacing until its
        // last query has gone, then the Query Interval.
        self.startup_queries_remaining = self.startup_queries_remaining.saturating_sub(1);
        let interval = if self.startup_queries_remaining > 0 {
            self.config.startup_query_interval()
        } else {
            self.config.query_interval
        };
        let next_query = now + interval;
        self.next_query_time = Some(next_query);

        timers.push(TimerRequest {
            timer_type: TimerType::IgmpGeneralQuery {
                interface: self.interface.clone(),
            },
            fire_at: next_query,
            replace_existing: true,
        });

        timers
    }

    /// Handle group membership expiry
    pub fn group_expired(&mut self, group: Ipv4Addr, now: Instant) -> bool {
        if let Some(state) = self.groups.get(&group) {
            if state.is_expired(now) {
                self.groups.remove(&group);
                return true;
            }
        }
        false
    }

    /// Get all active groups on this interface
    pub fn active_groups(&self) -> Vec<Ipv4Addr> {
        self.groups.keys().copied().collect()
    }

    /// Clean up expired memberships
    pub fn cleanup_expired(&mut self, now: Instant) -> Vec<Ipv4Addr> {
        let expired: Vec<Ipv4Addr> = self
            .groups
            .iter()
            .filter(|(_, state)| state.is_expired(now))
            .map(|(group, _)| *group)
            .collect();

        for group in &expired {
            self.groups.remove(group);
        }

        expired
    }
}

/// Encode a Max Resp Code or QQIC (RFC 3376 §4.1.1, §4.1.7): values below
/// 128 as is, larger ones as 1|exp|mant with value = (mant | 0x10) << (exp + 3),
/// rounded down. Values past the largest code (31744) saturate.
pub fn encode_igmpv3_code(value: u32) -> u8 {
    if value < 128 {
        return value as u8;
    }
    for exp in 0..8u32 {
        let mant = value >> (exp + 3);
        if mant < 0x20 {
            return 0x80 | ((exp as u8) << 4) | (mant as u8 & 0x0F);
        }
    }
    0xFF
}

/// Builder for IGMPv3 Membership Query packets (RFC 3376 §4.1), without
/// source lists. A host that hears an 8-octet IGMPv2 query drops into IGMPv2
/// mode and stops reporting sources (§7.2.1), so mcrd sends only these.
#[derive(Debug)]
pub struct IgmpQueryBuilder {
    /// Max Resp Time in tenths of a second
    pub max_resp_tenths: u32,
    /// Group address (0.0.0.0 for general query)
    pub group: Ipv4Addr,
    /// Suppress Router-Side Processing (§4.1.5)
    pub suppress: bool,
    /// Querier's Robustness Variable (§4.1.6)
    pub qrv: u8,
    /// Querier's Query Interval in seconds (§4.1.7)
    pub qqi_secs: u32,
}

impl IgmpQueryBuilder {
    /// Create a General Query; Max Resp Time is the Query Response Interval
    pub fn general_query(config: &IgmpConfig) -> Self {
        Self {
            max_resp_tenths: (config.query_response_interval.as_millis() / 100) as u32,
            group: Ipv4Addr::UNSPECIFIED,
            suppress: false,
            qrv: config.robustness_variable,
            qqi_secs: config.query_interval.as_secs() as u32,
        }
    }

    /// Create a Group-Specific Query; Max Resp Time is the Last Member Query
    /// Interval (§8.8)
    pub fn group_specific_query(group: Ipv4Addr, config: &IgmpConfig, suppress: bool) -> Self {
        Self {
            max_resp_tenths: (config.last_member_query_interval.as_millis() / 100) as u32,
            group,
            suppress,
            qrv: config.robustness_variable,
            qqi_secs: config.query_interval.as_secs() as u32,
        }
    }
}

impl PacketBuilder for IgmpQueryBuilder {
    fn build(&self) -> Vec<u8> {
        let mut packet = Vec::with_capacity(12);

        // Type: Membership Query (0x11)
        packet.push(IGMP_MEMBERSHIP_QUERY);

        packet.push(encode_igmpv3_code(self.max_resp_tenths));

        // Checksum placeholder
        packet.push(0);
        packet.push(0);

        // Group Address
        packet.extend_from_slice(&self.group.octets());

        // Resv | S | QRV; a QRV above 7 is sent as 0 (§4.1.6)
        let qrv = if self.qrv <= 7 { self.qrv } else { 0 };
        packet.push(((self.suppress as u8) << 3) | qrv);
        packet.push(encode_igmpv3_code(self.qqi_secs));

        // Number of Sources: none
        packet.extend_from_slice(&0u16.to_be_bytes());

        // Calculate and insert checksum
        let checksum = self.calculate_checksum(&packet);
        packet[2] = (checksum >> 8) as u8;
        packet[3] = (checksum & 0xFF) as u8;

        packet
    }
}

/// Builder for IGMP Membership Report packets
#[derive(Debug)]
pub struct IgmpReportBuilder {
    /// Group address being reported
    pub group: Ipv4Addr,
}

impl IgmpReportBuilder {
    /// Create a new membership report
    pub fn new(group: Ipv4Addr) -> Self {
        Self { group }
    }
}

impl PacketBuilder for IgmpReportBuilder {
    fn build(&self) -> Vec<u8> {
        let mut packet = Vec::with_capacity(8);

        // Type: V2 Membership Report (0x16)
        packet.push(IGMP_V2_MEMBERSHIP_REPORT);

        // Max Response Time (unused, set to 0)
        packet.push(0);

        // Checksum placeholder
        packet.push(0);
        packet.push(0);

        // Group Address
        packet.extend_from_slice(&self.group.octets());

        // Calculate and insert checksum
        let checksum = self.calculate_checksum(&packet);
        packet[2] = (checksum >> 8) as u8;
        packet[3] = (checksum & 0xFF) as u8;

        packet
    }
}

/// Builder for IGMP Leave Group packets
#[derive(Debug)]
pub struct IgmpLeaveBuilder {
    /// Group address being left
    pub group: Ipv4Addr,
}

impl IgmpLeaveBuilder {
    /// Create a new leave message
    pub fn new(group: Ipv4Addr) -> Self {
        Self { group }
    }
}

impl PacketBuilder for IgmpLeaveBuilder {
    fn build(&self) -> Vec<u8> {
        let mut packet = Vec::with_capacity(8);

        // Type: Leave Group (0x17)
        packet.push(IGMP_LEAVE_GROUP);

        // Max Response Time (unused, set to 0)
        packet.push(0);

        // Checksum placeholder
        packet.push(0);
        packet.push(0);

        // Group Address
        packet.extend_from_slice(&self.group.octets());

        // Calculate and insert checksum
        let checksum = self.calculate_checksum(&packet);
        packet[2] = (checksum >> 8) as u8;
        packet[3] = (checksum & 0xFF) as u8;

        packet
    }
}

/// Parsed IGMP header
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IgmpHeader {
    /// Message type
    pub msg_type: u8,
    /// Max response time (in 1/10 seconds) - only meaningful for queries
    pub max_resp_time: u8,
    /// Checksum
    pub checksum: u16,
    /// Group address
    pub group: Ipv4Addr,
}

impl IgmpHeader {
    /// Parse an IGMP header from raw bytes
    pub fn parse(data: &[u8]) -> Option<Self> {
        if data.len() < 8 {
            return None;
        }

        Some(Self {
            msg_type: data[0],
            max_resp_time: data[1],
            checksum: u16::from_be_bytes([data[2], data[3]]),
            group: Ipv4Addr::new(data[4], data[5], data[6], data[7]),
        })
    }

    /// Check if this is a general query (group = 0.0.0.0)
    pub fn is_general_query(&self) -> bool {
        self.msg_type == IGMP_MEMBERSHIP_QUERY && self.group == Ipv4Addr::UNSPECIFIED
    }

    /// Check if this is a group-specific query
    pub fn is_group_specific_query(&self) -> bool {
        self.msg_type == IGMP_MEMBERSHIP_QUERY && self.group != Ipv4Addr::UNSPECIFIED
    }

    /// Get the message type as a string
    pub fn type_name(&self) -> &'static str {
        match self.msg_type {
            IGMP_MEMBERSHIP_QUERY => "Membership Query",
            IGMP_V1_MEMBERSHIP_REPORT => "V1 Membership Report",
            IGMP_V2_MEMBERSHIP_REPORT => "V2 Membership Report",
            IGMP_LEAVE_GROUP => "Leave Group",
            _ => "Unknown",
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_default_config() {
        let config = IgmpConfig::default();
        assert_eq!(config.query_interval, Duration::from_secs(125));
        assert_eq!(config.robustness_variable, 2);
    }

    #[test]
    fn test_group_membership_interval() {
        let config = IgmpConfig::default();
        let gmi = config.group_membership_interval();
        // GMI = (2 * 125s) + 10s = 260s
        assert_eq!(gmi, Duration::from_secs(260));
    }

    #[test]
    fn test_other_querier_present_interval() {
        let config = IgmpConfig::default();
        let oqpi = config.other_querier_present_interval();
        // OQPI = (2 * 125s) + (10s / 2) = 255s
        assert_eq!(oqpi, Duration::from_secs(255));
    }

    fn next_fire(timers: &[TimerRequest]) -> Instant {
        assert_eq!(timers.len(), 1, "{timers:?}");
        timers[0].fire_at
    }

    /// RFC 3376 §8.6/§8.7: Startup Query Count (the Robustness Variable, 2)
    /// General Queries, Startup Query Interval (1/4 of the Query Interval)
    /// apart, then the Query Interval.
    #[test]
    fn test_startup_queries_are_a_quarter_interval_apart() {
        let mut state = InterfaceIgmpState::new(
            "eth0".to_string(),
            "192.168.1.1".parse().unwrap(),
            IgmpConfig::default(),
        );
        let t0 = Instant::now();
        let t1 = next_fire(&state.query_timer_expired(t0));
        assert_eq!(t1 - t0, Duration::from_millis(31_250));
        let t2 = next_fire(&state.query_timer_expired(t1));
        assert_eq!(t2 - t1, Duration::from_secs(125));
        let t3 = next_fire(&state.query_timer_expired(t2));
        assert_eq!(t3 - t2, Duration::from_secs(125));
    }

    #[test]
    fn test_startup_query_count_is_the_robustness_variable() {
        let config = IgmpConfig {
            robustness_variable: 3,
            ..IgmpConfig::default()
        };
        let mut state =
            InterfaceIgmpState::new("eth0".to_string(), "192.168.1.1".parse().unwrap(), config);
        let mut t = Instant::now();
        let mut gaps = Vec::new();
        for _ in 0..4 {
            let next = next_fire(&state.query_timer_expired(t));
            gaps.push((next - t).as_millis());
            t = next;
        }
        assert_eq!(gaps, vec![31_250, 31_250, 125_000, 125_000]);
    }

    /// A querier that steps down and later takes the role back sends one
    /// General Query and then keeps the Query Interval (RFC 3376 §6.6.2):
    /// the startup burst is for startup only.
    #[test]
    fn test_reclaiming_the_querier_role_sends_no_startup_burst() {
        let mut state = InterfaceIgmpState::new(
            "eth0".to_string(),
            "192.168.1.10".parse().unwrap(),
            IgmpConfig::default(),
        );
        let t0 = Instant::now();
        state.received_query("192.168.1.1".parse().unwrap(), t0);
        assert!(!state.is_querier);
        let t1 = t0 + state.config.other_querier_present_interval();
        let first = next_fire(&state.other_querier_expired(t1));
        assert_eq!(first, t1);
        let next = next_fire(&state.query_timer_expired(first));
        assert_eq!(next - first, Duration::from_secs(125));
    }

    #[test]
    fn test_interface_state_new() {
        let state = InterfaceIgmpState::new(
            "eth0".to_string(),
            "192.168.1.1".parse().unwrap(),
            IgmpConfig::default(),
        );

        assert_eq!(state.interface, "eth0");
        assert!(state.is_querier);
        assert!(state.other_querier.is_none());
        assert!(state.groups.is_empty());
    }

    #[test]
    fn test_querier_election() {
        let mut state = InterfaceIgmpState::new(
            "eth0".to_string(),
            "192.168.1.10".parse().unwrap(),
            IgmpConfig::default(),
        );

        let now = Instant::now();

        // Receive query from lower IP - should step down
        let timers = state.received_query("192.168.1.5".parse().unwrap(), now);
        assert!(!state.is_querier);
        assert!(state.other_querier.is_some());
        assert!(!timers.is_empty());

        // Receive query from higher IP - should remain non-querier
        let _ = state.received_query("192.168.1.15".parse().unwrap(), now);
        assert!(!state.is_querier);
    }

    /// RFC 4541 §2.1.1, rule 4, on proxy queries a snooping switch sends
    /// with the 'all-zeros' source: "When such proxy queries are received,
    /// they must not be included in the Querier election process." Rule 2b:
    /// "The 0.0.0.0 address is used to indicate that the Query packets are
    /// NOT from a multicast router."
    #[test]
    fn test_unspecified_source_query_is_not_a_querier() {
        let mut state = InterfaceIgmpState::new(
            "eth0".to_string(),
            "192.168.1.10".parse().unwrap(),
            IgmpConfig::default(),
        );

        let timers = state.received_query(Ipv4Addr::UNSPECIFIED, Instant::now());
        assert!(state.is_querier);
        assert!(state.other_querier.is_none());
        assert!(timers.is_empty());
        assert_eq!(state.querier_ip(), state.interface_ip);
    }

    /// Two routers holding the same (anycast) gateway address on one
    /// bridged segment each hear the other's queries from their own address.
    /// RFC 3376 §6.6.2 steps down only on "a query with a lower IP
    /// address"; an equal one is not lower, so neither goes silent for the
    /// Other Querier Present Interval.
    #[test]
    fn test_same_address_query_does_not_step_down() {
        let mut state = InterfaceIgmpState::new(
            "eth0".to_string(),
            "192.168.1.10".parse().unwrap(),
            IgmpConfig::default(),
        );

        let timers = state.received_query("192.168.1.10".parse().unwrap(), Instant::now());
        assert!(state.is_querier);
        assert!(state.other_querier.is_none());
        assert!(timers.is_empty());
    }

    #[test]
    fn test_membership_report() {
        let mut state = InterfaceIgmpState::new(
            "eth0".to_string(),
            "192.168.1.1".parse().unwrap(),
            IgmpConfig::default(),
        );

        let now = Instant::now();
        let group: Ipv4Addr = "239.1.1.1".parse().unwrap();

        let timers = state.received_report("192.168.1.100".parse().unwrap(), group, now);

        assert_eq!(state.groups.len(), 1);
        assert!(state.groups.contains_key(&group));
        assert!(!timers.is_empty());
    }

    #[test]
    fn test_leave_handling() {
        let mut state = InterfaceIgmpState::new(
            "eth0".to_string(),
            "192.168.1.1".parse().unwrap(),
            IgmpConfig::default(),
        );

        let now = Instant::now();
        let group: Ipv4Addr = "239.1.1.1".parse().unwrap();

        // First add membership
        state.received_report("192.168.1.100".parse().unwrap(), group, now);

        // Then process leave
        let timers = state.received_leave(group, now);

        assert!(!timers.is_empty());
        assert!(state.groups.get(&group).unwrap().pending_queries > 0);
    }

    /// Given a leave for a group with members, RFC 3376 §6.6.3.1: the first
    /// Group-Specific Query is due at once, the group timer is lowered to
    /// LMQT = LMQI × LMQC (§8.8), and LMQC is the Robustness Variable (§8.9).
    /// The queries all go before LMQT and do not move the group timer.
    #[test]
    fn test_leave_queries_at_once_and_expires_at_lmqt() {
        let config = IgmpConfig {
            robustness_variable: 3,
            ..IgmpConfig::default()
        };
        let lmqi = config.last_member_query_interval;
        let mut state =
            InterfaceIgmpState::new("eth0".to_string(), "192.168.1.1".parse().unwrap(), config);
        let now = Instant::now();
        let group: Ipv4Addr = "239.1.1.1".parse().unwrap();
        state.received_report("192.168.1.100".parse().unwrap(), group, now);

        let timers = state.received_leave(group, now);
        let fire_at = |want: fn(&TimerType) -> bool| {
            timers
                .iter()
                .find(|t| want(&t.timer_type))
                .map(|t| t.fire_at)
                .unwrap()
        };
        let query_at = fire_at(|t| matches!(t, TimerType::IgmpGroupQuery { .. }));
        let expiry_at = fire_at(|t| matches!(t, TimerType::IgmpGroupExpiry { .. }));
        assert_eq!(query_at, now);
        assert_eq!(expiry_at, now + lmqi * 3);

        let mut at = query_at;
        let mut sent = 0;
        loop {
            let (next, send) = state.group_query_expired(group, at);
            sent += send as u32;
            match next.first() {
                Some(t) => at = t.fire_at,
                None => break,
            }
        }
        assert_eq!(sent, 3);
        assert!(at < expiry_at);
        assert_eq!(state.groups[&group].expires_at, expiry_at);
    }

    /// RFC 3376 6.6.3.1: a report during the last-member queries does not
    /// stop them. All LMQC queries go, and the group timer stays above
    /// LMQT, so the later queries carry the S flag.
    #[test]
    fn a_report_during_the_leave_queries_does_not_stop_them() {
        let config = IgmpConfig {
            robustness_variable: 3,
            ..IgmpConfig::default()
        };
        let lmqt = config.last_member_query_time();
        let mut state =
            InterfaceIgmpState::new("eth0".to_string(), "192.168.1.1".parse().unwrap(), config);
        let now = Instant::now();
        let group: Ipv4Addr = "239.1.1.1".parse().unwrap();
        let host: Ipv4Addr = "192.168.1.100".parse().unwrap();
        state.received_report(host, group, now);
        state.received_leave(group, now);

        let (mut next, send) = state.group_query_expired(group, now);
        assert!(send);
        state.received_report(host, group, now);

        let mut sent = 1;
        while let Some(t) = next.first() {
            let at = t.fire_at;
            let send;
            (next, send) = state.group_query_expired(group, at);
            sent += send as u32;
            assert!(state.groups[&group].expires_at > at + lmqt);
        }
        assert_eq!(sent, 3);
    }

    #[test]
    fn test_igmp_header_parse() {
        // General query: type=0x11, max_resp=100 (10s), checksum=0, group=0.0.0.0
        let data = [0x11, 0x64, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00];
        let header = IgmpHeader::parse(&data).unwrap();

        assert_eq!(header.msg_type, IGMP_MEMBERSHIP_QUERY);
        assert_eq!(header.max_resp_time, 100);
        assert!(header.is_general_query());
        assert!(!header.is_group_specific_query());
    }

    #[test]
    fn test_igmp_header_parse_group_specific() {
        // Group-specific query for 239.1.1.1
        let data = [0x11, 0x64, 0x00, 0x00, 239, 1, 1, 1];
        let header = IgmpHeader::parse(&data).unwrap();

        assert!(header.is_group_specific_query());
        assert!(!header.is_general_query());
        assert_eq!(header.group, "239.1.1.1".parse::<Ipv4Addr>().unwrap());
    }

    /// Ones'-complement sum over the message; 0xFFFF for a correct checksum.
    fn igmp_sum(packet: &[u8]) -> u16 {
        let mut sum: u32 = packet
            .chunks(2)
            .map(|c| u32::from(u16::from_be_bytes([c[0], *c.get(1).unwrap_or(&0)])))
            .sum();
        while sum > 0xFFFF {
            sum = (sum & 0xFFFF) + (sum >> 16);
        }
        sum as u16
    }

    /// Given the default config (QRI 10 s, RV 2, QI 125 s), a General Query
    /// is the 12-octet IGMPv3 form of RFC 3376 §4.1: Max Resp Code 100
    /// (tenths), group 0.0.0.0, S 0, QRV 2, QQIC 125, no sources, and a
    /// valid checksum.
    #[test]
    fn test_query_builder_general() {
        let packet = IgmpQueryBuilder::general_query(&IgmpConfig::default()).build();

        assert_eq!(packet.len(), 12);
        assert_eq!(packet[0], IGMP_MEMBERSHIP_QUERY);
        assert_eq!(packet[1], 100);
        assert_eq!(&packet[4..8], &[0, 0, 0, 0]);
        assert_eq!(packet[8], 0x02);
        assert_eq!(packet[9], 125);
        assert_eq!(&packet[10..12], &[0, 0]);
        assert_eq!(igmp_sum(&packet), 0xFFFF);
    }

    /// Given the default config, a Group-Specific Query carries the group,
    /// Max Resp Code = LMQI (1 s, §8.8), and the S flag when asked (§4.1.5).
    #[test]
    fn test_query_builder_group_specific() {
        let config = IgmpConfig::default();
        let group = "239.2.2.2".parse().unwrap();
        let plain = IgmpQueryBuilder::group_specific_query(group, &config, false).build();
        let suppressed = IgmpQueryBuilder::group_specific_query(group, &config, true).build();

        assert_eq!(plain.len(), 12);
        assert_eq!(plain[1], 10);
        assert_eq!(&plain[4..8], &[239, 2, 2, 2]);
        assert_eq!(plain[8], 0x02);
        assert_eq!(suppressed[8], 0x0A);
        assert_eq!(igmp_sum(&suppressed), 0xFFFF);
    }

    /// RFC 3376 §4.1.1: codes below 128 are the value; from 128 the code is
    /// 1|exp|mant with value (mant | 0x10) << (exp + 3). 128 is exp 0, mant 0
    /// (0x80); 31744 = 0x1F << 10 is the largest (0xFF); 136 = 0x11 << 3 is
    /// 0x81. A value between codes rounds down to the lower one.
    #[test]
    fn test_igmpv3_code_encoding() {
        assert_eq!(encode_igmpv3_code(127), 127);
        assert_eq!(encode_igmpv3_code(128), 0x80);
        assert_eq!(encode_igmpv3_code(136), 0x81);
        assert_eq!(encode_igmpv3_code(143), 0x81);
        assert_eq!(encode_igmpv3_code(31744), 0xFF);
        assert_eq!(encode_igmpv3_code(1_000_000), 0xFF);
    }

    #[test]
    fn test_report_builder() {
        let builder = IgmpReportBuilder::new("239.3.3.3".parse().unwrap());
        let packet = builder.build();

        assert_eq!(packet.len(), 8);
        assert_eq!(packet[0], IGMP_V2_MEMBERSHIP_REPORT);
        assert_eq!(&packet[4..8], &[239, 3, 3, 3]);
    }

    #[test]
    fn test_leave_builder() {
        let builder = IgmpLeaveBuilder::new("239.4.4.4".parse().unwrap());
        let packet = builder.build();

        assert_eq!(packet.len(), 8);
        assert_eq!(packet[0], IGMP_LEAVE_GROUP);
        assert_eq!(&packet[4..8], &[239, 4, 4, 4]);
    }

    #[test]
    fn test_ignore_special_groups() {
        let mut state = InterfaceIgmpState::new(
            "eth0".to_string(),
            "192.168.1.1".parse().unwrap(),
            IgmpConfig::default(),
        );

        let now = Instant::now();

        // Report for all-hosts should be ignored
        state.received_report("192.168.1.100".parse().unwrap(), ALL_HOSTS_GROUP, now);
        assert!(state.groups.is_empty());

        // Report for all-routers should be ignored
        state.received_report("192.168.1.100".parse().unwrap(), ALL_ROUTERS_GROUP, now);
        assert!(state.groups.is_empty());

        // Report for non-multicast should be ignored
        state.received_report(
            "192.168.1.100".parse().unwrap(),
            "10.0.0.1".parse().unwrap(),
            now,
        );
        assert!(state.groups.is_empty());
    }

    #[test]
    fn test_cleanup_expired() {
        let mut state = InterfaceIgmpState::new(
            "eth0".to_string(),
            "192.168.1.1".parse().unwrap(),
            IgmpConfig::default(),
        );

        // Add a group that will expire
        let group: Ipv4Addr = "239.1.1.1".parse().unwrap();
        let expired_time = Instant::now() - Duration::from_secs(1);
        state
            .groups
            .insert(group, GroupState::new(group, expired_time));

        // Add a group that won't expire
        let valid_group: Ipv4Addr = "239.2.2.2".parse().unwrap();
        state.groups.insert(
            valid_group,
            GroupState::new(valid_group, Instant::now() + Duration::from_secs(260)),
        );

        let expired = state.cleanup_expired(Instant::now());
        assert_eq!(expired.len(), 1);
        assert_eq!(expired[0], group);
        assert_eq!(state.groups.len(), 1);
        assert!(state.groups.contains_key(&valid_group));
    }
}
