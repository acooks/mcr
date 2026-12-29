// SPDX-License-Identifier: Apache-2.0 OR MIT
//! Protocol state management for IGMP, PIM, and MSDP.
//!
//! This module contains `ProtocolState` which holds all protocol state machines
//! and raw sockets needed for multicast routing protocol support.

use std::collections::HashMap;
use std::net::Ipv4Addr;
use std::os::fd::OwnedFd;
use std::os::unix::io::{AsRawFd, RawFd};
use std::time::{Duration, Instant};

use anyhow::{Context, Result};
use tokio::sync::mpsc;

use crate::config::Config;
use crate::logging::{Facility, Logger};
use crate::mroute::MulticastRib;
use crate::protocols::igmp::InterfaceIgmpState;
use crate::protocols::msdp::MsdpState;
use crate::protocols::pim::PimState;
use crate::protocols::{ProtocolEvent, TimerRequest, TimerType};
use crate::{log_debug, log_info, log_warning, ForwardingRule};

use super::actions::{MribAction, OutgoingPacket, ProtocolHandlerResult, ProtocolType};
use super::socket_helpers;
use super::{
    get_interface_ipv4, lookup_rpf_route, parse_group_prefix, parse_pim_join_prune,
    EventSubscriptionManager,
};

/// Get current Unix timestamp in seconds
pub(super) fn unix_timestamp() -> u64 {
    use std::time::{SystemTime, UNIX_EPOCH};
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

/// Protocol state management for IGMP, PIM, and MSDP
///
/// This struct holds all protocol state machines and raw sockets needed
/// for multicast routing protocol support. It runs in the supervisor
/// process to maintain centralized state.
pub struct ProtocolState {
    /// IGMP state per interface (querier election, group membership)
    pub igmp_state: HashMap<String, InterfaceIgmpState>,

    /// Global PIM-SM state (neighbors, (*,G) and (S,G) entries)
    pub pim_state: PimState,

    /// Global MSDP state (peers, SA cache)
    pub msdp_state: MsdpState,

    /// Multicast Routing Information Base - merges static + dynamic routes
    pub mrib: MulticastRib,

    /// Raw socket for sending IGMP packets (protocol 2)
    pub igmp_send_socket: Option<OwnedFd>,

    /// AF_PACKET socket for receiving IGMP packets (captures at L2)
    pub igmp_recv_socket: Option<OwnedFd>,

    /// Raw socket for PIM packets (protocol 103)
    pub pim_socket: Option<OwnedFd>,

    /// Channel to send timer requests
    pub timer_tx: Option<mpsc::Sender<TimerRequest>>,

    /// Channel to send MSDP TCP commands
    pub msdp_tcp_tx: Option<mpsc::Sender<crate::protocols::msdp_tcp::MsdpTcpCommand>>,

    /// Channel to send protocol events (for spawning receiver loop)
    pub event_tx: Option<mpsc::Sender<ProtocolEvent>>,

    /// Whether the protocol receiver loop has been started
    pub receiver_loop_running: std::sync::Arc<std::sync::atomic::AtomicBool>,

    /// Shutdown signal for the protocol receiver loop (to restart with new sockets)
    pub receiver_loop_shutdown_tx: Option<tokio::sync::watch::Sender<bool>>,

    /// Handle for the protocol receiver task (needed to abort on restart)
    pub receiver_loop_handle: Option<tokio::task::JoinHandle<()>>,

    /// Whether protocols are enabled
    pub igmp_enabled: bool,
    pub pim_enabled: bool,
    pub msdp_enabled: bool,

    /// Logger for protocol events
    pub(super) logger: Logger,

    /// Event subscription manager for push notifications
    pub event_manager: Option<EventSubscriptionManager>,

    /// Event buffer size for subscription manager
    event_buffer_size: usize,

    /// Pending timers from protocol init (processed after timer_tx is available)
    pub(super) pending_igmp_timers: Vec<TimerRequest>,
}

impl ProtocolState {
    /// Create a new ProtocolState with protocols disabled
    pub fn new(logger: Logger) -> Self {
        Self {
            igmp_state: HashMap::new(),
            pim_state: PimState::new(),
            msdp_state: MsdpState::new(),
            mrib: MulticastRib::new(),
            igmp_send_socket: None,
            igmp_recv_socket: None,
            pim_socket: None,
            timer_tx: None,
            msdp_tcp_tx: None,
            event_tx: None,
            receiver_loop_running: std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false)),
            receiver_loop_shutdown_tx: None,
            receiver_loop_handle: None,
            igmp_enabled: false,
            pim_enabled: false,
            msdp_enabled: false,
            logger,
            event_manager: None,
            event_buffer_size: 256, // Default
            pending_igmp_timers: Vec::new(),
        }
    }

    /// Enable event subscription manager for external control plane integration
    pub fn enable_event_subscriptions(&mut self, buffer_size: usize) {
        self.event_buffer_size = buffer_size;
        self.event_manager = Some(EventSubscriptionManager::new(buffer_size));
    }

    /// Get the configured event buffer size
    pub fn event_buffer_size(&self) -> usize {
        self.event_buffer_size
    }

    /// Emit an event to all subscribers (if event manager is enabled)
    pub fn emit_event(&self, event: crate::ProtocolEventNotification) {
        if let Some(ref manager) = self.event_manager {
            manager.send(event);
        }
    }

    /// Apply MRIB actions returned by a protocol handler
    pub fn apply_mrib_actions(&mut self, actions: Vec<MribAction>) {
        for action in actions {
            match action {
                MribAction::AddIgmpMembership {
                    interface,
                    group,
                    membership,
                } => {
                    self.mrib.add_igmp_membership(&interface, group, membership);
                }
                MribAction::RemoveIgmpMembership { interface, group } => {
                    self.mrib.remove_igmp_membership(&interface, group);
                }
                MribAction::AddStarGRoute(route) => {
                    self.mrib.add_star_g_route(route);
                }
                MribAction::RemoveStarGRoute { group } => {
                    self.mrib.remove_star_g_route(group);
                }
                MribAction::AddSgRoute(route) => {
                    self.mrib.add_sg_route(route);
                }
                MribAction::RemoveSgRoute { source, group } => {
                    self.mrib.remove_sg_route(source, group);
                }
            }
        }
    }

    /// Emit notifications returned by a protocol handler
    pub fn emit_notifications(&self, notifications: Vec<crate::ProtocolEventNotification>) {
        for notification in notifications {
            self.emit_event(notification);
        }
    }

    /// Initialize IGMP on specified interfaces
    pub fn enable_igmp(&mut self, interfaces: &[String], config: &crate::config::IgmpConfig) {
        use crate::protocols::igmp::IgmpConfig as ProtocolIgmpConfig;

        let igmp_config = ProtocolIgmpConfig {
            query_interval: std::time::Duration::from_secs(config.query_interval as u64),
            query_response_interval: std::time::Duration::from_secs(
                config.query_response_interval as u64,
            ),
            robustness_variable: config.robustness,
            ..ProtocolIgmpConfig::default()
        };

        for iface in interfaces {
            // Check multicast capability
            if let Err(e) = socket_helpers::check_multicast_capability(iface) {
                log_warning!(
                    self.logger,
                    Facility::Supervisor,
                    &format!("IGMP on {}: {}", iface, e)
                );
            }

            // Get interface IP address
            if let Some(ip) = get_interface_ipv4(iface) {
                let state = InterfaceIgmpState::new(iface.clone(), ip, igmp_config.clone());
                self.igmp_state.insert(iface.clone(), state);

                // Schedule initial General Query for this interface
                // The query will trigger hosts to send Membership Reports
                self.pending_igmp_timers.push(TimerRequest {
                    timer_type: TimerType::IgmpGeneralQuery {
                        interface: iface.clone(),
                    },
                    fire_at: Instant::now(), // Send immediately
                    replace_existing: true,
                });

                log_info!(
                    self.logger,
                    Facility::Supervisor,
                    &format!("IGMP enabled on interface {} (IP: {})", iface, ip)
                );
            } else {
                log_warning!(
                    self.logger,
                    Facility::Supervisor,
                    &format!("Cannot enable IGMP on {}: no IPv4 address found", iface)
                );
            }
        }
        self.igmp_enabled = !self.igmp_state.is_empty();
    }

    /// Initialize PIM-SM with the given configuration
    pub fn enable_pim(&mut self, config: &crate::config::PimConfig) {
        use crate::protocols::pim::PimInterfaceConfig;

        // Determine router ID
        let router_id = config.router_id.unwrap_or_else(|| {
            // Use highest interface IP as default router ID
            config
                .interfaces
                .iter()
                .filter_map(|iface| get_interface_ipv4(&iface.name))
                .max()
                .unwrap_or(Ipv4Addr::new(0, 0, 0, 1))
        });

        // Create new PIM state
        self.pim_state = PimState::new();
        self.pim_state.config.router_id = Some(router_id);

        // Configure RP if we are one
        if let Some(rp_addr) = config.rp_address {
            self.pim_state.config.rp_address = Some(rp_addr);
        }

        // Add static RP mappings
        for rp_config in &config.static_rp {
            if let Ok((group, prefix_len)) = parse_group_prefix(&rp_config.group) {
                self.pim_state
                    .config
                    .set_static_rp(group, prefix_len, rp_config.rp);
            }
        }

        // Initialize per-interface PIM state
        for iface_config in &config.interfaces {
            // Check multicast capability
            if let Err(e) = socket_helpers::check_multicast_capability(&iface_config.name) {
                log_warning!(
                    self.logger,
                    Facility::Supervisor,
                    &format!("PIM on {}: {}", iface_config.name, e)
                );
            }

            if let Some(ip) = get_interface_ipv4(&iface_config.name) {
                let pim_iface_config = PimInterfaceConfig {
                    dr_priority: iface_config.dr_priority,
                    hello_period: std::time::Duration::from_secs(iface_config.hello_period),
                    ..PimInterfaceConfig::default()
                };
                let timers =
                    self.pim_state
                        .enable_interface(&iface_config.name, ip, pim_iface_config);

                // Schedule PIM Hello timer (if timer channel is available)
                if let Some(ref timer_tx) = self.timer_tx {
                    for timer in timers {
                        if let Err(e) = timer_tx.try_send(timer) {
                            log_warning!(
                                self.logger,
                                Facility::Supervisor,
                                &format!("Failed to schedule PIM Hello timer: {}", e)
                            );
                        }
                    }
                }

                log_info!(
                    self.logger,
                    Facility::Supervisor,
                    &format!(
                        "PIM enabled on interface {} (IP: {}, DR priority: {})",
                        iface_config.name, ip, iface_config.dr_priority
                    )
                );
            }
        }

        self.pim_enabled = !config.interfaces.is_empty();
        if self.pim_enabled {
            log_info!(
                self.logger,
                Facility::Supervisor,
                &format!("PIM-SM initialized with router_id={}", router_id)
            );
        }
    }

    /// Process a protocol event and return any timer requests
    pub fn process_event(&mut self, event: ProtocolEvent) -> Vec<TimerRequest> {
        let result = match event {
            ProtocolEvent::Igmp(igmp_event) => self.handle_igmp_event(igmp_event),
            ProtocolEvent::Pim(pim_event) => self.handle_pim_event(pim_event),
            ProtocolEvent::Msdp(msdp_event) => self.handle_msdp_event(msdp_event),
            ProtocolEvent::TimerExpired(timer_type) => self.handle_timer_expired(timer_type),
        };

        // Apply MRIB actions, emit notifications, and send packets
        self.apply_mrib_actions(result.mrib_actions);
        self.emit_notifications(result.notifications);
        self.send_outgoing_packets(result.packets);

        result.timers
    }

    fn handle_igmp_event(
        &mut self,
        event: crate::protocols::igmp::IgmpEvent,
    ) -> ProtocolHandlerResult {
        use crate::protocols::igmp::IgmpEvent;
        let now = Instant::now();
        let mut result = ProtocolHandlerResult::new();

        match event {
            IgmpEvent::EnableQuerier {
                interface,
                interface_ip,
            } => {
                let igmp_config = crate::protocols::igmp::IgmpConfig::default();
                let state = InterfaceIgmpState::new(interface.clone(), interface_ip, igmp_config);
                self.igmp_state.insert(interface, state);
            }
            IgmpEvent::DisableQuerier { interface } => {
                self.igmp_state.remove(&interface);
            }
            IgmpEvent::PacketReceived {
                interface,
                src_ip,
                msg_type,
                max_resp_time: _,
                group,
            } => {
                if let Some(igmp_state) = self.igmp_state.get_mut(&interface) {
                    match msg_type {
                        0x11 => {
                            // Query - handle querier election
                            result.add_timers(igmp_state.received_query(src_ip, now));
                        }
                        0x12 | 0x16 => {
                            // V1 or V2 Membership Report
                            let timers = if msg_type == 0x12 {
                                igmp_state.received_v1_report(src_ip, group, now)
                            } else {
                                igmp_state.received_report(src_ip, group, now)
                            };
                            result.add_timers(timers);
                            // Add to MRIB if this is a new group (read access is kept)
                            let is_new = !self
                                .mrib
                                .get_igmp_interfaces_for_group(group)
                                .contains(&interface);
                            if is_new {
                                let membership = crate::mroute::IgmpMembership {
                                    group,
                                    expires_at: now + igmp_state.config.group_membership_interval(),
                                    last_reporter: Some(src_ip),
                                };
                                result.add_action(MribAction::AddIgmpMembership {
                                    interface: interface.clone(),
                                    group,
                                    membership,
                                });
                                result.notify(
                                    crate::ProtocolEventNotification::IgmpMembershipChange {
                                        interface: interface.clone(),
                                        group,
                                        action: crate::MembershipAction::Join,
                                        reporter: Some(src_ip),
                                        timestamp: unix_timestamp(),
                                    },
                                );

                                self.add_igmp_downstream_to_pim(
                                    &interface,
                                    group,
                                    now,
                                    false,
                                    &mut result,
                                );
                            }
                        }
                        0x17 => {
                            // Leave Group
                            result.add_timers(igmp_state.received_leave(group, now));
                        }
                        _ => {}
                    }
                } else {
                    // IGMP not explicitly enabled on this interface - auto-enable in passive mode
                    // for Membership Reports (0x12, 0x16) to track group membership and trigger PIM joins
                    if msg_type == 0x12 || msg_type == 0x16 {
                        // Look up interface IP for IGMP state
                        if let Some(interface_ip) = get_interface_ipv4(&interface) {
                            log_info!(
                                self.logger,
                                Facility::Supervisor,
                                &format!(
                                    "Auto-enabling IGMP (passive mode) on interface '{}' due to received report for group {}",
                                    interface, group
                                )
                            );

                            // Create IGMP state in passive mode (no query timer scheduled)
                            let igmp_config = crate::protocols::igmp::IgmpConfig::default();
                            let mut passive_state = InterfaceIgmpState::new(
                                interface.clone(),
                                interface_ip,
                                igmp_config,
                            );
                            // Set as non-querier since we're in passive mode
                            passive_state.is_querier = false;

                            // Process the report
                            let timers = if msg_type == 0x12 {
                                passive_state.received_v1_report(src_ip, group, now)
                            } else {
                                passive_state.received_report(src_ip, group, now)
                            };
                            result.add_timers(timers);

                            // Add IGMP membership to MRIB
                            let membership = crate::mroute::IgmpMembership {
                                group,
                                expires_at: now + passive_state.config.group_membership_interval(),
                                last_reporter: Some(src_ip),
                            };
                            result.add_action(MribAction::AddIgmpMembership {
                                interface: interface.clone(),
                                group,
                                membership,
                            });
                            result.notify(crate::ProtocolEventNotification::IgmpMembershipChange {
                                interface: interface.clone(),
                                group,
                                action: crate::MembershipAction::Join,
                                reporter: Some(src_ip),
                                timestamp: unix_timestamp(),
                            });

                            self.add_igmp_downstream_to_pim(
                                &interface,
                                group,
                                now,
                                true,
                                &mut result,
                            );

                            // Store the passive IGMP state
                            self.igmp_state.insert(interface.clone(), passive_state);
                            self.igmp_enabled = true;
                        } else {
                            log_warning!(
                                self.logger,
                                Facility::Supervisor,
                                &format!(
                                    "Cannot auto-enable IGMP on interface '{}': no IPv4 address found",
                                    interface
                                )
                            );
                        }
                    } else {
                        // Ignore queries and leaves on interfaces without IGMP state
                        log_debug!(
                            self.logger,
                            Facility::Supervisor,
                            &format!(
                                "Ignoring IGMP {} from {} for group {} on interface '{}' (IGMP not enabled)",
                                match msg_type {
                                    0x11 => "Query",
                                    0x17 => "Leave",
                                    _ => "Unknown",
                                },
                                src_ip, group, interface
                            )
                        );
                    }
                }
            }
            IgmpEvent::QueryTimerExpired { interface } => {
                if let Some(igmp_state) = self.igmp_state.get_mut(&interface) {
                    result.add_timers(igmp_state.query_timer_expired(now));
                }
            }
            IgmpEvent::OtherQuerierExpired { interface } => {
                if let Some(igmp_state) = self.igmp_state.get_mut(&interface) {
                    result.add_timers(igmp_state.other_querier_expired(now));
                }
            }
            IgmpEvent::GroupExpired { interface, group } => {
                if let Some(igmp_state) = self.igmp_state.get_mut(&interface) {
                    igmp_state.group_expired(group, now);
                    self.end_igmp_membership(&interface, group, &mut result);
                }
            }
            IgmpEvent::SendGroupQuery { interface, group } => {
                self.handle_igmp_group_query_timer(&interface, group, now, &mut result);
            }
        }
        result
    }

    /// Make `interface` a downstream of the (*,G) route for `group` after an
    /// IGMP report for a new group there. If PIM has no (*,G) route for the
    /// group, make one towards the RP. Then run the upstream (*,G) state
    /// machine, which sends the first (*,G) Join (`update_upstream`).
    /// `passive` tells which IGMP path called: the querier path or the
    /// passive (auto-enabled) path. It changes only the log text.
    fn add_igmp_downstream_to_pim(
        &mut self,
        interface: &str,
        group: Ipv4Addr,
        now: Instant,
        passive: bool,
        result: &mut ProtocolHandlerResult,
    ) {
        if !self.pim_enabled {
            return;
        }

        if let Some(star_g_state) = self.pim_state.star_g.get_mut(&group) {
            // The route is there: add this interface as a downstream.
            if star_g_state.downstream_interfaces.contains(interface) {
                return;
            }
            star_g_state
                .downstream_interfaces
                .insert(interface.to_string());
            let route = crate::mroute::StarGRoute::from(star_g_state as &_);
            result.add_action(MribAction::AddStarGRoute(route));
        } else {
            // No route: make one towards the RP.
            let Some(rp) = self.pim_state.config.get_rp_for_group(group) else {
                return;
            };
            let rpf = lookup_rpf_route(rp);
            if let Some(ref upstream) = rpf {
                let trigger = if passive { "IGMP (passive)" } else { "IGMP" };
                log_info!(
                    self.logger,
                    Facility::Supervisor,
                    &format!(
                        "{} triggered (*,{}) route creation: RP={}, upstream={}",
                        trigger, group, rp, upstream.interface
                    )
                );
            }

            let mut star_g_state = crate::protocols::pim::StarGState::new(group, rp);
            if let Some(rpf) = rpf {
                star_g_state.upstream_interface = Some(rpf.interface);
                star_g_state.rpf_gateway = rpf.gateway;
            }
            star_g_state
                .downstream_interfaces
                .insert(interface.to_string());
            star_g_state.expires_at = Some(now + Duration::from_secs(210)); // Default PIM holdtime

            let route = crate::mroute::StarGRoute::from(&star_g_state);
            result.add_action(MribAction::AddStarGRoute(route));
            self.pim_state.star_g.insert(group, star_g_state);
            result.notify(crate::ProtocolEventNotification::PimRouteChange {
                route_type: crate::PimTreeType::StarG,
                group,
                source: None,
                action: crate::RouteAction::Add,
                timestamp: unix_timestamp(),
            });
        }

        self.update_upstream(None, group, now, result);
    }

    fn handle_pim_event(
        &mut self,
        event: crate::protocols::pim::PimEvent,
    ) -> ProtocolHandlerResult {
        use crate::protocols::pim::PimEvent;
        let mut result = ProtocolHandlerResult::new();

        match event {
            PimEvent::EnableInterface {
                interface,
                interface_ip,
                dr_priority,
            } => {
                let config = if let Some(priority) = dr_priority {
                    crate::protocols::pim::PimInterfaceConfig {
                        dr_priority: priority,
                        ..Default::default()
                    }
                } else {
                    crate::protocols::pim::PimInterfaceConfig::default()
                };
                let timers = self
                    .pim_state
                    .enable_interface(&interface, interface_ip, config);
                result.add_timers(timers);
            }
            PimEvent::DisableInterface { interface } => {
                self.pim_state.disable_interface(&interface);
                self.update_upstream_all(Instant::now(), &mut result);
            }
            PimEvent::PacketReceived {
                interface: reported_interface,
                src_ip,
                msg_type,
                payload,
            } => {
                match msg_type {
                    0 => {
                        // Hello - parse options and process
                        // Find the correct PIM-enabled interface for this source IP.
                        // In shared namespace setups, IP_PKTINFO may report the wrong interface,
                        // so we look for a PIM-enabled interface in the same subnet as src_ip.
                        let interface = self
                            .pim_state
                            .find_interface_for_neighbor(src_ip)
                            .unwrap_or(reported_interface);

                        let (timers, is_new_neighbor, dr_changed, is_dr) =
                            if let Some(iface_state) = self.pim_state.get_interface_mut(&interface)
                            {
                                // Skip self-originated packets (multicast loop)
                                if src_ip == iface_state.address {
                                    log_debug!(
                                        self.logger,
                                        Facility::Supervisor,
                                        &format!(
                                            "PIM: Ignoring self-originated Hello on interface {}",
                                            interface
                                        )
                                    );
                                    return result;
                                }

                                log_info!(
                                    self.logger,
                                    Facility::Supervisor,
                                    &format!(
                                        "PIM: Processing Hello from {} on interface {}",
                                        src_ip, interface
                                    )
                                );
                                use crate::protocols::pim::PimHelloOption;
                                use std::time::Duration;

                                // Parse Hello options from payload
                                let options = PimHelloOption::parse_all(&payload);
                                let mut holdtime = Duration::from_secs(105); // Default holdtime
                                let mut dr_priority = 1u32; // Default DR priority
                                let mut generation_id = 0u32;

                                for option in options {
                                    match option {
                                        PimHelloOption::Holdtime(h) => {
                                            holdtime = Duration::from_secs(h as u64)
                                        }
                                        PimHelloOption::DrPriority(p) => dr_priority = p,
                                        PimHelloOption::GenerationId(g) => generation_id = g,
                                        PimHelloOption::Unknown { .. } => {}
                                    }
                                }

                                // Check if this is a new neighbor before processing
                                let is_new = !iface_state.has_neighbor(src_ip);

                                let timers = iface_state.received_hello(
                                    src_ip,
                                    holdtime,
                                    dr_priority,
                                    generation_id,
                                    Instant::now(),
                                );

                                // Check if DR election changed
                                let dr_changed = iface_state.elect_dr();
                                let is_dr = iface_state.is_dr();

                                (timers, is_new, dr_changed, is_dr)
                            } else {
                                log_warning!(
                                    self.logger,
                                    Facility::Supervisor,
                                    &format!(
                                        "PIM: Ignored Hello from {} - interface {} not PIM-enabled",
                                        src_ip, interface
                                    )
                                );
                                (Vec::new(), false, false, false)
                            };

                        result.add_timers(timers);

                        // Emit event for new neighbor (outside mutable borrow)
                        if is_new_neighbor {
                            log_info!(
                                self.logger,
                                Facility::Supervisor,
                                &format!(
                                    "PIM: Added neighbor {} on interface {}",
                                    src_ip, interface
                                )
                            );
                            result.notify(crate::ProtocolEventNotification::PimNeighborChange {
                                interface: interface.clone(),
                                neighbor: src_ip,
                                action: crate::NeighborAction::Up,
                                source: crate::NeighborSource::PimHello,
                                timestamp: unix_timestamp(),
                            });
                            // The new neighbor can be the RPF neighbor of an
                            // entry that has none yet.
                            self.update_upstream_all(Instant::now(), &mut result);
                        }

                        if dr_changed {
                            log_debug!(
                                self.logger,
                                Facility::Supervisor,
                                &format!(
                                    "DR election on {} - we are {}DR",
                                    interface,
                                    if is_dr { "" } else { "not " }
                                )
                            );
                        }
                    }
                    1 => {
                        // Register - only if we're RP
                        if let Some(rp_address) = self.pim_state.config.rp_address {
                            // Parse Register message
                            // Register format: 4 bytes flags, then encapsulated IP packet
                            if payload.len() >= 24 {
                                // 4 bytes flags + 20 bytes min IP header
                                let flags = u32::from_be_bytes([
                                    payload[0], payload[1], payload[2], payload[3],
                                ]);
                                let null_register = (flags & 0x40000000) != 0;

                                // Extract source and group from encapsulated IP header
                                let ip_header = &payload[4..];
                                if ip_header.len() >= 20 {
                                    let source = Ipv4Addr::new(
                                        ip_header[12],
                                        ip_header[13],
                                        ip_header[14],
                                        ip_header[15],
                                    );
                                    let group = Ipv4Addr::new(
                                        ip_header[16],
                                        ip_header[17],
                                        ip_header[18],
                                        ip_header[19],
                                    );

                                    // Check if this is a new source (not already in our state)
                                    let is_new_source =
                                        !self.pim_state.sg.contains_key(&(source, group));

                                    let _ = self.pim_state.process_register(
                                        source,
                                        group,
                                        null_register,
                                    );

                                    // Notify MSDP of new local source (only for non-null registers)
                                    if is_new_source && !null_register && self.msdp_enabled {
                                        log_debug!(
                                            self.logger,
                                            Facility::Supervisor,
                                            &format!(
                                                "PIM: notifying MSDP of new source ({}, {})",
                                                source, group
                                            )
                                        );
                                        let now = Instant::now();
                                        let msdp_result = self
                                            .msdp_state
                                            .local_source_active(source, group, rp_address, now);

                                        // Process flood requests
                                        if !msdp_result.floods.is_empty() {
                                            self.process_msdp_floods(msdp_result.floods);
                                        }

                                        result.add_timers(msdp_result.timers);
                                    }
                                }
                            }
                        }
                    }
                    3 => {
                        // Join/Prune - parse the message
                        use std::time::Duration;

                        // Parse Join/Prune message
                        // Format: upstream neighbor (encoded), reserved, num_groups, holdtime
                        // Then for each group: encoded group, num_joins, num_prunes, sources
                        if let Some(jp) = parse_pim_join_prune(&payload) {
                            // Ignore our own Join/Prune messages (can happen due to multicast loopback)
                            let primary_address = self
                                .pim_state
                                .get_interface(&reported_interface)
                                .map(|iface_state| iface_state.address);
                            let is_own_message = primary_address == Some(src_ip);

                            if is_own_message {
                                log_debug!(
                                    self.logger,
                                    Facility::Supervisor,
                                    &format!(
                                        "PIM: Ignoring own Join/Prune on {}",
                                        reported_interface
                                    )
                                );
                            } else if primary_address != Some(jp.upstream) {
                                // RFC 7761 §4.5.1, §4.5.2: the downstream
                                // state machines act on a Join or Prune "with
                                // its Upstream Neighbor Address set to the
                                // router's primary IP address on I". A message
                                // for another router changes nothing here.
                                log_debug!(
                                    self.logger,
                                    Facility::Supervisor,
                                    &format!(
                                        "PIM: Ignoring Join/Prune from {} on {} for upstream neighbor {}",
                                        src_ip, reported_interface, jp.upstream
                                    )
                                );
                            } else {
                                log_info!(
                                    self.logger,
                                    Facility::Supervisor,
                                    &format!(
                                    "PIM: Received Join/Prune from {} on {}: {} joins, {} prunes",
                                    src_ip,
                                    reported_interface,
                                    jp.joins.len(),
                                    jp.prunes.len()
                                )
                                );

                                // Process the joins, get timers. The prunes are
                                // ended below, after the joins.
                                let timers = self.pim_state.process_join_prune(
                                    &reported_interface,
                                    jp.upstream,
                                    &jp.joins,
                                    &[],
                                    Duration::from_secs(jp.holdtime_secs as u64),
                                );
                                result.add_timers(timers);

                                // Populate upstream_interface via RPF lookup for any routes that need it
                                for (source, group) in &jp.joins {
                                    match source {
                                        None => {
                                            // (*,G) - RPF towards RP
                                            if let Some(star_g_state) =
                                                self.pim_state.star_g.get_mut(group)
                                            {
                                                if star_g_state.upstream_interface.is_none() {
                                                    let rpf = lookup_rpf_route(star_g_state.rp);
                                                    star_g_state.rpf_gateway =
                                                        rpf.as_ref().and_then(|r| r.gateway);
                                                    star_g_state.upstream_interface =
                                                        rpf.map(|r| r.interface);
                                                    if let Some(ref iface) =
                                                        star_g_state.upstream_interface
                                                    {
                                                        log_debug!(
                                                        self.logger,
                                                        Facility::Supervisor,
                                                        &format!(
                                                            "RPF lookup for (*,{}) towards RP {}: upstream={}",
                                                            group, star_g_state.rp, iface
                                                        )
                                                    );
                                                    }
                                                }
                                            }
                                        }
                                        Some(src) => {
                                            // (S,G) - RPF towards source
                                            if let Some(sg_state) =
                                                self.pim_state.sg.get_mut(&(*src, *group))
                                            {
                                                if sg_state.upstream_interface.is_none() {
                                                    let rpf = lookup_rpf_route(*src);
                                                    sg_state.rpf_gateway =
                                                        rpf.as_ref().and_then(|r| r.gateway);
                                                    sg_state.upstream_interface =
                                                        rpf.map(|r| r.interface);
                                                    if let Some(ref iface) =
                                                        sg_state.upstream_interface
                                                    {
                                                        log_debug!(
                                                        self.logger,
                                                        Facility::Supervisor,
                                                        &format!(
                                                            "RPF lookup for ({},{}) towards source: upstream={}",
                                                            src, group, iface
                                                        )
                                                    );
                                                    }
                                                }
                                            }
                                        }
                                    }
                                }

                                // Generate MRIB actions for joins
                                for (source, group) in &jp.joins {
                                    match source {
                                        None => {
                                            // (*,G) join - look up the resulting state
                                            if let Some(star_g_state) =
                                                self.pim_state.star_g.get(group)
                                            {
                                                let route =
                                                    crate::mroute::StarGRoute::from(star_g_state);
                                                result.add_action(MribAction::AddStarGRoute(route));
                                                result.notify(
                                                crate::ProtocolEventNotification::PimRouteChange {
                                                    route_type: crate::PimTreeType::StarG,
                                                    group: *group,
                                                    source: None,
                                                    action: crate::RouteAction::Add,
                                                    timestamp: unix_timestamp(),
                                                },
                                            );
                                            }
                                        }
                                        Some(src) => {
                                            // (S,G) join - look up the resulting state
                                            if let Some(sg_state) =
                                                self.pim_state.sg.get(&(*src, *group))
                                            {
                                                let route = crate::mroute::SGRoute::from(sg_state);
                                                result.add_action(MribAction::AddSgRoute(route));
                                                result.notify(
                                                crate::ProtocolEventNotification::PimRouteChange {
                                                    route_type: crate::PimTreeType::SG,
                                                    group: *group,
                                                    source: Some(*src),
                                                    action: crate::RouteAction::Add,
                                                    timestamp: unix_timestamp(),
                                                },
                                            );
                                            }
                                        }
                                    }
                                }

                                // A Prune ends the Join at once: there is no
                                // Prune-Pending wait for an override.
                                for (source, group) in &jp.prunes {
                                    self.end_pim_join(
                                        &reported_interface,
                                        *source,
                                        *group,
                                        &mut result,
                                    );
                                }

                                // A Join can make JoinDesired true: send the
                                // Join upstream (end_pim_join does this for
                                // the Prunes).
                                let mut groups: Vec<Ipv4Addr> =
                                    jp.joins.iter().map(|(_, g)| *g).collect();
                                groups.sort();
                                groups.dedup();
                                for group in groups {
                                    self.update_upstream_group(group, Instant::now(), &mut result);
                                }
                            } // end else (not own message)
                        }
                    }
                    _ => {}
                }
            }
            PimEvent::HelloTimerExpired { interface } => {
                if let Some(iface_state) = self.pim_state.get_interface_mut(&interface) {
                    result.add_timers(iface_state.hello_timer_expired(Instant::now()));
                }
            }
            PimEvent::NeighborExpired {
                interface,
                neighbor,
            } => {
                let neighbor_existed =
                    if let Some(iface_state) = self.pim_state.get_interface_mut(&interface) {
                        iface_state.neighbor_expired(neighbor);
                        // Re-run DR election
                        let _ = iface_state.elect_dr();
                        true
                    } else {
                        false
                    };

                // Emit event for neighbor down (outside mutable borrow)
                if neighbor_existed {
                    result.notify(crate::ProtocolEventNotification::PimNeighborChange {
                        interface: interface.clone(),
                        neighbor,
                        action: crate::NeighborAction::Down,
                        source: crate::NeighborSource::PimHello,
                        timestamp: unix_timestamp(),
                    });
                }
            }
            PimEvent::RouteExpired { source, group } => {
                // Remove the expired route from state
                if let Some(src) = source {
                    // (S,G) expired
                    self.pim_state.sg.remove(&(src, group));
                    result.add_action(MribAction::RemoveSgRoute { source: src, group });
                    result.notify(crate::ProtocolEventNotification::PimRouteChange {
                        route_type: crate::PimTreeType::SG,
                        group,
                        source: Some(src),
                        action: crate::RouteAction::Remove,
                        timestamp: unix_timestamp(),
                    });

                    // Notify MSDP of inactive source (if we're the RP and MSDP is enabled)
                    if self.msdp_enabled && self.pim_state.config.rp_address.is_some() {
                        log_debug!(
                            self.logger,
                            Facility::Supervisor,
                            &format!("PIM: notifying MSDP of expired source ({}, {})", src, group)
                        );
                        self.msdp_state.local_source_inactive(src, group);
                    }
                } else {
                    // (*,G) expired
                    self.pim_state.star_g.remove(&group);
                    result.add_action(MribAction::RemoveStarGRoute { group });
                    result.notify(crate::ProtocolEventNotification::PimRouteChange {
                        route_type: crate::PimTreeType::StarG,
                        group,
                        source: None,
                        action: crate::RouteAction::Remove,
                        timestamp: unix_timestamp(),
                    });
                }
                self.update_upstream(source, group, Instant::now(), &mut result);
            }
            PimEvent::SetStaticRp {
                group,
                prefix_len,
                rp,
            } => {
                self.pim_state.config.set_static_rp(group, prefix_len, rp);
            }
            PimEvent::SetRpAddress { rp } => {
                self.pim_state.config.rp_address = Some(rp);
                // At the RP, RPF'(*,G) is NULL: MCR sends no (*,G) Join.
                self.update_upstream_all(Instant::now(), &mut result);
            }
            PimEvent::DirectSourceDetected {
                interface,
                source,
                group,
            } => {
                // Direct-connect source detection: when we receive multicast traffic
                // on an interface where we are both the DR and the RP for the group,
                // we can shortcut the PIM Register process and directly create (S,G) state.

                // Check if we're the RP for this group
                let is_rp_for_group =
                    self.pim_state.config.rp_address.is_some_and(|rp| {
                        self.pim_state.config.get_rp_for_group(group) == Some(rp)
                    });

                // Check if we're the DR on this interface
                let is_dr = self
                    .pim_state
                    .get_interface(&interface)
                    .is_some_and(|iface_state| iface_state.is_dr());

                // Check if we already have (S,G) state for this source
                let already_has_sg = self.pim_state.sg.contains_key(&(source, group));

                log_info!(
                    self.logger,
                    Facility::Supervisor,
                    &format!(
                        "PIM: DirectSourceDetected check: ({}, {}) on {} - is_rp={}, is_dr={}, has_sg={}",
                        source, group, interface, is_rp_for_group, is_dr, already_has_sg
                    )
                );

                if is_rp_for_group && is_dr && !already_has_sg {
                    log_info!(
                        self.logger,
                        Facility::Supervisor,
                        &format!(
                            "PIM: Direct-connect source active ({}, {}) on {} - creating (S,G) state",
                            source, group, interface
                        )
                    );

                    let now = Instant::now();

                    // Inherit downstream interfaces from (*,G) route if it exists
                    // This ensures traffic from this source is forwarded to existing receivers
                    let inherited_downstream = self
                        .pim_state
                        .star_g
                        .get(&group)
                        .map(|star_g| {
                            // Filter out the upstream interface (where traffic comes from)
                            star_g
                                .downstream_interfaces
                                .iter()
                                .filter(|&iface| iface != &interface)
                                .cloned()
                                .collect::<std::collections::HashSet<String>>()
                        })
                        .unwrap_or_default();

                    log_info!(
                        self.logger,
                        Facility::Supervisor,
                        &format!(
                            "PIM: (S,G) inheriting {} downstream interfaces from (*,G): {:?}",
                            inherited_downstream.len(),
                            inherited_downstream
                        )
                    );

                    // Create (S,G) state
                    let sg_state = crate::protocols::pim::SGState {
                        source,
                        group,
                        upstream_interface: Some(interface.clone()), // Source is directly connected
                        rpf_gateway: None,
                        downstream_interfaces: inherited_downstream.clone(),
                        pim_joined: std::collections::HashMap::new(),
                        spt_bit: true, // We're on the SPT since source is direct
                        created_at: now,
                        expires_at: Some(now + Duration::from_secs(210)), // PIM holdtime
                    };

                    // Store in PIM state
                    self.pim_state.sg.insert((source, group), sg_state.clone());

                    // Add route to MRIB
                    let route = crate::mroute::SGRoute {
                        source,
                        group,
                        upstream_interface: Some(interface.clone()),
                        downstream_interfaces: inherited_downstream,
                        spt_bit: true,
                        created_at: now,
                        expires_at: Some(now + Duration::from_secs(210)),
                    };
                    result.add_action(MribAction::AddSgRoute(route));

                    // Notify of route change
                    result.notify(crate::ProtocolEventNotification::PimRouteChange {
                        route_type: crate::PimTreeType::SG,
                        group,
                        source: Some(source),
                        action: crate::RouteAction::Add,
                        timestamp: unix_timestamp(),
                    });

                    // Schedule expiry timer
                    result.add_timer(TimerRequest {
                        timer_type: TimerType::PimSGExpiry { source, group },
                        fire_at: now + Duration::from_secs(210),
                        replace_existing: true,
                    });

                    // Notify MSDP of local source active
                    if self.msdp_enabled {
                        if let Some(rp_address) = self.pim_state.config.rp_address {
                            log_info!(
                                self.logger,
                                Facility::Supervisor,
                                &format!(
                                    "PIM: Notifying MSDP of direct source ({}, {})",
                                    source, group
                                )
                            );

                            let msdp_result = self
                                .msdp_state
                                .local_source_active(source, group, rp_address, now);

                            log_info!(
                                self.logger,
                                Facility::Supervisor,
                                &format!(
                                    "MSDP: local_source_active returned {} floods, {} timers",
                                    msdp_result.floods.len(),
                                    msdp_result.timers.len()
                                )
                            );

                            // Process flood requests (originate SA to peers)
                            self.process_msdp_floods(msdp_result.floods);

                            result.add_timers(msdp_result.timers);
                        }
                    }
                }
            }
        }
        result
    }

    /// Process MSDP flood requests by sending them via the TCP command channel
    fn process_msdp_floods(&self, floods: Vec<crate::protocols::msdp::SaFloodRequest>) {
        use crate::protocols::msdp_tcp::MsdpTcpCommand;

        log_info!(
            self.logger,
            Facility::Supervisor,
            &format!(
                "MSDP: Processing {} flood request(s), tcp_tx available: {}",
                floods.len(),
                self.msdp_tcp_tx.is_some()
            )
        );

        if let Some(ref tcp_tx) = self.msdp_tcp_tx {
            for flood in floods {
                log_info!(
                    self.logger,
                    Facility::Supervisor,
                    &format!(
                        "MSDP: Sending FloodSa for {} entries from RP {}, exclude: {:?}",
                        flood.entries.len(),
                        flood.rp_address,
                        flood.exclude_peer
                    )
                );
                let cmd = MsdpTcpCommand::FloodSa {
                    rp_address: flood.rp_address,
                    entries: flood.entries,
                    exclude_peer: flood.exclude_peer,
                };
                // Fire and forget - don't block on channel send
                match tcp_tx.try_send(cmd) {
                    Ok(_) => {
                        log_info!(
                            self.logger,
                            Facility::Supervisor,
                            "MSDP: FloodSa command sent to TCP runner"
                        );
                    }
                    Err(e) => {
                        log_warning!(
                            self.logger,
                            Facility::Supervisor,
                            &format!("MSDP: Failed to send FloodSa command: {}", e)
                        );
                    }
                }
            }
        } else {
            log_warning!(
                self.logger,
                Facility::Supervisor,
                "MSDP: Cannot process floods - msdp_tcp_tx is None"
            );
        }
    }

    fn handle_msdp_event(
        &mut self,
        event: crate::protocols::msdp::MsdpEvent,
    ) -> ProtocolHandlerResult {
        use crate::protocols::msdp::MsdpEvent;
        let now = Instant::now();
        let mut result = ProtocolHandlerResult::new();

        match event {
            MsdpEvent::TcpConnectionEstablished { peer, is_active } => {
                log_info!(
                    self.logger,
                    Facility::Supervisor,
                    &format!(
                        "MSDP peer {} connected ({})",
                        peer,
                        if is_active { "active" } else { "passive" }
                    )
                );
                result.add_timers(self.msdp_state.connection_established(peer, is_active, now));
            }
            MsdpEvent::TcpConnectionFailed { peer, reason } => {
                log_warning!(
                    self.logger,
                    Facility::Supervisor,
                    &format!("MSDP peer {} connection failed: {}", peer, reason)
                );
                result.add_timers(self.msdp_state.connection_failed(peer, now));
            }
            MsdpEvent::TcpConnectionClosed { peer, reason } => {
                log_info!(
                    self.logger,
                    Facility::Supervisor,
                    &format!("MSDP peer {} connection closed: {}", peer, reason)
                );
                result.add_timers(self.msdp_state.connection_closed(peer, now));
            }
            MsdpEvent::MessageReceived {
                peer,
                msg_type,
                payload,
            } => {
                use crate::protocols::msdp::{MsdpSaMessage, MSDP_KEEPALIVE, MSDP_SA};

                match msg_type {
                    MSDP_SA => {
                        // Parse SA message
                        if let Some(sa_msg) = MsdpSaMessage::parse(&payload) {
                            let entries: Vec<(Ipv4Addr, Ipv4Addr, Ipv4Addr)> = sa_msg
                                .entries
                                .iter()
                                .map(|&(src, grp)| (src, grp, sa_msg.rp_address))
                                .collect();
                            log_debug!(
                                self.logger,
                                Facility::Supervisor,
                                &format!(
                                    "MSDP: received SA from {} with {} entries",
                                    peer,
                                    entries.len()
                                )
                            );
                            let msdp_result =
                                self.msdp_state.process_sa_message(peer, entries, now);

                            // Process flood requests
                            if !msdp_result.floods.is_empty() {
                                log_debug!(
                                    self.logger,
                                    Facility::Supervisor,
                                    &format!(
                                        "MSDP: flooding {} SA entries to peers",
                                        msdp_result
                                            .floods
                                            .iter()
                                            .map(|f| f.entries.len())
                                            .sum::<usize>()
                                    )
                                );
                                self.process_msdp_floods(msdp_result.floods);
                            }

                            // Process learned sources - create (S,G) routes for groups with local receivers
                            for (source, group) in &msdp_result.learned_sources {
                                // Emit event for new SA entry
                                result.notify(
                                    crate::ProtocolEventNotification::MsdpSaCacheChange {
                                        source: *source,
                                        group: *group,
                                        rp: sa_msg.rp_address,
                                        action: crate::SaCacheAction::Add,
                                        timestamp: unix_timestamp(),
                                    },
                                );

                                // Read access to MRIB is kept
                                let receivers = self.mrib.get_igmp_interfaces_for_group(*group);
                                if !receivers.is_empty() {
                                    log_info!(
                                        self.logger,
                                        Facility::Supervisor,
                                        &format!(
                                            "MSDP: creating (S,G) route for ({}, {}) - {} local receivers",
                                            source, group, receivers.len()
                                        )
                                    );

                                    // Create (S,G) route in MRIB
                                    use crate::mroute::SGRoute;
                                    let mut route = SGRoute::new(*source, *group);
                                    // Add all receiver interfaces as downstream
                                    for iface in receivers {
                                        route.downstream_interfaces.insert(iface);
                                    }
                                    // Set expiry to match SA cache timeout
                                    route.expires_at =
                                        Some(now + self.msdp_state.config.sa_cache_timeout);
                                    result.add_action(MribAction::AddSgRoute(route));
                                }
                            }

                            result.add_timers(msdp_result.timers);
                        }
                    }
                    MSDP_KEEPALIVE => {
                        log_debug!(
                            self.logger,
                            Facility::Supervisor,
                            &format!("MSDP: received keepalive from {}", peer)
                        );
                        result.add_timers(self.msdp_state.process_keepalive(peer, now));
                    }
                    _ => {
                        log_debug!(
                            self.logger,
                            Facility::Supervisor,
                            &format!(
                                "MSDP: received unknown message type {} from {}",
                                msg_type, peer
                            )
                        );
                    }
                }
            }
            MsdpEvent::LocalSourceActive { source, group } => {
                if let Some(rp) = self.pim_state.config.rp_address {
                    log_debug!(
                        self.logger,
                        Facility::Supervisor,
                        &format!("MSDP: local source active ({}, {})", source, group)
                    );
                    let msdp_result = self.msdp_state.local_source_active(source, group, rp, now);

                    // Process flood requests (originating SA for local source)
                    if !msdp_result.floods.is_empty() {
                        log_debug!(
                            self.logger,
                            Facility::Supervisor,
                            &format!("MSDP: originating SA for ({}, {}) to peers", source, group)
                        );
                        self.process_msdp_floods(msdp_result.floods);
                    }

                    result.add_timers(msdp_result.timers);
                }
            }
            MsdpEvent::LocalSourceInactive { source, group } => {
                self.msdp_state.local_source_inactive(source, group);
            }
            MsdpEvent::ConnectRetryExpired { peer } => {
                // This timer triggers a connection attempt
                // The actual TCP connection logic will be handled elsewhere
                log_debug!(
                    self.logger,
                    Facility::Supervisor,
                    &format!("MSDP: connect retry timer expired for {}", peer)
                );
            }
            MsdpEvent::KeepaliveTimerExpired { peer } => {
                // Need to send keepalive to peer
                log_debug!(
                    self.logger,
                    Facility::Supervisor,
                    &format!("MSDP: keepalive timer expired for {}", peer)
                );
            }
            MsdpEvent::HoldTimerExpired { peer } => {
                // Peer timed out - disconnect
                log_warning!(
                    self.logger,
                    Facility::Supervisor,
                    &format!("MSDP: hold timer expired for {} - disconnecting", peer)
                );
                result.add_timers(self.msdp_state.connection_closed(peer, now));
            }
            MsdpEvent::SaCacheExpired {
                source,
                group,
                origin_rp,
            } => {
                self.msdp_state.sa_cache_expired(source, group, origin_rp);
                result.notify(crate::ProtocolEventNotification::MsdpSaCacheChange {
                    source,
                    group,
                    rp: origin_rp,
                    action: crate::SaCacheAction::Remove,
                    timestamp: unix_timestamp(),
                });
            }
            MsdpEvent::AddPeer { config } => {
                log_info!(
                    self.logger,
                    Facility::Supervisor,
                    &format!("MSDP: adding peer {}", config.address)
                );
                result.add_timers(self.msdp_state.add_peer(config));
            }
            MsdpEvent::RemovePeer { peer } => {
                log_info!(
                    self.logger,
                    Facility::Supervisor,
                    &format!("MSDP: removing peer {}", peer)
                );
                self.remove_msdp_peer(peer);
            }
            MsdpEvent::Enable => {
                log_info!(self.logger, Facility::Supervisor, "MSDP: enabled");
                self.msdp_enabled = true;
                result.add_timers(self.msdp_state.enable());
            }
            MsdpEvent::Disable => {
                log_info!(self.logger, Facility::Supervisor, "MSDP: disabled");
                self.msdp_enabled = false;
                self.msdp_state.disable();
            }
        }
        result
    }

    // ===== Timer Handler Helper Methods =====
    // These methods handle specific timer types to reduce complexity in handle_timer_expired()

    /// Handle IGMP General Query timer expiration
    fn handle_igmp_general_query_timer(
        &mut self,
        interface: &str,
        now: Instant,
        result: &mut ProtocolHandlerResult,
    ) {
        if let Some(igmp_state) = self.igmp_state.get_mut(interface) {
            // Schedule next query timer
            result.add_timers(igmp_state.query_timer_expired(now));

            // Only send query if we're the elected querier
            if igmp_state.is_querier {
                use crate::protocols::igmp::IgmpQueryBuilder;
                use crate::protocols::PacketBuilder;
                const IGMP_ALL_HOSTS: Ipv4Addr = Ipv4Addr::new(224, 0, 0, 1);

                let builder = IgmpQueryBuilder::general_query(&igmp_state.config);
                let packet_data = builder.build();

                result.send_packet(OutgoingPacket {
                    protocol: ProtocolType::Igmp,
                    interface: interface.to_string(),
                    destination: IGMP_ALL_HOSTS,
                    source: Some(igmp_state.interface_ip),
                    data: packet_data,
                });

                log_debug!(
                    self.logger,
                    Facility::Supervisor,
                    &format!("IGMP: Sending General Query on {}", interface)
                );
            }
        }
    }

    /// Handle IGMP Group-Specific Query timer expiration
    fn handle_igmp_group_query_timer(
        &mut self,
        interface: &str,
        group: Ipv4Addr,
        now: Instant,
        result: &mut ProtocolHandlerResult,
    ) {
        if let Some(igmp_state) = self.igmp_state.get_mut(interface) {
            let (timers, _expired) = igmp_state.group_query_expired(group, now);
            result.add_timers(timers);

            // Only send query if we're the elected querier
            if igmp_state.is_querier {
                use crate::protocols::igmp::IgmpQueryBuilder;
                use crate::protocols::PacketBuilder;

                // RFC 3376 §6.6.3.1: S is set when the group timer is above
                // LMQT, i.e. a report refreshed the group during the queries.
                let lmqt = igmp_state.config.last_member_query_time();
                let suppress = igmp_state
                    .groups
                    .get(&group)
                    .is_some_and(|g| g.expires_at > now + lmqt);
                let builder =
                    IgmpQueryBuilder::group_specific_query(group, &igmp_state.config, suppress);
                let packet_data = builder.build();

                result.send_packet(OutgoingPacket {
                    protocol: ProtocolType::Igmp,
                    interface: interface.to_string(),
                    destination: group, // Group-specific query goes to the group address
                    source: Some(igmp_state.interface_ip),
                    data: packet_data,
                });

                log_debug!(
                    self.logger,
                    Facility::Supervisor,
                    &format!(
                        "IGMP: Sending Group-Specific Query for {} on {}",
                        group, interface
                    )
                );
            }
        }
    }

    /// Handle PIM Hello timer expiration
    fn handle_pim_hello_timer(
        &mut self,
        interface: &str,
        now: Instant,
        result: &mut ProtocolHandlerResult,
    ) {
        if let Some(iface_state) = self.pim_state.get_interface_mut(interface) {
            // Schedule next Hello timer
            result.add_timers(iface_state.hello_timer_expired(now));

            // Build and queue PIM Hello packet
            use crate::protocols::pim::PimHelloBuilder;
            use crate::protocols::PacketBuilder;
            const PIM_ALL_ROUTERS: Ipv4Addr = Ipv4Addr::new(224, 0, 0, 13);

            // Holdtime is typically 3.5x the hello period
            let holdtime = (iface_state.config.hello_period.as_secs() as f64 * 3.5) as u16;
            let builder = PimHelloBuilder::new(
                holdtime,
                iface_state.config.dr_priority,
                iface_state.generation_id,
            );
            let packet_data = builder.build();

            result.send_packet(OutgoingPacket {
                protocol: ProtocolType::Pim,
                interface: interface.to_string(),
                destination: PIM_ALL_ROUTERS,
                source: Some(iface_state.address),
                data: packet_data,
            });

            log_info!(
                self.logger,
                Facility::Supervisor,
                &format!("PIM: Sending Hello on {}", interface)
            );
        }
    }

    /// Remove an MSDP peer and close its TCP session.
    ///
    /// RFC 3618 §11.2, A8: "Close the TCP connection. Release resources
    /// allocated for peering with P". The runner then sends no SA to the
    /// peer and accepts no new connection from it.
    pub fn remove_msdp_peer(&mut self, peer: Ipv4Addr) {
        use crate::protocols::msdp_tcp::MsdpTcpCommand;

        self.msdp_state.remove_peer(peer);
        if let Some(ref tcp_tx) = self.msdp_tcp_tx {
            if let Err(e) = tcp_tx.try_send(MsdpTcpCommand::Disconnect { peer }) {
                log_warning!(
                    self.logger,
                    Facility::Supervisor,
                    &format!("MSDP: failed to send disconnect for {}: {}", peer, e)
                );
            }
        }
    }

    /// Handle MSDP Connect Retry timer expiration
    fn handle_msdp_connect_retry_timer(
        &mut self,
        peer: Ipv4Addr,
        now: Instant,
        result: &mut ProtocolHandlerResult,
    ) {
        use crate::protocols::msdp_tcp::MsdpTcpCommand;

        log_debug!(
            self.logger,
            Facility::Supervisor,
            &format!("MSDP: connect retry timer expired for {}", peer)
        );

        // Update peer state to Connecting. A removed peer has no state:
        // stop its timer and do not connect.
        let Some(msdp_peer) = self.msdp_state.get_peer_mut(peer) else {
            return;
        };
        // Only transition to Connecting if currently Disabled
        if msdp_peer.state == crate::protocols::msdp::MsdpPeerState::Disabled {
            msdp_peer.state = crate::protocols::msdp::MsdpPeerState::Connecting;
        }

        // Send connect command to TCP runner
        if let Some(ref tcp_tx) = self.msdp_tcp_tx {
            if let Err(e) = tcp_tx.try_send(MsdpTcpCommand::Connect { peer }) {
                log_warning!(
                    self.logger,
                    Facility::Supervisor,
                    &format!("MSDP: failed to send connect command for {}: {}", peer, e)
                );
            }
        } else {
            // TCP runner not available - log this only once at debug level
            log_debug!(
                self.logger,
                Facility::Supervisor,
                &format!("MSDP: TCP runner not available for peer {}", peer)
            );
        }

        // Reschedule connect retry timer
        result.add_timer(TimerRequest {
            timer_type: TimerType::MsdpConnectRetry { peer },
            fire_at: now + self.msdp_state.config.connect_retry_period,
            replace_existing: true,
        });
    }

    /// Handle MSDP Keepalive timer expiration
    fn handle_msdp_keepalive_timer(
        &mut self,
        peer: Ipv4Addr,
        now: Instant,
        result: &mut ProtocolHandlerResult,
    ) {
        use crate::protocols::msdp_tcp::MsdpTcpCommand;

        // Check if keepalive is needed and get the interval
        let keepalive_info = self.msdp_state.get_peer(peer).map(|msdp_peer| {
            (
                msdp_peer.needs_keepalive(now),
                msdp_peer.config.keepalive_interval,
            )
        });

        if let Some((needs_keepalive, keepalive_interval)) = keepalive_info {
            if needs_keepalive {
                log_debug!(
                    self.logger,
                    Facility::Supervisor,
                    &format!("MSDP: sending keepalive to {}", peer)
                );

                // Send keepalive command to TCP runner
                if let Some(ref tcp_tx) = self.msdp_tcp_tx {
                    if let Err(e) = tcp_tx.try_send(MsdpTcpCommand::SendKeepalive { peer }) {
                        log_warning!(
                            self.logger,
                            Facility::Supervisor,
                            &format!("MSDP: failed to send keepalive for {}: {}", peer, e)
                        );
                    }
                }

                // Update last_sent time
                if let Some(msdp_peer) = self.msdp_state.get_peer_mut(peer) {
                    msdp_peer.record_sent(now);
                    msdp_peer.keepalives_sent += 1;
                }

                // Reschedule keepalive timer
                result.add_timer(TimerRequest {
                    timer_type: TimerType::MsdpKeepalive { peer },
                    fire_at: now + keepalive_interval,
                    replace_existing: true,
                });
            }
        }
    }

    /// Handle MSDP Hold timer expiration - disconnect timed out peer
    fn handle_msdp_hold_timer(
        &mut self,
        peer: Ipv4Addr,
        now: Instant,
        result: &mut ProtocolHandlerResult,
    ) {
        use crate::protocols::msdp_tcp::MsdpTcpCommand;

        let is_timed_out = self
            .msdp_state
            .get_peer(peer)
            .is_some_and(|p| p.is_timed_out(now));

        if is_timed_out {
            log_warning!(
                self.logger,
                Facility::Supervisor,
                &format!("MSDP: peer {} hold timer expired - disconnecting", peer)
            );

            // Send disconnect command to TCP runner
            if let Some(ref tcp_tx) = self.msdp_tcp_tx {
                if let Err(e) = tcp_tx.try_send(MsdpTcpCommand::Disconnect { peer }) {
                    log_warning!(
                        self.logger,
                        Facility::Supervisor,
                        &format!("MSDP: failed to send disconnect for {}: {}", peer, e)
                    );
                }
            }

            result.add_timers(self.msdp_state.connection_closed(peer, now));
        }
    }

    /// End the membership of `group` on `interface` when its group timer
    /// expires: after a leave (at LMQT) or when no report came for the Group
    /// Membership Interval.
    ///
    /// The MRIB membership is removed, and the interface stops being a
    /// downstream of the group's routes. A report adds the interface to the
    /// (*,G) route, and an (S,G) route made at the RP copies it from there.
    /// Without this step those routes keep sending to the interface.
    ///
    /// A (*,G) route with no downstream left is removed, as a Prune removes
    /// it in `process_join_prune`. The next report then makes the route again
    /// and sends a Join at once. An (S,G) route stays, because a source makes
    /// it, not a receiver.
    ///
    /// An interface that a received PIM Join also holds (`pim_joined`) stays
    /// a downstream. A (*,G) Join holds the interface in each (S,G) of G too.
    ///
    /// Then the upstream state machines of G run: an entry with no output
    /// left sends a Prune upstream.
    fn end_igmp_membership(
        &mut self,
        interface: &str,
        group: Ipv4Addr,
        result: &mut ProtocolHandlerResult,
    ) {
        result.add_action(MribAction::RemoveIgmpMembership {
            interface: interface.to_string(),
            group,
        });
        result.notify(crate::ProtocolEventNotification::IgmpMembershipChange {
            interface: interface.to_string(),
            group,
            action: crate::MembershipAction::Leave,
            reporter: None,
            timestamp: unix_timestamp(),
        });
        self.remove_unjoined_downstream(interface, group, result);
        self.update_upstream_group(group, Instant::now(), result);
    }

    /// End the Join that a downstream neighbor on `interface` sent for
    /// (*,G) (no `source`) or (S,G): after a Prune, or when the Join's
    /// Expiry Timer runs out (RFC 7761 §4.5.1 and §4.5.2).
    ///
    /// The interface stops being a downstream of the group's routes, as in
    /// `end_igmp_membership`, and the MRIB copies lose it. These stay: an
    /// interface with IGMP members of the group, and an interface that
    /// another Join holds. A (*,G) Join that ends also removes the interface
    /// from each (S,G) of G that copied it, unless an (S,G) Join holds it.
    /// An (S,G) entry with no downstream left is removed.
    ///
    /// Then the upstream state machines of G run: an entry with no output
    /// left sends a Prune upstream.
    fn end_pim_join(
        &mut self,
        interface: &str,
        source: Option<Ipv4Addr>,
        group: Ipv4Addr,
        result: &mut ProtocolHandlerResult,
    ) {
        self.remove_pim_join(interface, source, group, result);
        self.update_upstream_group(group, Instant::now(), result);
    }

    /// The downstream part of `end_pim_join`.
    fn remove_pim_join(
        &mut self,
        interface: &str,
        source: Option<Ipv4Addr>,
        group: Ipv4Addr,
        result: &mut ProtocolHandlerResult,
    ) {
        let joined = match source {
            None => self
                .pim_state
                .star_g
                .get_mut(&group)
                .map(|s| &mut s.pim_joined),
            Some(src) => self
                .pim_state
                .sg
                .get_mut(&(src, group))
                .map(|s| &mut s.pim_joined),
        };
        if let Some(joined) = joined {
            joined.remove(interface);
        }
        if self
            .mrib
            .get_igmp_interfaces_for_group(group)
            .iter()
            .any(|i| i == interface)
        {
            return;
        }
        self.remove_unjoined_downstream(interface, group, result);

        let Some(src) = source else { return };
        if self
            .pim_state
            .sg
            .get(&(src, group))
            .is_some_and(|sg| !sg.has_downstream())
        {
            self.pim_state.sg.remove(&(src, group));
            result.add_action(MribAction::RemoveSgRoute { source: src, group });
            result.notify(crate::ProtocolEventNotification::PimRouteChange {
                route_type: crate::PimTreeType::SG,
                group,
                source: Some(src),
                action: crate::RouteAction::Remove,
                timestamp: unix_timestamp(),
            });
        }
    }

    /// Remove `interface` from the downstream interfaces of the routes of
    /// `group`, in the PIM state and in the MRIB, where no received PIM Join
    /// holds it. A (*,G) route with no downstream left is removed; an (S,G)
    /// route stays.
    fn remove_unjoined_downstream(
        &mut self,
        interface: &str,
        group: Ipv4Addr,
        result: &mut ProtocolHandlerResult,
    ) {
        // A (*,G) Join on the interface also holds it in each (S,G) of G.
        let star_g_joined = self
            .pim_state
            .star_g
            .get(&group)
            .is_some_and(|s| s.pim_joined.contains_key(interface));
        let sg_joined = |sg: &crate::protocols::pim::SGState| {
            star_g_joined || sg.pim_joined.contains_key(interface)
        };

        if let Some(star_g) = self.pim_state.star_g.get_mut(&group) {
            if !star_g_joined {
                star_g.remove_downstream(interface);
            }
            if !star_g.has_downstream() {
                self.pim_state.star_g.remove(&group);
            }
        }
        for sg in self.pim_state.sg.values_mut() {
            if sg.group == group && !sg_joined(sg) {
                sg.remove_downstream(interface);
            }
        }

        // The MRIB copies are changed, not made again from the PIM state, so
        // that a route the MRIB no longer has does not come back.
        if let Some(route) = self.mrib.get_star_g_route(group) {
            if route.downstream_interfaces.contains(interface) && !star_g_joined {
                let mut route = route.clone();
                route.remove_downstream(interface);
                if route.has_downstream() {
                    result.add_action(MribAction::AddStarGRoute(route));
                } else {
                    result.add_action(MribAction::RemoveStarGRoute { group });
                    result.notify(crate::ProtocolEventNotification::PimRouteChange {
                        route_type: crate::PimTreeType::StarG,
                        group,
                        source: None,
                        action: crate::RouteAction::Remove,
                        timestamp: unix_timestamp(),
                    });
                }
            }
        }
        for route in self.mrib.sg_routes.values() {
            let joined = self
                .pim_state
                .sg
                .get(&(route.source, group))
                .is_some_and(sg_joined);
            if route.group == group
                && route.downstream_interfaces.contains(interface)
                && !star_g_joined
                && !joined
            {
                let mut route = route.clone();
                route.remove_downstream(interface);
                result.add_action(MribAction::AddSgRoute(route));
            }
        }
    }

    fn handle_timer_expired(&mut self, timer_type: TimerType) -> ProtocolHandlerResult {
        let now = Instant::now();
        let mut result = ProtocolHandlerResult::new();

        match timer_type {
            TimerType::IgmpGeneralQuery { interface } => {
                self.handle_igmp_general_query_timer(&interface, now, &mut result);
            }
            TimerType::IgmpGroupQuery { interface, group } => {
                self.handle_igmp_group_query_timer(&interface, group, now, &mut result);
            }
            // Both a leave (at LMQT) and a lapsed membership (at GMI) end here.
            TimerType::IgmpGroupExpiry { interface, group } => {
                if let Some(igmp_state) = self.igmp_state.get_mut(&interface) {
                    if igmp_state.group_expired(group, now) {
                        self.end_igmp_membership(&interface, group, &mut result);
                    }
                }
            }
            TimerType::IgmpOtherQuerierPresent { interface } => {
                if let Some(igmp_state) = self.igmp_state.get_mut(&interface) {
                    result.add_timers(igmp_state.other_querier_expired(now));
                }
            }
            TimerType::PimHello { interface } => {
                self.handle_pim_hello_timer(&interface, now, &mut result);
            }
            TimerType::PimNeighborExpiry {
                interface,
                neighbor,
            } => {
                if let Some(iface_state) = self.pim_state.get_interface_mut(&interface) {
                    if iface_state.neighbor_expired(neighbor) {
                        log_info!(
                            self.logger,
                            Facility::Supervisor,
                            &format!("PIM neighbor {} on {} timed out", neighbor, interface)
                        );
                        iface_state.elect_dr();
                    }
                }
            }
            TimerType::PimJoinPrune { source, group } => {
                self.handle_pim_join_timer(source, group, now, &mut result);
            }
            TimerType::PimStarGExpiry { group } => {
                self.pim_state.star_g.remove(&group);
                result.add_action(MribAction::RemoveStarGRoute { group });
                self.update_upstream(None, group, now, &mut result);
            }
            TimerType::PimSGExpiry { source, group } => {
                self.pim_state.sg.remove(&(source, group));
                result.add_action(MribAction::RemoveSgRoute { source, group });
                self.update_upstream(Some(source), group, now, &mut result);
            }
            TimerType::PimJoinExpiry {
                interface,
                source,
                group,
            } => {
                // A later Join moves the expiry; then this timer is stale.
                let expires_at = match source {
                    None => self
                        .pim_state
                        .star_g
                        .get(&group)
                        .and_then(|s| s.pim_joined.get(&interface)),
                    Some(src) => self
                        .pim_state
                        .sg
                        .get(&(src, group))
                        .and_then(|s| s.pim_joined.get(&interface)),
                };
                if expires_at.is_some_and(|t| *t <= now) {
                    log_info!(
                        self.logger,
                        Facility::Supervisor,
                        &format!(
                            "PIM Join ({},{}) on {} expired",
                            source.map_or("*".to_string(), |s| s.to_string()),
                            group,
                            interface
                        )
                    );
                    self.end_pim_join(&interface, source, group, &mut result);
                }
            }
            // MSDP timer handling
            TimerType::MsdpConnectRetry { peer } => {
                self.handle_msdp_connect_retry_timer(peer, now, &mut result);
            }
            TimerType::MsdpKeepalive { peer } => {
                self.handle_msdp_keepalive_timer(peer, now, &mut result);
            }
            TimerType::MsdpHold { peer } => {
                self.handle_msdp_hold_timer(peer, now, &mut result);
            }
            TimerType::MsdpSaCacheExpiry {
                source,
                group,
                origin_rp,
            } => {
                self.msdp_state.sa_cache_expired(source, group, origin_rp);
            }
        }
        result
    }

    /// Compile current MRIB state into forwarding rules
    ///
    /// This includes expansion for RP scenarios: when this router is the RP
    /// for a (*,G) route, forwarding rules are generated for each
    /// PIM-enabled interface as a potential input interface.
    pub fn compile_forwarding_rules(&self) -> Vec<ForwardingRule> {
        // Collect all PIM-enabled interfaces for RP rule expansion
        let pim_interfaces: std::collections::HashSet<String> =
            self.pim_state.interfaces.keys().cloned().collect();

        // Get this router's RP address (if configured)
        let local_rp_address = self.pim_state.config.rp_address;

        // Debug: log MRIB state
        log_info!(
            self.logger,
            Facility::Supervisor,
            &format!(
                "compile_forwarding_rules: mrib has {} star_g, {} sg, {} static, pim_interfaces={:?}, local_rp={:?}",
                self.mrib.star_g_routes.len(),
                self.mrib.sg_routes.len(),
                self.mrib.static_rules.len(),
                pim_interfaces,
                local_rp_address
            )
        );

        self.mrib
            .compile_forwarding_rules_with_pim_interfaces(&pim_interfaces, local_rp_address)
    }

    /// Get PIM neighbor information for CLI queries
    pub fn get_pim_neighbors(&self) -> Vec<crate::PimNeighborInfo> {
        let mut neighbors = Vec::new();
        let now = Instant::now();
        for (interface, iface_state) in self.pim_state.interfaces.iter() {
            for (neighbor_ip, neighbor) in iface_state.neighbors.iter() {
                let expires_in_secs = neighbor
                    .expires_at
                    .map(|e| e.saturating_duration_since(now).as_secs());
                neighbors.push(crate::PimNeighborInfo {
                    interface: interface.clone(),
                    address: *neighbor_ip,
                    dr_priority: neighbor.dr_priority,
                    is_dr: iface_state.designated_router == Some(*neighbor_ip),
                    expires_in_secs,
                    generation_id: neighbor.generation_id,
                    source: neighbor.source.clone(),
                });
            }
        }
        neighbors
    }

    /// Get external PIM neighbors for CLI queries
    pub fn get_external_neighbors(&self) -> Vec<crate::PimNeighborInfo> {
        self.get_pim_neighbors()
            .into_iter()
            .filter(|n| matches!(n.source, crate::NeighborSource::External { .. }))
            .collect()
    }

    /// Get IGMP group membership for CLI queries
    pub fn get_igmp_groups(&self) -> Vec<crate::IgmpGroupInfo> {
        let mut groups = Vec::new();
        let now = Instant::now();
        for (interface, iface_state) in self.igmp_state.iter() {
            for (group_addr, membership) in iface_state.groups.iter() {
                let expires_in_secs = membership
                    .expires_at
                    .saturating_duration_since(now)
                    .as_secs();
                groups.push(crate::IgmpGroupInfo {
                    interface: interface.clone(),
                    group: *group_addr,
                    last_reporter: membership.last_reporter,
                    expires_in_secs,
                    is_querier: iface_state.is_querier,
                });
            }
        }
        groups
    }

    /// Get multicast routing table entries for CLI queries
    pub fn get_mroute_entries(&self) -> Vec<crate::MrouteEntry> {
        let mut entries = Vec::new();

        // Add (*,G) entries from PIM state
        for (group, star_g) in self.pim_state.star_g.iter() {
            entries.push(crate::MrouteEntry {
                source: None,
                group: *group,
                input_interface: star_g.upstream_interface.clone().unwrap_or_default(),
                output_interfaces: star_g.downstream_interfaces.iter().cloned().collect(),
                entry_type: crate::MrouteEntryType::StarG,
                age_secs: star_g.created_at.elapsed().as_secs(),
            });
        }

        // Add (S,G) entries from PIM state
        for ((source, group), sg) in self.pim_state.sg.iter() {
            entries.push(crate::MrouteEntry {
                source: Some(*source),
                group: *group,
                input_interface: sg.upstream_interface.clone().unwrap_or_default(),
                output_interfaces: sg.downstream_interfaces.iter().cloned().collect(),
                entry_type: crate::MrouteEntryType::SG,
                age_secs: sg.created_at.elapsed().as_secs(),
            });
        }

        // Add static rules from MRIB
        for rule in self.mrib.static_rules.values() {
            entries.push(crate::MrouteEntry {
                source: rule.input_source,
                group: rule.input_group,
                input_interface: rule.input_interface.clone(),
                output_interfaces: rule
                    .outputs
                    .iter()
                    .map(|o| o.interface.to_string())
                    .collect(),
                entry_type: crate::MrouteEntryType::Static,
                age_secs: 0, // Static rules don't have uptime tracking
            });
        }

        entries
    }

    /// Get MSDP peer information for CLI queries
    pub fn get_msdp_peers(&self) -> Vec<crate::MsdpPeerInfo> {
        self.msdp_state
            .peers
            .iter()
            .map(|(&addr, peer)| crate::MsdpPeerInfo {
                address: addr,
                state: peer.state.to_string(),
                description: peer.config.description.clone(),
                mesh_group: peer.config.mesh_group.clone(),
                default_peer: peer.config.default_peer,
                uptime_secs: peer.uptime_secs(),
                sa_received: peer.sa_received,
                sa_sent: peer.sa_sent,
                is_active: peer.is_active,
            })
            .collect()
    }

    /// Get MSDP SA cache entries for CLI queries
    pub fn get_msdp_sa_cache(&self) -> Vec<crate::MsdpSaCacheInfo> {
        let now = Instant::now();
        self.msdp_state
            .sa_cache
            .values()
            .map(|entry| crate::MsdpSaCacheInfo {
                source: entry.source,
                group: entry.group,
                origin_rp: entry.origin_rp,
                learned_from: entry.learned_from,
                age_secs: entry.age_secs(),
                expires_in_secs: entry.expires_in_secs(now),
                is_local: entry.is_local,
            })
            .collect()
    }

    /// Check if protocols need initialization from config
    pub fn initialize_from_config(&mut self, config: &Config) {
        if let Some(igmp_config) = &config.igmp {
            if !igmp_config.querier_interfaces.is_empty() {
                self.enable_igmp(&igmp_config.querier_interfaces, igmp_config);
            }
        }

        if let Some(pim_config) = &config.pim {
            if pim_config.enabled {
                self.enable_pim(pim_config);
            }
        }

        if let Some(msdp_config) = &config.msdp {
            if msdp_config.enabled {
                self.enable_msdp(msdp_config);
            }
        }

        // Apply control plane configuration
        if let Some(cp_config) = &config.control_plane {
            self.apply_control_plane_config(cp_config);
        }
    }

    /// Apply control plane integration configuration
    fn apply_control_plane_config(&mut self, config: &crate::config::ControlPlaneConfig) {
        // Set RPF provider
        // Config validation accepts only "disabled" and "static".
        let rpf_provider = if config.rpf_provider == "static" {
            crate::RpfProvider::Static
        } else {
            crate::RpfProvider::Disabled
        };
        self.pim_state.set_rpf_provider(rpf_provider);

        // Event buffer size is set separately during initialization
        // (before this method is called)
    }

    /// Initialize MSDP with the given configuration
    pub fn enable_msdp(&mut self, config: &crate::config::MsdpConfig) {
        use crate::protocols::msdp::MsdpPeerConfig as ProtocolMsdpPeerConfig;
        use std::time::Duration;

        // Configure global MSDP settings
        self.msdp_state.config.enabled = config.enabled;
        self.msdp_state.config.local_address = config.local_address;
        self.msdp_state.config.keepalive_interval =
            Duration::from_secs(config.keepalive_interval as u64);
        self.msdp_state.config.hold_time = Duration::from_secs(config.hold_time as u64);

        // Add configured peers
        for peer_config in &config.peers {
            let protocol_peer_config = ProtocolMsdpPeerConfig {
                address: peer_config.address,
                description: peer_config.description.clone(),
                mesh_group: peer_config.mesh_group.clone(),
                default_peer: peer_config.default_peer,
                keepalive_interval: Duration::from_secs(config.keepalive_interval as u64),
                hold_time: Duration::from_secs(config.hold_time as u64),
            };
            let timers = self.msdp_state.add_peer(protocol_peer_config);

            // Schedule connection timers (if timer channel is available)
            if let Some(ref timer_tx) = self.timer_tx {
                for timer in timers {
                    if let Err(e) = timer_tx.try_send(timer) {
                        log_warning!(
                            self.logger,
                            Facility::Supervisor,
                            &format!("Failed to schedule MSDP timer: {}", e)
                        );
                    }
                }
            }

            log_info!(
                self.logger,
                Facility::Supervisor,
                &format!(
                    "MSDP peer {} configured{}",
                    peer_config.address,
                    peer_config
                        .description
                        .as_ref()
                        .map(|d| format!(" ({})", d))
                        .unwrap_or_default()
                )
            );
        }

        self.msdp_enabled = config.enabled;
        if self.msdp_enabled {
            log_info!(
                self.logger,
                Facility::Supervisor,
                &format!("MSDP initialized with {} peer(s)", config.peers.len())
            );
        }
    }

    /// Create sockets for IGMP
    ///
    /// Creates two sockets:
    /// - Raw IP socket for sending IGMP queries (with IP_HDRINCL)
    /// - AF_PACKET socket for receiving IGMP packets (captures at L2, sees all IGMP)
    ///
    /// The AF_PACKET approach is required because:
    /// - Raw IP sockets only receive packets destined to addresses the kernel has joined
    /// - MRT_INIT requires MRT_ADD_VIF for each interface, limited to 32 VIFs
    /// - AF_PACKET captures at L2 and sees ALL packets, including IGMP from other hosts
    pub fn create_igmp_socket(&mut self) -> Result<()> {
        // === Create raw IP socket for SENDING IGMP ===
        const IPPROTO_IGMP: i32 = 2;

        let send_sock = socket_helpers::create_raw_ip_socket(
            IPPROTO_IGMP,
            socket_helpers::SocketFlags::cloexec_nonblock(),
        )
        .context("Failed to create IGMP send socket")?;

        // Set IP_HDRINCL so we can craft our own IP headers for IGMP messages
        socket_helpers::set_ip_hdrincl(send_sock.as_raw_fd())
            .context("Failed to set IP_HDRINCL on IGMP send socket")?;

        log_info!(
            self.logger,
            Facility::Supervisor,
            &format!("Created IGMP send socket (fd: {})", send_sock.as_raw_fd())
        );

        // === Create AF_PACKET socket for RECEIVING IGMP ===
        // ETH_P_IP = 0x0800, filters for IP packets at L2
        let recv_sock = socket_helpers::create_packet_socket(
            libc::SOCK_DGRAM,
            libc::ETH_P_IP as u16,
            socket_helpers::SocketFlags::cloexec_nonblock(),
        )
        .context("Failed to create IGMP AF_PACKET recv socket")?;

        // Don't bind to a specific interface - receive from all interfaces
        // The sockaddr_ll in recvfrom will tell us which interface the packet came from.
        // The filter keeps what the receiver loop reads; unfiltered, every
        // IPv4 packet in the namespace wakes the supervisor.
        crate::worker::tap_filter::attach(
            recv_sock.as_raw_fd(),
            &crate::worker::tap_filter::igmp_recv_program(self.pim_enabled),
        )
        .context("Failed to attach filter to IGMP AF_PACKET recv socket")?;

        // Set PACKET_AUXDATA to get packet metadata including interface index
        if let Err(e) = socket_helpers::set_packet_auxdata(recv_sock.as_raw_fd()) {
            log_warning!(
                self.logger,
                Facility::Supervisor,
                &format!(
                    "Failed to set PACKET_AUXDATA on IGMP recv socket (non-fatal): {}",
                    e
                )
            );
        }

        log_info!(
            self.logger,
            Facility::Supervisor,
            &format!(
                "Created IGMP AF_PACKET recv socket (fd: {})",
                recv_sock.as_raw_fd()
            )
        );

        self.igmp_send_socket = Some(send_sock);
        self.igmp_recv_socket = Some(recv_sock);
        Ok(())
    }

    /// Create a raw socket for PIM (IP protocol 103)
    ///
    /// This socket is used to:
    /// - Send and receive PIM Hello messages
    /// - Send and receive PIM Join/Prune messages
    /// - Receive PIM Register messages (when we're the RP)
    ///
    /// Note: This creates the socket but does NOT join multicast groups.
    /// Call `join_pim_multicast_on_interface()` for each PIM-enabled interface.
    pub fn create_pim_socket(&mut self) -> Result<()> {
        // PIM is IP protocol 103
        const IPPROTO_PIM: i32 = 103;

        // Create raw socket for PIM
        let sock = socket_helpers::create_raw_ip_socket(
            IPPROTO_PIM,
            socket_helpers::SocketFlags::cloexec_nonblock(),
        )
        .context("Failed to create PIM raw socket")?;

        // Set IP_HDRINCL so we can craft our own IP headers for PIM messages
        socket_helpers::set_ip_hdrincl(sock.as_raw_fd())
            .context("Failed to set IP_HDRINCL on PIM socket")?;

        // Set IP_PKTINFO to receive the interface index on incoming packets
        socket_helpers::set_ip_pktinfo(sock.as_raw_fd())
            .context("Failed to set IP_PKTINFO on PIM socket")?;

        log_info!(
            self.logger,
            Facility::Supervisor,
            &format!("Created PIM raw socket (fd: {})", sock.as_raw_fd())
        );

        self.pim_socket = Some(sock);
        Ok(())
    }

    /// Join the ALL-PIM-ROUTERS multicast group (224.0.0.13) on a specific interface
    ///
    /// This must be called for each interface where PIM is enabled. Link-local
    /// multicast groups like 224.0.0.13 require explicit per-interface joins
    /// because they are not routed.
    pub fn join_pim_multicast_on_interface(&self, interface: &str) -> Result<()> {
        let fd = self
            .pim_socket
            .as_ref()
            .ok_or_else(|| anyhow::anyhow!("PIM socket not created"))?
            .as_raw_fd();

        // Get interface index
        let iface_index = socket_helpers::get_interface_index(interface)?;

        // ALL-PIM-ROUTERS multicast group (224.0.0.13)
        let all_pim_routers = Ipv4Addr::new(224, 0, 0, 13);

        socket_helpers::join_multicast_group(fd, all_pim_routers, iface_index)
            .with_context(|| format!("Failed to join ALL-PIM-ROUTERS on {}", interface))?;

        log_info!(
            self.logger,
            Facility::Supervisor,
            &format!(
                "Joined ALL-PIM-ROUTERS ({}) on interface {}",
                all_pim_routers, interface
            )
        );

        Ok(())
    }

    /// Enable ALLMULTI mode on an interface for IGMP querier functionality.
    ///
    /// IGMP queriers need to receive Membership Reports for all multicast groups,
    /// not just those the interface has joined. Reports are sent to the group
    /// address (e.g., 239.1.1.1) and would be filtered at L2 without ALLMULTI.
    pub fn enable_allmulti_on_interface(&self, interface: &str) -> Result<()> {
        use std::ffi::CString;

        let iface_cstr = CString::new(interface)
            .map_err(|_| anyhow::anyhow!("Invalid interface name: {}", interface))?;

        // Create a temporary socket for ioctl (OwnedFd auto-closes on drop)
        let sock = socket_helpers::create_ioctl_socket()
            .context("Failed to create socket for ALLMULTI")?;

        // Get current flags
        // SAFETY: all-zero bytes are a valid `ifreq`.
        let mut ifr: libc::ifreq = unsafe { std::mem::zeroed() };
        let name_bytes = iface_cstr.as_bytes_with_nul();
        let copy_len = std::cmp::min(name_bytes.len(), ifr.ifr_name.len());
        for (i, &b) in name_bytes[..copy_len].iter().enumerate() {
            ifr.ifr_name[i] = b as libc::c_char;
        }

        // SAFETY: `ifr` is a valid `ifreq` that outlives the call, and SIOCGIFFLAGS
        // writes only in it.
        let result = unsafe { libc::ioctl(sock.as_raw_fd(), libc::SIOCGIFFLAGS as _, &mut ifr) };
        if result < 0 {
            return Err(anyhow::anyhow!(
                "Failed to get interface flags for {}: {}",
                interface,
                std::io::Error::last_os_error()
            ));
        }

        // Set ALLMULTI flag
        // SAFETY: SIOCGIFFLAGS succeeded, so the kernel set `ifru_flags`. Any
        // bytes are a valid `c_short`.
        let flags = unsafe { ifr.ifr_ifru.ifru_flags };
        if flags & (libc::IFF_ALLMULTI as i16) != 0 {
            // Already set
            return Ok(());
        }

        ifr.ifr_ifru.ifru_flags = flags | (libc::IFF_ALLMULTI as i16);
        // SAFETY: `ifr` is a valid `ifreq` that outlives the call, and SIOCSIFFLAGS
        // only reads it.
        let result = unsafe { libc::ioctl(sock.as_raw_fd(), libc::SIOCSIFFLAGS as _, &ifr) };

        if result < 0 {
            return Err(anyhow::anyhow!(
                "Failed to set ALLMULTI on {}: {}",
                interface,
                std::io::Error::last_os_error()
            ));
        }

        log_info!(
            self.logger,
            Facility::Supervisor,
            &format!("Enabled ALLMULTI on interface {} for IGMP", interface)
        );

        Ok(())
    }

    /// Join the IGMPv3 all-routers multicast group (224.0.0.22) on an interface.
    ///
    /// This is required to receive IGMPv3 Membership Reports, which are sent to
    /// 224.0.0.22 instead of the group address (unlike IGMPv2).
    pub fn join_igmp_v3_all_routers(&self, interface: &str) -> Result<()> {
        // Use the send socket to join the multicast group
        // (AF_PACKET recv socket doesn't need group membership - it sees all L2 traffic)
        let fd = self
            .igmp_send_socket
            .as_ref()
            .ok_or_else(|| anyhow::anyhow!("IGMP send socket not created"))?
            .as_raw_fd();

        // Get interface index
        let iface_index = socket_helpers::get_interface_index(interface)?;

        // IGMPv3 all-routers multicast group (224.0.0.22)
        let igmp_v3_all_routers = Ipv4Addr::new(224, 0, 0, 22);

        socket_helpers::join_multicast_group(fd, igmp_v3_all_routers, iface_index)
            .with_context(|| format!("Failed to join IGMPv3 all-routers on {}", interface))?;

        log_info!(
            self.logger,
            Facility::Supervisor,
            &format!(
                "Joined IGMPv3 all-routers ({}) on interface {}",
                igmp_v3_all_routers, interface
            )
        );

        Ok(())
    }

    /// Create both protocol sockets if protocols are enabled
    ///
    /// The IGMP sockets (send and recv) are created when IGMP OR PIM is enabled because:
    /// - The AF_PACKET recv socket is needed for source detection (used by both IGMP and PIM/MSDP)
    /// - The IGMP send socket is only used when IGMP is enabled, but creating it is harmless
    pub fn create_protocol_sockets(&mut self) -> Result<()> {
        // Create IGMP/source-detection sockets when IGMP OR PIM is enabled
        // The AF_PACKET recv socket is essential for direct source detection,
        // which is needed for MSDP SA origination even in PIM-only deployments
        if (self.igmp_enabled || self.pim_enabled) && self.igmp_recv_socket.is_none() {
            self.create_igmp_socket()?;

            // IGMP-specific interface setup: only when IGMP is enabled
            if self.igmp_enabled {
                // Enable ALLMULTI and join IGMPv3 all-routers on each IGMP-enabled interface
                let interfaces: Vec<String> = self.igmp_state.keys().cloned().collect();
                for interface in &interfaces {
                    // Enable ALLMULTI to receive all multicast at L2
                    if let Err(e) = self.enable_allmulti_on_interface(interface) {
                        log_warning!(
                            self.logger,
                            Facility::Supervisor,
                            &format!("Failed to enable ALLMULTI on {}: {}", interface, e)
                        );
                    }

                    // Join 224.0.0.22 to receive IGMPv3 Membership Reports
                    if let Err(e) = self.join_igmp_v3_all_routers(interface) {
                        log_warning!(
                            self.logger,
                            Facility::Supervisor,
                            &format!("Failed to join IGMPv3 all-routers on {}: {}", interface, e)
                        );
                    }
                }
            }
        }
        if self.pim_enabled && self.pim_socket.is_none() {
            self.create_pim_socket()?;

            // Join ALL-PIM-ROUTERS multicast group on each PIM-enabled interface
            let interfaces: Vec<String> = self.pim_state.interfaces.keys().cloned().collect();
            for interface in interfaces {
                if let Err(e) = self.join_pim_multicast_on_interface(&interface) {
                    log_warning!(
                        self.logger,
                        Facility::Supervisor,
                        &format!("Failed to join PIM multicast on {}: {}", interface, e)
                    );
                }
            }
        }
        Ok(())
    }

    /// A duplicate of the IGMP receive socket (AF_PACKET) for the receiver
    /// loop. The loop owns the duplicate, so its descriptor stays open while
    /// the loop runs, even if this socket is replaced. `None` if there is no
    /// socket or the duplicate fails.
    pub fn igmp_socket_dup(&self) -> Option<OwnedFd> {
        self.igmp_recv_socket
            .as_ref()
            .and_then(|s| s.try_clone().ok())
    }

    /// Get the IGMP send socket fd for sending packets (raw IP)
    pub fn igmp_send_socket_fd(&self) -> Option<RawFd> {
        self.igmp_send_socket.as_ref().map(|s| s.as_raw_fd())
    }

    /// A duplicate of the PIM socket for the receiver loop. See
    /// [`Self::igmp_socket_dup`].
    pub fn pim_socket_dup(&self) -> Option<OwnedFd> {
        self.pim_socket.as_ref().and_then(|s| s.try_clone().ok())
    }

    /// Spawn the protocol receiver loop if it's not already running and we have sockets.
    ///
    /// This is used when creating protocol sockets via CLI after startup.
    /// Returns true if a new receiver loop was spawned.
    pub fn spawn_receiver_loop_if_needed(&mut self) -> bool {
        use std::sync::atomic::Ordering;

        // Check if already running
        if self.receiver_loop_running.load(Ordering::SeqCst) {
            return false;
        }

        // Check if we have any sockets to receive on
        let igmp_fd = self.igmp_socket_dup();
        let pim_fd = self.pim_socket_dup();
        let (has_igmp, has_pim) = (igmp_fd.is_some(), pim_fd.is_some());

        if igmp_fd.is_none() && pim_fd.is_none() {
            return false;
        }

        // Get event_tx for the receiver loop
        let event_tx = match &self.event_tx {
            Some(tx) => tx.clone(),
            None => {
                log_warning!(
                    self.logger,
                    Facility::Supervisor,
                    "Cannot spawn receiver loop: event_tx not available"
                );
                return false;
            }
        };

        // Create shutdown channel for this loop instance
        let (shutdown_tx, shutdown_rx) = tokio::sync::watch::channel(false);
        self.receiver_loop_shutdown_tx = Some(shutdown_tx);

        // Mark as running before spawning
        self.receiver_loop_running.store(true, Ordering::SeqCst);

        // Clone the running flag for the loop to reset on exit
        let running_flag = self.receiver_loop_running.clone();

        // Spawn the receiver loop and store the handle
        let receiver_logger = self.logger.clone();
        let handle = tokio::spawn(async move {
            protocol_receiver_loop(igmp_fd, pim_fd, event_tx, shutdown_rx, receiver_logger).await;
            // Reset running flag when loop exits
            running_flag.store(false, Ordering::SeqCst);
        });
        self.receiver_loop_handle = Some(handle);

        log_info!(
            self.logger,
            Facility::Supervisor,
            &format!(
                "Spawned protocol receiver loop (IGMP: {}, PIM: {})",
                has_igmp, has_pim
            )
        );

        true
    }

    /// Restart the protocol receiver loop with current sockets.
    ///
    /// This is needed when a new protocol socket is added after the loop is already running
    /// (e.g., enabling IGMP after PIM is already running).
    pub fn restart_receiver_loop(&mut self) {
        use std::sync::atomic::Ordering;

        // PIM may have been enabled since the IGMP socket was filtered;
        // source detection needs multicast UDP through (replaces the filter).
        if let Some(fd) = self.igmp_recv_socket.as_ref().map(|s| s.as_raw_fd()) {
            let prog = crate::worker::tap_filter::igmp_recv_program(self.pim_enabled);
            if let Err(e) = crate::worker::tap_filter::attach(fd, &prog) {
                log_warning!(
                    self.logger,
                    Facility::Supervisor,
                    &format!("Failed to refilter IGMP recv socket: {}", e)
                );
            }
        }

        // Abort old task if running - this ensures AsyncFd resources are released
        if let Some(handle) = self.receiver_loop_handle.take() {
            log_info!(
                self.logger,
                Facility::Supervisor,
                "Aborting old protocol receiver loop for restart"
            );
            handle.abort();
            // Delay to allow tokio to process the cancellation and release AsyncFd resources
            // This is necessary because AsyncFd::new() will fail if there's already an AsyncFd
            // registered for the same fd. The delay needs to be long enough for tokio's
            // task scheduler to run the abort and drop the AsyncFd.
            // Using 50ms instead of 10ms to be more robust.
            std::thread::sleep(std::time::Duration::from_millis(50));
            log_info!(
                self.logger,
                Facility::Supervisor,
                "Old receiver loop aborted, spawning new loop"
            );
        }

        // Reset the running flag
        self.receiver_loop_running.store(false, Ordering::SeqCst);

        // Spawn new loop with current sockets
        let spawned = self.spawn_receiver_loop_if_needed();
        log_info!(
            self.logger,
            Facility::Supervisor,
            &format!("Receiver loop restart: spawned={}", spawned)
        );
    }

    /// Send outgoing packets using the appropriate protocol sockets
    ///
    /// Returns the number of packets successfully sent
    pub fn send_outgoing_packets(&self, packets: Vec<OutgoingPacket>) -> usize {
        let mut sent = 0;

        for packet in packets {
            match self.send_packet(&packet) {
                Ok(()) => {
                    sent += 1;
                    log_info!(
                        self.logger,
                        Facility::Supervisor,
                        &format!(
                            "Sent {:?} packet to {} via {}",
                            packet.protocol, packet.destination, packet.interface
                        )
                    );
                }
                Err(e) => {
                    log_warning!(
                        self.logger,
                        Facility::Supervisor,
                        &format!(
                            "Failed to send {:?} packet to {} via {}: {}",
                            packet.protocol, packet.destination, packet.interface, e
                        )
                    );
                }
            }
        }

        sent
    }

    /// Send a single outgoing packet
    fn send_packet(&self, packet: &OutgoingPacket) -> Result<()> {
        // Get the appropriate socket
        let fd = match packet.protocol {
            ProtocolType::Igmp => self
                .igmp_send_socket
                .as_ref()
                .map(|s| s.as_raw_fd())
                .ok_or_else(|| anyhow::anyhow!("IGMP send socket not available"))?,
            ProtocolType::Pim => self
                .pim_socket
                .as_ref()
                .map(|s| s.as_raw_fd())
                .ok_or_else(|| anyhow::anyhow!("PIM socket not available"))?,
        };

        // Get source IP from interface if not specified
        let source_ip = packet.source.unwrap_or_else(|| {
            get_interface_ipv4(&packet.interface).unwrap_or(Ipv4Addr::UNSPECIFIED)
        });

        // For multicast destinations, set the outgoing interface
        if packet.destination.is_multicast() {
            let iface_index = socket_helpers::get_interface_index(&packet.interface)?;

            socket_helpers::set_multicast_if_by_index(fd, iface_index)
                .context("Failed to set multicast interface")?;

            // Set TTL to 1 for link-local multicast (224.0.0.x)
            if packet.destination.octets()[0..2] == [224, 0] {
                // Ignore errors on TTL - it's not critical
                let _ = socket_helpers::set_multicast_ttl(fd, 1);
            }
        }

        // Build IP header + payload
        let ip_packet = build_ip_packet(
            source_ip,
            packet.destination,
            packet.protocol.protocol_number(),
            &packet.data,
        );

        // Set up destination address
        let dest_addr = libc::sockaddr_in {
            sin_family: libc::AF_INET as u16,
            sin_port: 0,
            sin_addr: libc::in_addr {
                s_addr: u32::from(packet.destination).to_be(),
            },
            sin_zero: [0; 8],
        };

        // Send the packet
        // SAFETY: `ip_packet` and `dest_addr` outlive the call, which only reads
        // them, and their sizes are passed.
        let result = unsafe {
            libc::sendto(
                fd,
                ip_packet.as_ptr() as *const libc::c_void,
                ip_packet.len(),
                0,
                &dest_addr as *const libc::sockaddr_in as *const libc::sockaddr,
                std::mem::size_of::<libc::sockaddr_in>() as libc::socklen_t,
            )
        };

        if result < 0 {
            return Err(anyhow::anyhow!(
                "sendto failed: {}",
                std::io::Error::last_os_error()
            ));
        }

        Ok(())
    }
}

// No explicit Drop needed - OwnedFd handles socket cleanup automatically

/// Build an IP packet with the given payload
///
/// Creates a complete IP packet with:
/// - 24-byte IP header (with Router Alert option for IGMP/PIM)
/// - Payload data
///
/// The Router Alert option (RFC 2113) is required for IGMP packets.
/// The kernel will fill in some fields (like checksum) when IP_HDRINCL is set.
pub(super) fn build_ip_packet(
    source: Ipv4Addr,
    dest: Ipv4Addr,
    protocol: u8,
    payload: &[u8],
) -> Vec<u8> {
    // Use 24-byte IP header with Router Alert option
    let header_len = 24;
    let total_len = header_len + payload.len();

    let mut packet = vec![0u8; total_len];

    // IP header (24 bytes, with Router Alert option)
    packet[0] = 0x46; // Version 4, IHL 6 (24 bytes = 6 * 4)
    packet[1] = 0xc0; // TOS: DSCP=48 (CS6), ECN=0 - used for routing protocols
    packet[2..4].copy_from_slice(&(total_len as u16).to_be_bytes()); // Total length
    packet[4..6].copy_from_slice(&[0x00, 0x00]); // Identification (kernel fills)
    packet[6..8].copy_from_slice(&[0x00, 0x00]); // Flags + Fragment offset
    packet[8] = 1; // TTL = 1 for link-local protocols (IGMP/PIM)
    packet[9] = protocol; // Protocol
    packet[10..12].copy_from_slice(&[0x00, 0x00]); // Header checksum (kernel fills)
    packet[12..16].copy_from_slice(&source.octets()); // Source IP
    packet[16..20].copy_from_slice(&dest.octets()); // Destination IP

    // IP Options: Router Alert (RFC 2113)
    // Option type 0x94 (copied=1, class=0, number=20)
    // Length 4, Value 0x0000 (Router shall examine packet)
    packet[20] = 0x94; // Router Alert option type
    packet[21] = 0x04; // Option length (4 bytes)
    packet[22] = 0x00; // Router Alert value high byte
    packet[23] = 0x00; // Router Alert value low byte

    // Copy payload
    packet[header_len..].copy_from_slice(payload);

    packet
}
/// Async wrapper for raw socket I/O using tokio
///
/// This allows us to use raw sockets in an async context with tokio.
struct AsyncRawSocket {
    fd: OwnedFd,
}

/// Result of reading a packet with interface information
struct RecvResult {
    /// Number of bytes read
    len: usize,
    /// Interface index from IP_PKTINFO (0 if not available)
    iface_index: i32,
}

/// Convert interface index to interface name
pub(super) fn interface_name_from_index(index: i32) -> Option<String> {
    if index <= 0 {
        return None;
    }
    // Use nix's safe wrapper instead of raw libc
    nix::net::if_::if_indextoname(index as libc::c_uint)
        .ok()
        .and_then(|cstr| cstr.to_str().ok().map(|s| s.to_string()))
}

impl AsyncRawSocket {
    fn new(fd: OwnedFd) -> Self {
        Self { fd }
    }

    /// Read a packet from the socket with IP_PKTINFO to get interface index
    fn try_read_with_pktinfo(&self, buf: &mut [u8]) -> std::io::Result<RecvResult> {
        use nix::sys::socket::{recvmsg, ControlMessageOwned, MsgFlags};

        // The kernel puts a cmsghdr at the start of this buffer, so it must
        // be aligned for one. A byte array on the stack need not be; memory
        // from the allocator, which this macro uses, is.
        let mut cmsg_buf = nix::cmsg_space!(libc::in_pktinfo);
        let mut iov = [std::io::IoSliceMut::new(buf)];
        let msg = recvmsg::<()>(
            self.fd.as_raw_fd(),
            &mut iov,
            Some(&mut cmsg_buf),
            MsgFlags::empty(),
        )?;
        let iface_index = msg
            .cmsgs()?
            .find_map(|c| match c {
                ControlMessageOwned::Ipv4PacketInfo(info) => Some(info.ipi_ifindex),
                _ => None,
            })
            .unwrap_or(0);

        Ok(RecvResult {
            len: msg.bytes,
            iface_index,
        })
    }

    /// Read a packet from AF_PACKET socket, getting interface index from sockaddr_ll
    ///
    /// AF_PACKET with SOCK_DGRAM returns IP packets (no ethernet header).
    /// The interface index comes from sockaddr_ll.sll_ifindex.
    fn try_read_af_packet(&self, buf: &mut [u8]) -> std::io::Result<RecvResult> {
        // SAFETY: all-zero bytes are a valid `sockaddr_ll`.
        let mut sockaddr: libc::sockaddr_ll = unsafe { std::mem::zeroed() };
        let mut sockaddr_len: libc::socklen_t =
            std::mem::size_of::<libc::sockaddr_ll>() as libc::socklen_t;

        // SAFETY: the kernel writes at most `buf.len()` bytes into `buf` and at most
        // `sockaddr_len` bytes, the size of `sockaddr`, into `sockaddr`.
        let n = unsafe {
            libc::recvfrom(
                self.fd.as_raw_fd(),
                buf.as_mut_ptr() as *mut libc::c_void,
                buf.len(),
                0,
                &mut sockaddr as *mut libc::sockaddr_ll as *mut libc::sockaddr,
                &mut sockaddr_len,
            )
        };

        if n < 0 {
            return Err(std::io::Error::last_os_error());
        }

        Ok(RecvResult {
            len: n as usize,
            iface_index: sockaddr.sll_ifindex,
        })
    }
}

impl std::os::unix::io::AsRawFd for AsyncRawSocket {
    fn as_raw_fd(&self) -> RawFd {
        self.fd.as_raw_fd()
    }
}

/// Protocol packet receiver loop
///
/// This function monitors the IGMP and PIM raw sockets for incoming packets
/// and dispatches them to the event channel for processing by ProtocolState.
/// It also performs direct-connect source detection for multicast traffic.
pub async fn protocol_receiver_loop(
    igmp_fd: Option<OwnedFd>,
    pim_fd: Option<OwnedFd>,
    event_tx: mpsc::Sender<ProtocolEvent>,
    mut shutdown_rx: tokio::sync::watch::Receiver<bool>,
    logger: Logger,
) {
    use std::collections::HashMap;
    use tokio::io::unix::AsyncFd;

    // Datagrams read per readiness event before yielding to the select!.
    const RECV_BATCH: usize = 64;
    let mut buf = vec![0u8; 65536]; // Maximum IP packet size

    // Source detection cache: (source, group) -> last_seen timestamp
    // This prevents sending duplicate DirectSourceDetected events
    // Sources are re-detected after SOURCE_CACHE_TIMEOUT_SECS
    const SOURCE_CACHE_TIMEOUT_SECS: u64 = 60;
    const SOURCE_CACHE_CLEANUP_INTERVAL: u64 = 30;
    let mut source_cache: HashMap<(Ipv4Addr, Ipv4Addr), Instant> = HashMap::new();
    let mut last_cache_cleanup = Instant::now();

    // Register the loop's own descriptors with tokio. A failure is logged and
    // that protocol is not received.
    let igmp_async = igmp_fd.and_then(|fd| {
        let raw = fd.as_raw_fd();
        // SAFETY: the socket owns its descriptor (a duplicate made for this
        // loop), so it stays open until the AsyncFd drops it.
        match unsafe { AsyncFd::register(AsyncRawSocket::new(fd)) } {
            Ok(async_fd) => Some(async_fd),
            Err(e) => {
                log_warning!(
                    logger,
                    Facility::Supervisor,
                    &format!("Failed to create AsyncFd for IGMP socket (fd={}): {} - IGMP packets will not be received", raw, std::io::Error::from(e))
                );
                None
            }
        }
    });

    let pim_async = pim_fd.and_then(|fd| {
        let raw = fd.as_raw_fd();
        // SAFETY: the socket owns its descriptor (a duplicate made for this
        // loop), so it stays open until the AsyncFd drops it.
        match unsafe { AsyncFd::register(AsyncRawSocket::new(fd)) } {
            Ok(async_fd) => Some(async_fd),
            Err(e) => {
                log_warning!(
                    logger,
                    Facility::Supervisor,
                    &format!("Failed to create AsyncFd for PIM socket (fd={}): {} - PIM packets will not be received", raw, std::io::Error::from(e))
                );
                None
            }
        }
    });

    if igmp_async.is_none() && pim_async.is_none() {
        log_warning!(
            logger,
            Facility::Supervisor,
            "No protocol sockets available, protocol receiver loop exiting"
        );
        return;
    }

    log_info!(
        logger,
        Facility::Supervisor,
        &format!(
            "Protocol receiver loop started (IGMP: {}, PIM: {})",
            igmp_async.is_some(),
            pim_async.is_some()
        )
    );

    loop {
        // Wait for either socket to be readable or shutdown signal
        tokio::select! {
            // Shutdown signal
            _ = shutdown_rx.changed() => {
                if *shutdown_rx.borrow() {
                    log_info!(
                        logger,
                        Facility::Supervisor,
                        "Protocol receiver loop received shutdown signal, exiting for restart"
                    );
                    return;
                }
            }

            // IGMP socket readable (AF_PACKET)
            result = async {
                if let Some(ref async_fd) = igmp_async {
                    async_fd.readable().await
                } else {
                    // Never completes if no IGMP socket
                    std::future::pending().await
                }
            } => {
                if let Ok(mut guard) = result {
                    // Use AF_PACKET read for IGMP - gets interface from sockaddr_ll
                    // Note: AF_PACKET with ETH_P_IP receives ALL IP packets, not just IGMP
                    // Periodic source cache cleanup
                    let now = Instant::now();
                    if now.duration_since(last_cache_cleanup).as_secs() >= SOURCE_CACHE_CLEANUP_INTERVAL {
                        source_cache.retain(|_, last_seen| {
                            now.duration_since(*last_seen).as_secs() < SOURCE_CACHE_TIMEOUT_SECS
                        });
                        last_cache_cleanup = now;
                    }

                    // Readiness is edge-triggered: read until the socket is empty,
                    // or a datagram that arrived alongside another waits in the
                    // queue until a later one arrives. The cap returns to the
                    // select! with readiness still set, so a flood cannot starve
                    // the shutdown signal.
                    for _ in 0..RECV_BATCH {
                        match guard.get_inner().try_read_af_packet(&mut buf) {
                            Ok(recv) if recv.len > 0 => {
                                // Minimum IP header is 20 bytes
                                if recv.len >= 20 {
                                    let protocol = buf[9];
                                    let interface = interface_name_from_index(recv.iface_index);

                                    // IGMP packet (protocol 2)
                                    if protocol == 2 {
                                        log_info!(
                                            logger,
                                            Facility::Supervisor,
                                            &format!(
                                                "IGMP packet received: {} bytes on iface_index={}, interface={:?}",
                                                recv.len, recv.iface_index, interface
                                            )
                                        );
                                        for event in parse_igmp_packet(&buf[..recv.len], interface, &logger) {
                                            if event_tx.send(event).await.is_err() {
                                                log_warning!(
                                                    logger,
                                                    Facility::Supervisor,
                                                    "Protocol event channel closed, receiver loop exiting"
                                                );
                                                return;
                                            }
                                        }
                                    }
                                    // UDP packet (protocol 17) - check for multicast destination
                                    else if protocol == 17 {
                                        // Extract source and destination IPs
                                        let src_ip = Ipv4Addr::new(buf[12], buf[13], buf[14], buf[15]);
                                        let dst_ip = Ipv4Addr::new(buf[16], buf[17], buf[18], buf[19]);

                                        // Check if destination is multicast (224.0.0.0/4)
                                        // but not link-local (224.0.0.0/24)
                                        if dst_ip.octets()[0] >= 224
                                            && dst_ip.octets()[0] <= 239
                                            && !(dst_ip.octets()[0] == 224
                                                && dst_ip.octets()[1] == 0
                                                && dst_ip.octets()[2] == 0)
                                        {
                                            let source_key = (src_ip, dst_ip);

                                            // Check if this is a new source or cached entry expired
                                            let is_new_source = match source_cache.get(&source_key) {
                                                Some(last_seen) => {
                                                    now.duration_since(*last_seen).as_secs()
                                                        >= SOURCE_CACHE_TIMEOUT_SECS
                                                }
                                                None => true,
                                            };

                                            if is_new_source {
                                                // Update cache
                                                source_cache.insert(source_key, now);

                                                if let Some(ref iface_name) = interface {
                                                    log_info!(
                                                        logger,
                                                        Facility::Supervisor,
                                                        &format!(
                                                            "Direct source detected: ({}, {}) on {}",
                                                            src_ip, dst_ip, iface_name
                                                        )
                                                    );

                                                    // Send DirectSourceDetected event
                                                    use crate::protocols::pim::PimEvent;
                                                    let event = ProtocolEvent::Pim(
                                                        PimEvent::DirectSourceDetected {
                                                            interface: iface_name.clone(),
                                                            source: src_ip,
                                                            group: dst_ip,
                                                        },
                                                    );

                                                    if event_tx.send(event).await.is_err() {
                                                        log_warning!(
                                                            logger,
                                                            Facility::Supervisor,
                                                            "Protocol event channel closed, receiver loop exiting"
                                                        );
                                                        return;
                                                    }
                                                }
                                            }
                                        }
                                    }
                                }
                            }
                            Ok(_) => {} // Empty read
                            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                                guard.clear_ready();
                                break;
                            }
                            Err(e) => {
                                log_warning!(
                                    logger,
                                    Facility::Supervisor,
                                    &format!("IGMP socket read error: {}", e)
                                );
                                guard.clear_ready();
                                break;
                            }
                        }
                    }
                }
            }

            // PIM socket readable
            result = async {
                if let Some(ref async_fd) = pim_async {
                    async_fd.readable().await
                } else {
                    std::future::pending().await
                }
            } => {
                if let Ok(mut guard) = result {
                    // Readiness is edge-triggered: read until the socket is empty,
                    // or a datagram that arrived alongside another waits in the
                    // queue until a later one arrives. The cap returns to the
                    // select! with readiness still set, so a flood cannot starve
                    // the shutdown signal.
                    for _ in 0..RECV_BATCH {
                        match guard.get_inner().try_read_with_pktinfo(&mut buf) {
                            Ok(recv) if recv.len > 0 => {
                                let interface = interface_name_from_index(recv.iface_index);
                                if let Some(event) = parse_pim_packet(&buf[..recv.len], interface, &logger) {
                                    if event_tx.send(event).await.is_err() {
                                        log_warning!(
                                            logger,
                                            Facility::Supervisor,
                                            "Protocol event channel closed, receiver loop exiting"
                                        );
                                        return;
                                    }
                                }
                            }
                            Ok(_) => {} // Empty read
                            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                                guard.clear_ready();
                                break;
                            }
                            Err(e) => {
                                log_warning!(
                                    logger,
                                    Facility::Supervisor,
                                    &format!("PIM socket read error: {}", e)
                                );
                                guard.clear_ready();
                                break;
                            }
                        }
                    }
                }
            }
        }
    }
}

/// Parse a raw IGMP packet into ProtocolEvents
///
/// An IGMPv1/v2 message yields at most one event. An IGMPv3 report yields one
/// event per group record that changes group-level membership (see
/// `igmpv3_record_msg_type`), so a report carrying several records registers
/// every group it names.
///
/// The interface parameter should be provided from IP_PKTINFO when available.
/// If None, falls back to subnet-based lookup (which may fail for hosts outside our subnets).
fn parse_igmp_packet(
    packet: &[u8],
    interface: Option<String>,
    logger: &Logger,
) -> Vec<ProtocolEvent> {
    use crate::protocols::igmp::IgmpEvent;

    // IP header is at least 20 bytes
    if packet.len() < 28 {
        // 20 IP + 8 IGMP minimum
        return Vec::new();
    }

    // Check IP version (first nibble should be 4)
    let version = packet[0] >> 4;
    if version != 4 {
        return Vec::new();
    }

    // Get IP header length (IHL in 32-bit words)
    let ihl = ((packet[0] & 0x0F) as usize) * 4;
    if packet.len() < ihl + 8 {
        return Vec::new();
    }

    // Check protocol is IGMP (2)
    if packet[9] != 2 {
        return Vec::new();
    }

    // Extract source IP
    let src_ip = Ipv4Addr::new(packet[12], packet[13], packet[14], packet[15]);

    // Use provided interface from IP_PKTINFO, or fall back to subnet lookup
    let interface = interface
        .unwrap_or_else(|| find_interface_by_ip(src_ip).unwrap_or_else(|| "unknown".to_string()));

    // The IGMP message is the IP payload. An AF_PACKET read can carry link
    // padding after it, so end the message at the IP total length.
    let total_len = u16::from_be_bytes([packet[2], packet[3]]) as usize;
    let igmp = &packet[ihl..total_len.min(packet.len()).max(ihl)];
    if igmp.len() < 8 {
        return Vec::new();
    }

    // RFC 2236 §2.3, RFC 3376 §4.1.2 and §4.2.2: the checksum covers the
    // whole IGMP message and MUST be verified before processing it.
    if !internet_checksum_ok(igmp) {
        log_warning!(
            logger,
            Facility::Supervisor,
            &format!(
                "IGMP parse: bad checksum ({} bytes from {} on {})",
                igmp.len(),
                src_ip,
                interface
            )
        );
        return Vec::new();
    }

    let msg_type = igmp[0];

    // Handle IGMPv3 Membership Report (type 0x22 = 34)
    if msg_type == 0x22 {
        // IGMPv3 Report format (RFC 3376 §4.2):
        // byte 0: type (0x22)
        // byte 1: reserved
        // bytes 2-3: checksum
        // bytes 4-5: reserved
        // bytes 6-7: number of group records
        // bytes 8+: group records
        let num_records = u16::from_be_bytes([igmp[6], igmp[7]]) as usize;

        log_info!(
            logger,
            Facility::Supervisor,
            &format!(
                "Received IGMPv3 Report: {} group records from {} on {}",
                num_records, src_ip, interface
            )
        );

        let mut events = Vec::new();
        let mut offset = 8;
        for _i in 0..num_records {
            if offset + 8 > igmp.len() {
                break;
            }
            // Group record (RFC 3376 §4.2.4): record type, aux data len
            // (32-bit words), number of sources, multicast address, then the
            // source addresses and the auxiliary data.
            let record_type = igmp[offset];
            let aux_data_len = igmp[offset + 1] as usize;
            let num_sources = u16::from_be_bytes([igmp[offset + 2], igmp[offset + 3]]) as usize;
            let group = Ipv4Addr::new(
                igmp[offset + 4],
                igmp[offset + 5],
                igmp[offset + 6],
                igmp[offset + 7],
            );

            let event_type = igmpv3_record_msg_type(record_type, num_sources);

            log_info!(
                logger,
                Facility::Supervisor,
                &format!(
                    "IGMPv3 record: type={}, group={}, sources={}, event={:#04x?}",
                    record_type, group, num_sources, event_type
                )
            );

            // Record size = 8 bytes header + (num_sources * 4 bytes) + (aux_data_len * 4 bytes)
            offset += 8 + (num_sources * 4) + (aux_data_len * 4);

            match event_type {
                Some(event_type) if !group.is_unspecified() => {
                    events.push(ProtocolEvent::Igmp(IgmpEvent::PacketReceived {
                        interface: interface.clone(),
                        src_ip,
                        msg_type: event_type,
                        max_resp_time: 0,
                        group,
                    }));
                }
                _ => {}
            }
        }
        return events;
    }

    // Handle IGMPv1/v2 format
    let max_resp_time = igmp[1];
    let group = Ipv4Addr::new(igmp[4], igmp[5], igmp[6], igmp[7]);

    log_info!(
        logger,
        Facility::Supervisor,
        &format!(
            "Received IGMPv2 packet: type={:#x}, src={}, group={}, interface={}, ihl={}",
            msg_type, src_ip, group, interface, ihl
        )
    );

    vec![ProtocolEvent::Igmp(IgmpEvent::PacketReceived {
        interface,
        src_ip,
        msg_type,
        max_resp_time,
        group,
    })]
}

// IGMPv3 group record types (RFC 3376 §4.2.12)
const IGMPV3_MODE_IS_INCLUDE: u8 = 1;
const IGMPV3_MODE_IS_EXCLUDE: u8 = 2;
const IGMPV3_CHANGE_TO_INCLUDE_MODE: u8 = 3;
const IGMPV3_CHANGE_TO_EXCLUDE_MODE: u8 = 4;
const IGMPV3_ALLOW_NEW_SOURCES: u8 = 5;
const IGMPV3_BLOCK_OLD_SOURCES: u8 = 6;

/// Map an IGMPv3 group record to the IGMPv2 message the group-level state
/// machine handles: 0x16 (Membership Report, a join), 0x17 (Leave Group), or
/// None when the record does not change group-level membership.
///
/// Membership is kept per group, not per source, which is the IGMPv2
/// compatibility behaviour of RFC 3376 §7.3.2: BLOCK records are ignored, as
/// are the source lists of TO_EX records. A listener for any source of a
/// group needs the group forwarded, so a record that names sources to receive
/// is a join. TO_IN({}) is the leave: RFC 3376 §2 defines Leave as INCLUDE
/// with an empty source list, and §7.3.2 translates an IGMPv2 Leave to
/// TO_IN({}).
///
/// Ignoring BLOCK has a cost: a source-specific listener that stops
/// listening in INCLUDE mode sends BLOCK{S} (RFC 3376 §5.1), not TO_IN({}),
/// so its group stays until the group membership interval expires.
fn igmpv3_record_msg_type(record_type: u8, num_sources: usize) -> Option<u8> {
    match record_type {
        IGMPV3_MODE_IS_EXCLUDE | IGMPV3_CHANGE_TO_EXCLUDE_MODE => Some(0x16),
        IGMPV3_MODE_IS_INCLUDE | IGMPV3_CHANGE_TO_INCLUDE_MODE | IGMPV3_ALLOW_NEW_SOURCES
            if num_sources > 0 =>
        {
            Some(0x16)
        }
        IGMPV3_CHANGE_TO_INCLUDE_MODE => Some(0x17),
        // Ignored in IGMPv2 compatibility mode (RFC 3376 §7.3.2).
        IGMPV3_BLOCK_OLD_SOURCES => None,
        // IS_IN({}) is a current-state record, which never lowers group
        // state (RFC 3376 §6.4.1); unknown types are ignored per §4.2.12.
        _ => None,
    }
}

/// Whether `message` carries a correct Internet checksum (RFC 1071): with
/// the checksum field included, its one's-complement sum is all ones.
fn internet_checksum_ok(message: &[u8]) -> bool {
    crate::worker::packet_parser::ones_complement_sum(message) == 0xffff
}

/// Parse a raw PIM packet into a ProtocolEvent
///
/// The interface parameter should be provided from IP_PKTINFO when available.
/// If None, falls back to subnet-based lookup.
fn parse_pim_packet(
    packet: &[u8],
    interface: Option<String>,
    logger: &Logger,
) -> Option<ProtocolEvent> {
    use crate::protocols::pim::{PimEvent, PIM_REGISTER};

    // IP header is at least 20 bytes
    if packet.len() < 24 {
        // 20 IP + 4 PIM minimum
        log_warning!(
            logger,
            Facility::Supervisor,
            &format!("PIM parse: packet too short ({} bytes)", packet.len())
        );
        return None;
    }

    // Check IP version
    let version = packet[0] >> 4;
    if version != 4 {
        log_warning!(
            logger,
            Facility::Supervisor,
            &format!("PIM parse: wrong IP version ({})", version)
        );
        return None;
    }

    // Get IP header length
    let ihl = ((packet[0] & 0x0F) as usize) * 4;
    if packet.len() < ihl + 4 {
        log_warning!(
            logger,
            Facility::Supervisor,
            &format!(
                "PIM parse: packet too short for IHL ({} bytes, IHL={})",
                packet.len(),
                ihl
            )
        );
        return None;
    }

    // Check protocol is PIM (103)
    if packet[9] != 103 {
        log_warning!(
            logger,
            Facility::Supervisor,
            &format!("PIM parse: wrong protocol ({})", packet[9])
        );
        return None;
    }

    // Extract source IP
    let src_ip = Ipv4Addr::new(packet[12], packet[13], packet[14], packet[15]);

    // Use provided interface from IP_PKTINFO, or fall back to subnet lookup
    let interface = interface
        .unwrap_or_else(|| find_interface_by_ip(src_ip).unwrap_or_else(|| "unknown".to_string()));

    // Parse PIM header (after IP header)
    let pim = &packet[ihl..];
    if pim.len() < 4 {
        return None;
    }

    // PIM header: version/type (1 byte), reserved (1 byte), checksum (2 bytes)
    let pim_version = (pim[0] >> 4) & 0x0F;
    let msg_type = pim[0] & 0x0F;

    // Validate PIM version (should be 2)
    if pim_version != 2 {
        log_warning!(
            logger,
            Facility::Supervisor,
            &format!("PIM parse: wrong PIM version ({})", pim_version)
        );
        return None;
    }

    // RFC 7761 §4.9: the checksum covers the entire PIM message. §4.9.3: a
    // Register checksums only its first 8 bytes, but one checksummed over
    // the entire message "should also be accepted".
    let checksum_ok =
        (msg_type == PIM_REGISTER && pim.len() >= 8 && internet_checksum_ok(&pim[..8]))
            || internet_checksum_ok(pim);
    if !checksum_ok {
        log_warning!(
            logger,
            Facility::Supervisor,
            &format!(
                "PIM parse: bad checksum (type {}, {} bytes from {} on {})",
                msg_type,
                pim.len(),
                src_ip,
                interface
            )
        );
        return None;
    }

    // Extract payload (after 4-byte PIM header)
    let payload = if pim.len() > 4 {
        pim[4..].to_vec()
    } else {
        Vec::new()
    };

    log_debug!(
        logger,
        Facility::Supervisor,
        &format!(
            "Received PIM packet: type={}, src={}, interface={}, payload_len={}",
            msg_type,
            src_ip,
            interface,
            payload.len()
        )
    );

    Some(ProtocolEvent::Pim(PimEvent::PacketReceived {
        interface,
        src_ip,
        msg_type,
        payload,
    }))
}

/// Find interface name by IP address
///
/// For incoming packets, we want to find the interface where the source IP
/// is a neighbor (in the same subnet but not our own IP). This handles the
/// case where multiple interfaces are in the same network namespace.
fn find_interface_by_ip(ip: Ipv4Addr) -> Option<String> {
    let mut subnet_match = None;

    for iface in socket_helpers::get_interfaces() {
        for ip_net in &iface.ips {
            if let std::net::IpAddr::V4(v4) = ip_net.ip() {
                // If source IP matches interface IP exactly, this is our own
                // interface sending - skip it and prefer subnet matches
                if v4 == ip {
                    continue;
                }

                // If source IP is in the interface's subnet, it's a neighbor
                if ip_net.contains(std::net::IpAddr::V4(ip)) {
                    // Prefer first subnet match found
                    if subnet_match.is_none() {
                        subnet_match = Some(iface.name.clone());
                    }
                }
            }
        }
    }

    subnet_match
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::logging::{MPSCRingBuffer, Severity};
    use crate::protocols::igmp::IgmpConfig;
    use crate::protocols::pim::{PimInterfaceConfig, StarGState};
    use std::sync::atomic::AtomicU8;
    use std::sync::{Arc, RwLock};

    fn create_test_logger() -> Logger {
        let ringbuffer = Arc::new(MPSCRingBuffer::new(16));
        let global_min_level = Arc::new(AtomicU8::new(Severity::Info as u8));
        let facility_min_levels = Arc::new(RwLock::new(std::collections::HashMap::new()));
        Logger::from_mpsc(ringbuffer, global_min_level, facility_min_levels)
    }

    fn create_test_state() -> ProtocolState {
        let logger = create_test_logger();
        ProtocolState::new(logger)
    }

    /// The Internet checksum (RFC 1071) to store in a message whose
    /// checksum field is zero.
    fn internet_checksum(message: &[u8]) -> [u8; 2] {
        (!crate::worker::packet_parser::ones_complement_sum(message)).to_be_bytes()
    }

    /// An IPv4 + IGMPv2 membership report for `group` from 192.0.2.1: the
    /// shape `parse_igmp_packet` reads (IHL 5, protocol 2, type 0x16).
    fn igmpv2_report(group: Ipv4Addr) -> Vec<u8> {
        let mut p = vec![0u8; 28];
        p[0] = 0x45;
        p[2..4].copy_from_slice(&28u16.to_be_bytes());
        p[9] = 2;
        p[12..16].copy_from_slice(&[192, 0, 2, 1]);
        p[16..20].copy_from_slice(&group.octets());
        p[20] = 0x16;
        p[24..28].copy_from_slice(&group.octets());
        let checksum = internet_checksum(&p[20..]);
        p[22..24].copy_from_slice(&checksum);
        p
    }

    /// Runs the receiver loop on a socket holding `queued` reports, written
    /// before the loop first sees it readable and nothing after, and returns
    /// the groups that reach the event channel. A UDP socket stands in for the
    /// AF_PACKET one: the loop reads its payload as the IP datagram.
    async fn groups_read_from_a_queue_of(queued: u8) -> Vec<Ipv4Addr> {
        let rx_sock = std::net::UdpSocket::bind("127.0.0.1:0").expect("bind");
        rx_sock.set_nonblocking(true).expect("nonblocking");
        let tx_sock = std::net::UdpSocket::bind("127.0.0.1:0").expect("bind");
        for i in 1..=queued {
            tx_sock
                .send_to(
                    &igmpv2_report(Ipv4Addr::new(239, 9, 9, i)),
                    rx_sock.local_addr().unwrap(),
                )
                .expect("queue a report");
        }

        let (event_tx, mut event_rx) = mpsc::channel(64);
        let (_shutdown_tx, shutdown_rx) = tokio::sync::watch::channel(false);
        let receiver = tokio::spawn(protocol_receiver_loop(
            Some(OwnedFd::from(rx_sock.try_clone().expect("dup"))),
            None,
            event_tx,
            shutdown_rx,
            create_test_logger(),
        ));
        let mut groups = Vec::new();
        while groups.len() < queued as usize {
            match tokio::time::timeout(std::time::Duration::from_secs(2), event_rx.recv()).await {
                Ok(Some(ProtocolEvent::Igmp(
                    crate::protocols::igmp::IgmpEvent::PacketReceived { group, .. },
                ))) => groups.push(group),
                Ok(Some(_)) => {}
                Ok(None) | Err(_) => break,
            }
        }
        receiver.abort();
        groups
    }

    /// A datagram is read together with the index of the interface it came
    /// from, by which the supervisor knows on which link a PIM neighbour is.
    /// An empty socket gives `WouldBlock`, which ends the read loop.
    #[test]
    fn a_datagram_is_read_with_its_interface_index() {
        let rx = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        rx.set_nonblocking(true).unwrap();
        socket_helpers::set_ip_pktinfo(rx.as_raw_fd()).unwrap();
        rx.send_to(b"hello", rx.local_addr().unwrap()).unwrap();
        let sock = AsyncRawSocket::new(OwnedFd::from(rx));
        let mut buf = [0u8; 64];

        let recv = sock.try_read_with_pktinfo(&mut buf).unwrap();
        assert_eq!(&buf[..recv.len], b"hello");
        let lo = socket_helpers::get_interface_index("lo").unwrap();
        assert_eq!(recv.iface_index, lo);

        let empty = sock.try_read_with_pktinfo(&mut buf).err().unwrap();
        assert_eq!(empty.kind(), std::io::ErrorKind::WouldBlock);
    }

    fn groups_239_9_9(n: u8) -> Vec<Ipv4Addr> {
        (1..=n).map(|i| Ipv4Addr::new(239, 9, 9, i)).collect()
    }

    /// Readiness is edge-triggered: datagrams queued together raise one
    /// readiness event, so a loop that reads one datagram per event leaves
    /// the rest queued until a later datagram arrives.
    #[tokio::test]
    async fn test_receiver_loop_drains_datagrams_queued_together() {
        assert_eq!(groups_read_from_a_queue_of(5).await, groups_239_9_9(5));
    }

    /// A queue longer than one batch is read in full too: a batch that stops
    /// at its cap leaves readiness set, so the loop comes straight back.
    #[tokio::test]
    async fn test_receiver_loop_drains_a_queue_longer_than_one_batch() {
        assert_eq!(groups_read_from_a_queue_of(150).await, groups_239_9_9(150));
    }

    #[test]
    fn test_handle_igmp_general_query_timer_no_interface() {
        let mut state = create_test_state();
        let now = Instant::now();
        let mut result = ProtocolHandlerResult::new();

        // No IGMP interface configured - should do nothing
        state.handle_igmp_general_query_timer("eth0", now, &mut result);

        assert!(result.mrib_actions.is_empty());
        assert!(result.packets.is_empty());
        assert!(result.timers.is_empty());
    }

    #[test]
    fn test_handle_igmp_general_query_timer_not_querier() {
        let mut state = create_test_state();
        let now = Instant::now();
        let mut result = ProtocolHandlerResult::new();

        // Add IGMP interface but as non-querier
        let config = IgmpConfig::default();
        let mut igmp_state =
            InterfaceIgmpState::new("eth0".to_string(), Ipv4Addr::new(10, 0, 0, 1), config);
        igmp_state.is_querier = false;
        state.igmp_state.insert("eth0".to_string(), igmp_state);

        state.handle_igmp_general_query_timer("eth0", now, &mut result);

        // Non-querier: should not send packet AND should not reschedule timer
        // (no point scheduling queries if we're not the querier)
        assert!(result.packets.is_empty());
        assert!(result.timers.is_empty());
    }

    #[test]
    fn test_handle_igmp_general_query_timer_as_querier() {
        let mut state = create_test_state();
        let now = Instant::now();
        let mut result = ProtocolHandlerResult::new();

        // Add IGMP interface as querier
        let config = IgmpConfig::default();
        let mut igmp_state =
            InterfaceIgmpState::new("eth0".to_string(), Ipv4Addr::new(10, 0, 0, 1), config);
        igmp_state.is_querier = true;
        state.igmp_state.insert("eth0".to_string(), igmp_state);

        state.handle_igmp_general_query_timer("eth0", now, &mut result);

        // Should schedule next timer AND send query packet
        assert_eq!(result.packets.len(), 1);
        assert_eq!(result.packets[0].protocol, ProtocolType::Igmp);
        assert_eq!(result.packets[0].destination, Ipv4Addr::new(224, 0, 0, 1)); // ALL_HOSTS
        assert!(!result.timers.is_empty()); // Timer rescheduled
    }

    #[test]
    fn test_handle_pim_hello_timer_no_interface() {
        let mut state = create_test_state();
        let now = Instant::now();
        let mut result = ProtocolHandlerResult::new();

        // No PIM interface configured - should do nothing
        state.handle_pim_hello_timer("eth0", now, &mut result);

        assert!(result.mrib_actions.is_empty());
        assert!(result.packets.is_empty());
        assert!(result.timers.is_empty());
    }

    #[test]
    fn test_handle_pim_hello_timer_with_interface() {
        let mut state = create_test_state();
        let now = Instant::now();
        let mut result = ProtocolHandlerResult::new();

        // Enable PIM on interface
        let config = PimInterfaceConfig::default();
        let _timers = state
            .pim_state
            .enable_interface("eth0", Ipv4Addr::new(10, 0, 0, 1), config);

        state.handle_pim_hello_timer("eth0", now, &mut result);

        // Should schedule next timer AND send Hello packet
        assert_eq!(result.packets.len(), 1);
        assert_eq!(result.packets[0].protocol, ProtocolType::Pim);
        assert_eq!(result.packets[0].destination, Ipv4Addr::new(224, 0, 0, 13)); // ALL_PIM_ROUTERS
        assert!(!result.timers.is_empty()); // Timer rescheduled
    }

    #[test]
    fn test_handle_msdp_connect_retry_timer_no_peer() {
        let mut state = create_test_state();
        let (tcp_tx, mut tcp_rx) = mpsc::channel(16);
        state.msdp_tcp_tx = Some(tcp_tx);
        let now = Instant::now();
        let mut result = ProtocolHandlerResult::new();

        // No peer configured (for example, it was removed): no connect
        // attempt, and the timer stops.
        let peer = Ipv4Addr::new(10, 0, 0, 2);
        state.handle_msdp_connect_retry_timer(peer, now, &mut result);

        assert!(result.timers.is_empty());
        assert!(tcp_rx.try_recv().is_err(), "no connect command expected");
    }

    #[test]
    fn test_remove_msdp_peer_closes_tcp_session() {
        use crate::protocols::msdp::MsdpPeerConfig;
        use crate::protocols::msdp_tcp::MsdpTcpCommand;

        let mut state = create_test_state();
        let (tcp_tx, mut tcp_rx) = mpsc::channel(16);
        state.msdp_tcp_tx = Some(tcp_tx);
        let peer = Ipv4Addr::new(10, 0, 0, 2);
        let peers = state.msdp_state.configured_peers();
        state.msdp_state.add_peer(MsdpPeerConfig::new(peer));

        state.remove_msdp_peer(peer);

        assert!(state.msdp_state.get_peer(peer).is_none());
        assert!(!peers.contains(peer));
        match tcp_rx.try_recv() {
            Ok(MsdpTcpCommand::Disconnect { peer: p }) => assert_eq!(p, peer),
            other => panic!("expected Disconnect, got {:?}", other),
        }
    }

    #[test]
    fn test_handle_msdp_keepalive_timer_no_peer() {
        let mut state = create_test_state();
        let now = Instant::now();
        let mut result = ProtocolHandlerResult::new();

        // No peer configured - should do nothing
        let peer = Ipv4Addr::new(10, 0, 0, 2);
        state.handle_msdp_keepalive_timer(peer, now, &mut result);

        // No peer - no timers scheduled
        assert!(result.timers.is_empty());
    }

    #[test]
    fn test_handle_msdp_hold_timer_no_peer() {
        let mut state = create_test_state();
        let now = Instant::now();
        let mut result = ProtocolHandlerResult::new();

        // No peer configured - should do nothing
        let peer = Ipv4Addr::new(10, 0, 0, 2);
        state.handle_msdp_hold_timer(peer, now, &mut result);

        // No peer - no action
        assert!(result.mrib_actions.is_empty());
        assert!(result.timers.is_empty());
    }

    include!(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/tests/fixtures/linux_igmpv3_report.rs"
    ));

    /// Build an IGMPv3 report (RFC 3376 §4.2) from 10.9.1.2 carrying one
    /// group record per (record type, group, sources) entry, inside an IPv4
    /// header with the Router Alert option.
    fn build_igmpv3_report(records: &[(u8, Ipv4Addr, &[Ipv4Addr])]) -> Vec<u8> {
        let mut igmp = vec![0x22, 0, 0, 0, 0, 0];
        igmp.extend_from_slice(&(records.len() as u16).to_be_bytes());
        for (record_type, group, sources) in records {
            igmp.extend_from_slice(&[*record_type, 0]);
            igmp.extend_from_slice(&(sources.len() as u16).to_be_bytes());
            igmp.extend_from_slice(&group.octets());
            for source in *sources {
                igmp.extend_from_slice(&source.octets());
            }
        }
        let checksum = internet_checksum(&igmp);
        igmp[2..4].copy_from_slice(&checksum);
        let total_len = (24 + igmp.len()) as u16;
        let mut packet = vec![0x46, 0xc0];
        packet.extend_from_slice(&total_len.to_be_bytes());
        packet.extend_from_slice(&[0, 0, 0x40, 0, 1, 2, 0, 0]);
        packet.extend_from_slice(&[10, 9, 1, 2, 224, 0, 0, 22]);
        packet.extend_from_slice(&[0x94, 0x04, 0, 0]);
        packet.extend_from_slice(&igmp);
        packet
    }

    /// Parse on an explicit interface (no host lookup) and reduce each event
    /// to (IGMPv2 message type, group).
    fn igmp_events(packet: &[u8]) -> Vec<(u8, Ipv4Addr)> {
        use crate::protocols::igmp::IgmpEvent;
        parse_igmp_packet(packet, Some("eth0".to_string()), &create_test_logger())
            .into_iter()
            .map(|event| match event {
                ProtocolEvent::Igmp(IgmpEvent::PacketReceived {
                    interface,
                    msg_type,
                    group,
                    ..
                }) => {
                    assert_eq!(interface, "eth0");
                    (msg_type, group)
                }
                other => panic!("unexpected event {:?}", other),
            })
            .collect()
    }

    #[test]
    fn igmpv3_report_registers_every_group_record() {
        assert_eq!(
            igmp_events(&LINUX_V3_REPORT_THREE_RECORDS),
            vec![
                (0x16, Ipv4Addr::new(239, 3, 3, 3)),
                (0x16, Ipv4Addr::new(239, 2, 2, 2)),
                (0x16, Ipv4Addr::new(239, 1, 1, 1)),
            ]
        );
    }

    #[test]
    fn igmpv3_to_in_empty_is_a_leave() {
        let group = Ipv4Addr::new(239, 3, 3, 3);
        let report = build_igmpv3_report(&[(IGMPV3_CHANGE_TO_INCLUDE_MODE, group, &[])]);
        assert_eq!(igmp_events(&report), vec![(0x17, group)]);
    }

    #[test]
    fn igmpv3_allow_with_sources_is_a_join() {
        let group = Ipv4Addr::new(239, 1, 1, 1);
        let report = build_igmpv3_report(&[(
            IGMPV3_ALLOW_NEW_SOURCES,
            group,
            &[Ipv4Addr::new(10, 9, 9, 9)],
        )]);
        assert_eq!(igmp_events(&report), vec![(0x16, group)]);
    }

    #[test]
    fn igmpv3_include_records_with_sources_are_joins() {
        let group = Ipv4Addr::new(239, 1, 1, 1);
        let source = Ipv4Addr::new(10, 9, 9, 9);
        for record_type in [IGMPV3_MODE_IS_INCLUDE, IGMPV3_CHANGE_TO_INCLUDE_MODE] {
            let report = build_igmpv3_report(&[(record_type, group, &[source])]);
            assert_eq!(
                igmp_events(&report),
                vec![(0x16, group)],
                "record type {}",
                record_type
            );
        }
    }

    #[test]
    fn igmpv3_block_and_empty_is_in_change_nothing() {
        let group = Ipv4Addr::new(239, 1, 1, 1);
        let block = build_igmpv3_report(&[(
            IGMPV3_BLOCK_OLD_SOURCES,
            group,
            &[Ipv4Addr::new(10, 9, 9, 9)],
        )]);
        assert_eq!(igmp_events(&block), vec![]);
        let is_in_empty = build_igmpv3_report(&[(IGMPV3_MODE_IS_INCLUDE, group, &[])]);
        assert_eq!(igmp_events(&is_in_empty), vec![]);
    }

    #[test]
    fn igmp_report_with_a_bad_checksum_is_dropped() {
        let mut report = LINUX_V3_REPORT_THREE_RECORDS;
        report[26] ^= 0x01; // IGMP checksum, after the 24-byte IP header
        assert_eq!(igmp_events(&report), vec![]);

        let mut report = igmpv2_report(Ipv4Addr::new(239, 1, 1, 1));
        report[27] ^= 0x01; // a group address byte
        assert_eq!(igmp_events(&report), vec![]);
    }

    /// An AF_PACKET read can end with link padding after the IP datagram.
    /// The checksum covers the IP payload only, so the padding is not part
    /// of the message.
    #[test]
    fn igmp_checksum_ignores_link_padding() {
        let group = Ipv4Addr::new(239, 1, 1, 1);
        let mut report = igmpv2_report(group);
        report.extend_from_slice(&[0xa5; 18]);
        assert_eq!(igmp_events(&report), vec![(0x16, group)]);
    }

    /// An IPv4 datagram from 10.9.1.2 to ALL-PIM-ROUTERS carrying `pim`.
    fn pim_datagram(pim: &[u8]) -> Vec<u8> {
        let mut packet = vec![0x45, 0xc0];
        packet.extend_from_slice(&((20 + pim.len()) as u16).to_be_bytes());
        packet.extend_from_slice(&[0, 0, 0x40, 0, 1, 103, 0, 0]);
        packet.extend_from_slice(&[10, 9, 1, 2, 224, 0, 0, 13]);
        packet.extend_from_slice(pim);
        packet
    }

    fn pim_parses(pim: &[u8]) -> bool {
        parse_pim_packet(
            &pim_datagram(pim),
            Some("eth0".to_string()),
            &create_test_logger(),
        )
        .is_some()
    }

    // The supervisor parses these packets with its full privileges. Random
    // bytes do not get past the version, protocol and checksum checks, so
    // each test gives its bytes a valid header and checksum.
    proptest::proptest! {
        #[test]
        fn no_igmp_message_makes_the_parser_panic(
            header_words in 0..16u8,
            total_len in proptest::option::of(proptest::prelude::any::<u16>()),
            msg_type in proptest::prop_oneof![
                proptest::prelude::Just(0x11u8), proptest::prelude::Just(0x16), proptest::prelude::Just(0x17),
                proptest::prelude::Just(0x22), proptest::prelude::any::<u8>()],
            // Few records and small counts reach the record loop more often.
            body in proptest::collection::vec(proptest::prop_oneof![0..4u8, proptest::prelude::any::<u8>()], 0..120),
        ) {
            let mut igmp = vec![msg_type, 0, 0, 0];
            igmp.extend_from_slice(&body);
            let checksum = internet_checksum(&igmp);
            igmp[2..4].copy_from_slice(&checksum);
            let ihl = usize::from(header_words) * 4;
            let mut packet = vec![0u8; ihl.max(20)];
            packet[0] = 0x40 | header_words;
            packet[9] = 2;
            packet.extend_from_slice(&igmp);
            let len = total_len.unwrap_or(packet.len() as u16);
            packet[2..4].copy_from_slice(&len.to_be_bytes());
            igmp_events(&packet);
        }

        #[test]
        fn no_pim_message_makes_the_parsers_panic(
            msg_type in 0..16u8,
            family in proptest::prop_oneof![proptest::prelude::Just(1u8), proptest::prelude::any::<u8>()],
            body in proptest::collection::vec(proptest::prop_oneof![0..4u8, proptest::prelude::any::<u8>()], 0..160),
        ) {
            let mut pim = vec![0x20 | msg_type, 0, 0, 0, family];
            pim.extend_from_slice(&body);
            let checksum = internet_checksum(&pim);
            pim[2..4].copy_from_slice(&checksum);
            proptest::prop_assert!(pim_parses(&pim));
            let _ = parse_pim_join_prune(&pim[4..]);
            let _ = crate::protocols::pim::PimHelloOption::parse_all(&pim[4..]);
        }
    }

    /// A Hello with a Holdtime option.
    fn pim_hello() -> Vec<u8> {
        let mut hello = vec![0x20, 0, 0, 0, 0, 1, 0, 2, 0, 105];
        let checksum = internet_checksum(&hello);
        hello[2..4].copy_from_slice(&checksum);
        hello
    }

    #[test]
    fn pim_message_with_a_bad_checksum_is_dropped() {
        let hello = pim_hello();
        assert!(pim_parses(&hello));

        let mut bad = hello.clone();
        bad[9] ^= 0x01;
        assert!(!pim_parses(&bad));
    }

    /// RFC 7761 §4.9.3: a Register checksums its first 8 bytes only, and one
    /// checksummed over the whole message is also accepted.
    #[test]
    fn pim_register_checksum_covers_the_header_or_the_whole_message() {
        let mut register = vec![0x21, 0, 0, 0, 0, 0, 0, 0];
        register.extend_from_slice(&pim_datagram(&pim_hello())); // the data packet
        let header_only = internet_checksum(&register[..8]);
        let whole = internet_checksum(&register);
        assert_ne!(header_only, whole);

        register[2..4].copy_from_slice(&header_only);
        assert!(pim_parses(&register), "header-only checksum");

        register[2..4].copy_from_slice(&whole);
        assert!(pim_parses(&register), "whole-message checksum");

        register[2] ^= 0x01;
        assert!(!pim_parses(&register), "bad checksum");
    }

    /// When the (*,G) expiry timer fires, the (*,G) entry leaves the PIM
    /// state as well as the MRIB.
    #[test]
    fn star_g_expiry_removes_the_pim_state_entry() {
        let mut state = create_test_state();
        state.pim_enabled = true;
        state
            .pim_state
            .config
            .set_static_rp(LEAVE_GROUP, 32, Ipv4Addr::new(192, 0, 2, 100));
        star_g_join_prune(&mut state, "eth1", true);
        assert!(state.pim_state.star_g.contains_key(&LEAVE_GROUP));

        state.process_event(ProtocolEvent::TimerExpired(TimerType::PimStarGExpiry {
            group: LEAVE_GROUP,
        }));
        assert!(!state.pim_state.star_g.contains_key(&LEAVE_GROUP));
        assert!(state.mrib.get_star_g_route(LEAVE_GROUP).is_none());
    }

    /// When the (S,G) expiry timer fires, the (S,G) entry leaves the PIM
    /// state as well as the MRIB.
    #[test]
    fn sg_expiry_removes_the_pim_state_entry() {
        use crate::protocols::pim::{JoinPruneGroup, PimEvent, PimJoinPruneBuilder};
        use crate::protocols::PacketBuilder;
        let mut state = create_test_state();
        state.pim_enabled = true;
        let source = Ipv4Addr::new(10, 0, 3, 7);
        enable_downstream_pim(&mut state, "eth1");
        let mut builder = PimJoinPruneBuilder::new(DOWNSTREAM_ADDRESS, 210);
        builder.add_group(JoinPruneGroup::sg_join(LEAVE_GROUP, source));
        state.process_event(ProtocolEvent::Pim(PimEvent::PacketReceived {
            interface: "eth1".to_string(),
            src_ip: Ipv4Addr::new(10, 0, 1, 2),
            msg_type: 3,
            payload: builder.build()[4..].to_vec(),
        }));
        assert!(state.pim_state.sg.contains_key(&(source, LEAVE_GROUP)));

        state.process_event(ProtocolEvent::TimerExpired(TimerType::PimSGExpiry {
            source,
            group: LEAVE_GROUP,
        }));
        assert!(!state.pim_state.sg.contains_key(&(source, LEAVE_GROUP)));
        assert!(state.mrib.get_sg_route(source, LEAVE_GROUP).is_none());
    }

    /// RFC 3376 6.6.3.1: after a Leave, the querier sends Group-Specific
    /// Queries. SendGroupQuery sends one and keeps the membership; only
    /// the group timer ends it.
    #[test]
    fn send_group_query_sends_a_query_and_keeps_the_membership() {
        use crate::protocols::igmp::IgmpEvent;
        let mut state = state_with_two_receivers();
        igmp_packet(&mut state, "eth1", 0x17);

        let result = state.handle_igmp_event(IgmpEvent::SendGroupQuery {
            interface: "eth1".to_string(),
            group: LEAVE_GROUP,
        });
        assert_eq!(result.packets.len(), 1);
        assert_eq!(result.packets[0].destination, LEAVE_GROUP);
        assert!(result.mrib_actions.is_empty());
        assert!(result.notifications.is_empty());
        assert!(state.igmp_state["eth1"].groups.contains_key(&LEAVE_GROUP));
    }

    // ===========================================
    // IGMP membership end → downstream removal
    // ===========================================

    const LEAVE_GROUP: Ipv4Addr = Ipv4Addr::new(239, 5, 5, 5);

    fn igmp_packet(state: &mut ProtocolState, interface: &str, msg_type: u8) {
        use crate::protocols::igmp::IgmpEvent;
        state.process_event(ProtocolEvent::Igmp(IgmpEvent::PacketReceived {
            interface: interface.to_string(),
            src_ip: Ipv4Addr::new(10, 0, 9, 9),
            msg_type,
            max_resp_time: 0,
            group: LEAVE_GROUP,
        }));
    }

    /// PIM on, IGMP querier on eth1 and eth2, and a report for LEAVE_GROUP on
    /// each: the (*,G) route the reports make, from upstream eth0 to eth1 and
    /// eth2. The upstream is set by hand; the RPF lookup reads the host's
    /// routes.
    fn state_with_two_receivers() -> ProtocolState {
        let mut state = create_test_state();
        state.pim_enabled = true;
        state
            .pim_state
            .config
            .set_static_rp(LEAVE_GROUP, 32, Ipv4Addr::new(192, 0, 2, 100));
        for (iface, ip) in [("eth1", [10, 0, 1, 1]), ("eth2", [10, 0, 2, 1])] {
            let mut igmp = InterfaceIgmpState::new(
                iface.to_string(),
                Ipv4Addr::from(ip),
                IgmpConfig::default(),
            );
            igmp.is_querier = true;
            state.igmp_state.insert(iface.to_string(), igmp);
        }

        igmp_packet(&mut state, "eth1", 0x16);
        let upstream = Some("eth0".to_string());
        state
            .pim_state
            .star_g
            .get_mut(&LEAVE_GROUP)
            .unwrap()
            .upstream_interface = upstream.clone();
        state
            .mrib
            .get_star_g_route_mut(LEAVE_GROUP)
            .unwrap()
            .upstream_interface = upstream;
        igmp_packet(&mut state, "eth2", 0x16);
        state
    }

    /// The group timer on `interface` runs out (the time passes at once).
    fn group_timer_expires(state: &mut ProtocolState, interface: &str) {
        let igmp = state.igmp_state.get_mut(interface).unwrap();
        igmp.groups.get_mut(&LEAVE_GROUP).unwrap().expires_at = Instant::now();
        state.process_event(ProtocolEvent::TimerExpired(TimerType::IgmpGroupExpiry {
            interface: interface.to_string(),
            group: LEAVE_GROUP,
        }));
    }

    /// The sorted output interfaces of the compiled rule for LEAVE_GROUP on
    /// `input`, or None if there is no such rule.
    fn compiled_outputs(state: &ProtocolState, input: &str) -> Option<Vec<String>> {
        state
            .compile_forwarding_rules()
            .into_iter()
            .find(|r| r.input_interface == input && r.input_group == LEAVE_GROUP)
            .map(|r| {
                let mut outputs: Vec<String> =
                    r.outputs.iter().map(|o| o.interface.to_string()).collect();
                outputs.sort();
                outputs
            })
    }

    /// When a group's membership on an interface ends, after a leave or when
    /// the Group Membership Interval runs out, the interface stops being a
    /// downstream of the (*,G) route the report made. With no downstream
    /// left, the route goes, and a new report makes it again.
    #[test]
    fn igmp_membership_end_removes_the_star_g_downstream() {
        let mut state = state_with_two_receivers();
        assert_eq!(
            compiled_outputs(&state, "eth0"),
            Some(vec!["eth1".to_string(), "eth2".to_string()])
        );

        // eth1: a leave, then Last Member Query Time with no report
        igmp_packet(&mut state, "eth1", 0x17);
        group_timer_expires(&mut state, "eth1");
        assert_eq!(
            compiled_outputs(&state, "eth0"),
            Some(vec!["eth2".to_string()])
        );
        let star_g = &state.pim_state.star_g[&LEAVE_GROUP];
        assert!(!star_g.downstream_interfaces.contains("eth1"));

        // eth2: no report for the Group Membership Interval
        group_timer_expires(&mut state, "eth2");
        assert_eq!(compiled_outputs(&state, "eth0"), None);
        assert!(!state.pim_state.star_g.contains_key(&LEAVE_GROUP));
        assert!(state.mrib.get_star_g_route(LEAVE_GROUP).is_none());

        igmp_packet(&mut state, "eth1", 0x16);
        let star_g = &state.pim_state.star_g[&LEAVE_GROUP];
        assert!(star_g.downstream_interfaces.contains("eth1"));
    }

    /// An (S,G) route made at the RP copies the downstream interfaces of the
    /// (*,G) route (DirectSourceDetected). When a membership ends, the
    /// interface leaves the (S,G) route too, but the route stays.
    #[test]
    fn igmp_membership_end_removes_the_sg_downstream() {
        let mut state = state_with_two_receivers();
        let source = Ipv4Addr::new(10, 0, 3, 7);
        let mut sg = crate::protocols::pim::SGState::new(source, LEAVE_GROUP);
        sg.upstream_interface = Some("eth3".to_string());
        sg.downstream_interfaces = state.pim_state.star_g[&LEAVE_GROUP]
            .downstream_interfaces
            .clone();
        state.apply_mrib_actions(vec![MribAction::AddSgRoute(crate::mroute::SGRoute::from(
            &sg,
        ))]);
        state.pim_state.sg.insert((source, LEAVE_GROUP), sg);
        assert_eq!(
            compiled_outputs(&state, "eth3"),
            Some(vec!["eth1".to_string(), "eth2".to_string()])
        );

        group_timer_expires(&mut state, "eth1");
        assert_eq!(
            compiled_outputs(&state, "eth3"),
            Some(vec!["eth2".to_string()])
        );
        let sg = &state.pim_state.sg[&(source, LEAVE_GROUP)];
        assert!(!sg.downstream_interfaces.contains("eth1"));

        group_timer_expires(&mut state, "eth2");
        assert_eq!(compiled_outputs(&state, "eth3"), None);
        assert!(state.pim_state.sg.contains_key(&(source, LEAVE_GROUP)));
        assert!(state.mrib.get_sg_route(source, LEAVE_GROUP).is_some());
    }

    // ===========================================
    // IGMP report → (*,G) route and first Join
    // ===========================================

    /// A v2 Membership Report for `group` on `interface`, through the IGMP
    /// event handler. The MRIB actions are returned, not applied.
    fn igmp_report(
        state: &mut ProtocolState,
        interface: &str,
        group: Ipv4Addr,
    ) -> ProtocolHandlerResult {
        state.handle_igmp_event(crate::protocols::igmp::IgmpEvent::PacketReceived {
            interface: interface.to_string(),
            src_ip: Ipv4Addr::new(10, 0, 9, 9),
            msg_type: 0x16,
            max_resp_time: 0,
            group,
        })
    }

    /// An IGMP querier on `interface`.
    fn add_igmp_querier(state: &mut ProtocolState, interface: &str, ip: Ipv4Addr) {
        let mut igmp = InterfaceIgmpState::new(interface.to_string(), ip, IgmpConfig::default());
        igmp.is_querier = true;
        state.igmp_state.insert(interface.to_string(), igmp);
    }

    fn has_join_prune_timer(result: &ProtocolHandlerResult, group: Ipv4Addr) -> bool {
        result.timers.iter().any(|t| {
            t.timer_type
                == TimerType::PimJoinPrune {
                    source: None,
                    group,
                }
        })
    }

    fn star_g_route_action(
        result: &ProtocolHandlerResult,
        group: Ipv4Addr,
    ) -> &crate::mroute::StarGRoute {
        result
            .mrib_actions
            .iter()
            .find_map(|a| match a {
                MribAction::AddStarGRoute(r) if r.group == group => Some(r),
                _ => None,
            })
            .expect("an AddStarGRoute action")
    }

    /// `result` makes a new (*,G) route for `group` from `upstream` to
    /// `downstream`, sends one (*,G) Join for RP `rp` from `source` on
    /// `upstream`, and sets the (*,G) Join Timer.
    fn assert_new_star_g_and_join(
        state: &ProtocolState,
        result: &ProtocolHandlerResult,
        group: Ipv4Addr,
        rp: Ipv4Addr,
        upstream: &str,
        source: Ipv4Addr,
        downstream: &str,
    ) {
        use crate::protocols::pim::{PimJoinPruneBuilder, ALL_PIM_ROUTERS};
        use crate::protocols::PacketBuilder;

        let star_g = &state.pim_state.star_g[&group];
        assert_eq!(star_g.rp, rp);
        assert_eq!(star_g.upstream_interface.as_deref(), Some(upstream));
        assert!(star_g.downstream_interfaces.contains(downstream));
        assert!(star_g.expires_at.is_some());

        let route = star_g_route_action(result, group);
        assert_eq!(route.upstream_interface.as_deref(), Some(upstream));
        assert!(route.downstream_interfaces.contains(downstream));

        assert!(result.notifications.iter().any(|n| matches!(
            n,
            crate::ProtocolEventNotification::PimRouteChange {
                route_type: crate::PimTreeType::StarG,
                group: g,
                source: None,
                action: crate::RouteAction::Add,
                ..
            } if *g == group
        )));

        assert_eq!(result.packets.len(), 1);
        let join = &result.packets[0];
        assert_eq!(join.protocol, ProtocolType::Pim);
        assert_eq!(join.interface, upstream);
        assert_eq!(join.destination, ALL_PIM_ROUTERS);
        assert_eq!(join.source, Some(source));
        // The RP is a PIM neighbor on the upstream link: the Join goes to
        // the RP address.
        assert_eq!(
            join.data,
            PimJoinPruneBuilder::star_g_join(rp, group, rp).build()
        );

        assert!(has_join_prune_timer(result, group));
    }

    /// `result` adds `downstream` to the (*,G) route for `group` that is
    /// already there and already Joined upstream: it sends no Join and does
    /// not move the Join Timer.
    fn assert_downstream_added(
        state: &ProtocolState,
        result: &ProtocolHandlerResult,
        group: Ipv4Addr,
        downstream: &str,
    ) {
        assert!(state.pim_state.star_g[&group]
            .downstream_interfaces
            .contains(downstream));
        assert!(star_g_route_action(result, group)
            .downstream_interfaces
            .contains(downstream));
        assert!(result.packets.is_empty());
        assert!(!has_join_prune_timer(result, group));
    }

    /// A report on an IGMP querier interface makes the (*,G) route towards
    /// the RP and sends the first Join upstream. The RP is 127.0.0.1, so the
    /// RPF lookup finds `lo`, with no gateway, on any host. The RP is a
    /// PIM neighbor on `lo`.
    #[test]
    fn igmp_report_on_querier_makes_star_g_and_sends_join() {
        let mut state = create_test_state();
        state.pim_enabled = true;
        let rp = Ipv4Addr::LOCALHOST;
        let pim_address = Ipv4Addr::new(127, 0, 0, 1);
        state.pim_state.config.set_static_rp(LEAVE_GROUP, 32, rp);
        let _ = state
            .pim_state
            .enable_interface("lo", pim_address, PimInterfaceConfig::default());
        let _ = state
            .pim_state
            .get_interface_mut("lo")
            .unwrap()
            .received_hello(rp, Duration::from_secs(105), 1, 1, Instant::now());
        add_igmp_querier(&mut state, "eth1", Ipv4Addr::new(10, 0, 1, 1));

        let result = igmp_report(&mut state, "eth1", LEAVE_GROUP);
        assert_new_star_g_and_join(&state, &result, LEAVE_GROUP, rp, "lo", pim_address, "eth1");
    }

    /// Both IGMP paths, active (querier) and passive (no IGMP state on the
    /// interface), make the (*,G) route and send the first Join, or add a
    /// downstream to the route that is already there.
    ///
    /// The passive path needs a real IPv4 address on the interface, so this
    /// test makes dummy interfaces in a private network namespace. Needs
    /// CAP_NET_ADMIN and CAP_SYS_ADMIN: `unshare -Urn <test binary>
    /// --ignored <name>`, or root.
    #[test]
    #[ignore]
    fn igmp_reports_on_active_and_passive_interfaces_make_star_g_and_join() {
        std::thread::spawn(|| {
            // SAFETY: unshare(2) with a flag constant; this thread only.
            let rc = unsafe { libc::unshare(libc::CLONE_NEWNET) };
            assert_eq!(rc, 0, "unshare: {}", std::io::Error::last_os_error());
            for (iface, addr) in [
                ("up0", "10.79.0.1/24"),
                ("rx0", "10.79.1.1/24"),
                ("rx1", "10.79.2.1/24"),
                ("rx2", "10.79.3.1/24"),
            ] {
                for cmd in [
                    format!("ip link add {iface} type dummy"),
                    format!("ip addr add {addr} dev {iface}"),
                    format!("ip link set {iface} up"),
                ] {
                    let ok = std::process::Command::new("sh")
                        .args(["-c", &cmd])
                        .status()
                        .unwrap();
                    assert!(ok.success(), "{cmd}");
                }
            }

            let group_a = Ipv4Addr::new(239, 7, 7, 1);
            let group_b = Ipv4Addr::new(239, 7, 7, 2);
            let rp = Ipv4Addr::new(10, 79, 0, 100);
            let up0 = Ipv4Addr::new(10, 79, 0, 1);

            let mut state = create_test_state();
            state.pim_enabled = true;
            state.pim_state.config.set_static_rp(group_a, 32, rp);
            state.pim_state.config.set_static_rp(group_b, 32, rp);
            let _ = state
                .pim_state
                .enable_interface("up0", up0, PimInterfaceConfig::default());
            // The RP is on the up0 link and is a PIM neighbor there.
            let _ = state
                .pim_state
                .get_interface_mut("up0")
                .unwrap()
                .received_hello(rp, Duration::from_secs(105), 1, 1, Instant::now());
            // rx1 is an IGMP querier; rx0 and rx2 have no IGMP state.
            add_igmp_querier(&mut state, "rx1", Ipv4Addr::new(10, 79, 2, 1));

            // Passive path, new route.
            let result = igmp_report(&mut state, "rx0", group_a);
            assert_new_star_g_and_join(&state, &result, group_a, rp, "up0", up0, "rx0");
            assert!(!state.igmp_state["rx0"].is_querier);
            assert!(state.igmp_enabled);

            // Active path, route already there.
            let result = igmp_report(&mut state, "rx1", group_a);
            assert_downstream_added(&state, &result, group_a, "rx1");

            // Active path, new route.
            let result = igmp_report(&mut state, "rx1", group_b);
            assert_new_star_g_and_join(&state, &result, group_b, rp, "up0", up0, "rx1");

            // Passive path, route already there.
            let result = igmp_report(&mut state, "rx2", group_b);
            assert_downstream_added(&state, &result, group_b, "rx2");
            assert!(!state.igmp_state["rx2"].is_querier);
        })
        .join()
        .unwrap();
    }

    /// A (*,G) Join or Prune for LEAVE_GROUP from a PIM neighbor on
    /// `interface`, through the PIM packet path.
    fn star_g_join_prune(state: &mut ProtocolState, interface: &str, join: bool) {
        pim_join_prune(state, interface, None, join);
    }

    /// The address of this router on the downstream interfaces of the
    /// tests: a received Join/Prune names it as its upstream neighbor.
    const DOWNSTREAM_ADDRESS: Ipv4Addr = Ipv4Addr::new(10, 0, 1, 1);

    /// Turn PIM on for `interface`, with address DOWNSTREAM_ADDRESS, if it
    /// is off.
    fn enable_downstream_pim(state: &mut ProtocolState, interface: &str) {
        if state.pim_state.get_interface(interface).is_none() {
            let _ = state.pim_state.enable_interface(
                interface,
                DOWNSTREAM_ADDRESS,
                PimInterfaceConfig::default(),
            );
        }
    }

    /// A (*,G) (no `source`) or (S,G) Join or Prune for LEAVE_GROUP from a
    /// PIM neighbor on `interface`, through the PIM packet path. Returns the
    /// timer requests.
    fn pim_join_prune(
        state: &mut ProtocolState,
        interface: &str,
        source: Option<Ipv4Addr>,
        join: bool,
    ) -> Vec<TimerRequest> {
        use crate::protocols::pim::{JoinPruneGroup, PimEvent, PimJoinPruneBuilder};
        use crate::protocols::PacketBuilder;
        enable_downstream_pim(state, interface);
        let mut builder = PimJoinPruneBuilder::new(DOWNSTREAM_ADDRESS, 210);
        builder.add_group(JoinPruneGroup {
            group: LEAVE_GROUP,
            joins: if join { vec![source] } else { vec![] },
            prunes: if join { vec![] } else { vec![source] },
            rp: Some(Ipv4Addr::new(192, 0, 2, 100)),
        });
        state.process_event(ProtocolEvent::Pim(PimEvent::PacketReceived {
            interface: interface.to_string(),
            src_ip: Ipv4Addr::new(10, 0, 1, 2),
            msg_type: 3,
            payload: builder.build()[4..].to_vec(),
        }))
    }

    /// The Expiry Timer of the Join for LEAVE_GROUP on `interface` runs out
    /// (the time passes at once).
    fn join_timer_expires(state: &mut ProtocolState, interface: &str, source: Option<Ipv4Addr>) {
        let joined = match source {
            None => {
                &mut state
                    .pim_state
                    .star_g
                    .get_mut(&LEAVE_GROUP)
                    .unwrap()
                    .pim_joined
            }
            Some(src) => {
                &mut state
                    .pim_state
                    .sg
                    .get_mut(&(src, LEAVE_GROUP))
                    .unwrap()
                    .pim_joined
            }
        };
        *joined.get_mut(interface).unwrap() = Instant::now();
        state.process_event(ProtocolEvent::TimerExpired(TimerType::PimJoinExpiry {
            interface: interface.to_string(),
            source,
            group: LEAVE_GROUP,
        }));
    }

    /// On an interface with IGMP members and a downstream PIM neighbor that
    /// sent a (*,G) Join, the end of the IGMP membership keeps the output,
    /// for the (*,G) route and for an (S,G) route of the group.
    #[test]
    fn igmp_membership_end_keeps_an_interface_a_pim_join_holds() {
        let mut state = state_with_two_receivers();
        star_g_join_prune(&mut state, "eth1", true);
        let source = Ipv4Addr::new(10, 0, 3, 7);
        let mut sg = crate::protocols::pim::SGState::new(source, LEAVE_GROUP);
        sg.upstream_interface = Some("eth3".to_string());
        sg.downstream_interfaces = state.pim_state.star_g[&LEAVE_GROUP]
            .downstream_interfaces
            .clone();
        state.apply_mrib_actions(vec![MribAction::AddSgRoute(crate::mroute::SGRoute::from(
            &sg,
        ))]);
        state.pim_state.sg.insert((source, LEAVE_GROUP), sg);

        group_timer_expires(&mut state, "eth1");
        group_timer_expires(&mut state, "eth2");
        assert_eq!(
            compiled_outputs(&state, "eth0"),
            Some(vec!["eth1".to_string()])
        );
        assert_eq!(
            compiled_outputs(&state, "eth3"),
            Some(vec!["eth1".to_string()])
        );
        assert!(state.pim_state.star_g[&LEAVE_GROUP]
            .downstream_interfaces
            .contains("eth1"));
    }

    /// A Prune on an interface with IGMP members ends the Join but keeps
    /// the output. A later IGMP membership end then removes it.
    #[test]
    fn a_prune_keeps_an_interface_with_igmp_members() {
        let mut state = state_with_two_receivers();
        star_g_join_prune(&mut state, "eth1", true);
        star_g_join_prune(&mut state, "eth1", false);
        let star_g = &state.pim_state.star_g[&LEAVE_GROUP];
        assert!(star_g.downstream_interfaces.contains("eth1"));
        assert!(!star_g.pim_joined.contains_key("eth1"));

        group_timer_expires(&mut state, "eth1");
        assert_eq!(
            compiled_outputs(&state, "eth0"),
            Some(vec!["eth2".to_string()])
        );
    }

    /// RFC 7761 §4.5.1: a Join(*,G) starts an Expiry Timer for the
    /// interface. When it runs out with no new Join and no Prune, the
    /// interface stops being an output. A timer that a later Join made
    /// stale changes nothing.
    #[test]
    fn a_star_g_join_expires_without_a_prune() {
        let mut state = state_with_two_receivers();
        let timers = pim_join_prune(&mut state, "eth3", None, true);
        assert!(timers.iter().any(|t| t.timer_type
            == TimerType::PimJoinExpiry {
                interface: "eth3".to_string(),
                source: None,
                group: LEAVE_GROUP,
            }
            && t.fire_at > Instant::now() + Duration::from_secs(200)));
        assert_eq!(
            compiled_outputs(&state, "eth0"),
            Some(vec![
                "eth1".to_string(),
                "eth2".to_string(),
                "eth3".to_string()
            ])
        );

        // A stale timer: the Join still holds the interface.
        state.process_event(ProtocolEvent::TimerExpired(TimerType::PimJoinExpiry {
            interface: "eth3".to_string(),
            source: None,
            group: LEAVE_GROUP,
        }));
        assert_eq!(compiled_outputs(&state, "eth0").unwrap().len(), 3);

        join_timer_expires(&mut state, "eth3", None);
        assert_eq!(
            compiled_outputs(&state, "eth0"),
            Some(vec!["eth1".to_string(), "eth2".to_string()])
        );
        let star_g = &state.pim_state.star_g[&LEAVE_GROUP];
        assert!(!star_g.downstream_interfaces.contains("eth3"));
        assert!(!star_g.pim_joined.contains_key("eth3"));
    }

    /// When the Join on an interface with IGMP members expires, the
    /// interface stays an output.
    #[test]
    fn a_join_expiry_keeps_an_interface_with_igmp_members() {
        let mut state = state_with_two_receivers();
        star_g_join_prune(&mut state, "eth1", true);
        join_timer_expires(&mut state, "eth1", None);
        assert_eq!(
            compiled_outputs(&state, "eth0"),
            Some(vec!["eth1".to_string(), "eth2".to_string()])
        );
        let star_g = &state.pim_state.star_g[&LEAVE_GROUP];
        assert!(star_g.downstream_interfaces.contains("eth1"));
        assert!(!star_g.pim_joined.contains_key("eth1"));
    }

    /// A Prune that leaves other outputs updates the MRIB, so the compiled
    /// rule loses the pruned interface at once.
    #[test]
    fn a_prune_that_leaves_other_outputs_removes_the_output() {
        let mut state = state_with_two_receivers();
        star_g_join_prune(&mut state, "eth3", true);
        star_g_join_prune(&mut state, "eth3", false);
        assert_eq!(
            compiled_outputs(&state, "eth0"),
            Some(vec!["eth1".to_string(), "eth2".to_string()])
        );
        assert!(!state.pim_state.star_g[&LEAVE_GROUP]
            .downstream_interfaces
            .contains("eth3"));
    }

    /// RFC 7761 §4.5.2: the same for a Join(S,G). When the last Join of an
    /// (S,G) expires, the route goes, as after a Prune. When a (*,G) Join
    /// expires, the (S,G) routes of G lose the interface they copied from
    /// the (*,G) route, unless an (S,G) Join holds it.
    #[test]
    fn an_sg_join_expires_without_a_prune() {
        let mut state = state_with_two_receivers();
        let source = Ipv4Addr::new(10, 0, 3, 7);
        let other = Ipv4Addr::new(10, 0, 3, 8);
        for src in [source, other] {
            pim_join_prune(&mut state, "eth3", Some(src), true);
            // The upstream is set by hand; the RPF lookup reads the host's routes.
            let upstream = Some("eth4".to_string());
            state
                .pim_state
                .sg
                .get_mut(&(src, LEAVE_GROUP))
                .unwrap()
                .upstream_interface = upstream.clone();
            state
                .mrib
                .get_sg_route_mut(src, LEAVE_GROUP)
                .unwrap()
                .upstream_interface = upstream;
        }
        let sg_outputs = |state: &ProtocolState, src: Ipv4Addr| {
            state
                .mrib
                .get_sg_route(src, LEAVE_GROUP)
                .map(|r| r.downstream_interfaces.contains("eth5"))
        };

        // A (*,G) Join on eth5, copied into each (S,G) of G.
        star_g_join_prune(&mut state, "eth5", true);
        for src in [source, other] {
            let mut route = state.mrib.get_sg_route(src, LEAVE_GROUP).unwrap().clone();
            route.add_downstream("eth5");
            state.apply_mrib_actions(vec![MribAction::AddSgRoute(route)]);
            let sg = state.pim_state.sg.get_mut(&(src, LEAVE_GROUP)).unwrap();
            sg.downstream_interfaces.insert("eth5".to_string());
        }
        // An (S,G) Join on eth5 for `other` only.
        pim_join_prune(&mut state, "eth5", Some(other), true);

        join_timer_expires(&mut state, "eth5", None);
        assert_eq!(sg_outputs(&state, source), Some(false));
        assert_eq!(sg_outputs(&state, other), Some(true));
        assert!(!state.pim_state.sg[&(source, LEAVE_GROUP)]
            .downstream_interfaces
            .contains("eth5"));

        join_timer_expires(&mut state, "eth3", Some(source));
        assert!(!state.pim_state.sg.contains_key(&(source, LEAVE_GROUP)));
        assert!(state.mrib.get_sg_route(source, LEAVE_GROUP).is_none());

        join_timer_expires(&mut state, "eth3", Some(other));
        assert_eq!(sg_outputs(&state, other), Some(true));
        assert!(!state
            .mrib
            .get_sg_route(other, LEAVE_GROUP)
            .unwrap()
            .downstream_interfaces
            .contains("eth3"));
    }

    // ===========================================
    // Upstream Join/Prune (RFC 7761 §4.5.4, §4.5.5)
    // ===========================================

    const TRANSIT_RP: Ipv4Addr = Ipv4Addr::new(192, 0, 2, 100);
    const TRANSIT_SOURCE: Ipv4Addr = Ipv4Addr::new(10, 78, 0, 7);
    const UPSTREAM_ADDRESS: Ipv4Addr = Ipv4Addr::new(10, 77, 0, 1);
    const UPSTREAM_NEIGHBOR: Ipv4Addr = Ipv4Addr::new(10, 77, 0, 2);

    /// A transit router for LEAVE_GROUP, with static RP TRANSIT_RP. PIM is
    /// on `up0`, which has the neighbor UPSTREAM_NEIGHBOR, and on `dn0` and
    /// `dn1`. These interfaces are not on the host.
    fn transit_state() -> ProtocolState {
        let mut state = create_test_state();
        state.pim_enabled = true;
        state
            .pim_state
            .config
            .set_static_rp(LEAVE_GROUP, 32, TRANSIT_RP);
        for (iface, ip) in [
            ("up0", UPSTREAM_ADDRESS),
            ("dn0", Ipv4Addr::new(10, 77, 1, 1)),
            ("dn1", Ipv4Addr::new(10, 77, 2, 1)),
        ] {
            let _ = state
                .pim_state
                .enable_interface(iface, ip, PimInterfaceConfig::default());
        }
        add_upstream_neighbor(&mut state, UPSTREAM_NEIGHBOR);
        state
    }

    fn add_upstream_neighbor(state: &mut ProtocolState, neighbor: Ipv4Addr) {
        let _ = state
            .pim_state
            .get_interface_mut("up0")
            .unwrap()
            .received_hello(neighbor, Duration::from_secs(105), 1, 1, Instant::now());
    }

    /// Make the (*,G) (no `source`) or (S,G) entry for LEAVE_GROUP with
    /// upstream interface `up0`, kernel route gateway UPSTREAM_NEIGHBOR,
    /// and no downstream. A received Join keeps the upstream interface and
    /// gateway; the RPF lookup reads the host's routes.
    fn with_upstream(state: &mut ProtocolState, source: Option<Ipv4Addr>) {
        with_upstream_via(state, source, Some(UPSTREAM_NEIGHBOR));
    }

    /// As `with_upstream`, with the kernel route gateway `gateway`.
    fn with_upstream_via(
        state: &mut ProtocolState,
        source: Option<Ipv4Addr>,
        gateway: Option<Ipv4Addr>,
    ) {
        match source {
            None => {
                let mut star_g = StarGState::new(LEAVE_GROUP, TRANSIT_RP);
                star_g.upstream_interface = Some("up0".to_string());
                star_g.rpf_gateway = gateway;
                state.pim_state.star_g.insert(LEAVE_GROUP, star_g);
            }
            Some(src) => {
                let mut sg = crate::protocols::pim::SGState::new(src, LEAVE_GROUP);
                sg.upstream_interface = Some("up0".to_string());
                sg.rpf_gateway = gateway;
                state.pim_state.sg.insert((src, LEAVE_GROUP), sg);
            }
        }
    }

    /// A (*,G) or (S,G) Join or Prune for LEAVE_GROUP from a downstream
    /// neighbor on `interface`, addressed to this router. The MRIB actions
    /// are applied; the packets that MCR sends are returned in the result.
    fn receive_join_prune(
        state: &mut ProtocolState,
        interface: &str,
        source: Option<Ipv4Addr>,
        join: bool,
    ) -> ProtocolHandlerResult {
        let primary = state.pim_state.get_interface(interface).unwrap().address;
        receive_join_prune_for(state, interface, primary, source, join)
    }

    /// As `receive_join_prune`, with `upstream` as the Upstream Neighbor
    /// Address of the message.
    fn receive_join_prune_for(
        state: &mut ProtocolState,
        interface: &str,
        upstream: Ipv4Addr,
        source: Option<Ipv4Addr>,
        join: bool,
    ) -> ProtocolHandlerResult {
        use crate::protocols::pim::{JoinPruneGroup, PimEvent, PimJoinPruneBuilder};
        use crate::protocols::PacketBuilder;
        let mut builder = PimJoinPruneBuilder::new(upstream, 210);
        builder.add_group(JoinPruneGroup {
            group: LEAVE_GROUP,
            joins: if join { vec![source] } else { vec![] },
            prunes: if join { vec![] } else { vec![source] },
            rp: Some(TRANSIT_RP),
        });
        let mut result = state.handle_pim_event(PimEvent::PacketReceived {
            interface: interface.to_string(),
            src_ip: Ipv4Addr::new(10, 77, 9, 2),
            msg_type: 3,
            payload: builder.build()[4..].to_vec(),
        });
        state.apply_mrib_actions(std::mem::take(&mut result.mrib_actions));
        result
    }

    /// A timer for the transit router expires. The MRIB actions are applied.
    fn transit_timer(state: &mut ProtocolState, timer: TimerType) -> ProtocolHandlerResult {
        let mut result = state.handle_timer_expired(timer);
        state.apply_mrib_actions(std::mem::take(&mut result.mrib_actions));
        result
    }

    fn join_timer(source: Option<Ipv4Addr>) -> TimerType {
        TimerType::PimJoinPrune {
            source,
            group: LEAVE_GROUP,
        }
    }

    /// The (*,G) or (S,G) Join (`join`) or Prune for LEAVE_GROUP that MCR
    /// sends on `up0` to `neighbor`.
    fn upstream_message(
        source: Option<Ipv4Addr>,
        join: bool,
        neighbor: Ipv4Addr,
    ) -> OutgoingPacket {
        use crate::protocols::pim::{JoinPruneGroup, PimJoinPruneBuilder, ALL_PIM_ROUTERS};
        use crate::protocols::PacketBuilder;
        let entry = match (source, join) {
            (None, true) => JoinPruneGroup::star_g_join(LEAVE_GROUP, TRANSIT_RP),
            (None, false) => JoinPruneGroup::star_g_prune(LEAVE_GROUP, TRANSIT_RP),
            (Some(src), true) => JoinPruneGroup::sg_join(LEAVE_GROUP, src),
            (Some(src), false) => JoinPruneGroup::sg_prune(LEAVE_GROUP, src),
        };
        let mut builder = PimJoinPruneBuilder::new(neighbor, 210);
        builder.add_group(entry);
        OutgoingPacket {
            protocol: ProtocolType::Pim,
            interface: "up0".to_string(),
            destination: ALL_PIM_ROUTERS,
            source: Some(UPSTREAM_ADDRESS),
            data: builder.build(),
        }
    }

    /// `result` sends exactly the one Join or Prune upstream to
    /// UPSTREAM_NEIGHBOR.
    fn assert_sent_upstream(result: &ProtocolHandlerResult, source: Option<Ipv4Addr>, join: bool) {
        assert_eq!(
            result.packets,
            vec![upstream_message(source, join, UPSTREAM_NEIGHBOR)]
        );
    }

    /// `result` sets the Join Timer to t_periodic (60 s).
    fn sets_join_timer(result: &ProtocolHandlerResult, source: Option<Ipv4Addr>) -> bool {
        result.timers.iter().any(|t| {
            t.timer_type == join_timer(source)
                && t.replace_existing
                && t.fire_at > Instant::now() + Duration::from_secs(55)
                && t.fire_at <= Instant::now() + Duration::from_secs(60)
        })
    }

    /// RFC 7761 §4.5.4: a received Join(*,G) makes JoinDesired(*,G) true.
    /// The transit router sends a Join(*,G) to RPF'(*,G) and sets the Join
    /// Timer. A second downstream sends nothing. When the Join Timer
    /// expires, the router sends the Join again and sets the timer again.
    #[test]
    fn a_star_g_join_is_sent_upstream_and_refreshed() {
        let mut state = transit_state();
        with_upstream(&mut state, None);

        let result = receive_join_prune(&mut state, "dn0", None, true);
        assert_sent_upstream(&result, None, true);
        assert!(sets_join_timer(&result, None));

        let result = receive_join_prune(&mut state, "dn1", None, true);
        assert!(result.packets.is_empty());
        assert!(!sets_join_timer(&result, None));

        let result = transit_timer(&mut state, join_timer(None));
        assert_sent_upstream(&result, None, true);
        assert!(sets_join_timer(&result, None));
    }

    /// RFC 7761 §4.5.4: when the last downstream Join(*,G) goes,
    /// JoinDesired(*,G) becomes false. The router sends a Prune(*,G) and
    /// cancels the Join Timer: the timer then sends nothing.
    #[test]
    fn the_last_star_g_downstream_sends_a_prune() {
        let mut state = transit_state();
        with_upstream(&mut state, None);
        receive_join_prune(&mut state, "dn0", None, true);
        receive_join_prune(&mut state, "dn1", None, true);

        let result = receive_join_prune(&mut state, "dn0", None, false);
        assert!(result.packets.is_empty());

        let result = receive_join_prune(&mut state, "dn1", None, false);
        assert_sent_upstream(&result, None, false);
        assert!(!state.pim_state.star_g.contains_key(&LEAVE_GROUP));
        assert!(state.pim_state.upstream_joins.is_empty());

        let result = transit_timer(&mut state, join_timer(None));
        assert!(result.packets.is_empty());
        assert!(result.timers.is_empty());
    }

    /// IGMP members count in JoinDesired(*,G) as well as received Joins.
    /// When the downstream Join expires, the members keep the upstream
    /// Join. When their membership ends too, the router sends the Prune.
    #[test]
    fn the_end_of_igmp_and_pim_interest_sends_a_prune() {
        let mut state = transit_state();
        with_upstream(&mut state, None);
        add_igmp_querier(&mut state, "dn1", Ipv4Addr::new(10, 77, 2, 1));
        receive_join_prune(&mut state, "dn0", None, true);
        let mut result = igmp_report(&mut state, "dn1", LEAVE_GROUP);
        state.apply_mrib_actions(std::mem::take(&mut result.mrib_actions));
        assert!(result.packets.is_empty());

        *state
            .pim_state
            .star_g
            .get_mut(&LEAVE_GROUP)
            .unwrap()
            .pim_joined
            .get_mut("dn0")
            .unwrap() = Instant::now();
        let result = transit_timer(
            &mut state,
            TimerType::PimJoinExpiry {
                interface: "dn0".to_string(),
                source: None,
                group: LEAVE_GROUP,
            },
        );
        assert!(result.packets.is_empty());
        assert!(state
            .pim_state
            .upstream_joins
            .contains_key(&(None, LEAVE_GROUP)));

        let igmp = state.igmp_state.get_mut("dn1").unwrap();
        igmp.groups.get_mut(&LEAVE_GROUP).unwrap().expires_at = Instant::now();
        let result = transit_timer(
            &mut state,
            TimerType::IgmpGroupExpiry {
                interface: "dn1".to_string(),
                group: LEAVE_GROUP,
            },
        );
        assert_sent_upstream(&result, None, false);
    }

    /// RFC 7761 §4.1.6: "At the RP for G, MRIB.next_hop( RP(G)) returns
    /// NULL." The RP sends no Join(*,G) upstream, for a received Join and
    /// for IGMP members.
    #[test]
    fn the_rp_sends_no_star_g_join() {
        let mut state = transit_state();
        state.pim_state.config.rp_address = Some(TRANSIT_RP);
        with_upstream(&mut state, None);
        add_igmp_querier(&mut state, "dn1", Ipv4Addr::new(10, 77, 2, 1));

        let result = receive_join_prune(&mut state, "dn0", None, true);
        assert!(result.packets.is_empty());
        let result = igmp_report(&mut state, "dn1", LEAVE_GROUP);
        assert!(result.packets.is_empty());
        assert!(state.pim_state.upstream_joins.is_empty());
        assert!(state.pim_state.star_g[&LEAVE_GROUP].has_downstream());
    }

    /// RFC 7761 §4.5.5: the same for (S,G). A received Join(S,G) sends a
    /// Join(S,G) towards the source and sets the Join Timer. The timer
    /// sends it again. The Prune of the last downstream sends a
    /// Prune(S,G).
    #[test]
    fn an_sg_join_is_sent_towards_the_source_and_pruned() {
        let mut state = transit_state();
        let source = Some(TRANSIT_SOURCE);
        with_upstream(&mut state, source);

        let result = receive_join_prune(&mut state, "dn0", source, true);
        assert_sent_upstream(&result, source, true);
        assert!(sets_join_timer(&result, source));

        let result = transit_timer(&mut state, join_timer(source));
        assert_sent_upstream(&result, source, true);
        assert!(sets_join_timer(&result, source));

        let result = receive_join_prune(&mut state, "dn0", source, false);
        assert_sent_upstream(&result, source, false);
        assert!(state.pim_state.upstream_joins.is_empty());
        assert!(transit_timer(&mut state, join_timer(source))
            .packets
            .is_empty());
    }

    /// RFC 7761 §4.2: the upstream interface is not an output. A Join that
    /// arrives on the upstream interface gives the entry no output, so
    /// JoinDesired stays false and the router sends no Join.
    #[test]
    fn a_join_on_the_upstream_interface_sends_no_join() {
        let mut state = transit_state();
        with_upstream(&mut state, None);
        let result = receive_join_prune(&mut state, "up0", None, true);
        assert!(result.packets.is_empty());
        assert!(state.pim_state.upstream_joins.is_empty());
    }

    /// RFC 7761 §4.1.6: RPF'(*,G) is "NBR( RPF_interface(RP(G)),
    /// MRIB.next_hop( RP(G) ) )". The Join goes to the gateway of the kernel
    /// route, not to another neighbor on the upstream link (here
    /// UPSTREAM_NEIGHBOR, which has the lower address).
    #[test]
    fn the_join_goes_to_the_kernel_gateway() {
        let mut state = transit_state();
        let gateway = Ipv4Addr::new(10, 77, 0, 9);
        add_upstream_neighbor(&mut state, gateway);
        with_upstream_via(&mut state, None, Some(gateway));

        let result = receive_join_prune(&mut state, "dn0", None, true);
        assert_eq!(result.packets, vec![upstream_message(None, true, gateway)]);
    }

    /// When the route to the RP has no gateway, the RP itself is RPF'(*,G)
    /// if it is a PIM neighbor. If it is not, MCR sends no Join. When the RP
    /// becomes a neighbor (its first Hello), MCR sends the Join.
    #[test]
    fn a_directly_connected_rp_gets_the_join_when_it_is_a_neighbor() {
        let mut state = transit_state();
        with_upstream_via(&mut state, None, None);

        let result = receive_join_prune(&mut state, "dn0", None, true);
        assert!(result.packets.is_empty());
        assert!(state.pim_state.upstream_joins.is_empty());
        assert!(state
            .pim_state
            .upstream_unresolved
            .contains(&(None, LEAVE_GROUP)));

        let result = state.handle_pim_event(crate::protocols::pim::PimEvent::PacketReceived {
            interface: "up0".to_string(),
            src_ip: TRANSIT_RP,
            msg_type: 0,
            payload: Vec::new(),
        });
        assert_eq!(
            result.packets,
            vec![upstream_message(None, true, TRANSIT_RP)]
        );
        assert!(sets_join_timer(&result, None));
        assert!(state.pim_state.upstream_unresolved.is_empty());
    }

    /// RFC 7761 §4.5.4, "RPF'(*,G) changes not due to an Assert": the
    /// gateway of the route to the RP changes. At the next Join Timer the
    /// router sends a Prune to the old neighbor and the Join to the new
    /// one.
    #[test]
    fn a_new_gateway_gets_the_join() {
        let mut state = transit_state();
        with_upstream(&mut state, None);
        receive_join_prune(&mut state, "dn0", None, true);
        let new_gateway = Ipv4Addr::new(10, 77, 0, 3);
        state
            .pim_state
            .star_g
            .get_mut(&LEAVE_GROUP)
            .unwrap()
            .rpf_gateway = Some(new_gateway);

        let result = transit_timer(&mut state, join_timer(None));
        assert_eq!(
            result.packets,
            vec![
                upstream_message(None, false, UPSTREAM_NEIGHBOR),
                upstream_message(None, true, new_gateway),
            ]
        );
        assert!(sets_join_timer(&result, None));
    }

    /// RFC 7761 §4.5.1 and §4.5.2: the downstream state machines act on a
    /// Join or Prune "with its Upstream Neighbor Address set to the
    /// router's primary IP address on I". A Join for another router on the
    /// LAN makes no state, no rule and no upstream Join. A Prune for
    /// another router does not end this router's downstream Join.
    #[test]
    fn a_join_prune_for_another_router_changes_nothing() {
        let mut state = transit_state();
        with_upstream(&mut state, None);
        let other_router = Ipv4Addr::new(10, 77, 1, 9);

        let result = receive_join_prune_for(&mut state, "dn0", other_router, None, true);
        assert!(result.packets.is_empty());
        assert!(!state.pim_state.star_g[&LEAVE_GROUP].has_downstream());
        assert!(state.mrib.get_star_g_route(LEAVE_GROUP).is_none());
        assert!(state.pim_state.upstream_joins.is_empty());

        receive_join_prune(&mut state, "dn0", None, true);
        let result = receive_join_prune_for(&mut state, "dn0", other_router, None, false);
        assert!(result.packets.is_empty());
        assert!(state.pim_state.star_g[&LEAVE_GROUP]
            .pim_joined
            .contains_key("dn0"));
        assert!(state
            .pim_state
            .upstream_joins
            .contains_key(&(None, LEAVE_GROUP)));
    }
}
