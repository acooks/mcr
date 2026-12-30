// SPDX-License-Identifier: Apache-2.0 OR MIT

// Submodules
mod actions;
mod command_handler;
mod event_subscription;
mod group_join;
mod link_log;
mod netlink_monitor;
mod pim_upstream;
mod protocol_state;
mod running_config;
pub mod socket_helpers;
mod timer_manager;
mod worker_manager;

// Re-exports
pub use actions::{MribAction, OutgoingPacket, ProtocolHandlerResult, ProtocolType};
pub use command_handler::{handle_supervisor_command, CommandAction};
pub use event_subscription::EventSubscriptionManager;
pub use protocol_state::{protocol_receiver_loop, ProtocolState};
pub use running_config::RunningConfig;
pub use timer_manager::ProtocolTimerManager;

// Internal imports from submodules
use protocol_state::unix_timestamp;
use worker_manager::WorkerManager;

use anyhow::Result;
use std::collections::{HashMap, HashSet};
use std::os::fd::{AsRawFd, OwnedFd};
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use tokio::time::Duration;

use crate::config::Config;
use crate::logging::{AsyncConsumer, Facility, Logger, MPSCRingBuffer, Severity};
use crate::protocols::{ProtocolEvent, TimerRequest};
use crate::{
    log_debug, log_error, log_info, log_warning, ForwardingRule, RelayCommand, WorkerResponse,
};
use std::net::Ipv4Addr;
use tokio::sync::mpsc;

const SHUTDOWN_TIMEOUT_SECS: u64 = 10; // Timeout for graceful worker shutdown
const PERIODIC_SYNC_INTERVAL_SECS: u64 = 300; // 5 minutes - periodic full ruleset sync to all workers

/// Largest command frame, in bytes. It is the default of tokio-util's
/// `LengthDelimitedCodec`, which the supervisor used before.
const MAX_FRAME_LEN: usize = crate::validation::MAX_COMMAND_LEN;

/// Make one frame: `payload` after its length as a 4-byte big-endian number.
/// The worker's command reader parses this format. The frame is shared, so a
/// command sent to many workers is encoded once.
pub(super) fn frame(payload: &[u8]) -> std::io::Result<Arc<[u8]>> {
    if payload.len() > MAX_FRAME_LEN {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            format!("frame of {} bytes is over {MAX_FRAME_LEN}", payload.len()),
        ));
    }
    let mut out = Vec::with_capacity(4 + payload.len());
    out.extend_from_slice(&(payload.len() as u32).to_be_bytes());
    out.extend_from_slice(payload);
    Ok(out.into())
}

/// Write one frame made by [`frame`] and flush it.
pub(super) async fn send_frame<W>(w: &mut W, frame: &[u8]) -> std::io::Result<()>
where
    W: tokio::io::AsyncWrite + Unpin + ?Sized,
{
    use tokio::io::AsyncWriteExt;
    w.write_all(frame).await?;
    w.flush().await
}

/// Read one frame and return its payload. Returns `Ok(None)` if the stream
/// ends before a frame starts.
pub(super) async fn recv_frame<R>(r: &mut R) -> std::io::Result<Option<Vec<u8>>>
where
    R: tokio::io::AsyncRead + Unpin + ?Sized,
{
    use tokio::io::AsyncReadExt;
    let mut len = [0u8; 4];
    match r.read_exact(&mut len).await {
        Ok(_) => {}
        Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof => return Ok(None),
        Err(e) => return Err(e),
    }
    let len = u32::from_be_bytes(len) as usize;
    if len > MAX_FRAME_LEN {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            format!("frame of {len} bytes is over {MAX_FRAME_LEN}"),
        ));
    }
    let mut payload = vec![0u8; len];
    r.read_exact(&mut payload).await?;
    Ok(Some(payload))
}

/// Send each of `listeners` to a worker as a `DecapListener` frame that
/// carries the socket.
async fn send_decap_listeners(
    stream: &mut tokio::net::UnixStream,
    listeners: Vec<(u16, OwnedFd)>,
) -> Result<()> {
    for (port, fd) in listeners {
        let cmd = frame(&serde_json::to_vec(&RelayCommand::DecapListener { port })?)?;
        socket_helpers::send_frame_with_fd(stream, &cmd, fd.as_raw_fd()).await?;
    }
    Ok(())
}

/// Copies of the decap listeners that `rules` need on `interface`.
fn decap_listeners(
    worker_manager: &Mutex<WorkerManager>,
    interface: &str,
    rules: &[ForwardingRule],
) -> Vec<(u16, OwnedFd)> {
    worker_manager
        .lock()
        .unwrap()
        .decap_listeners_for(interface, rules)
}

/// How long the supervisor waits for a worker to answer a command.
const WORKER_REPLY_TIMEOUT: Duration = Duration::from_secs(5);

/// A worker answered a command with an error, so a retry does not help.
#[derive(Debug)]
struct WorkerRefused(String);

impl std::fmt::Display for WorkerRefused {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for WorkerRefused {}

/// Send one command to one worker and read its reply.
///
/// The worker answers every `SyncRules` and every `AddRule` with one frame. A
/// reply nobody reads stays queued on the socket, and once the queue fills the
/// worker's send buffer the worker cannot answer at all, so each of these
/// commands goes through here. `accept` returns None for a reply to an earlier
/// command whose wait timed out: that reply is skipped.
///
/// The decap listeners in `listeners` go first, so the worker has each
/// socket when a rule names its port.
async fn ask_worker<T>(
    stream: &worker_manager::CmdStream,
    listeners: Vec<(u16, OwnedFd)>,
    command: &RelayCommand,
    reply_timeout: Duration,
    accept: impl Fn(WorkerResponse) -> Option<T>,
) -> Result<T> {
    let cmd = frame(&serde_json::to_vec(command)?)?;
    let exchange = async {
        let mut stream = stream.lock().await;
        send_decap_listeners(&mut stream, listeners).await?;
        send_frame(&mut *stream, &cmd).await?;
        loop {
            let frame = recv_frame(&mut *stream)
                .await?
                .ok_or_else(|| anyhow::anyhow!("worker stream closed"))?;
            match serde_json::from_slice::<WorkerResponse>(&frame)? {
                WorkerResponse::Error { message } => {
                    return Err(anyhow::Error::new(WorkerRefused(message)))
                }
                reply => {
                    if let Some(answer) = accept(reply) {
                        return Ok(answer);
                    }
                }
            }
        }
    };
    tokio::time::timeout(reply_timeout, exchange)
        .await
        .map_err(|_| anyhow::anyhow!("no reply from the worker within {:?}", reply_timeout))?
}

/// Send `rules` to one worker as `SyncRules`. Returns the worker's rule count.
/// Each ack carries the hash of the rules it answers.
async fn sync_worker(
    stream: &worker_manager::CmdStream,
    listeners: Vec<(u16, OwnedFd)>,
    rules: Vec<ForwardingRule>,
    reply_timeout: Duration,
) -> Result<usize> {
    let expected = crate::compute_ruleset_hash(rules.iter());
    let command = RelayCommand::SyncRules(rules);
    ask_worker(
        stream,
        listeners,
        &command,
        reply_timeout,
        |reply| match reply {
            WorkerResponse::SyncRulesAck {
                rule_count,
                ruleset_hash,
            } if ruleset_hash == expected => Some(rule_count),
            _ => None,
        },
    )
    .await
}

/// Send a new rule to each worker of its interface. Returns the reply for the
/// client: `added` once every worker has the rule and captures for it.
///
/// A worker can be in a restart, so this tries again until
/// `WORKER_REPLY_TIMEOUT`. It must not run in the supervisor's main loop,
/// which restarts the workers.
async fn activate_rule(
    rule: ForwardingRule,
    added: crate::Response,
    master_rules: &Mutex<HashMap<String, ForwardingRule>>,
    protocol_coordinator: &Mutex<Option<ProtocolCoordinator>>,
    worker_manager: &Mutex<WorkerManager>,
) -> crate::Response {
    use crate::Response;

    let interface = rule.input_interface.as_str();
    let deadline = tokio::time::Instant::now() + WORKER_REPLY_TIMEOUT;
    loop {
        if socket_helpers::get_interface_index(interface).is_err() {
            return Response::Success(format!(
                "Rule {} stored, but not active: interface {} does not exist. MCR relays when it exists",
                rule.rule_id, interface
            ));
        }
        // Read again on each try: another client can remove or replace the rule.
        if !master_rules.lock().unwrap().contains_key(&rule.rule_id) {
            return Response::Error(format!(
                "Rule {} was removed before it was active",
                rule.rule_id
            ));
        }
        // A static rule carries the outputs that IGMP and PIM add to it.
        let current = full_rule_set(master_rules, protocol_coordinator)
            .into_iter()
            .find(|r| r.rule_id == rule.rule_id)
            .unwrap_or_else(|| rule.clone());

        let streams: Vec<_> = {
            let manager = worker_manager.lock().unwrap();
            let all_run = manager
                .get_worker_info()
                .iter()
                .filter(|w| w.interface.as_deref() == Some(interface))
                .all(|w| w.status == crate::WorkerStatus::Running);
            if all_run {
                manager
                    .get_all_dp_cmd_streams_with_interface()
                    .into_iter()
                    .filter(|(name, _)| name == interface)
                    .map(|(_, stream)| stream)
                    .collect()
            } else {
                Vec::new()
            }
        };

        let mut problem = None;
        if streams.is_empty() {
            problem = Some(anyhow::anyhow!("not every worker of {} runs", interface));
        }
        let mut asked = tokio::task::JoinSet::new();
        for stream in streams {
            let listeners =
                decap_listeners(worker_manager, interface, std::slice::from_ref(&current));
            let command = RelayCommand::AddRule(current.clone());
            let id = rule.rule_id.clone();
            let left = deadline.saturating_duration_since(tokio::time::Instant::now());
            asked.spawn(async move {
                ask_worker(&stream, listeners, &command, left, |reply| match reply {
                    WorkerResponse::AddRuleAck { rule_id } if rule_id == id => Some(()),
                    _ => None,
                })
                .await
            });
        }
        while let Some(answer) = asked.join_next().await {
            if let Err(e) = answer.map_err(anyhow::Error::from).and_then(|r| r) {
                problem = Some(e);
            }
        }

        let Some(problem) = problem else {
            return added;
        };
        let retry_at = tokio::time::Instant::now() + Duration::from_millis(50);
        if problem.is::<WorkerRefused>() || retry_at >= deadline {
            return Response::Error(format!(
                "Rule {} is stored, but not active: {}",
                rule.rule_id, problem
            ));
        }
        tokio::time::sleep_until(retry_at).await;
    }
}

/// Send each worker its part of the full rule set, after `config load` changed
/// it. Returns the reply for the client: `loaded` once every worker has its
/// rules. The rules of an interface that does not exist are named in the
/// reply. As `activate_rule`, this must not run in the main loop.
async fn activate_rule_set(
    loaded: crate::Response,
    master_rules: &Mutex<HashMap<String, ForwardingRule>>,
    protocol_coordinator: &Mutex<Option<ProtocolCoordinator>>,
    worker_manager: &Mutex<WorkerManager>,
) -> crate::Response {
    use crate::Response;

    let Response::Success(loaded) = loaded else {
        return loaded;
    };
    let deadline = tokio::time::Instant::now() + WORKER_REPLY_TIMEOUT;
    loop {
        let rules = full_rule_set(master_rules, protocol_coordinator);
        let (present, absent): (Vec<&str>, Vec<&str>) = rules
            .iter()
            .map(|r| r.input_interface.as_str())
            .collect::<std::collections::BTreeSet<_>>()
            .into_iter()
            .partition(|name| socket_helpers::get_interface_index(name).is_ok());

        let mut problem = None;
        // Each worker, also one whose interface has no rule now: it must stop
        // the rules that it has.
        let streams = {
            let mut manager = worker_manager.lock().unwrap();
            manager.prune_decap_listeners(&rules);
            let workers = manager.get_worker_info();
            for name in &present {
                let mut of_interface = workers
                    .iter()
                    .filter(|w| w.interface.as_deref() == Some(*name))
                    .peekable();
                if of_interface.peek().is_none()
                    || of_interface.any(|w| w.status != crate::WorkerStatus::Running)
                {
                    problem = Some(anyhow::anyhow!("not every worker of {} runs", name));
                }
            }
            manager.get_all_dp_cmd_streams_with_interface()
        };
        let mut asked = tokio::task::JoinSet::new();
        for (interface, stream) in streams {
            if absent.contains(&interface.as_str()) {
                continue;
            }
            let own: Vec<ForwardingRule> = rules
                .iter()
                .filter(|r| r.input_interface == interface)
                .cloned()
                .collect();
            let listeners = decap_listeners(worker_manager, &interface, &own);
            let left = deadline.saturating_duration_since(tokio::time::Instant::now());
            asked.spawn(async move {
                sync_worker(&stream, listeners, own, left)
                    .await
                    .map_err(|e| e.context(format!("a worker of {interface}")))
            });
        }
        while let Some(answer) = asked.join_next().await {
            if let Err(e) = answer.map_err(anyhow::Error::from).and_then(|r| r) {
                problem = Some(e);
            }
        }

        let Some(problem) = problem else {
            return Response::Success(if absent.is_empty() {
                loaded
            } else {
                format!(
                    "{loaded}. Not active, because the interface does not exist: the rules of {}",
                    absent.join(", ")
                )
            });
        };
        let retry_at = tokio::time::Instant::now() + Duration::from_millis(50);
        if problem.is::<WorkerRefused>() || retry_at >= deadline {
            return Response::Error(format!(
                "{loaded}. The rules are stored, but not all are active: {problem:#}"
            ));
        }
        tokio::time::sleep_until(retry_at).await;
    }
}

/// Protocol coordinator that manages the integration between
/// protocol state machines and the supervisor's main loop
pub struct ProtocolCoordinator {
    /// Protocol state machines and MRIB
    pub state: ProtocolState,
    /// Channel to receive protocol events
    event_rx: mpsc::Receiver<ProtocolEvent>,
    /// Channel to send protocol events (for MSDP TCP)
    event_tx: mpsc::Sender<ProtocolEvent>,
    /// Channel to send timer requests
    timer_tx: mpsc::Sender<TimerRequest>,
    /// Flag to track if rules need syncing
    rules_dirty: bool,
}

impl ProtocolCoordinator {
    /// Create a new protocol coordinator with channels
    pub fn new(
        state: ProtocolState,
        event_rx: mpsc::Receiver<ProtocolEvent>,
        event_tx: mpsc::Sender<ProtocolEvent>,
        timer_tx: mpsc::Sender<TimerRequest>,
    ) -> Self {
        Self {
            state,
            event_rx,
            event_tx,
            timer_tx,
            rules_dirty: false,
        }
    }

    /// Get a clone of the event sender (for MSDP TCP)
    pub fn event_tx_clone(&self) -> mpsc::Sender<ProtocolEvent> {
        self.event_tx.clone()
    }

    /// Process any pending protocol events (non-blocking)
    ///
    /// Returns whether the MRIB was modified and rules need syncing, and the
    /// timer requests of the events. The caller sends the requests after it
    /// releases the lock of the coordinator: the send can wait for space in
    /// the channel, and a task that blocks on the lock meanwhile can stop
    /// the runtime.
    pub fn process_pending_events(&mut self) -> (bool, Vec<TimerRequest>) {
        let mut timers = Vec::new();
        let mut mrib_modified = false;
        let mut event_count = 0;

        // Process all available events without blocking
        loop {
            match self.event_rx.try_recv() {
                Ok(event) => {
                    event_count += 1;
                    timers.extend(self.state.process_event(event));

                    // Check if this event modified the MRIB
                    // IGMP membership changes and PIM route changes affect forwarding
                    mrib_modified = true;
                }
                Err(mpsc::error::TryRecvError::Empty) => break,
                Err(mpsc::error::TryRecvError::Disconnected) => break,
            }
        }

        if mrib_modified {
            self.rules_dirty = true;
            log_info!(
                self.state.logger,
                Facility::Supervisor,
                &format!(
                    "process_pending_events: {} events processed, rules_dirty=true",
                    event_count
                )
            );
        }

        (mrib_modified, timers)
    }

    /// Get compiled forwarding rules from the MRIB
    pub fn compile_rules(&self) -> Vec<ForwardingRule> {
        self.state.compile_forwarding_rules()
    }

    /// Check if rules are dirty (need syncing)
    pub fn rules_dirty(&self) -> bool {
        self.rules_dirty
    }

    /// Clear the dirty flag
    pub fn clear_dirty(&mut self) {
        self.rules_dirty = false;
    }
}

/// Initialize protocol subsystem and return the coordinator and background tasks
///
/// This function creates:
/// - ProtocolState with sockets and state machines
/// - Event channel for protocol events
/// - Timer channel for timer requests
/// - Background tasks for receiver loop and timer manager
///
/// The caller should spawn the returned tasks and process events through the coordinator.
pub fn initialize_protocol_subsystem(
    config: &Config,
    logger: Logger,
) -> Result<(
    ProtocolCoordinator,
    impl std::future::Future<Output = ()>,
    impl std::future::Future<Output = ()>,
)> {
    // Create channels
    let (event_tx, event_rx) = mpsc::channel::<ProtocolEvent>(1024);
    let (timer_tx, timer_rx) = mpsc::channel::<TimerRequest>(256);

    // Create protocol state
    let mut state = ProtocolState::new(logger.clone());
    state.timer_tx = Some(timer_tx.clone());

    // Enable event subscriptions for external control plane integration
    // Use buffer size from config if specified, otherwise use default
    let event_buffer_size = config
        .control_plane
        .as_ref()
        .map(|cp| cp.event_buffer_size)
        .unwrap_or(256);
    state.enable_event_subscriptions(event_buffer_size);

    // Initialize from config
    state.initialize_from_config(config);

    // Create protocol sockets if needed
    if state.igmp_enabled || state.pim_enabled {
        state.create_protocol_sockets()?;
    }

    // Schedule any pending timers from protocol initialization
    // This must happen AFTER socket creation so timers can send packets
    for timer in state.pending_igmp_timers.drain(..) {
        if let Err(e) = timer_tx.try_send(timer) {
            log_warning!(
                logger,
                Facility::Supervisor,
                &format!("Failed to schedule pending IGMP timer: {}", e)
            );
        }
    }

    // Store event_tx in state for later use (e.g., spawning receiver loop via CLI)
    state.event_tx = Some(event_tx.clone());

    // Get socket file descriptors for the receiver loop
    let igmp_fd = state.igmp_socket_dup();
    let pim_fd = state.pim_socket_dup();

    // Mark receiver loop as running if we have sockets
    let receiver_will_run = igmp_fd.is_some() || pim_fd.is_some();

    // Create shutdown channel for the receiver loop
    let (shutdown_tx, shutdown_rx) = tokio::sync::watch::channel(false);
    state.receiver_loop_shutdown_tx = Some(shutdown_tx);

    // Clone the running flag for the receiver loop to reset on exit
    let running_flag = state.receiver_loop_running.clone();

    if receiver_will_run {
        state
            .receiver_loop_running
            .store(true, std::sync::atomic::Ordering::SeqCst);
    }

    // Create background tasks
    let receiver_logger = logger.clone();
    let receiver_event_tx = event_tx.clone();
    let receiver_task = async move {
        protocol_receiver_loop(
            igmp_fd,
            pim_fd,
            receiver_event_tx,
            shutdown_rx,
            receiver_logger,
        )
        .await;
        // Reset running flag when loop exits
        running_flag.store(false, std::sync::atomic::Ordering::SeqCst);
    };

    // Clone event_tx before giving it to timer manager
    let coordinator_event_tx = event_tx.clone();

    let timer_manager = ProtocolTimerManager::new(timer_rx, event_tx, logger.clone());
    let timer_task = async move {
        timer_manager.run().await;
    };

    // Create coordinator
    let coordinator = ProtocolCoordinator::new(state, event_rx, coordinator_event_tx, timer_tx);

    Ok((coordinator, receiver_task, timer_task))
}

/// Give the MRIB a fresh copy of the static rules in `master_rules`.
///
/// `master_rules` stays the authority for static rules; the MRIB copy lets the
/// MRIB merge protocol-learned outputs into them and lets `mcrctl mroute`
/// show them.
fn refresh_mrib_static_rules(
    master_rules: &Mutex<HashMap<String, ForwardingRule>>,
    protocol_coordinator: &Mutex<Option<ProtocolCoordinator>>,
) {
    let static_rules = master_rules.lock().unwrap().clone();
    if let Some(coordinator) = protocol_coordinator.lock().unwrap().as_mut() {
        coordinator.state.mrib.static_rules = static_rules;
    }
}

/// The full rule set for the workers: the static rules, with the interfaces
/// that IGMP and PIM learn added to their outputs, and the rules that the
/// protocol state makes.
///
/// Every `SyncRules` that replaces the rules of a worker takes its rules from
/// here, so that no full sync removes the protocol-learned rules.
fn full_rule_set(
    master_rules: &Mutex<HashMap<String, ForwardingRule>>,
    protocol_coordinator: &Mutex<Option<ProtocolCoordinator>>,
) -> Vec<ForwardingRule> {
    refresh_mrib_static_rules(master_rules, protocol_coordinator);
    match protocol_coordinator.lock().unwrap().as_ref() {
        Some(coordinator) => coordinator.compile_rules(),
        None => master_rules.lock().unwrap().values().cloned().collect(),
    }
}

/// Log what a membership update did. A failure that is the same as the last
/// one is not logged again.
fn log_join_changes(
    logger: &Logger,
    changes: &group_join::JoinChanges,
    last_failure: &mut Option<(usize, String)>,
) {
    if changes.joined + changes.left > 0 {
        log_info!(
            logger,
            Facility::Supervisor,
            &format!(
                "Input groups of the rules: joined {}, left {}",
                changes.joined, changes.left
            )
        );
    }
    if changes.failed != *last_failure {
        if let Some((count, error)) = &changes.failed {
            log_warning!(
                logger,
                Facility::Supervisor,
                &format!(
                    "Could not join {} input group(s), so their packets may not arrive: {}",
                    count, error
                )
            );
        }
        last_failure.clone_from(&changes.failed);
    }
}

/// The names of the input and output interfaces of all the rules.
fn rule_interfaces(
    master_rules: &Mutex<HashMap<String, ForwardingRule>>,
    protocol_coordinator: &Mutex<Option<ProtocolCoordinator>>,
) -> HashSet<String> {
    let mut names = HashSet::new();
    for rule in full_rule_set(master_rules, protocol_coordinator) {
        names.extend(rule.outputs.iter().map(|o| o.interface.to_string()));
        names.insert(rule.input_interface);
    }
    names
}

/// The current state of the interfaces with these names (primary or altname).
fn rule_link_states(names: &HashSet<String>) -> Vec<netlink_monitor::LinkState> {
    let links = socket_helpers::get_interfaces();
    names
        .iter()
        .filter_map(|name| {
            let up = match socket_helpers::get_interface_index(name) {
                Ok(index) => {
                    let link = links.iter().find(|l| l.index == index as u32)?;
                    netlink_monitor::link_is_up(link.flags)
                }
                Err(_) => false,
            };
            Some(netlink_monitor::LinkState {
                names: vec![name.clone()],
                up,
            })
        })
        .collect()
}

/// Send the full rule set to the workers of `interface` after they start.
async fn sync_interface_workers(
    interface: &str,
    master_rules: &Mutex<HashMap<String, ForwardingRule>>,
    protocol_coordinator: &Mutex<Option<ProtocolCoordinator>>,
    worker_manager: &Mutex<WorkerManager>,
    logger: &Logger,
    when: &str,
) {
    let rules: Vec<ForwardingRule> = full_rule_set(master_rules, protocol_coordinator)
        .into_iter()
        .filter(|r| r.input_interface == interface)
        .collect();
    if rules.is_empty() {
        return;
    }
    let streams = worker_manager
        .lock()
        .unwrap()
        .get_all_dp_cmd_streams_with_interface();
    for (iface, ingress_stream) in streams {
        if iface != interface {
            continue;
        }
        let listeners = decap_listeners(worker_manager, interface, &rules);
        if let Err(e) = sync_worker(
            &ingress_stream,
            listeners,
            rules.clone(),
            WORKER_REPLY_TIMEOUT,
        )
        .await
        {
            log_warning!(
                logger,
                Facility::Supervisor,
                &format!("Worker {} sync after {} failed: {}", iface, when, e)
            );
        }
    }
}

/// Send each data plane worker the rules of `rules` for its interface,
/// an empty set included, as `SyncRules`. Each send runs in its own task.
fn spawn_sync_all_workers(
    rules: Vec<ForwardingRule>,
    worker_manager: &Mutex<WorkerManager>,
    logger: &Logger,
) {
    let stream_pairs_with_iface = {
        let mut manager = worker_manager.lock().unwrap();
        manager.prune_decap_listeners(&rules);
        manager.get_all_dp_cmd_streams_with_interface()
    };
    for (interface, ingress_stream) in stream_pairs_with_iface {
        let interface_rules: Vec<ForwardingRule> = rules
            .iter()
            .filter(|r| r.input_interface == interface)
            .cloned()
            .collect();
        let listeners = decap_listeners(worker_manager, &interface, &interface_rules);
        let logger = logger.clone();
        tokio::spawn(async move {
            if let Err(e) = sync_worker(
                &ingress_stream,
                listeners,
                interface_rules,
                WORKER_REPLY_TIMEOUT,
            )
            .await
            {
                log_warning!(
                    logger,
                    Facility::Supervisor,
                    &format!("Worker {} sync failed: {}", interface, e)
                );
            }
        });
    }
}

/// Start the workers for `interface` if it has none. The spawn is awaited,
/// so the workers exist when this returns.
async fn ensure_interface_workers(
    interface: &str,
    is_pinned: bool,
    worker_manager: &Mutex<WorkerManager>,
    logger: &Logger,
) {
    // Workers bound to an ifindex the name no longer has (the interface was
    // re-created or renamed away since they started) are stopped first; they
    // stay registered until the health tick reaps and restarts them with the
    // full rule set, so no second worker is planned here.
    let plan = {
        let mut mgr = worker_manager.lock().unwrap();
        mgr.stop_stale_workers(Some(interface), None);
        mgr.plan_workers_for_interface(interface, is_pinned)
    };
    let Some(core_ids) = plan else {
        return;
    };
    spawn_planned_workers(interface, core_ids, worker_manager, logger).await;
}

/// Spawn and register the workers that `plan_workers_for_interface` planned
/// for `interface`. A spawn that fails is tracked as a pending spawn, so the
/// health tick retries it with backoff.
async fn spawn_planned_workers(
    interface: &str,
    core_ids: Vec<u32>,
    worker_manager: &Mutex<WorkerManager>,
    logger: &Logger,
) {
    for core_id in core_ids {
        match worker_manager::spawn_worker(worker_manager, core_id, interface, logger).await {
            Ok(spawned) => {
                let mut mgr = worker_manager.lock().unwrap();
                if let Err(e) = mgr.register_spawned_worker(spawned, interface, core_id) {
                    log_error!(
                        logger,
                        Facility::Supervisor,
                        &format!(
                            "Failed to register worker for '{}' core {}: {}",
                            interface, core_id, e
                        )
                    );
                }
            }
            Err(e) => {
                let backoff = worker_manager
                    .lock()
                    .unwrap()
                    .track_failed_spawn(interface, core_id);
                log_warning!(
                    logger,
                    Facility::Supervisor,
                    &format!(
                        "Failed to spawn worker for '{}' core {}: {} (will retry in {}ms)",
                        interface, core_id, e, backoff
                    )
                );
            }
        }
    }
}

/// Sync forwarding rules to all data plane workers
///
/// This function sends the compiled rules to all workers, filtering by interface.
/// `rules` is the complete set, thus a worker whose interface has no rule in it
/// gets an empty set: a protocol route can lose its last output, and the worker
/// must stop the rule it has.
/// Returns whether the caller may clear its dirty flag: with no workers, true
/// only for an empty ruleset (nothing to deliver); otherwise whether at least
/// one worker took its rules.
async fn sync_rules_to_workers(
    rules: &[ForwardingRule],
    worker_manager: &Arc<Mutex<WorkerManager>>,
    logger: &Logger,
) -> bool {
    let stream_pairs_with_iface = {
        let mut manager = worker_manager.lock().unwrap();
        manager.prune_decap_listeners(rules);
        manager.get_all_dp_cmd_streams_with_interface()
    };
    if stream_pairs_with_iface.is_empty() {
        return rules.is_empty();
    }

    log_debug!(
        logger,
        Facility::Supervisor,
        &format!(
            "sync_rules_to_workers: {} workers available",
            stream_pairs_with_iface.len()
        )
    );

    // Track whether we synced rules to at least one worker
    let mut synced_to_any = false;

    for (interface, ingress_stream) in stream_pairs_with_iface {
        // Filter rules to only include those matching this worker's input interface
        let interface_rules: Vec<ForwardingRule> = rules
            .iter()
            .filter(|r| r.input_interface == interface)
            .cloned()
            .collect();

        log_debug!(
            logger,
            Facility::Supervisor,
            &format!(
                "sync_rules_to_workers: worker interface={}, matched {} of {} rules",
                interface,
                interface_rules.len(),
                rules.len()
            )
        );

        let listeners = decap_listeners(worker_manager, &interface, &interface_rules);
        match sync_worker(
            &ingress_stream,
            listeners,
            interface_rules,
            WORKER_REPLY_TIMEOUT,
        )
        .await
        {
            Ok(rule_count) => {
                log_debug!(
                    logger,
                    Facility::Supervisor,
                    &format!("Worker {} ACK: {} rules applied", interface, rule_count)
                );
                synced_to_any = true;
            }
            Err(e) => {
                log_warning!(
                    logger,
                    Facility::Supervisor,
                    &format!("Worker {} sync failed: {}", interface, e)
                );
            }
        }
    }

    log_debug!(
        logger,
        Facility::Supervisor,
        &format!(
            "Synced {} rules to workers (synced_to_any={})",
            rules.len(),
            synced_to_any
        )
    );

    synced_to_any
}

/// Get IPv4 address for an interface
pub(super) fn get_interface_ipv4(interface: &str) -> Option<Ipv4Addr> {
    for iface in socket_helpers::get_interfaces() {
        if iface.name == interface {
            for ip_net in iface.ips {
                if let std::net::IpAddr::V4(ip) = ip_net.ip() {
                    if !ip.is_loopback() {
                        return Some(ip);
                    }
                }
            }
        }
    }
    None
}

/// Get the local source address that would be used to reach a destination.
///
/// Uses the UDP connect trick: connect a UDP socket to the destination
/// (without sending anything), then getsockname() to see which local
/// address the kernel chose based on the routing table.
fn get_source_addr_for_dest(dest: Ipv4Addr) -> Option<Ipv4Addr> {
    use std::net::{SocketAddr, UdpSocket};

    // Create a UDP socket and "connect" to the destination
    // This doesn't send anything, just sets the route
    let socket = UdpSocket::bind("0.0.0.0:0").ok()?;
    socket
        .connect(SocketAddr::from((dest, 9))) // Port doesn't matter
        .ok()?;

    // Get the local address the kernel chose
    match socket.local_addr().ok()? {
        SocketAddr::V4(addr) => Some(*addr.ip()),
        _ => None,
    }
}

/// Get the interface name for an IP address.
///
/// Iterates through all interfaces to find one with the given IP address.
fn get_interface_for_ip(ip: Ipv4Addr) -> Option<String> {
    for iface in socket_helpers::get_interfaces() {
        for ip_net in &iface.ips {
            if let std::net::IpAddr::V4(iface_ip) = ip_net.ip() {
                if iface_ip == ip {
                    return Some(iface.name.clone());
                }
            }
        }
    }
    None
}

/// The result of an RPF (Reverse Path Forwarding) lookup in the kernel
/// routing table
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct RpfRoute {
    /// The interface towards the destination, RPF_interface (RFC 7761
    /// §4.1.6)
    pub interface: String,
    /// The gateway of the route, MRIB.next_hop. None when the route has no
    /// gateway: the destination is directly connected or local.
    pub gateway: Option<Ipv4Addr>,
}

/// Perform RPF (Reverse Path Forwarding) lookup for a destination.
///
/// Returns the interface that would be used to reach the destination,
/// based on the kernel's routing table, and the gateway of the route. The
/// interface comes from the UDP connect trick; the gateway comes from an
/// RTM_GETROUTE request (as `ip route get`).
///
/// For PIM:
/// - For (*,G) routes: lookup RPF towards the RP
/// - For (S,G) routes: lookup RPF towards the source
pub(super) fn lookup_rpf_route(dest: Ipv4Addr) -> Option<RpfRoute> {
    // Get the source IP the kernel would use to reach this destination
    let source_ip = get_source_addr_for_dest(dest)?;
    // Find which interface has this IP
    let interface = get_interface_for_ip(source_ip)?;
    Some(RpfRoute {
        interface,
        gateway: kernel_route_gateway(dest),
    })
}

/// The gateway of the kernel route to `dest`, or None if the route has no
/// gateway or the request fails. Sends one RTM_GETROUTE request on a
/// NETLINK_ROUTE socket and reads the RTA_GATEWAY attribute of the answer.
fn kernel_route_gateway(dest: Ipv4Addr) -> Option<Ipv4Addr> {
    use nix::sys::socket::{
        bind, recv, send, socket, AddressFamily, MsgFlags, NetlinkAddr, SockFlag, SockProtocol,
        SockType,
    };
    use std::os::fd::AsRawFd;

    let fd = socket(
        AddressFamily::Netlink,
        SockType::Raw,
        SockFlag::SOCK_CLOEXEC,
        SockProtocol::NetlinkRoute,
    )
    .ok()?;
    bind(fd.as_raw_fd(), &NetlinkAddr::new(0, 0)).ok()?;
    send(fd.as_raw_fd(), &route_get_request(dest), MsgFlags::empty()).ok()?;
    let mut buf = [0u8; 4096];
    let n = recv(fd.as_raw_fd(), &mut buf, MsgFlags::empty()).ok()?;
    parse_route_gateway(&buf[..n])
}

/// An RTM_GETROUTE request for the IPv4 route to `dest`: nlmsghdr, rtmsg
/// and one RTA_DST attribute, in host byte order.
fn route_get_request(dest: Ipv4Addr) -> Vec<u8> {
    const LEN: u32 = 16 + 12 + 8;
    let mut req = Vec::with_capacity(LEN as usize);
    req.extend_from_slice(&LEN.to_ne_bytes());
    req.extend_from_slice(&libc::RTM_GETROUTE.to_ne_bytes());
    req.extend_from_slice(&(libc::NLM_F_REQUEST as u16).to_ne_bytes());
    req.extend_from_slice(&1u32.to_ne_bytes()); // sequence number
    req.extend_from_slice(&0u32.to_ne_bytes()); // port ID: the kernel
                                                // rtmsg: family, dst_len, src_len, tos, table, protocol, scope, type, flags
    req.extend_from_slice(&[libc::AF_INET as u8, 32, 0, 0, 0, 0, 0, 0]);
    req.extend_from_slice(&0u32.to_ne_bytes());
    req.extend_from_slice(&8u16.to_ne_bytes());
    req.extend_from_slice(&libc::RTA_DST.to_ne_bytes());
    req.extend_from_slice(&dest.octets());
    req
}

/// The RTA_GATEWAY address in an RTM_NEWROUTE answer, or None for an
/// answer without one, an error answer, or a malformed answer.
fn parse_route_gateway(buf: &[u8]) -> Option<Ipv4Addr> {
    const NLMSG_HDR: usize = 16;
    const RTMSG: usize = 12;
    let u16_at = |b: &[u8], i: usize| u16::from_ne_bytes([b[i], b[i + 1]]);
    let mut offset = 0;
    while offset + NLMSG_HDR <= buf.len() {
        let len = u32::from_ne_bytes(buf[offset..offset + 4].try_into().ok()?) as usize;
        if len < NLMSG_HDR || offset + len > buf.len() {
            return None;
        }
        match u16_at(buf, offset + 4) {
            libc::RTM_NEWROUTE => {
                let msg = &buf[offset + NLMSG_HDR..offset + len];
                let mut attr = RTMSG;
                while attr + 4 <= msg.len() {
                    let attr_len = u16_at(msg, attr) as usize;
                    if attr_len < 4 || attr + attr_len > msg.len() {
                        return None;
                    }
                    if u16_at(msg, attr + 2) == libc::RTA_GATEWAY && attr_len >= 8 {
                        let a = &msg[attr + 4..attr + 8];
                        return Some(Ipv4Addr::new(a[0], a[1], a[2], a[3]));
                    }
                    attr += (attr_len + 3) & !3;
                }
                return None;
            }
            t if t == libc::NLMSG_ERROR as u16 => return None,
            _ => offset += (len + 3) & !3,
        }
    }
    None
}

/// Parse a group prefix like "239.0.0.0/8" or "239.1.1.1" into an address
/// and a prefix length. An address without "/len" has the length 32.
pub(super) fn parse_group_prefix(prefix: &str) -> Result<(Ipv4Addr, u8)> {
    if let Some((addr_str, len_str)) = prefix.split_once('/') {
        let addr = addr_str
            .parse()
            .map_err(|_| anyhow::anyhow!("Invalid group prefix"))?;
        let len: u8 = len_str
            .parse()
            .ok()
            .filter(|len| *len <= 32)
            .ok_or_else(|| anyhow::anyhow!("Invalid prefix length"))?;
        Ok((addr, len))
    } else {
        let addr = prefix
            .parse()
            .map_err(|_| anyhow::anyhow!("Invalid group address"))?;
        Ok((addr, 32))
    }
}

/// Parsed PIM Join/Prune message
pub(super) struct PimJoinPrune {
    /// Upstream neighbor address
    pub upstream: Ipv4Addr,
    /// Join entries: (source, group) where None source means (*,G)
    pub joins: Vec<(Option<Ipv4Addr>, Ipv4Addr)>,
    /// Prune entries: (source, group) where None source means (*,G)
    pub prunes: Vec<(Option<Ipv4Addr>, Ipv4Addr)>,
    /// Hold time in seconds
    pub holdtime_secs: u16,
}

/// Classify one Join/Prune source list entry by its WC and RPT bits
/// (RFC 7761 4.9.5.1). WC=1 is (*,G). WC=0, RPT=0 is (S,G).
/// WC=0, RPT=1 is (S,G,rpt): MCR does not support it, so it returns None
/// and the caller ignores the entry.
fn classify_source_entry(
    flags: u8,
    source: Ipv4Addr,
    group: Ipv4Addr,
) -> Option<(Option<Ipv4Addr>, Ipv4Addr)> {
    const WC_BIT: u8 = 0x02;
    const RPT_BIT: u8 = 0x01;
    if flags & WC_BIT != 0 {
        Some((None, group))
    } else if flags & RPT_BIT != 0 {
        None
    } else {
        Some((Some(source), group))
    }
}

/// Parse a PIM Join/Prune message payload
pub(super) fn parse_pim_join_prune(payload: &[u8]) -> Option<PimJoinPrune> {
    // Minimum length: 8 bytes for header (upstream neighbor encoded + reserved + num_groups + holdtime)
    if payload.len() < 8 {
        return None;
    }

    // Parse encoded unicast upstream neighbor (simplified - assuming IPv4, 6 bytes)
    // Format: addr_family(1) + encoding_type(1) + address(4)
    if payload.len() < 6 || payload[0] != 1 {
        // addr_family 1 = IPv4
        return None;
    }
    let upstream = Ipv4Addr::new(payload[2], payload[3], payload[4], payload[5]);

    // Reserved (1 byte) + num_groups (1 byte) + holdtime (2 bytes)
    if payload.len() < 10 {
        return None;
    }
    let num_groups = payload[7] as usize;
    let holdtime = u16::from_be_bytes([payload[8], payload[9]]);

    let mut joins = Vec::new();
    let mut prunes = Vec::new();
    let mut offset = 10;

    for _ in 0..num_groups {
        // Encoded group: addr_family(1) + encoding_type(1) + reserved(1) + mask_len(1) + group(4)
        if offset + 8 > payload.len() {
            break;
        }
        let group = Ipv4Addr::new(
            payload[offset + 4],
            payload[offset + 5],
            payload[offset + 6],
            payload[offset + 7],
        );
        offset += 8;

        // Number of joined sources (2 bytes) + number of pruned sources (2 bytes)
        if offset + 4 > payload.len() {
            break;
        }
        let num_joins = u16::from_be_bytes([payload[offset], payload[offset + 1]]) as usize;
        let num_prunes = u16::from_be_bytes([payload[offset + 2], payload[offset + 3]]) as usize;
        offset += 4;

        // Parse joined sources
        for _ in 0..num_joins {
            // Encoded source: addr_family(1) + encoding_type(1) + flags(1) + mask_len(1) + source(4)
            if offset + 8 > payload.len() {
                break;
            }
            let flags = payload[offset + 2];
            let source = Ipv4Addr::new(
                payload[offset + 4],
                payload[offset + 5],
                payload[offset + 6],
                payload[offset + 7],
            );
            offset += 8;

            if let Some(entry) = classify_source_entry(flags, source, group) {
                joins.push(entry);
            }
        }

        // Parse pruned sources
        for _ in 0..num_prunes {
            if offset + 8 > payload.len() {
                break;
            }
            let flags = payload[offset + 2];
            let source = Ipv4Addr::new(
                payload[offset + 4],
                payload[offset + 5],
                payload[offset + 6],
                payload[offset + 7],
            );
            offset += 8;

            if let Some(entry) = classify_source_entry(flags, source, group) {
                prunes.push(entry);
            }
        }
    }

    Some(PimJoinPrune {
        upstream,
        joins,
        prunes,
        holdtime_secs: holdtime,
    })
}

// --- Client Handling ---

/// How long a client may take to send its command, and to read its reply.
const CLIENT_TIMEOUT: Duration = Duration::from_secs(10);

/// How many clients may be sending their command at one time. More clients
/// wait in the queue of the listener.
const MAX_CLIENTS_READING: usize = 64;

/// Read the command of a client.
///
/// This waits for the client, so it must not run in the supervisor's main
/// loop, which also restarts the workers.
async fn read_command(
    mut client_stream: tokio::net::UnixStream,
) -> Result<(tokio::net::UnixStream, crate::SupervisorCommand)> {
    use tokio::io::AsyncReadExt;

    // A request ends with its JSON value: a client may half-close after it,
    // or keep its write side open (a subscriber).
    let read = async {
        let mut buffer = Vec::new();
        loop {
            buffer.reserve(64 * 1024);
            let n = client_stream.read_buf(&mut buffer).await?;
            match serde_json::from_slice(&buffer) {
                Ok(command) => return anyhow::Ok(command),
                Err(e) if e.is_eof() && n > 0 => continue,
                Err(e) => return Err(e.into()),
            }
        }
    };
    let command = tokio::time::timeout(CLIENT_TIMEOUT, read)
        .await
        .map_err(|_| anyhow::anyhow!("no complete command within {CLIENT_TIMEOUT:?}"))??;
    Ok((client_stream, command))
}

/// Send the reply to a client and close the connection.
///
/// A reply can be larger than the socket buffer, so the wait for the client
/// to read it is in a task.
fn send_reply(mut client_stream: tokio::net::UnixStream, reply: &crate::Response) -> Result<()> {
    use tokio::io::AsyncWriteExt;

    let bytes = serde_json::to_vec(reply)?;
    tokio::spawn(async move {
        // An error means that the client did not wait.
        let _ = tokio::time::timeout(CLIENT_TIMEOUT, client_stream.write_all(&bytes)).await;
    });
    Ok(())
}

/// Send `ping` to each worker. Returns the reply for the client.
async fn ping_workers(streams: Vec<worker_manager::CmdStream>, ping: Arc<[u8]>) -> crate::Response {
    use crate::Response;

    let total = streams.len();
    let mut sends = tokio::task::JoinSet::new();
    for stream in streams {
        let ping = ping.clone();
        sends.spawn(async move {
            let mut stream = stream.lock().await;
            send_frame(&mut *stream, &ping).await
        });
    }
    let mut ready = 0;
    while let Some(sent) = sends.join_next().await {
        match sent {
            Ok(Ok(())) => ready += 1,
            Ok(Err(e)) => eprintln!("[PING] Failed to send ping to worker: {}", e),
            Err(e) => eprintln!("[PING] Task join error: {}", e),
        }
    }
    if ready == total {
        Response::Success(format!("pong: {ready}/{total} worker streams ready"))
    } else {
        Response::Error(format!("Only {ready}/{total} worker streams ready"))
    }
}

/// Carry out the command of a client on the control socket and reply.
///
/// This runs in the supervisor's main loop, one command at a time: it must
/// not wait for a client or for the reply of a worker.
#[allow(clippy::too_many_arguments)]
async fn handle_client(
    mut client_stream: tokio::net::UnixStream,
    command: crate::SupervisorCommand,
    worker_manager: Arc<Mutex<WorkerManager>>,
    master_rules: Arc<Mutex<HashMap<String, ForwardingRule>>>,
    global_min_level: Arc<std::sync::atomic::AtomicU8>,
    facility_min_levels: Arc<
        std::sync::RwLock<
            std::collections::HashMap<crate::logging::Facility, crate::logging::Severity>,
        >,
    >,
    startup_config_path: Option<PathBuf>,
    running_config: Arc<Mutex<RunningConfig>>,
    protocol_coordinator: Arc<Mutex<Option<ProtocolCoordinator>>>,
    logger: Logger,
) -> Result<()> {
    use crate::{Response, SupervisorCommand};
    use tokio::io::AsyncWriteExt;

    // Handle subscription requests specially (they need persistent connections)
    if let SupervisorCommand::Subscribe { events } = &command {
        let subscription_result: Option<(
            crate::SubscriptionId,
            Vec<crate::EventType>,
            tokio::sync::broadcast::Receiver<crate::ProtocolEventNotification>,
        )> = {
            let coordinator_guard = protocol_coordinator.lock().unwrap();
            if let Some(ref coordinator) = *coordinator_guard {
                if let Some(ref event_manager) = coordinator.state.event_manager {
                    let id = crate::SubscriptionId::new();
                    let rx = event_manager.subscribe();
                    Some((id, events.clone(), rx))
                } else {
                    None
                }
            } else {
                None
            }
        };

        if let Some((subscription_id, subscribed_events, mut event_rx)) = subscription_result {
            // Send subscription confirmation
            let response = Response::Subscribed {
                subscription_id: subscription_id.clone(),
                events: subscribed_events.clone(),
            };
            let response_bytes = serde_json::to_vec(&response)?;
            client_stream.write_all(&response_bytes).await?;
            client_stream.write_all(b"\n").await?; // Delimiter for streaming

            // Stream events from a task of its own: clients are handled
            // inline, and this runs until the subscriber goes away.
            let subscribed_set: std::collections::HashSet<_> =
                subscribed_events.into_iter().collect();
            tokio::spawn(async move {
                loop {
                    match event_rx.recv().await {
                        Ok(event) => {
                            // Only send events that match subscription
                            if subscribed_set.contains(&event.event_type()) {
                                let Ok(event_bytes) = serde_json::to_vec(&Response::Event(event))
                                else {
                                    continue;
                                };
                                if client_stream.write_all(&event_bytes).await.is_err()
                                    || client_stream.write_all(b"\n").await.is_err()
                                {
                                    break; // Client disconnected
                                }
                            }
                        }
                        Err(tokio::sync::broadcast::error::RecvError::Closed) => break,
                        Err(tokio::sync::broadcast::error::RecvError::Lagged(n)) => {
                            // Log lag but continue - subscriber missed some events
                            log_warning!(
                                logger,
                                Facility::Supervisor,
                                &format!("Event subscriber lagged by {} events", n)
                            );
                        }
                    }
                }
            });
            return Ok(());
        } else {
            // Event subscriptions not available
            let response = Response::Error("Event subscriptions not available".to_string());
            return send_reply(client_stream, &response);
        }
    }

    // Handle protocol-specific queries and mutations directly (need access to ProtocolCoordinator state)
    // These commands need real data from the protocol state machines
    let protocol_response: Option<Response> = {
        let mut coordinator_guard = protocol_coordinator.lock().unwrap();
        if let Some(ref mut coordinator) = *coordinator_guard {
            match &command {
                SupervisorCommand::GetPimNeighbors => {
                    let neighbors = coordinator.state.get_pim_neighbors();
                    Some(Response::PimNeighbors(neighbors))
                }
                SupervisorCommand::GetIgmpGroups => {
                    let groups = coordinator.state.get_igmp_groups();
                    Some(Response::IgmpGroups(groups))
                }
                SupervisorCommand::GetMroute => {
                    let routes = coordinator.state.get_mroute_entries();
                    Some(Response::Mroute(routes))
                }
                SupervisorCommand::GetMsdpPeers => {
                    let peers = coordinator.state.get_msdp_peers();
                    Some(Response::MsdpPeers(peers))
                }
                SupervisorCommand::GetMsdpSaCache => {
                    let sa_cache = coordinator.state.get_msdp_sa_cache();
                    Some(Response::MsdpSaCache(sa_cache))
                }
                SupervisorCommand::ListExternalNeighbors => {
                    let neighbors = coordinator.state.get_external_neighbors();
                    Some(Response::ExternalNeighbors(neighbors))
                }
                SupervisorCommand::GetRpfProvider => {
                    let provider = coordinator.state.pim_state.get_rpf_provider().clone();
                    let static_entries = coordinator.state.pim_state.static_rpf.len();
                    Some(Response::RpfProvider(crate::RpfProviderInfo {
                        provider,
                        static_entries,
                        cached_entries: 0, // No caching implemented yet
                    }))
                }
                SupervisorCommand::QueryRpf { source } => {
                    let rpf = coordinator.state.pim_state.lookup_rpf(*source).cloned();
                    Some(Response::RpfResult(rpf))
                }
                SupervisorCommand::ListRpfRoutes => {
                    let routes: Vec<crate::RpfRouteEntry> = coordinator
                        .state
                        .pim_state
                        .get_rpf_routes()
                        .into_iter()
                        .map(|(source, rpf)| crate::RpfRouteEntry {
                            source,
                            rpf: rpf.clone(),
                        })
                        .collect();
                    Some(Response::RpfRoutes(routes))
                }
                SupervisorCommand::GetControlPlaneConfig => {
                    let rpf_provider_str = match coordinator.state.pim_state.get_rpf_provider() {
                        crate::RpfProvider::Disabled => "disabled".to_string(),
                        crate::RpfProvider::Static => "static".to_string(),
                    };
                    Some(Response::ControlPlaneConfig {
                        rpf_provider: rpf_provider_str,
                        external_neighbors_enabled: true, // External neighbors are always accepted via API
                        event_buffer_size: coordinator.state.event_buffer_size(),
                    })
                }
                SupervisorCommand::AddExternalNeighbor { ref neighbor } => {
                    // Validate and add in one atomic operation
                    if coordinator.state.pim_state.add_external_neighbor(neighbor) {
                        log_info!(
                            logger,
                            Facility::Supervisor,
                            &format!(
                                "External PIM neighbor {} added on {}",
                                neighbor.address, neighbor.interface
                            )
                        );
                        // Emit event for external neighbor up
                        coordinator.state.emit_event(
                            crate::ProtocolEventNotification::PimNeighborChange {
                                interface: neighbor.interface.clone(),
                                neighbor: neighbor.address,
                                action: crate::NeighborAction::Up,
                                source: crate::NeighborSource::External {
                                    tag: neighbor.tag.clone(),
                                },
                                timestamp: unix_timestamp(),
                            },
                        );
                        Some(Response::Success(format!(
                            "External neighbor {} added on {}",
                            neighbor.address, neighbor.interface
                        )))
                    } else {
                        Some(Response::Error(format!(
                            "Interface {} not enabled for PIM. Enable PIM on the interface first.",
                            neighbor.interface
                        )))
                    }
                }
                SupervisorCommand::RemoveExternalNeighbor { address, interface } => {
                    // Remove in one atomic operation
                    if coordinator
                        .state
                        .pim_state
                        .remove_external_neighbor(*address, interface)
                    {
                        log_info!(
                            logger,
                            Facility::Supervisor,
                            &format!(
                                "External PIM neighbor {} removed from {}",
                                address, interface
                            )
                        );
                        // Emit event for external neighbor down
                        coordinator.state.emit_event(
                            crate::ProtocolEventNotification::PimNeighborChange {
                                interface: interface.clone(),
                                neighbor: *address,
                                action: crate::NeighborAction::Down,
                                source: crate::NeighborSource::External { tag: None },
                                timestamp: unix_timestamp(),
                            },
                        );
                        Some(Response::Success(format!(
                            "External neighbor {} removed from {}",
                            address, interface
                        )))
                    } else {
                        Some(Response::Error(format!(
                            "External neighbor {} not found on interface {}",
                            address, interface
                        )))
                    }
                }
                SupervisorCommand::ClearExternalNeighbors { ref interface } => {
                    // Clear in one atomic operation
                    let removed = coordinator
                        .state
                        .pim_state
                        .clear_external_neighbors(interface.as_deref());
                    let msg = match interface {
                        Some(iface) => {
                            format!("Cleared {} external neighbors from {}", removed, iface)
                        }
                        None => {
                            format!("Cleared {} external neighbors from all interfaces", removed)
                        }
                    };
                    log_info!(logger, Facility::Supervisor, &msg);
                    Some(Response::Success(msg))
                }
                SupervisorCommand::EnablePim {
                    ref interface,
                    dr_priority,
                } => {
                    // Check multicast capability
                    if let Err(e) = socket_helpers::check_multicast_capability(interface) {
                        log_warning!(
                            logger,
                            Facility::Supervisor,
                            &format!("PIM on {}: {}", interface, e)
                        );
                    }

                    // Look up interface IP
                    match get_interface_ipv4(interface) {
                        None => Some(Response::Error(format!(
                            "Interface {} not found or has no IPv4 address",
                            interface
                        ))),
                        Some(interface_ip) => {
                            // Create PIM interface config
                            let pim_config = if let Some(priority) = *dr_priority {
                                crate::protocols::pim::PimInterfaceConfig {
                                    dr_priority: priority,
                                    ..Default::default()
                                }
                            } else {
                                crate::protocols::pim::PimInterfaceConfig::default()
                            };

                            // Enable PIM on the interface
                            let timers = coordinator.state.pim_state.enable_interface(
                                interface,
                                interface_ip,
                                pim_config,
                            );

                            // Schedule the returned timers (Hello timer)
                            if let Some(ref timer_tx) = coordinator.state.timer_tx {
                                for timer in timers {
                                    if let Err(e) = timer_tx.try_send(timer) {
                                        log_warning!(
                                            logger,
                                            Facility::Supervisor,
                                            &format!("Failed to schedule PIM timer: {}", e)
                                        );
                                    }
                                }
                            }

                            // Ensure PIM socket exists and join multicast on this interface
                            coordinator.state.pim_enabled = true;
                            let need_pim_socket = coordinator.state.pim_socket.is_none();
                            if need_pim_socket {
                                if let Err(e) = coordinator.state.create_pim_socket() {
                                    log_error!(
                                        logger,
                                        Facility::Supervisor,
                                        &format!("Failed to create PIM socket: {}", e)
                                    );
                                }
                            }

                            // Also create IGMP socket for source detection
                            // The AF_PACKET recv socket is needed for detecting local sources
                            // which triggers MSDP SA origination
                            let need_source_detect_socket =
                                coordinator.state.igmp_recv_socket.is_none();
                            if need_source_detect_socket {
                                if let Err(e) = coordinator.state.create_igmp_socket() {
                                    log_error!(
                                        logger,
                                        Facility::Supervisor,
                                        &format!("Failed to create source detection socket: {}", e)
                                    );
                                }
                            }

                            // Restart receiver loop to include PIM socket
                            // (this handles both initial spawn and restart after IGMP-only)
                            coordinator.state.restart_receiver_loop();
                            if let Err(e) =
                                coordinator.state.join_pim_multicast_on_interface(interface)
                            {
                                log_warning!(
                                    logger,
                                    Facility::Supervisor,
                                    &format!("Failed to join PIM multicast on {}: {} (may already be joined)", interface, e)
                                );
                            }

                            log_info!(
                                logger,
                                Facility::Supervisor,
                                &format!(
                                    "PIM enabled on interface {} (IP: {}, DR priority: {:?})",
                                    interface, interface_ip, dr_priority
                                )
                            );
                            Some(Response::Success(format!(
                                "PIM enabled on {} (IP: {}, DR priority: {})",
                                interface,
                                interface_ip,
                                dr_priority.unwrap_or(1)
                            )))
                        }
                    }
                }
                SupervisorCommand::DisablePim { ref interface } => {
                    // Disable PIM on the interface
                    coordinator.state.pim_state.disable_interface(interface);
                    log_info!(
                        logger,
                        Facility::Supervisor,
                        &format!("PIM disabled on interface {}", interface)
                    );
                    Some(Response::Success(format!("PIM disabled on {}", interface)))
                }
                SupervisorCommand::SetRpAddress { address } => {
                    // Validate address is unicast
                    if address.is_multicast() {
                        Some(Response::Error("RP address must be unicast".to_string()))
                    } else {
                        // Set this router's RP address
                        coordinator.state.pim_state.config.rp_address = Some(*address);
                        log_info!(
                            logger,
                            Facility::Supervisor,
                            &format!(
                                "This router is now an RP at address {} (MSDP SA origination enabled)",
                                address
                            )
                        );
                        Some(Response::Success(format!(
                            "RP address set to {}. This router will originate MSDP SA messages for directly-connected sources.",
                            address
                        )))
                    }
                }
                SupervisorCommand::SetStaticRp {
                    ref group_prefix,
                    rp_address,
                } => {
                    // Validate RP address is unicast
                    if rp_address.is_multicast() {
                        Some(Response::Error("RP address must be unicast".to_string()))
                    } else {
                        // Parse group prefix to get base address
                        match parse_group_prefix(group_prefix) {
                            Err(e) => Some(Response::Error(format!("Invalid group prefix: {}", e))),
                            Ok((group, prefix_len)) => {
                                // Set the static RP mapping
                                coordinator.state.pim_state.config.set_static_rp(
                                    group,
                                    prefix_len,
                                    *rp_address,
                                );
                                log_info!(
                                    logger,
                                    Facility::Supervisor,
                                    &format!(
                                        "Static RP {} configured for group prefix {}",
                                        rp_address, group_prefix
                                    )
                                );
                                Some(Response::Success(format!(
                                    "Static RP {} set for group prefix {}",
                                    rp_address, group_prefix
                                )))
                            }
                        }
                    }
                }
                SupervisorCommand::EnableIgmpQuerier { ref interface } => {
                    // Check multicast capability
                    if let Err(e) = socket_helpers::check_multicast_capability(interface) {
                        log_warning!(
                            logger,
                            Facility::Supervisor,
                            &format!("IGMP on {}: {}", interface, e)
                        );
                    }

                    // Look up interface IP
                    match get_interface_ipv4(interface) {
                        None => Some(Response::Error(format!(
                            "Interface {} not found or has no IPv4 address",
                            interface
                        ))),
                        Some(interface_ip) => {
                            // Create IGMP interface state
                            let igmp_config = crate::protocols::igmp::IgmpConfig::default();
                            let state = crate::protocols::igmp::InterfaceIgmpState::new(
                                interface.clone(),
                                interface_ip,
                                igmp_config,
                            );
                            coordinator
                                .state
                                .igmp_state
                                .insert(interface.clone(), state);

                            // Schedule initial General Query timer
                            if let Some(ref timer_tx) = coordinator.state.timer_tx {
                                let timer = crate::protocols::TimerRequest {
                                    timer_type: crate::protocols::TimerType::IgmpGeneralQuery {
                                        interface: interface.clone(),
                                    },
                                    fire_at: std::time::Instant::now(),
                                    replace_existing: true,
                                };
                                if let Err(e) = timer_tx.try_send(timer) {
                                    log_warning!(
                                        logger,
                                        Facility::Supervisor,
                                        &format!("Failed to schedule IGMP timer: {}", e)
                                    );
                                }
                            }

                            // Ensure IGMP socket exists
                            coordinator.state.igmp_enabled = true;
                            let need_socket = coordinator.state.igmp_recv_socket.is_none();
                            if need_socket {
                                if let Err(e) = coordinator.state.create_igmp_socket() {
                                    log_error!(
                                        logger,
                                        Facility::Supervisor,
                                        &format!("Failed to create IGMP socket: {}", e)
                                    );
                                }
                            }
                            // Restart receiver loop to include IGMP socket
                            // (this handles both initial spawn and restart after PIM-only)
                            coordinator.state.restart_receiver_loop();

                            // Enable ALLMULTI and join IGMPv3 all-routers on this interface
                            if let Err(e) =
                                coordinator.state.enable_allmulti_on_interface(interface)
                            {
                                log_warning!(
                                    logger,
                                    Facility::Supervisor,
                                    &format!("Failed to enable ALLMULTI on {}: {}", interface, e)
                                );
                            }
                            if let Err(e) = coordinator.state.join_igmp_v3_all_routers(interface) {
                                log_warning!(
                                    logger,
                                    Facility::Supervisor,
                                    &format!(
                                        "Failed to join IGMPv3 all-routers on {}: {} (may already be joined)",
                                        interface, e
                                    )
                                );
                            }

                            log_info!(
                                logger,
                                Facility::Supervisor,
                                &format!(
                                    "IGMP querier enabled on interface {} (IP: {})",
                                    interface, interface_ip
                                )
                            );
                            Some(Response::Success(format!(
                                "IGMP querier enabled on {} (IP: {})",
                                interface, interface_ip
                            )))
                        }
                    }
                }
                SupervisorCommand::DisableIgmpQuerier { ref interface } => {
                    // Remove IGMP state for the interface
                    coordinator.state.igmp_state.remove(interface);
                    log_info!(
                        logger,
                        Facility::Supervisor,
                        &format!("IGMP querier disabled on interface {}", interface)
                    );
                    Some(Response::Success(format!(
                        "IGMP querier disabled on {}",
                        interface
                    )))
                }
                _ => None,
            }
        } else {
            None
        }
    };

    // If we handled a protocol query, return early
    if let Some(resp) = protocol_response {
        if matches!(resp, Response::Success(_)) {
            running_config.lock().unwrap().apply(&command);
        }
        return send_reply(client_stream, &resp);
    }

    // Get worker info and stats from WorkerManager (locked access)
    let (worker_info, worker_stats_arc) = {
        let manager = worker_manager.lock().unwrap();
        (manager.get_worker_info(), manager.worker_stats.clone())
    };

    // Create a temporary HashMap for handle_supervisor_command (to keep it pure)
    let worker_map_temp = Mutex::new(
        worker_info
            .iter()
            .map(|w| (w.pid, w.clone()))
            .collect::<HashMap<u32, crate::WorkerInfo>>(),
    );

    // Use the extracted, testable command handler
    let request = command.clone();
    let (mut response, action) = handle_supervisor_command(
        command,
        &master_rules,
        &worker_map_temp,
        &global_min_level,
        &facility_min_levels,
        &worker_stats_arc,
        startup_config_path.as_ref(),
        Some(&running_config.lock().unwrap()),
    );
    if let crate::Response::Workers(workers) = &mut response {
        // The map above has one entry for each PID, and each worker that waits
        // for its start has PID 0: show all of them.
        *workers = worker_info;
        workers.sort_by(|a, b| (&a.interface, a.core_id).cmp(&(&b.interface, b.core_id)));
    }

    // Log ruleset hash for drift detection if rules changed
    if matches!(
        action,
        CommandAction::BroadcastToDataPlane(_)
            | CommandAction::EnsureWorkersAndAddRule { .. }
            | CommandAction::EnsureWorkersAndSyncAll
    ) {
        refresh_mrib_static_rules(&master_rules, &protocol_coordinator);

        let ruleset_hash = {
            let rules = master_rules.lock().unwrap();
            crate::compute_ruleset_hash(rules.values())
        };
        let rule_count = master_rules.lock().unwrap().len();

        // Get logger from worker_manager
        let logger = {
            let manager = worker_manager.lock().unwrap();
            manager.logger.clone()
        };

        log_info!(
            logger,
            Facility::Supervisor,
            &format!(
                "Ruleset updated: hash={:016x} rule_count={}",
                ruleset_hash, rule_count
            )
        );
    }

    // Handle async actions BEFORE sending response for Ping
    let mut final_response = response;
    match action {
        CommandAction::None => {
            // Nothing to do
        }
        CommandAction::BroadcastToDataPlane(relay_cmd) => {
            let is_ping = matches!(relay_cmd, RelayCommand::Ping);
            let is_sync_rules = matches!(relay_cmd, RelayCommand::SyncRules(_));

            if is_sync_rules {
                // For SyncRules, filter rules by interface before sending to each worker
                // Move rules out of relay_cmd to avoid clone (relay_cmd not used after this)
                let all_rules = if let RelayCommand::SyncRules(rules) = relay_cmd {
                    rules
                } else {
                    vec![]
                };
                spawn_sync_all_workers(all_rules, &worker_manager, &logger);
            } else {
                // For non-SyncRules commands, broadcast same command to all workers
                // Encode once; each task shares the frame
                let cmd_bytes = frame(&serde_json::to_vec(&relay_cmd)?)?;

                // Get cmd stream pairs from WorkerManager
                let stream_pairs = {
                    let manager = worker_manager.lock().unwrap();
                    manager.get_all_dp_cmd_streams()
                };

                if is_ping {
                    // In a task, as for a new rule: a worker can be slow.
                    tokio::spawn(async move {
                        let reply = ping_workers(stream_pairs, cmd_bytes).await;
                        let _ = send_reply(client_stream, &reply);
                    });
                    return Ok(());
                } else {
                    if matches!(relay_cmd, RelayCommand::RemoveRule { .. }) {
                        let rules = full_rule_set(&master_rules, &protocol_coordinator);
                        worker_manager.lock().unwrap().prune_decap_listeners(&rules);
                    }
                    // For non-ping, non-SyncRules commands, fire and forget
                    for ingress_stream in stream_pairs {
                        let cmd_bytes_clone = cmd_bytes.clone();
                        tokio::spawn(async move {
                            let mut stream = ingress_stream.lock().await;
                            let _ = send_frame(&mut *stream, &cmd_bytes_clone).await;
                        });
                    }
                }
            }
        }
        CommandAction::EnsureWorkersAndAddRule { rule, is_pinned } => {
            // Spawn workers synchronously — this is a one-time operation per interface
            // (no backoff sleep) so brief blocking is acceptable for correctness.
            ensure_interface_workers(&rule.input_interface, is_pinned, &worker_manager, &logger)
                .await;

            // The reply waits for the workers. The main loop handles clients
            // one by one and restarts workers, so the wait is in a task.
            tokio::spawn(async move {
                let reply = activate_rule(
                    rule,
                    final_response,
                    &master_rules,
                    &protocol_coordinator,
                    &worker_manager,
                )
                .await;
                let _ = send_reply(client_stream, &reply);
            });
            return Ok(());
        }
        CommandAction::EnsureWorkersAndSyncAll => {
            let rules = full_rule_set(&master_rules, &protocol_coordinator);
            let interfaces: std::collections::BTreeSet<&str> =
                rules.iter().map(|r| r.input_interface.as_str()).collect();
            for interface in interfaces {
                ensure_interface_workers(interface, false, &worker_manager, &logger).await;
            }
            // In a task, as for a new rule.
            tokio::spawn(async move {
                let reply = activate_rule_set(
                    final_response,
                    &master_rules,
                    &protocol_coordinator,
                    &worker_manager,
                )
                .await;
                let _ = send_reply(client_stream, &reply);
            });
            return Ok(());
        }
        CommandAction::AddMsdpPeer {
            address,
            description,
            mesh_group,
            default_peer,
        } => {
            // First, check if MSDP TCP needs to be initialized
            let needs_msdp_tcp = {
                let coordinator_guard = protocol_coordinator.lock().unwrap();
                if let Some(ref coordinator) = *coordinator_guard {
                    coordinator.state.msdp_tcp_tx.is_none()
                } else {
                    false
                }
            };

            // Initialize MSDP TCP if needed (must be done outside the lock since it's async)
            if needs_msdp_tcp {
                let event_tx = {
                    let coordinator_guard = protocol_coordinator.lock().unwrap();
                    coordinator_guard.as_ref().and_then(|c| {
                        c.state
                            .event_tx
                            .clone()
                            .map(|tx| (tx, c.state.msdp_state.configured_peers()))
                    })
                };

                if let Some((event_tx, configured_peers)) = event_tx {
                    // Find local address that can reach the peer
                    let local_addr = get_source_addr_for_dest(address)
                        .unwrap_or_else(|| get_interface_ipv4("lo").unwrap_or(Ipv4Addr::LOCALHOST));

                    match crate::protocols::msdp_tcp::start_msdp_tcp(
                        local_addr,
                        configured_peers,
                        event_tx,
                    )
                    .await
                    {
                        Ok((tcp_cmd_tx, listener_task, runner_task)) => {
                            // Store the command channel
                            {
                                let mut coordinator_guard = protocol_coordinator.lock().unwrap();
                                if let Some(ref mut coordinator) = *coordinator_guard {
                                    coordinator.state.msdp_tcp_tx = Some(tcp_cmd_tx);
                                    coordinator.state.msdp_enabled = true;
                                }
                            }

                            // Spawn MSDP TCP tasks
                            tokio::spawn(async move {
                                listener_task.await;
                            });
                            tokio::spawn(async move {
                                runner_task.await;
                            });

                            log_info!(
                                logger,
                                Facility::Supervisor,
                                &format!("MSDP TCP subsystem initialized on {}:639", local_addr)
                            );
                        }
                        Err(e) => {
                            log_warning!(
                                logger,
                                Facility::Supervisor,
                                &format!("Failed to initialize MSDP TCP: {}", e)
                            );
                        }
                    }
                } else {
                    log_warning!(
                        logger,
                        Facility::Supervisor,
                        "Cannot initialize MSDP TCP: event_tx not available"
                    );
                }
            }

            // Now add the peer
            let mut coordinator_guard = protocol_coordinator.lock().unwrap();
            if let Some(ref mut coordinator) = *coordinator_guard {
                use crate::protocols::msdp::MsdpPeerConfig;

                // Enable MSDP in the state config (required for add_peer to schedule timers)
                coordinator.state.msdp_state.config.enabled = true;

                let peer_config = MsdpPeerConfig {
                    address,
                    description: description.clone(),
                    mesh_group,
                    default_peer,
                    keepalive_interval: coordinator.state.msdp_state.config.keepalive_interval,
                    hold_time: coordinator.state.msdp_state.config.hold_time,
                };
                let timers = coordinator.state.msdp_state.add_peer(peer_config);

                // Schedule connection timers
                for timer in timers {
                    if let Err(e) = coordinator.timer_tx.try_send(timer) {
                        log_warning!(
                            logger,
                            Facility::Supervisor,
                            &format!("Failed to schedule MSDP timer: {}", e)
                        );
                    }
                }

                log_info!(
                    logger,
                    Facility::Supervisor,
                    &format!(
                        "MSDP peer {} added{}",
                        address,
                        description
                            .as_ref()
                            .map(|d| format!(" ({})", d))
                            .unwrap_or_default()
                    )
                );
            }
        }
        CommandAction::RemoveMsdpPeer { address } => {
            let mut coordinator_guard = protocol_coordinator.lock().unwrap();
            if let Some(ref mut coordinator) = *coordinator_guard {
                coordinator.state.remove_msdp_peer(address);
                log_info!(
                    logger,
                    Facility::Supervisor,
                    &format!("MSDP peer {} removed", address)
                );
            }
        }
        CommandAction::ClearMsdpSaCache => {
            let mut coordinator_guard = protocol_coordinator.lock().unwrap();
            if let Some(ref mut coordinator) = *coordinator_guard {
                coordinator.state.msdp_state.sa_cache.clear();
                log_info!(logger, Facility::Supervisor, "MSDP SA cache cleared");
            }
        }
        CommandAction::AddExternalNeighbor { neighbor } => {
            let mut coordinator_guard = protocol_coordinator.lock().unwrap();
            if let Some(ref mut coordinator) = *coordinator_guard {
                if coordinator.state.pim_state.add_external_neighbor(&neighbor) {
                    log_info!(
                        logger,
                        Facility::Supervisor,
                        &format!(
                            "External PIM neighbor {} added on {}",
                            neighbor.address, neighbor.interface
                        )
                    );
                    // Emit event for external neighbor up
                    coordinator.state.emit_event(
                        crate::ProtocolEventNotification::PimNeighborChange {
                            interface: neighbor.interface.clone(),
                            neighbor: neighbor.address,
                            action: crate::NeighborAction::Up,
                            source: crate::NeighborSource::External {
                                tag: neighbor.tag.clone(),
                            },
                            timestamp: unix_timestamp(),
                        },
                    );
                } else {
                    log_warning!(
                        logger,
                        Facility::Supervisor,
                        &format!(
                            "Failed to add external neighbor {}: interface {} not enabled for PIM",
                            neighbor.address, neighbor.interface
                        )
                    );
                    final_response = Response::Error(format!(
                        "Interface {} not enabled for PIM",
                        neighbor.interface
                    ));
                }
            }
        }
        CommandAction::RemoveExternalNeighbor { address, interface } => {
            let mut coordinator_guard = protocol_coordinator.lock().unwrap();
            if let Some(ref mut coordinator) = *coordinator_guard {
                if coordinator
                    .state
                    .pim_state
                    .remove_external_neighbor(address, &interface)
                {
                    log_info!(
                        logger,
                        Facility::Supervisor,
                        &format!(
                            "External PIM neighbor {} removed from {}",
                            address, interface
                        )
                    );
                    // Emit event for external neighbor down
                    coordinator.state.emit_event(
                        crate::ProtocolEventNotification::PimNeighborChange {
                            interface: interface.clone(),
                            neighbor: address,
                            action: crate::NeighborAction::Down,
                            source: crate::NeighborSource::External { tag: None },
                            timestamp: unix_timestamp(),
                        },
                    );
                } else {
                    log_warning!(
                        logger,
                        Facility::Supervisor,
                        &format!(
                            "External neighbor {} not found on {} (or not external)",
                            address, interface
                        )
                    );
                    final_response = Response::Error(format!(
                        "External neighbor {} not found on {}",
                        address, interface
                    ));
                }
            }
        }
        CommandAction::ClearExternalNeighbors { interface } => {
            let mut coordinator_guard = protocol_coordinator.lock().unwrap();
            if let Some(ref mut coordinator) = *coordinator_guard {
                let count = coordinator
                    .state
                    .pim_state
                    .clear_external_neighbors(interface.as_deref());
                log_info!(
                    logger,
                    Facility::Supervisor,
                    &format!(
                        "Cleared {} external PIM neighbor(s){}",
                        count,
                        interface
                            .as_ref()
                            .map(|i| format!(" from {}", i))
                            .unwrap_or_default()
                    )
                );
            }
        }
        CommandAction::SetRpfProvider { provider } => {
            let mut coordinator_guard = protocol_coordinator.lock().unwrap();
            if let Some(ref mut coordinator) = *coordinator_guard {
                coordinator
                    .state
                    .pim_state
                    .set_rpf_provider(provider.clone());
                log_info!(
                    logger,
                    Facility::Supervisor,
                    &format!("RPF provider set to {}", provider)
                );
            }
        }
        CommandAction::AddRpfRoute { source, rpf } => {
            let mut coordinator_guard = protocol_coordinator.lock().unwrap();
            if let Some(ref mut coordinator) = *coordinator_guard {
                coordinator
                    .state
                    .pim_state
                    .add_rpf_route(source, rpf.clone());
                log_info!(
                    logger,
                    Facility::Supervisor,
                    &format!(
                        "Static RPF route added for {} via {}",
                        source, rpf.upstream_interface
                    )
                );
            }
        }
        CommandAction::RemoveRpfRoute { source } => {
            let mut coordinator_guard = protocol_coordinator.lock().unwrap();
            if let Some(ref mut coordinator) = *coordinator_guard {
                if coordinator.state.pim_state.remove_rpf_route(source) {
                    log_info!(
                        logger,
                        Facility::Supervisor,
                        &format!("Static RPF route removed for {}", source)
                    );
                } else {
                    log_warning!(
                        logger,
                        Facility::Supervisor,
                        &format!("Static RPF route not found for {}", source)
                    );
                    final_response =
                        Response::Error(format!("Static RPF route not found for {}", source));
                }
            }
        }
        CommandAction::ClearRpfRoutes => {
            let mut coordinator_guard = protocol_coordinator.lock().unwrap();
            if let Some(ref mut coordinator) = *coordinator_guard {
                let count = coordinator.state.pim_state.clear_rpf_routes();
                log_info!(
                    logger,
                    Facility::Supervisor,
                    &format!("Cleared {} static RPF route(s)", count)
                );
            }
        }
    }

    if matches!(final_response, Response::Success(_)) {
        running_config.lock().unwrap().apply(&request);
    }

    send_reply(client_stream, &final_response)
}

// --- Supervisor Core Logic ---

#[allow(clippy::too_many_arguments)]
pub async fn run(
    _interface: &str, // Unused: workers spawn lazily when rules are added
    control_socket_path: PathBuf,
    master_rules: Arc<Mutex<HashMap<String, ForwardingRule>>>,
    num_workers: Option<usize>,
    startup_config: Option<Config>,
    startup_config_path: Option<PathBuf>,
    mut shutdown_rx: tokio::sync::oneshot::Receiver<()>,
) -> Result<()> {
    // --num-workers sets the number of workers for each interface that the
    // startup configuration names and does not pin. The default is one: see
    // developer_docs/decisions/002_one_worker_per_interface.md. An interface
    // with a `pinning` entry gets one worker per listed core. An interface
    // that a runtime rule names first gets one worker.
    let detected_cores = std::thread::available_parallelism()
        .map(|n| n.get())
        .unwrap_or(1);
    let num_cores = num_workers.unwrap_or(1);

    // Initialize logging early (before spawning workers)
    let supervisor_ringbuffer = Arc::new(MPSCRingBuffer::new(Facility::Supervisor.buffer_size()));

    // Initialize log-level filtering (default: Info)
    let global_min_level = Arc::new(std::sync::atomic::AtomicU8::new(
        crate::logging::Severity::Info as u8,
    ));
    let facility_min_levels = Arc::new(std::sync::RwLock::new(std::collections::HashMap::new()));

    let supervisor_logger = Logger::from_mpsc(
        Arc::clone(&supervisor_ringbuffer),
        Arc::clone(&global_min_level),
        Arc::clone(&facility_min_levels),
    );
    let ringbuffers_for_consumer = vec![(Facility::Supervisor, Arc::clone(&supervisor_ringbuffer))];
    let _log_consumer_handle = tokio::spawn(async move {
        AsyncConsumer::stderr(ringbuffers_for_consumer).run().await;
    });

    // Start netlink monitor for real-time interface change detection (H3.4)
    // This refreshes the interface cache immediately when interfaces change,
    // rather than waiting for the TTL to expire. The channel enables immediate
    // retry of pending worker spawns when interfaces come up.
    let (_netlink_monitor_handle, mut netlink_rx) =
        netlink_monitor::spawn_netlink_monitor(supervisor_logger.clone());
    let mut link_log = link_log::LinkLog::default();

    log_debug!(
        supervisor_logger,
        Facility::Supervisor,
        &format!(
            "Detected {} CPU cores, {} workers per interface",
            detected_cores, num_cores
        )
    );

    // Set up control socket for client connections
    if control_socket_path.exists() {
        std::fs::remove_file(&control_socket_path)?;
    }
    let listener = {
        let std_listener = std::os::unix::net::UnixListener::bind(&control_socket_path)?;
        std_listener.set_nonblocking(true)?;
        tokio::net::UnixListener::from_std(std_listener)?
    };
    log_info!(
        supervisor_logger,
        Facility::Supervisor,
        &format!("Control socket listening on {:?}", control_socket_path)
    );

    // Extract pinning configuration from startup config (if provided)
    let pinning = startup_config
        .as_ref()
        .map(|c| c.pinning.clone())
        .unwrap_or_default();

    // Initialize WorkerManager and wrap it in Arc<Mutex<>>
    let worker_manager = {
        let mut manager = WorkerManager::new(num_cores, supervisor_logger.clone(), pinning);

        // Spawn workers for all interfaces from config (if provided)
        // Otherwise fall back to default interface from CLI
        if let Some(ref config) = startup_config {
            let interfaces = config.get_interfaces();
            if !interfaces.is_empty() {
                log_info!(
                    supervisor_logger,
                    Facility::Supervisor,
                    &format!(
                        "Starting workers for {} interface(s) from config: {:?}",
                        interfaces.len(),
                        interfaces
                    )
                );
                for iface in interfaces {
                    manager.ensure_workers_for_interface(&iface, true).await?;
                }
            } else {
                // Config provided but no rules - wait for rules to be added dynamically
                log_info!(
                    supervisor_logger,
                    Facility::Supervisor,
                    "No rules in config, workers will spawn when rules are added"
                );
            }
        } else {
            // No config - wait for rules to be added dynamically
            log_info!(
                supervisor_logger,
                Facility::Supervisor,
                "No config provided, workers will spawn when rules are added"
            );
        }

        // Send initial ruleset sync to all data plane workers
        // This ensures workers start with the same ruleset as the supervisor
        // Rules are filtered per-interface so each worker only receives rules for its interface
        let rules_snapshot: Vec<ForwardingRule> = {
            let rules = master_rules.lock().unwrap();
            rules.values().cloned().collect()
        };

        if !rules_snapshot.is_empty() {
            log_info!(
                supervisor_logger,
                Facility::Supervisor,
                &format!(
                    "Sending initial ruleset sync ({} total rules) to data plane workers (per-interface filtered)",
                    rules_snapshot.len()
                )
            );

            // Get streams with interface info for per-interface filtering
            let stream_pairs_with_iface = manager.get_all_dp_cmd_streams_with_interface();
            for (interface, ingress_stream) in stream_pairs_with_iface {
                // Filter rules to only include those matching this worker's input interface
                let interface_rules: Vec<ForwardingRule> = rules_snapshot
                    .iter()
                    .filter(|r| r.input_interface == interface)
                    .cloned()
                    .collect();

                let listeners = manager.decap_listeners_for(&interface, &interface_rules);
                if let Err(e) = sync_worker(
                    &ingress_stream,
                    listeners,
                    interface_rules,
                    WORKER_REPLY_TIMEOUT,
                )
                .await
                {
                    log_warning!(
                        supervisor_logger,
                        Facility::Supervisor,
                        &format!("Initial sync failed for {}: {}", interface, e)
                    );
                }
            }
        } else {
            log_info!(
                supervisor_logger,
                Facility::Supervisor,
                "No rules to sync on startup (empty ruleset)"
            );
        }

        Arc::new(Mutex::new(manager))
    };

    // Initialize protocol subsystem if PIM, IGMP, or MSDP is configured
    // Wrap in Arc<Mutex<>> so it can be shared with handle_client and event processing
    let protocol_coordinator: Arc<Mutex<Option<ProtocolCoordinator>>> = Arc::new(Mutex::new(None));

    if let Some(ref config) = startup_config {
        let pim_enabled = config.pim.as_ref().map(|p| p.enabled).unwrap_or(false);
        let igmp_enabled = config
            .igmp
            .as_ref()
            .map(|i| !i.querier_interfaces.is_empty())
            .unwrap_or(false);
        let msdp_enabled = config.msdp.as_ref().map(|m| m.enabled).unwrap_or(false);

        if pim_enabled || igmp_enabled || msdp_enabled {
            log_info!(
                supervisor_logger,
                Facility::Supervisor,
                &format!(
                    "Initializing protocol subsystem (PIM: {}, IGMP: {}, MSDP: {})",
                    pim_enabled, igmp_enabled, msdp_enabled
                )
            );

            match initialize_protocol_subsystem(config, supervisor_logger.clone()) {
                Ok((mut coordinator, receiver_task, timer_task)) => {
                    // Spawn protocol background tasks
                    // Store the handle so we can abort it on restart
                    let receiver_handle = tokio::spawn(async move {
                        receiver_task.await;
                    });
                    coordinator.state.receiver_loop_handle = Some(receiver_handle);
                    tokio::spawn(async move {
                        timer_task.await;
                    });

                    // Initialize MSDP TCP if enabled
                    if msdp_enabled {
                        if let Some(msdp_config) = &config.msdp {
                            let local_addr = msdp_config.local_address.unwrap_or_else(|| {
                                // Try to find a suitable local address
                                get_interface_ipv4("lo").unwrap_or(Ipv4Addr::LOCALHOST)
                            });

                            // Create event channel for MSDP TCP
                            let msdp_event_tx = coordinator.event_tx_clone();

                            match crate::protocols::msdp_tcp::start_msdp_tcp(
                                local_addr,
                                coordinator.state.msdp_state.configured_peers(),
                                msdp_event_tx,
                            )
                            .await
                            {
                                Ok((tcp_cmd_tx, listener_task, runner_task)) => {
                                    // Store the command channel in protocol state
                                    coordinator.state.msdp_tcp_tx = Some(tcp_cmd_tx);

                                    // Spawn MSDP TCP tasks
                                    tokio::spawn(async move {
                                        listener_task.await;
                                    });
                                    tokio::spawn(async move {
                                        runner_task.await;
                                    });

                                    log_info!(
                                        supervisor_logger,
                                        Facility::Supervisor,
                                        &format!(
                                            "MSDP TCP subsystem initialized on {}:639",
                                            local_addr
                                        )
                                    );
                                }
                                Err(e) => {
                                    log_warning!(
                                        supervisor_logger,
                                        Facility::Supervisor,
                                        &format!("Failed to initialize MSDP TCP: {}", e)
                                    );
                                }
                            }
                        }
                    }

                    // Store coordinator in the shared Arc<Mutex<>>
                    *protocol_coordinator.lock().unwrap() = Some(coordinator);

                    log_info!(
                        supervisor_logger,
                        Facility::Supervisor,
                        "Protocol subsystem initialized successfully"
                    );
                }
                Err(e) => {
                    log_warning!(
                        supervisor_logger,
                        Facility::Supervisor,
                        &format!("Failed to initialize protocol subsystem: {}", e)
                    );
                }
            }
        }
    }

    // If no protocol subsystem was created from config, create a minimal one
    // This allows CLI commands like `pim enable` to work without a config file
    if protocol_coordinator.lock().unwrap().is_none() {
        log_info!(
            supervisor_logger,
            Facility::Supervisor,
            "Initializing minimal protocol subsystem for CLI commands"
        );

        // Create a minimal empty config
        let empty_config = Config {
            rules: vec![],
            pinning: std::collections::HashMap::new(),
            pim: None,
            igmp: None,
            msdp: None,
            control_plane: None,
            multicast_ttl: None,
            join_groups: None,
        };

        match initialize_protocol_subsystem(&empty_config, supervisor_logger.clone()) {
            Ok((mut coordinator, receiver_task, timer_task)) => {
                // Spawn protocol background tasks
                // Store the handle so we can abort it on restart
                let receiver_handle = tokio::spawn(async move {
                    receiver_task.await;
                });
                coordinator.state.receiver_loop_handle = Some(receiver_handle);
                tokio::spawn(async move {
                    timer_task.await;
                });

                // Store coordinator
                *protocol_coordinator.lock().unwrap() = Some(coordinator);

                log_info!(
                    supervisor_logger,
                    Facility::Supervisor,
                    "Minimal protocol subsystem initialized"
                );
            }
            Err(e) => {
                log_warning!(
                    supervisor_logger,
                    Facility::Supervisor,
                    &format!("Failed to initialize minimal protocol subsystem: {}", e)
                );
            }
        }
    }

    // The memberships for the input groups of the rules, unless the startup
    // file says no. `joins_due`: a command or a link event may have changed
    // what the rules need. The protocol tick then updates the memberships, so
    // that many commands in a row cause one update.
    let join_groups = startup_config.as_ref().and_then(|c| c.join_groups);
    let mut group_joins = join_groups
        .unwrap_or(true)
        .then(group_join::GroupJoins::default);
    let mut joins_due = true;
    let mut join_failure = None;

    let running_config = Arc::new(Mutex::new(RunningConfig::new(startup_config)));

    // Create interval timers outside the loop so they persist across iterations
    // Using tokio::time::interval instead of sleep ensures the timer isn't reset
    // when other select! branches complete (critical bug fix!)
    let mut health_check_interval = tokio::time::interval(Duration::from_millis(250));
    // Wakes the health check when a worker exits, before the next tick
    let mut child_exit = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::child())?;
    let periodic_sync_secs = std::env::var("MCR_PERIODIC_SYNC_SECS")
        .ok()
        .and_then(|v| v.parse::<u64>().ok())
        .unwrap_or(PERIODIC_SYNC_INTERVAL_SECS);
    let mut periodic_sync_interval = tokio::time::interval(Duration::from_secs(periodic_sync_secs));
    // Protocol event processing interval (100ms - fast enough for responsive routing)
    let mut protocol_event_interval = tokio::time::interval(Duration::from_millis(100));
    // A sync that finds no worker is retried every protocol tick; it is
    // reported once, not per tick, until a sync succeeds.
    let mut unsynced_reported = false;

    // The clients that have not sent their whole command yet
    let mut clients_reading = tokio::task::JoinSet::new();

    // Main supervisor loop
    loop {
        tokio::select! {
            // Shutdown signal received
            _ = &mut shutdown_rx => {
                let workers = worker_manager.lock().unwrap().take_workers_for_shutdown();
                worker_manager::shutdown_workers(
                    workers,
                    Duration::from_secs(SHUTDOWN_TIMEOUT_SECS),
                    &supervisor_logger,
                )
                .await;
                break;
            }

            // New client connection: a task reads its command
            Ok((client_stream, _)) = listener.accept(), if clients_reading.len() < MAX_CLIENTS_READING => {
                clients_reading.spawn(read_command(client_stream));
            }

            // A client sent its command. Commands are carried out here, one by
            // one, so that they do not change the rules at the same time.
            Some(read) = clients_reading.join_next() => {
                joins_due = true;
                let handled = match read {
                    Ok(Ok((client_stream, command))) => {
                        handle_client(
                            client_stream,
                            command,
                            Arc::clone(&worker_manager),
                            Arc::clone(&master_rules),
                            Arc::clone(&global_min_level),
                            Arc::clone(&facility_min_levels),
                            startup_config_path.clone(),
                            Arc::clone(&running_config),
                            Arc::clone(&protocol_coordinator),
                            supervisor_logger.clone(),
                        )
                        .await
                    }
                    Ok(Err(e)) => Err(e),
                    Err(e) => Err(e.into()),
                };
                if let Err(e) = handled {
                    log_error!(
                        supervisor_logger,
                        Facility::Supervisor,
                        &format!("Error handling client: {}", e)
                    );
                }
            }

            // Worker health check: when a child exits, and every 250ms
            // Fast: detect exited workers (non-blocking try_wait) and drain pending spawns,
            // then spawn async restart tasks so backoff sleep doesn't block the select loop.
            _ = async {
                tokio::select! {
                    _ = health_check_interval.tick() => {}
                    _ = child_exit.recv() => {}
                }
            } => {
                let (exited, pending) = {
                    let mut manager = worker_manager.lock().unwrap();
                    (manager.detect_exited_workers(), manager.drain_pending_spawns())
                };

                // Process both exited worker restarts and pending spawn retries
                for info in exited.into_iter().chain(pending) {
                    let wm = Arc::clone(&worker_manager);
                    let logger = supervisor_logger.clone();
                    let rules = Arc::clone(&master_rules);
                    let coordinator = Arc::clone(&protocol_coordinator);
                    tokio::spawn(async move {
                        // Slow phase: backoff sleep + subprocess spawn
                        let link_events = wm.lock().unwrap().link_events.subscribe();
                        if worker_manager::wait_before_restart(&info, link_events).await {
                            // The failures were those of an absent interface.
                            wm.lock()
                                .unwrap()
                                .backoff_counters
                                .remove(&(info.interface.clone(), info.core_id));
                        }

                        match worker_manager::spawn_worker(
                            &wm,
                            info.core_id,
                            &info.interface,
                            &logger,
                        ).await {
                            Ok(spawned) => {
                                let new_pid = {
                                    let mut mgr = wm.lock().unwrap();
                                    mgr.register_spawned_worker(
                                        spawned, &info.interface, info.core_id,
                                    )
                                };

                                // Sync rules to the restarted worker
                                if let Ok(pid) = new_pid {
                                    sync_interface_workers(
                                        &info.interface, &rules, &coordinator, &wm, &logger, "restart",
                                    ).await;
                                    log_info!(
                                        logger,
                                        Facility::Supervisor,
                                        &format!("Worker PID {} restarted for interface '{}' core {}",
                                            pid, info.interface, info.core_id)
                                    );
                                }
                            }
                            Err(e) => {
                                let backoff = {
                                    let mut mgr = wm.lock().unwrap();
                                    mgr.restarting.remove(&(info.interface.clone(), info.core_id));
                                    // Re-queue for another retry attempt with increased backoff
                                    mgr.track_failed_spawn(&info.interface, info.core_id)
                                };
                                log_warning!(
                                    logger,
                                    Facility::Supervisor,
                                    &format!(
                                        "Failed to restart worker for '{}' core {}: {} (will retry in {}ms)",
                                        info.interface, info.core_id, e, backoff
                                    )
                                );
                            }
                        }
                    });
                }
            }

            // Interface up/down event from netlink
            // When an interface appears, immediately retry any pending spawns for it
            // instead of waiting for the next health check tick + backoff delay.
            // Those that the tick already took wait in `wait_before_restart`,
            // which `link_events` wakes.
            Some(event) = netlink_rx.recv() => {
                joins_due = true;
                // After lost link events, the log takes the states as they are.
                let states = match &event {
                    netlink_monitor::InterfaceEvent::State(state) => vec![state.clone()],
                    netlink_monitor::InterfaceEvent::Resync => {
                        rule_link_states(&rule_interfaces(&master_rules, &protocol_coordinator))
                    }
                    _ => Vec::new(),
                };
                for state in &states {
                    let changes = link_log.update(state, std::time::Instant::now(), || {
                        rule_interfaces(&master_rules, &protocol_coordinator)
                    });
                    for change in changes {
                        let severity = match change {
                            link_log::LinkChange::Down(_) => Severity::Warning,
                            link_log::LinkChange::Up(..) => Severity::Info,
                        };
                        supervisor_logger.log(severity, Facility::Supervisor, &change.to_string());
                    }
                }
                match event {
                netlink_monitor::InterfaceEvent::State(_) => {}
                event @ (netlink_monitor::InterfaceEvent::Up(_)
                | netlink_monitor::InterfaceEvent::Resync) => {
                    // Pending spawns for the interface that came up. After lost
                    // link events (Resync), removals among them, every worker
                    // is first re-checked against the interfaces as they are
                    // now, and the pending spawns of every present interface
                    // are retried.
                    let (interface, pending_for_interface) = {
                        let mut mgr = worker_manager.lock().unwrap();
                        mgr.link_events.send_replace(());
                        match event {
                            netlink_monitor::InterfaceEvent::Up(interface) => {
                                let pending = mgr.drain_pending_spawns_for_interface(&interface);
                                (interface, pending)
                            }
                            _ => {
                                mgr.stop_stale_workers(None, None);
                                let present = interface_names();
                                let pending = present
                                    .iter()
                                    .flat_map(|name| mgr.drain_pending_spawns_for_interface(name))
                                    .collect::<Vec<_>>();
                                ("every present interface".to_string(), pending)
                            }
                        }
                    };

                    if !pending_for_interface.is_empty() {
                        log_info!(
                            supervisor_logger,
                            Facility::Supervisor,
                            &format!(
                                "Interface '{}' detected via netlink, retrying {} pending spawn(s)",
                                interface,
                                pending_for_interface.len()
                            )
                        );

                        // Spawn retry tasks immediately (no backoff sleep since interface just came up)
                        for info in pending_for_interface {
                            let wm = Arc::clone(&worker_manager);
                            let logger = supervisor_logger.clone();
                            let rules = Arc::clone(&master_rules);
                            let coordinator = Arc::clone(&protocol_coordinator);
                            tokio::spawn(async move {
                                // No backoff sleep - info.graceful is true for immediate retry
                                match worker_manager::spawn_worker(
                                    &wm,
                                    info.core_id,
                                    &info.interface,
                                    &logger,
                                )
                                .await
                                {
                                    Ok(spawned) => {
                                        let new_pid = {
                                            let mut mgr = wm.lock().unwrap();
                                            mgr.register_spawned_worker(
                                                spawned, &info.interface, info.core_id,
                                            )
                                        };

                                        // Sync rules to the spawned worker
                                        if let Ok(pid) = new_pid {
                                            sync_interface_workers(
                                                &info.interface,
                                                &rules,
                                                &coordinator,
                                                &wm,
                                                &logger,
                                                "spawn",
                                            )
                                            .await;
                                            log_info!(
                                                logger,
                                                Facility::Supervisor,
                                                &format!(
                                                    "Worker PID {} spawned for interface '{}' core {} (netlink triggered)",
                                                    pid, info.interface, info.core_id
                                                )
                                            );
                                        }
                                    }
                                    Err(e) => {
                                        // Re-queue for retry with backoff
                                        let backoff = {
                                            let mut mgr = wm.lock().unwrap();
                                            mgr.track_failed_spawn(&info.interface, info.core_id)
                                        };
                                        log_warning!(
                                            logger,
                                            Facility::Supervisor,
                                            &format!(
                                                "Failed to spawn worker for '{}' core {} (netlink triggered): {} (will retry in {}ms)",
                                                info.interface, info.core_id, e, backoff
                                            )
                                        );
                                    }
                                }
                            });
                        }
                    }
                }
                netlink_monitor::InterfaceEvent::Down { name, ifindex } => {
                    // A worker usually exits on its own when its capture
                    // device goes (ENETDOWN on the capture socket), but the
                    // kernel raises that error only if the socket was live:
                    // a device set admin-down before its removal gives the
                    // worker nothing at the removal. Stop the workers still
                    // bound to the removed ifindex; the health tick restarts
                    // them once the name exists again.
                    log_debug!(
                        supervisor_logger,
                        Facility::Supervisor,
                        &format!("Interface '{}' (ifindex {}) removed via netlink", name, ifindex)
                    );
                    worker_manager
                        .lock()
                        .unwrap()
                        .stop_stale_workers(None, Some(ifindex));
                    if let Some(joins) = &mut group_joins {
                        joins.interface_removed(ifindex);
                    }
                }
                }
            }

            // Periodic ruleset sync (every 5 minutes)
            // Part of Option C (Hybrid Approach) for fire-and-forget broadcast reliability
            // Recovers from any missed broadcasts due to transient failures
            // Rules are filtered per-interface so each worker only receives rules for its interface
            _ = periodic_sync_interval.tick() => {
                let rules_snapshot = full_rule_set(&master_rules, &protocol_coordinator);

                if !rules_snapshot.is_empty() {
                    log_info!(
                        supervisor_logger,
                        Facility::Supervisor,
                        &format!(
                            "Periodic ruleset sync: sending {} total rules (per-interface filtered)",
                            rules_snapshot.len()
                        )
                    );

                    // Send per-interface filtered rules to all data plane workers
                    let stream_pairs_with_iface = {
                        let mut manager = worker_manager.lock().unwrap();
                        manager.prune_decap_listeners(&rules_snapshot);
                        manager.get_all_dp_cmd_streams_with_interface()
                    };

                    for (interface, ingress_stream) in stream_pairs_with_iface {
                        // Filter rules to only include those matching this worker's input interface
                        let interface_rules: Vec<ForwardingRule> = rules_snapshot
                            .iter()
                            .filter(|r| r.input_interface == interface)
                            .cloned()
                            .collect();

                        // Diagnostic: show per-interface rule counts and groups
                        let rule_groups: Vec<String> = interface_rules
                            .iter()
                            .map(|r| format!("({} p{} port{})", r.input_group, r.input_protocol, r.input_port))
                            .collect();
                        log_info!(
                            supervisor_logger,
                            Facility::Supervisor,
                            &format!(
                                "  sync worker interface={}: {} rules {:?}",
                                interface,
                                interface_rules.len(),
                                rule_groups
                            )
                        );

                        // Spawned so a slow worker does not block the select! loop
                        let listeners =
                            decap_listeners(&worker_manager, &interface, &interface_rules);
                        let logger = supervisor_logger.clone();
                        tokio::spawn(async move {
                            if let Err(e) = sync_worker(
                                &ingress_stream,
                                listeners,
                                interface_rules,
                                WORKER_REPLY_TIMEOUT,
                            )
                            .await
                            {
                                log_warning!(
                                    logger,
                                    Facility::Supervisor,
                                    &format!("Periodic sync of worker {} failed: {}", interface, e)
                                );
                            }
                        });
                    }
                } else {
                    log_info!(
                        supervisor_logger,
                        Facility::Supervisor,
                        "Periodic ruleset sync: no rules to sync (empty ruleset)"
                    );
                }
            }

            // Protocol event processing (every 100ms)
            // Processes IGMP reports, PIM messages, and timer events
            _ = protocol_event_interval.tick() => {
                if let Some(joins) = group_joins.as_mut().filter(|_| joins_due) {
                    joins_due = false;
                    let changes = joins.update(master_rules.lock().unwrap().values());
                    log_join_changes(&supervisor_logger, &changes, &mut join_failure);
                }
                let processed = protocol_coordinator.lock().unwrap().as_mut().map(|c| {
                    let (mrib_modified, timers) = c.process_pending_events();
                    (mrib_modified, timers, c.timer_tx.clone(), c.rules_dirty())
                });
                let Some((mrib_modified, timers, timer_tx, rules_dirty)) = processed else {
                    continue;
                };
                for timer in timers {
                    let _ = timer_tx.send(timer).await;
                }

                // Debug: log when MRIB is modified
                if mrib_modified {
                    log_info!(
                        supervisor_logger,
                        Facility::Supervisor,
                        &format!("MRIB modified, rules_dirty={rules_dirty}")
                    );
                }

                // Sync rules whenever the dirty flag is set
                // Previously required mrib_modified && rules_dirty(), but this caused
                // issues when workers didn't exist during the tick that modified MRIB.
                // Now we check only rules_dirty() to ensure rules are synced on the
                // next tick even if no new events are processed.
                if rules_dirty {
                // Static rules with protocol outputs, and protocol-learned rules
                let all_rules = full_rule_set(&master_rules, &protocol_coordinator);

                // Ensure workers exist for all interfaces with rules
                let interfaces_needing_workers: Vec<String> =
                    all_rules.iter().map(|r| r.input_interface.clone()).collect();
                let interfaces_needing_workers: std::collections::HashSet<String> =
                    interfaces_needing_workers.into_iter().collect();

                // Check which interfaces need workers (quick check with lock)
                let interfaces_to_spawn: Vec<String> = {
                    let manager = worker_manager.lock().unwrap();
                    interfaces_needing_workers
                        .into_iter()
                        .filter(|iface| !manager.has_workers_for_interface(iface))
                        .collect()
                };

                // Spawn workers in background tasks to avoid blocking the select loop.
                // Each task sends the full rule set to its workers once they run:
                // the sync below reaches only the workers that run now.
                if !interfaces_to_spawn.is_empty() {
                    log_info!(
                        supervisor_logger,
                        Facility::Supervisor,
                        &format!(
                            "Spawning workers for {} interfaces in background: {:?}",
                            interfaces_to_spawn.len(),
                            interfaces_to_spawn
                        )
                    );
                    // Plan spawns under lock, then execute async spawn outside lock
                    let spawn_plans: Vec<(String, Vec<u32>)> = {
                        let mut mgr = worker_manager.lock().unwrap();
                        interfaces_to_spawn.into_iter().filter_map(|iface| {
                            mgr.plan_workers_for_interface(&iface, false)
                                .map(|cores| (iface, cores))
                        }).collect()
                    };
                    for (iface, core_ids) in spawn_plans {
                        let wm = Arc::clone(&worker_manager);
                        let logger_clone = supervisor_logger.clone();
                        let rules = Arc::clone(&master_rules);
                        let coordinator = Arc::clone(&protocol_coordinator);
                        tokio::spawn(async move {
                            // A failed spawn is tracked for the health tick to retry
                            spawn_planned_workers(&iface, core_ids, &wm, &logger_clone).await;
                            sync_interface_workers(
                                &iface, &rules, &coordinator, &wm, &logger_clone, "spawn",
                            ).await;
                        });
                    }
                }

                // Sync merged rules to all workers
                log_debug!(
                    supervisor_logger,
                    Facility::Supervisor,
                    &format!("Syncing {} rules to workers", all_rules.len())
                );
                let rules_synced = sync_rules_to_workers(&all_rules, &worker_manager, &supervisor_logger).await;

                // Only clear dirty flag if rules were actually synced to workers
                // This ensures we retry on the next tick if no workers existed
                if rules_synced {
                    unsynced_reported = false;
                    let mut coordinator_guard = protocol_coordinator.lock().unwrap();
                    if let Some(ref mut coordinator) = *coordinator_guard {
                        coordinator.clear_dirty();
                    }

                    log_debug!(
                        supervisor_logger,
                        Facility::Supervisor,
                        &format!(
                            "Protocol MRIB changed: synced {} rules to workers",
                            all_rules.len()
                        )
                    );
                } else if !unsynced_reported {
                    unsynced_reported = true;
                    log_info!(
                        supervisor_logger,
                        Facility::Supervisor,
                        &format!(
                            "No workers available to sync {} rules; retrying every protocol tick",
                            all_rules.len()
                        )
                    );
                }
                }
            }
        }
    }

    Ok(())
}

/// The names of the interfaces in this network namespace, from
/// if_nameindex(3); empty if the call fails. libc's binding, because nix
/// offers no wrapper for it on Android.
fn interface_names() -> Vec<String> {
    // SAFETY: if_nameindex returns NULL or an array ending in an entry with
    // index 0 and a NULL name; each name is a NUL-terminated string the
    // array owns until if_freenameindex, which is called exactly once.
    unsafe {
        let head = libc::if_nameindex();
        if head.is_null() {
            return Vec::new();
        }
        let mut names = Vec::new();
        let mut entry = head;
        while (*entry).if_index != 0 && !(*entry).if_name.is_null() {
            names.push(
                std::ffi::CStr::from_ptr((*entry).if_name)
                    .to_string_lossy()
                    .into_owned(),
            );
            entry = entry.add(1);
        }
        libc::if_freenameindex(head);
        names
    }
}

#[cfg(test)]
mod tests {
    /// Every network namespace has a loopback device (net/core/dev.c
    /// registers `lo` per namespace), so the list is never empty here and
    /// names it.
    #[test]
    fn interface_names_lists_the_loopback() {
        assert!(super::interface_names().iter().any(|n| n == "lo"));
    }

    use super::*;
    use crate::logging::{MPSCRingBuffer, Severity};
    use crate::protocols::TimerType;
    use std::sync::atomic::AtomicU8;
    use std::sync::{Arc, RwLock};
    use std::time::Instant;

    /// Create a test logger for unit tests
    fn create_test_logger() -> Logger {
        let ringbuffer = Arc::new(MPSCRingBuffer::new(16));
        let global_min_level = Arc::new(AtomicU8::new(Severity::Info as u8));
        let facility_min_levels = Arc::new(RwLock::new(std::collections::HashMap::new()));
        Logger::from_mpsc(ringbuffer, global_min_level, facility_min_levels)
    }

    // ===========================================
    // parse_pim_join_prune tests
    // ===========================================

    /// Build a Join/Prune payload (no PIM header) with one group and one
    /// joined source whose encoded-source flags byte is `flags`.
    fn join_payload(group: Ipv4Addr, addr: Ipv4Addr, flags: u8) -> Vec<u8> {
        let mut p = vec![1, 0, 10, 0, 0, 1]; // upstream 10.0.0.1
        p.extend_from_slice(&[0, 1, 0, 210]); // reserved, 1 group, holdtime
        p.extend_from_slice(&[1, 0, 0, 32]);
        p.extend_from_slice(&group.octets());
        p.extend_from_slice(&[0, 1, 0, 0]); // 1 join, 0 prunes
        p.extend_from_slice(&[1, 0, flags, 32]);
        p.extend_from_slice(&addr.octets());
        p
    }

    /// RFC 7761 4.9.5.1: a (*,G) entry has S, W and R set (0x07); an (S,G)
    /// entry has only S set (0x04). The decoder must read a (*,G) entry
    /// with R=1 as (*,G), and also accept 0x06, which older MCR sent.
    #[test]
    fn parse_join_prune_classifies_entries_by_wc_bit() {
        let group: Ipv4Addr = "239.1.1.1".parse().unwrap();
        let rp: Ipv4Addr = "10.0.0.9".parse().unwrap();
        let src: Ipv4Addr = "192.168.1.100".parse().unwrap();

        for flags in [0x07, 0x06] {
            let jp = parse_pim_join_prune(&join_payload(group, rp, flags)).unwrap();
            assert_eq!(jp.joins, vec![(None, group)], "flags {flags:#04x}");
        }
        let jp = parse_pim_join_prune(&join_payload(group, src, 0x04)).unwrap();
        assert_eq!(jp.joins, vec![(Some(src), group)]);
    }

    /// RFC 7761 4.9.5.1: an (S,G,rpt) entry has WC=0 and RPT=1 (0x05 with
    /// the S bit). MCR does not support (S,G,rpt), so the decoder must
    /// ignore it in both lists and must not read it as (S,G).
    #[test]
    fn parse_join_prune_ignores_sg_rpt_entries() {
        let group: Ipv4Addr = "239.1.1.1".parse().unwrap();
        let src: Ipv4Addr = "192.168.1.100".parse().unwrap();

        for flags in [0x05, 0x01] {
            let jp = parse_pim_join_prune(&join_payload(group, src, flags)).unwrap();
            assert!(jp.joins.is_empty(), "join flags {flags:#04x}");

            // Same entry in the pruned list: 0 joins, 1 prune.
            let mut p = join_payload(group, src, flags);
            p[18..22].copy_from_slice(&[0, 0, 0, 1]);
            let jp = parse_pim_join_prune(&p).unwrap();
            assert!(
                jp.joins.is_empty() && jp.prunes.is_empty(),
                "prune flags {flags:#04x}"
            );
        }
    }

    /// What MCR sends, MCR reads back with the same meaning.
    #[test]
    fn parse_join_prune_reads_builder_output() {
        use crate::protocols::pim::{JoinPruneGroup, PimJoinPruneBuilder};
        use crate::protocols::PacketBuilder;

        let up: Ipv4Addr = "10.0.0.1".parse().unwrap();
        let group: Ipv4Addr = "239.1.1.1".parse().unwrap();
        let rp: Ipv4Addr = "10.0.0.9".parse().unwrap();
        let src: Ipv4Addr = "192.168.1.100".parse().unwrap();

        let mut b = PimJoinPruneBuilder::new(up, 210);
        b.add_group(JoinPruneGroup::star_g_join(group, rp));
        b.add_group(JoinPruneGroup::sg_prune(group, src));
        let packet = b.build();
        let jp = parse_pim_join_prune(&packet[4..]).unwrap();
        assert_eq!(jp.upstream, up);
        assert_eq!(jp.joins, vec![(None, group)]);
        assert_eq!(jp.prunes, vec![(Some(src), group)]);
    }

    // ===========================================
    // get_source_addr_for_dest tests
    // ===========================================

    #[test]
    fn test_get_source_addr_for_dest_localhost() {
        let result = get_source_addr_for_dest(Ipv4Addr::LOCALHOST);
        assert!(result.is_some());
        assert_eq!(result.unwrap(), Ipv4Addr::LOCALHOST);
    }

    #[test]
    fn test_get_source_addr_for_dest_external() {
        let result = get_source_addr_for_dest(Ipv4Addr::new(8, 8, 8, 8));
        if let Some(addr) = result {
            assert_ne!(addr, Ipv4Addr::UNSPECIFIED);
        }
    }

    #[test]
    fn test_get_source_addr_for_dest_link_local() {
        let result = get_source_addr_for_dest(Ipv4Addr::new(169, 254, 1, 1));
        let _ = result; // Just verify no panic
    }

    // ===========================================
    // ProtocolState initialization tests
    // ===========================================

    #[test]
    fn test_protocol_state_new() {
        let logger = create_test_logger();
        let state = ProtocolState::new(logger);

        // Verify initial state
        assert!(!state.igmp_enabled);
        assert!(!state.pim_enabled);
        assert!(!state.msdp_enabled);
        assert!(state.igmp_send_socket.is_none());
        assert!(state.igmp_recv_socket.is_none());
        assert!(state.pim_socket.is_none());
        assert!(state.timer_tx.is_none());
        assert!(state.msdp_tcp_tx.is_none());
        assert!(state.igmp_state.is_empty());
        assert!(state.event_manager.is_none());
    }

    #[test]
    fn test_protocol_state_enable_event_subscriptions() {
        let logger = create_test_logger();
        let mut state = ProtocolState::new(logger);

        assert!(state.event_manager.is_none());
        assert_eq!(state.event_buffer_size(), 256); // Default

        state.enable_event_subscriptions(512);

        assert!(state.event_manager.is_some());
        assert_eq!(state.event_buffer_size(), 512);
    }

    // ===========================================
    // MRIB action tests
    // ===========================================

    #[test]
    fn test_apply_mrib_action_add_igmp_membership() {
        let logger = create_test_logger();
        let mut state = ProtocolState::new(logger);

        let group = Ipv4Addr::new(239, 1, 1, 1);
        let membership = crate::mroute::IgmpMembership {
            group,
            expires_at: Instant::now() + std::time::Duration::from_secs(260),
            last_reporter: Some(Ipv4Addr::new(10, 0, 0, 100)),
        };

        let actions = vec![MribAction::AddIgmpMembership {
            interface: "eth0".to_string(),
            group,
            membership: membership.clone(),
        }];

        state.apply_mrib_actions(actions);

        // Verify membership was added
        let interfaces = state.mrib.get_igmp_interfaces_for_group(group);
        assert!(interfaces.contains(&"eth0".to_string()));
    }

    #[test]
    fn test_apply_mrib_action_remove_igmp_membership() {
        let logger = create_test_logger();
        let mut state = ProtocolState::new(logger);

        let group = Ipv4Addr::new(239, 1, 1, 1);
        let membership = crate::mroute::IgmpMembership {
            group,
            expires_at: Instant::now() + std::time::Duration::from_secs(260),
            last_reporter: Some(Ipv4Addr::new(10, 0, 0, 100)),
        };

        // First add
        state.mrib.add_igmp_membership("eth0", group, membership);
        assert!(!state.mrib.get_igmp_interfaces_for_group(group).is_empty());

        // Then remove via action
        let actions = vec![MribAction::RemoveIgmpMembership {
            interface: "eth0".to_string(),
            group,
        }];

        state.apply_mrib_actions(actions);

        // Verify removal
        let interfaces = state.mrib.get_igmp_interfaces_for_group(group);
        assert!(interfaces.is_empty());
    }

    #[test]
    fn test_apply_mrib_action_add_sg_route() {
        let logger = create_test_logger();
        let mut state = ProtocolState::new(logger);

        let source = Ipv4Addr::new(10, 0, 0, 1);
        let group = Ipv4Addr::new(239, 1, 1, 1);

        let mut downstream = std::collections::HashSet::new();
        downstream.insert("eth1".to_string());

        let route = crate::mroute::SGRoute {
            source,
            group,
            upstream_interface: Some("eth0".to_string()),
            downstream_interfaces: downstream,
            spt_bit: false,
            created_at: Instant::now(),
            expires_at: None,
        };

        let actions = vec![MribAction::AddSgRoute(route)];
        state.apply_mrib_actions(actions);

        // Verify route was added
        assert!(state.mrib.get_sg_route(source, group).is_some());
    }

    #[test]
    fn test_apply_mrib_action_remove_sg_route() {
        let logger = create_test_logger();
        let mut state = ProtocolState::new(logger);

        let source = Ipv4Addr::new(10, 0, 0, 1);
        let group = Ipv4Addr::new(239, 1, 1, 1);

        // Add first
        let mut downstream = std::collections::HashSet::new();
        downstream.insert("eth1".to_string());

        let route = crate::mroute::SGRoute {
            source,
            group,
            upstream_interface: Some("eth0".to_string()),
            downstream_interfaces: downstream,
            spt_bit: false,
            created_at: Instant::now(),
            expires_at: None,
        };
        state.mrib.add_sg_route(route);
        assert!(state.mrib.get_sg_route(source, group).is_some());

        // Remove via action
        let actions = vec![MribAction::RemoveSgRoute { source, group }];
        state.apply_mrib_actions(actions);

        assert!(state.mrib.get_sg_route(source, group).is_none());
    }

    // ===========================================
    // PIM state tests
    // ===========================================

    #[test]
    fn test_protocol_state_enable_pim_interface() {
        let logger = create_test_logger();
        let mut state = ProtocolState::new(logger);

        let interface_ip = Ipv4Addr::new(10, 0, 0, 1);
        let config = crate::protocols::pim::PimInterfaceConfig::default();

        let timers = state
            .pim_state
            .enable_interface("eth0", interface_ip, config);

        // Should return Hello timer
        assert!(!timers.is_empty());
        assert!(matches!(timers[0].timer_type, TimerType::PimHello { .. }));

        // Verify interface is enabled
        assert!(state.pim_state.interfaces.contains_key("eth0"));
        let iface_state = state.pim_state.interfaces.get("eth0").unwrap();
        assert_eq!(iface_state.address, interface_ip);
    }

    #[test]
    fn test_protocol_state_disable_pim_interface() {
        let logger = create_test_logger();
        let mut state = ProtocolState::new(logger);

        // Enable first
        let interface_ip = Ipv4Addr::new(10, 0, 0, 1);
        let config = crate::protocols::pim::PimInterfaceConfig::default();
        state
            .pim_state
            .enable_interface("eth0", interface_ip, config);
        assert!(state.pim_state.interfaces.contains_key("eth0"));

        // Disable
        state.pim_state.disable_interface("eth0");
        assert!(!state.pim_state.interfaces.contains_key("eth0"));
    }

    #[test]
    fn test_get_pim_neighbors_empty() {
        let logger = create_test_logger();
        let state = ProtocolState::new(logger);

        let neighbors = state.get_pim_neighbors();
        assert!(neighbors.is_empty());
    }

    #[test]
    fn test_get_pim_neighbors_with_data() {
        let logger = create_test_logger();
        let mut state = ProtocolState::new(logger);

        // Enable interface
        let interface_ip = Ipv4Addr::new(10, 0, 0, 1);
        let config = crate::protocols::pim::PimInterfaceConfig::default();
        state
            .pim_state
            .enable_interface("eth0", interface_ip, config);

        // Add a neighbor manually
        let neighbor_addr = Ipv4Addr::new(10, 0, 0, 2);
        if let Some(iface_state) = state.pim_state.interfaces.get_mut("eth0") {
            iface_state.neighbors.insert(
                neighbor_addr,
                crate::protocols::pim::PimNeighbor {
                    address: neighbor_addr,
                    interface: "eth0".to_string(),
                    dr_priority: 100,
                    generation_id: Some(12345),
                    expires_at: Some(Instant::now() + std::time::Duration::from_secs(105)),
                    source: crate::NeighborSource::PimHello,
                },
            );
        }

        let neighbors = state.get_pim_neighbors();
        assert_eq!(neighbors.len(), 1);
        assert_eq!(neighbors[0].address, neighbor_addr);
        assert_eq!(neighbors[0].interface, "eth0");
    }

    // ===========================================
    // IGMP state tests
    // ===========================================

    #[test]
    fn test_get_igmp_groups_empty() {
        let logger = create_test_logger();
        let state = ProtocolState::new(logger);

        let groups = state.get_igmp_groups();
        assert!(groups.is_empty());
    }

    #[test]
    fn test_mrib_igmp_membership() {
        // Note: get_igmp_groups() reads from igmp_state, not mrib
        // This test verifies MRIB membership tracking separately
        let logger = create_test_logger();
        let mut state = ProtocolState::new(logger);

        let group = Ipv4Addr::new(239, 1, 1, 1);
        let membership = crate::mroute::IgmpMembership {
            group,
            expires_at: Instant::now() + std::time::Duration::from_secs(260),
            last_reporter: Some(Ipv4Addr::new(10, 0, 0, 100)),
        };

        state.mrib.add_igmp_membership("eth0", group, membership);

        // Verify via MRIB interface query (not get_igmp_groups which uses igmp_state)
        let interfaces = state.mrib.get_igmp_interfaces_for_group(group);
        assert_eq!(interfaces.len(), 1);
        assert!(interfaces.contains(&"eth0".to_string()));
    }

    // ===========================================
    // MSDP state tests
    // ===========================================

    #[test]
    fn test_get_msdp_peers_empty() {
        let logger = create_test_logger();
        let state = ProtocolState::new(logger);

        let peers = state.get_msdp_peers();
        assert!(peers.is_empty());
    }

    #[test]
    fn test_get_msdp_peers_with_data() {
        let logger = create_test_logger();
        let mut state = ProtocolState::new(logger);

        // Enable MSDP first (required for add_peer to schedule timers)
        state.msdp_state.config.enabled = true;

        let peer_config = crate::protocols::msdp::MsdpPeerConfig {
            address: Ipv4Addr::new(10, 0, 0, 2),
            description: Some("Test peer".to_string()),
            mesh_group: None,
            default_peer: false,
            keepalive_interval: std::time::Duration::from_secs(60),
            hold_time: std::time::Duration::from_secs(90),
        };

        let timers = state.msdp_state.add_peer(peer_config);

        // With config.enabled = true, should get connection timer
        assert!(!timers.is_empty());

        let peers = state.get_msdp_peers();
        assert_eq!(peers.len(), 1);
        assert_eq!(peers[0].address, Ipv4Addr::new(10, 0, 0, 2));
        assert_eq!(peers[0].description, Some("Test peer".to_string()));
    }

    #[test]
    fn test_msdp_add_peer_without_enabled_returns_no_timers() {
        let logger = create_test_logger();
        let mut state = ProtocolState::new(logger);

        // Don't enable MSDP - config.enabled defaults to false
        assert!(!state.msdp_state.config.enabled);

        let peer_config = crate::protocols::msdp::MsdpPeerConfig {
            address: Ipv4Addr::new(10, 0, 0, 2),
            description: None,
            mesh_group: None,
            default_peer: false,
            keepalive_interval: std::time::Duration::from_secs(60),
            hold_time: std::time::Duration::from_secs(90),
        };

        let timers = state.msdp_state.add_peer(peer_config);

        // Without config.enabled, should get NO timers (this was the bug!)
        assert!(
            timers.is_empty(),
            "add_peer should return no timers when config.enabled=false"
        );

        // Peer is still added to state
        let peers = state.get_msdp_peers();
        assert_eq!(peers.len(), 1);

        // But state should be "disabled"
        assert_eq!(peers[0].state.to_lowercase(), "disabled");
    }

    #[test]
    fn test_msdp_add_peer_with_enabled_returns_timers() {
        let logger = create_test_logger();
        let mut state = ProtocolState::new(logger);

        // Enable MSDP
        state.msdp_state.config.enabled = true;

        let peer_config = crate::protocols::msdp::MsdpPeerConfig {
            address: Ipv4Addr::new(10, 0, 0, 2),
            description: None,
            mesh_group: None,
            default_peer: false,
            keepalive_interval: std::time::Duration::from_secs(60),
            hold_time: std::time::Duration::from_secs(90),
        };

        let timers = state.msdp_state.add_peer(peer_config);

        // With config.enabled, should get connection timer
        assert!(
            !timers.is_empty(),
            "add_peer should return timers when config.enabled=true"
        );
        assert!(matches!(
            timers[0].timer_type,
            TimerType::MsdpConnectRetry { .. }
        ));
    }

    // ===========================================
    // MSDP SA cache tests
    // ===========================================

    #[test]
    fn test_get_msdp_sa_cache_empty() {
        let logger = create_test_logger();
        let state = ProtocolState::new(logger);

        let cache = state.get_msdp_sa_cache();
        assert!(cache.is_empty());
    }

    // ===========================================
    // Mroute entry tests
    // ===========================================

    #[test]
    fn test_get_mroute_entries_empty() {
        let logger = create_test_logger();
        let state = ProtocolState::new(logger);

        let entries = state.get_mroute_entries();
        assert!(entries.is_empty());
    }

    #[test]
    fn test_get_mroute_entries_with_sg_route() {
        let logger = create_test_logger();
        let mut state = ProtocolState::new(logger);

        let source = Ipv4Addr::new(10, 0, 0, 1);
        let group = Ipv4Addr::new(239, 1, 1, 1);

        // get_mroute_entries() reads from pim_state.sg, not mrib
        let mut sg_state = crate::protocols::pim::SGState::new(source, group);
        sg_state.upstream_interface = Some("eth0".to_string());
        sg_state.downstream_interfaces.insert("eth1".to_string());

        state.pim_state.sg.insert((source, group), sg_state);

        let entries = state.get_mroute_entries();
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].source, Some(source));
        assert_eq!(entries[0].group, group);
    }

    // ===========================================
    // Rule compilation tests
    // ===========================================

    #[test]
    fn test_compile_forwarding_rules_empty() {
        let logger = create_test_logger();
        let state = ProtocolState::new(logger);

        let rules = state.compile_forwarding_rules();
        assert!(rules.is_empty());
    }

    #[test]
    fn test_compile_forwarding_rules_with_sg_route() {
        let logger = create_test_logger();
        let mut state = ProtocolState::new(logger);

        let source = Ipv4Addr::new(10, 0, 0, 1);
        let group = Ipv4Addr::new(239, 1, 1, 1);

        let mut downstream = std::collections::HashSet::new();
        downstream.insert("eth1".to_string());

        let route = crate::mroute::SGRoute {
            source,
            group,
            upstream_interface: Some("eth0".to_string()),
            downstream_interfaces: downstream,
            spt_bit: false,
            created_at: Instant::now(),
            expires_at: None,
        };
        state.mrib.add_sg_route(route);

        let rules = state.compile_forwarding_rules();

        // Should have rules for downstream interface
        assert!(!rules.is_empty());
    }

    /// The group prefix keeps its length. An address without "/len" is /32.
    #[test]
    fn parse_group_prefix_keeps_the_length() {
        let ip = |s: &str| -> Ipv4Addr { s.parse().unwrap() };
        assert_eq!(
            parse_group_prefix("239.1.0.0/16").unwrap(),
            (ip("239.1.0.0"), 16)
        );
        assert_eq!(
            parse_group_prefix("239.1.1.1").unwrap(),
            (ip("239.1.1.1"), 32)
        );
        assert!(parse_group_prefix("239.1.0.0/33").is_err());
        assert!(parse_group_prefix("239.1.0.0/x").is_err());
    }

    // ===========================================
    // PIM Join/Prune → MRIB action tests
    // ===========================================

    #[test]
    fn test_pim_join_creates_star_g_route_action() {
        let logger = create_test_logger();
        let mut state = ProtocolState::new(logger);

        // Enable PIM on interface
        let interface_ip = Ipv4Addr::new(10, 0, 0, 1);
        let config = crate::protocols::pim::PimInterfaceConfig::default();
        state
            .pim_state
            .enable_interface("eth0", interface_ip, config);

        // Configure an RP for the group
        let group = Ipv4Addr::new(239, 1, 1, 1);
        let rp = Ipv4Addr::new(10, 0, 0, 100);
        state.pim_state.config.set_static_rp(group, 32, rp);

        // Process a (*,G) join
        let joins = vec![(None, group)]; // None source = (*,G)
        let prunes = vec![];
        let timers = state.pim_state.process_join_prune(
            "eth0",
            Ipv4Addr::new(10, 0, 0, 2),
            &joins,
            &prunes,
            std::time::Duration::from_secs(210),
        );

        // Should have created (*,G) state
        assert!(state.pim_state.star_g.contains_key(&group));
        let star_g = state.pim_state.star_g.get(&group).unwrap();
        assert!(star_g.downstream_interfaces.contains("eth0"));
        assert!(!timers.is_empty()); // Should have expiry timer
    }

    #[test]
    fn test_pim_join_creates_sg_route_action() {
        let logger = create_test_logger();
        let mut state = ProtocolState::new(logger);

        // Enable PIM on interface
        let interface_ip = Ipv4Addr::new(10, 0, 0, 1);
        let config = crate::protocols::pim::PimInterfaceConfig::default();
        state
            .pim_state
            .enable_interface("eth0", interface_ip, config);

        // Process an (S,G) join
        let source = Ipv4Addr::new(192, 168, 1, 100);
        let group = Ipv4Addr::new(239, 1, 1, 1);
        let joins = vec![(Some(source), group)];
        let prunes = vec![];
        let timers = state.pim_state.process_join_prune(
            "eth0",
            Ipv4Addr::new(10, 0, 0, 2),
            &joins,
            &prunes,
            std::time::Duration::from_secs(210),
        );

        // Should have created (S,G) state
        assert!(state.pim_state.sg.contains_key(&(source, group)));
        let sg = state.pim_state.sg.get(&(source, group)).unwrap();
        assert!(sg.downstream_interfaces.contains("eth0"));
        assert!(!timers.is_empty()); // Should have expiry timer
    }

    #[test]
    fn test_pim_prune_removes_route_when_no_downstream() {
        let logger = create_test_logger();
        let mut state = ProtocolState::new(logger);

        // Enable PIM on interface
        let interface_ip = Ipv4Addr::new(10, 0, 0, 1);
        let config = crate::protocols::pim::PimInterfaceConfig::default();
        state
            .pim_state
            .enable_interface("eth0", interface_ip, config);

        // First add an (S,G) via join
        let source = Ipv4Addr::new(192, 168, 1, 100);
        let group = Ipv4Addr::new(239, 1, 1, 1);
        let joins = vec![(Some(source), group)];
        state.pim_state.process_join_prune(
            "eth0",
            Ipv4Addr::new(10, 0, 0, 2),
            &joins,
            &[],
            std::time::Duration::from_secs(210),
        );
        assert!(state.pim_state.sg.contains_key(&(source, group)));

        // Now prune it
        let prunes = vec![(Some(source), group)];
        state.pim_state.process_join_prune(
            "eth0",
            Ipv4Addr::new(10, 0, 0, 2),
            &[],
            &prunes,
            std::time::Duration::from_secs(210),
        );

        // Route should be removed (no more downstreams)
        assert!(!state.pim_state.sg.contains_key(&(source, group)));
    }

    #[test]
    fn test_pim_prune_keeps_route_with_other_downstream() {
        let logger = create_test_logger();
        let mut state = ProtocolState::new(logger);

        // Enable PIM on two interfaces
        let config = crate::protocols::pim::PimInterfaceConfig::default();
        state
            .pim_state
            .enable_interface("eth0", Ipv4Addr::new(10, 0, 0, 1), config.clone());
        state
            .pim_state
            .enable_interface("eth1", Ipv4Addr::new(10, 0, 1, 1), config);

        // Add (S,G) via join on eth0
        let source = Ipv4Addr::new(192, 168, 1, 100);
        let group = Ipv4Addr::new(239, 1, 1, 1);
        state.pim_state.process_join_prune(
            "eth0",
            Ipv4Addr::new(10, 0, 0, 2),
            &[(Some(source), group)],
            &[],
            std::time::Duration::from_secs(210),
        );

        // Also add on eth1
        state.pim_state.process_join_prune(
            "eth1",
            Ipv4Addr::new(10, 0, 1, 2),
            &[(Some(source), group)],
            &[],
            std::time::Duration::from_secs(210),
        );

        // Route should have both downstreams
        let sg = state.pim_state.sg.get(&(source, group)).unwrap();
        assert_eq!(sg.downstream_interfaces.len(), 2);

        // Prune on eth0
        state.pim_state.process_join_prune(
            "eth0",
            Ipv4Addr::new(10, 0, 0, 2),
            &[],
            &[(Some(source), group)],
            std::time::Duration::from_secs(210),
        );

        // Route should still exist with eth1 downstream
        assert!(state.pim_state.sg.contains_key(&(source, group)));
        let sg = state.pim_state.sg.get(&(source, group)).unwrap();
        assert_eq!(sg.downstream_interfaces.len(), 1);
        assert!(sg.downstream_interfaces.contains("eth1"));
    }

    // ===========================================
    // Startup sync timeout tests
    // ===========================================

    /// Verify that a framed send to a closed reader completes with an error
    /// (or times out) rather than blocking forever. This documents the failure
    /// mode that the startup sync timeout protects against.
    #[tokio::test]
    async fn test_startup_sync_send_to_closed_reader_times_out() {
        let (write_half, _read_half) = tokio::io::duplex(1024);

        // Drop the read half to simulate a dead worker
        drop(_read_half);

        let stream = Arc::new(tokio::sync::Mutex::new(write_half));
        let cmd = RelayCommand::SyncRules(vec![]);
        let cmd_bytes = frame(&serde_json::to_vec(&cmd).unwrap()).unwrap();

        let mut guard = stream.lock().await;

        // With the read half dropped, the send should either fail immediately
        // or be caught by our timeout — it must NOT block forever.
        let result =
            tokio::time::timeout(Duration::from_secs(1), send_frame(&mut *guard, &cmd_bytes)).await;

        // Either the timeout fired (Err) or the send completed with an error (Ok(Err)).
        // Both are acceptable — the key property is we didn't block forever.
        match result {
            Ok(Ok(_)) => {
                // Small payloads may succeed into the kernel buffer even with
                // the reader dropped. That's fine — it's the large/blocked case
                // that the timeout protects against.
            }
            Ok(Err(_)) => {} // send error — expected
            Err(_) => {}     // timeout — also acceptable
        }
    }

    /// A frame from `send_frame` reads back with `recv_frame`, and its first
    /// 4 bytes are the payload length, big-endian, as the worker expects.
    #[tokio::test]
    async fn test_send_frame_recv_frame_round_trip() {
        let (mut client, mut server) = tokio::io::duplex(4096);
        let payload = b"hello world";
        let f = frame(payload).unwrap();
        assert_eq!(&f[..4], &(payload.len() as u32).to_be_bytes());

        send_frame(&mut client, &f).await.unwrap();
        drop(client);
        assert_eq!(
            recv_frame(&mut server).await.unwrap().as_deref(),
            Some(&payload[..])
        );
        assert_eq!(recv_frame(&mut server).await.unwrap(), None);
    }

    /// A length over the limit is refused before any payload is read.
    #[tokio::test]
    async fn test_recv_frame_refuses_an_oversized_length() {
        let (mut client, mut server) = tokio::io::duplex(64);
        send_frame(&mut client, &((MAX_FRAME_LEN as u32 + 1).to_be_bytes()))
            .await
            .unwrap();
        assert!(recv_frame(&mut server).await.is_err());
    }

    fn sync_test_rule(rule_id: &str) -> ForwardingRule {
        ForwardingRule {
            rule_id: rule_id.to_string(),
            name: None,
            input_interface: "lo".to_string(),
            input_group: "239.0.0.1".parse().unwrap(),
            input_port: 5000,
            input_protocol: 17,
            input_source: None,
            outputs: vec![],
            egress: crate::EgressMode::Republish,
            ttl_policy: crate::TtlPolicy::Decrement,
            source: crate::RuleSource::Static,
        }
    }

    /// Given an ack for an earlier sync still queued on the socket (its wait
    /// timed out before the worker answered), `sync_worker` skips it and
    /// returns the rule count from the ack for its own rules.
    #[tokio::test]
    async fn sync_worker_skips_an_ack_for_an_earlier_sync() {
        let (supervisor_end, worker_end) = tokio::net::UnixStream::pair().unwrap();
        let stream: worker_manager::CmdStream = Arc::new(tokio::sync::Mutex::new(supervisor_end));
        let mut worker = worker_end;

        let earlier = [sync_test_rule("earlier-a"), sync_test_rule("earlier-b")];
        let late_ack = WorkerResponse::SyncRulesAck {
            rule_count: earlier.len(),
            ruleset_hash: crate::compute_ruleset_hash(earlier.iter()),
        };
        send_frame(
            &mut worker,
            &frame(&serde_json::to_vec(&late_ack).unwrap()).unwrap(),
        )
        .await
        .unwrap();

        let fake_worker = tokio::spawn(async move {
            let frame = recv_frame(&mut worker).await.unwrap().unwrap();
            let RelayCommand::SyncRules(rules) = serde_json::from_slice(&frame).unwrap() else {
                panic!("expected SyncRules");
            };
            let ack = WorkerResponse::SyncRulesAck {
                rule_count: rules.len(),
                ruleset_hash: crate::compute_ruleset_hash(rules.iter()),
            };
            send_frame(
                &mut worker,
                &super::frame(&serde_json::to_vec(&ack).unwrap()).unwrap(),
            )
            .await
            .unwrap();
        });

        let rule_count = sync_worker(
            &stream,
            Vec::new(),
            vec![sync_test_rule("current")],
            Duration::from_secs(5),
        )
        .await
        .unwrap();
        fake_worker.await.unwrap();
        assert_eq!(rule_count, 1);
    }

    /// With no workers, an empty ruleset leaves nothing to deliver, so the
    /// caller may clear its dirty flag; a non-empty one is still undelivered.
    ///
    /// Authority: with no workers, an empty ruleset has no worker to clear.
    /// Returning false for it kept the flag set and re-ran the sync every
    /// 100 ms protocol tick for as long as mcrd ran.
    #[tokio::test]
    async fn an_empty_ruleset_leaves_nothing_to_sync() {
        let logger = create_test_logger();
        let manager = Arc::new(Mutex::new(WorkerManager::new(
            1,
            logger.clone(),
            std::collections::HashMap::new(),
        )));
        assert!(sync_rules_to_workers(&[], &manager, &logger).await);
        assert!(!sync_rules_to_workers(&[sync_test_rule("r")], &manager, &logger).await);
    }

    /// A static rule on `input` for 239.1.1.1:5000 with one output on `output`.
    fn static_rule(rule_id: &str, input: &str, output: &str) -> ForwardingRule {
        ForwardingRule {
            rule_id: rule_id.to_string(),
            input_interface: input.to_string(),
            input_group: "239.1.1.1".parse().unwrap(),
            outputs: vec![crate::OutputDestination {
                group: "239.1.1.1".parse().unwrap(),
                port: 5000,
                interface: output.into(),
                ttl: None,
                source_ip: None,
                dst_mac: None,
            }],
            ..sync_test_rule(rule_id)
        }
    }

    /// A coordinator whose MRIB has a (*,G) route for 239.1.1.1 from eth0 to
    /// eth2, and IGMP members of 239.1.1.1 on eth4.
    fn coordinator_with_protocol_state() -> Mutex<Option<ProtocolCoordinator>> {
        let mut state = ProtocolState::new(create_test_logger());
        let group: Ipv4Addr = "239.1.1.1".parse().unwrap();
        let mut star_g = crate::mroute::StarGRoute::new(group, "10.0.0.9".parse().unwrap());
        star_g.upstream_interface = Some("eth0".to_string());
        star_g.add_downstream("eth2");
        state.mrib.add_star_g_route(star_g);
        state.mrib.add_igmp_membership(
            "eth4",
            group,
            crate::mroute::IgmpMembership {
                group,
                expires_at: Instant::now() + Duration::from_secs(260),
                last_reporter: None,
            },
        );
        let (event_tx, event_rx) = mpsc::channel(8);
        let (timer_tx, _timer_rx) = mpsc::channel(8);
        Mutex::new(Some(ProtocolCoordinator::new(
            state, event_rx, event_tx, timer_tx,
        )))
    }

    fn outputs_of<'a>(rules: &'a [ForwardingRule], input: &str) -> Vec<&'a str> {
        let rule = rules
            .iter()
            .find(|r| r.input_interface == input)
            .unwrap_or_else(|| panic!("no rule for input {input}: {rules:?}"));
        let mut outputs: Vec<&str> = rule.outputs.iter().map(|o| &*o.interface).collect();
        outputs.sort_unstable();
        outputs
    }

    /// The set a periodic sync or a restarted worker gets holds the
    /// protocol-learned rule, and the static rule with the interfaces that
    /// IGMP and PIM add to it.
    ///
    /// Before, these syncs sent only `master_rules`: the (*,G) rule on eth0
    /// was gone from the worker, and eth2 and eth4 were never outputs of the
    /// static rule, as no static rule was in the MRIB.
    #[test]
    fn full_rule_set_keeps_protocol_rules_and_merges_static_rules() {
        let master_rules = Mutex::new(HashMap::from([(
            "s".to_string(),
            static_rule("s", "eth1", "eth3"),
        )]));
        let coordinator = coordinator_with_protocol_state();

        let rules = full_rule_set(&master_rules, &coordinator);

        assert_eq!(rules.len(), 2, "{rules:?}");
        assert_eq!(outputs_of(&rules, "eth0"), ["eth2", "eth4"]);
        assert_eq!(outputs_of(&rules, "eth1"), ["eth2", "eth3", "eth4"]);
        let mrib = &coordinator.lock().unwrap();
        assert!(mrib
            .as_ref()
            .unwrap()
            .state
            .mrib
            .static_rules
            .contains_key("s"));
    }

    /// After `config load --replace`, the supervisor starts workers for and
    /// syncs the full rule set: the new static rule merged, the old one gone,
    /// and the protocol-learned rule kept.
    #[test]
    fn config_load_syncs_the_full_rule_set() {
        let master_rules = Mutex::new(HashMap::from([(
            "old".to_string(),
            static_rule("old", "eth1", "eth3"),
        )]));
        let coordinator = coordinator_with_protocol_state();
        full_rule_set(&master_rules, &coordinator);

        let config = Config::from_forwarding_rules(&[static_rule("new", "eth5", "eth6")]);
        let (response, action) = handle_supervisor_command(
            crate::SupervisorCommand::LoadConfig {
                config,
                replace: true,
            },
            &master_rules,
            &Mutex::new(HashMap::new()),
            &std::sync::atomic::AtomicU8::new(0),
            &RwLock::new(HashMap::new()),
            &Mutex::new(HashMap::new()),
            None,
            None,
        );
        assert!(
            matches!(response, crate::Response::Success(_)),
            "{response:?}"
        );
        assert_eq!(action, CommandAction::EnsureWorkersAndSyncAll);

        let rules = full_rule_set(&master_rules, &coordinator);

        assert_eq!(rules.len(), 2, "{rules:?}");
        assert_eq!(outputs_of(&rules, "eth0"), ["eth2", "eth4"]);
        assert_eq!(outputs_of(&rules, "eth5"), ["eth2", "eth4", "eth6"]);
    }

    /// A worker whose interface has no rule in the set gets an empty
    /// SyncRules, so that it stops the rules it has. When the last IGMP
    /// member of a group leaves, the (*,G) rule goes and its input interface
    /// can have no rule left; a worker skipped there kept relaying.
    #[tokio::test]
    async fn a_worker_with_no_rules_left_gets_an_empty_sync() {
        let logger = create_test_logger();
        let manager = Arc::new(Mutex::new(WorkerManager::new(
            1,
            logger.clone(),
            std::collections::HashMap::new(),
        )));
        let (supervisor_end, mut worker_end) = tokio::net::UnixStream::pair().unwrap();
        let child = tokio::process::Command::new("sleep")
            .arg("30")
            .kill_on_drop(true)
            .spawn()
            .unwrap();
        manager
            .lock()
            .unwrap()
            .register_spawned_worker(
                worker_manager::SpawnedWorker {
                    child,
                    capture: worker_manager::CaptureSocket::for_test(1),
                    ingress_cmd_stream: supervisor_end,
                    log_pipe: None,
                    stats_pipe: None,
                },
                "lo",
                0,
            )
            .unwrap();

        let fake_worker = tokio::spawn(async move {
            let mut synced = Vec::new();
            for _ in 0..2 {
                let frame = recv_frame(&mut worker_end).await.unwrap().unwrap();
                let RelayCommand::SyncRules(rules) = serde_json::from_slice(&frame).unwrap() else {
                    panic!("expected SyncRules");
                };
                let ack = WorkerResponse::SyncRulesAck {
                    rule_count: rules.len(),
                    ruleset_hash: crate::compute_ruleset_hash(rules.iter()),
                };
                send_frame(
                    &mut worker_end,
                    &super::frame(&serde_json::to_vec(&ack).unwrap()).unwrap(),
                )
                .await
                .unwrap();
                synced.push(rules.len());
            }
            synced
        });

        let mut elsewhere = sync_test_rule("elsewhere");
        elsewhere.input_interface = "eth9".to_string();
        assert!(sync_rules_to_workers(&[elsewhere], &manager, &logger).await);
        assert!(sync_rules_to_workers(&[], &manager, &logger).await);
        assert_eq!(fake_worker.await.unwrap(), vec![0, 0]);
    }

    /// The protocol tick spawns workers through `spawn_planned_workers`. A
    /// spawn that fails (here: no such interface) must be tracked as a
    /// pending spawn, so the health tick retries it, and the interface must
    /// count as having workers, so the next tick does not plan it again.
    #[tokio::test]
    async fn failed_planned_spawn_is_tracked_for_retry() {
        let logger = create_test_logger();
        let manager = Mutex::new(WorkerManager::new(1, logger.clone(), HashMap::new()));
        let iface = "mcr-nosuch0";
        let core_ids = manager
            .lock()
            .unwrap()
            .plan_workers_for_interface(iface, false)
            .unwrap();

        spawn_planned_workers(iface, core_ids, &manager, &logger).await;

        let mgr = manager.lock().unwrap();
        assert!(mgr.pending_spawns.contains_key(&(iface.to_string(), 0)));
        assert!(mgr.has_workers_for_interface(iface));
    }

    /// An RTM_NEWROUTE answer with the given attributes, in the format of
    /// the kernel.
    fn route_answer(attrs: &[(u16, &[u8])]) -> Vec<u8> {
        let mut body = vec![libc::AF_INET as u8, 32, 0, 0, 254, 0, 0, 1, 0, 0, 0, 0];
        for (kind, data) in attrs {
            body.extend_from_slice(&((4 + data.len()) as u16).to_ne_bytes());
            body.extend_from_slice(&kind.to_ne_bytes());
            body.extend_from_slice(data);
            while body.len() % 4 != 0 {
                body.push(0);
            }
        }
        let mut msg = Vec::new();
        msg.extend_from_slice(&((16 + body.len()) as u32).to_ne_bytes());
        msg.extend_from_slice(&libc::RTM_NEWROUTE.to_ne_bytes());
        msg.extend_from_slice(&[0; 10]);
        msg.extend_from_slice(&body);
        msg
    }

    /// The gateway is the RTA_GATEWAY attribute of the answer. An answer
    /// without one (a directly connected destination), an error answer and
    /// a short answer give None.
    #[test]
    fn a_route_answer_gives_its_gateway() {
        use super::parse_route_gateway;
        let table = 254u32.to_ne_bytes();
        let oif = 3u32.to_ne_bytes();
        let answer = route_answer(&[
            (libc::RTA_TABLE, &table),
            (libc::RTA_DST, &[10, 81, 0, 5]),
            (libc::RTA_OIF, &oif),
            (libc::RTA_GATEWAY, &[10, 80, 0, 254]),
        ]);
        assert_eq!(
            parse_route_gateway(&answer),
            Some(std::net::Ipv4Addr::new(10, 80, 0, 254))
        );

        let direct = route_answer(&[(libc::RTA_DST, &[10, 80, 0, 7]), (libc::RTA_OIF, &oif)]);
        assert_eq!(parse_route_gateway(&direct), None);

        let mut error = route_answer(&[]);
        error[4..6].copy_from_slice(&(libc::NLMSG_ERROR as u16).to_ne_bytes());
        assert_eq!(parse_route_gateway(&error), None);
        assert_eq!(parse_route_gateway(&answer[..20]), None);
    }

    /// The RPF lookup gives the interface and the gateway of the kernel
    /// route, as `ip route get` shows them. Needs CAP_NET_ADMIN and
    /// CAP_SYS_ADMIN: `unshare -Urn <test binary> --ignored <name>`, or
    /// root.
    #[test]
    #[ignore = "needs a network namespace: unshare -Urn <test binary> --ignored"]
    fn the_rpf_lookup_gives_the_kernel_gateway() {
        use super::{lookup_rpf_route, RpfRoute};
        use std::net::Ipv4Addr;
        std::thread::spawn(|| {
            // A new network namespace for this thread only
            nix::sched::unshare(nix::sched::CloneFlags::CLONE_NEWNET).expect("unshare");
            for cmd in [
                "ip link add rpf0 type dummy",
                "ip addr add 10.80.0.1/24 dev rpf0",
                "ip link set rpf0 up",
                "ip route add 10.81.0.0/24 via 10.80.0.254",
            ] {
                let ok = std::process::Command::new("sh")
                    .args(["-c", cmd])
                    .status()
                    .unwrap();
                assert!(ok.success(), "{cmd}");
            }
            assert_eq!(
                lookup_rpf_route(Ipv4Addr::new(10, 81, 0, 5)),
                Some(RpfRoute {
                    interface: "rpf0".to_string(),
                    gateway: Some(Ipv4Addr::new(10, 80, 0, 254)),
                })
            );
            assert_eq!(
                lookup_rpf_route(Ipv4Addr::new(10, 80, 0, 7)),
                Some(RpfRoute {
                    interface: "rpf0".to_string(),
                    gateway: None,
                })
            );
        })
        .join()
        .unwrap();
    }
}
