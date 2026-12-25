// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Worker process lifecycle management.
//!
//! This module handles spawning, monitoring, and managing data plane worker processes.
//! Workers are spawned per-interface with configurable core pinning and fanout groups.

use super::{frame, send_frame};
use anyhow::Result;
use std::collections::HashMap;
use std::os::unix::io::AsRawFd;
use std::sync::{Arc, Mutex, Weak};
use tokio::net::UnixStream;
use tokio::process::{Child, Command};
use tokio::time::Duration;

use crate::logging::{Facility, Logger};
use crate::{log_debug, log_error, log_info, log_warning, RelayCommand};

use super::socket_helpers;

/// Initial backoff delay for restarting failed workers
pub(super) const INITIAL_BACKOFF_MS: u64 = 250;
/// Maximum backoff delay for restarting failed workers (16 seconds)
pub(super) const MAX_BACKOFF_MS: u64 = 16000;
/// A worker that ran this long and then failed is restarted at once. One
/// that fails sooner may fail again at once, so its restarts back off.
const STABLE_RUN: std::time::Duration = std::time::Duration::from_secs(10);

/// Type alias for an async command stream to a worker
pub(super) type CmdStream = Arc<tokio::sync::Mutex<UnixStream>>;

/// Type alias for a command stream with associated interface name
pub(super) type CmdStreamWithInterface = (String, Arc<tokio::sync::Mutex<UnixStream>>);

/// Result of spawning a data plane worker process.
///
/// Bundles the child process handle, command streams, and optional pipes
/// returned by `spawn_data_plane_worker()`.
pub(super) struct SpawnedWorker {
    pub child: tokio::process::Child,
    /// The supervisor's copy of the worker's capture socket
    pub capture: CaptureSocket,
    pub ingress_cmd_stream: UnixStream,
    pub log_pipe: Option<std::os::unix::io::OwnedFd>,
    pub stats_pipe: Option<std::os::unix::io::OwnedFd>,
}

/// The fanout group of an interface. The kernel selected its ID, so no
/// other group in the network namespace has it. The kernel keeps the group
/// while one of its sockets is open. Each [`CaptureSocket`] holds a
/// reference, so the group is alive while a reference is alive.
pub(super) struct FanoutGroup {
    pub(super) id: u16,
}

/// The supervisor's copy of the capture socket of a worker. The supervisor
/// sends the socket to the worker and keeps this copy until it reaps the
/// worker. Thus the socket, and its fanout group, stay open while the
/// supervisor knows of the worker, and a new worker of the interface can
/// join the group by its ID.
pub(super) struct CaptureSocket {
    fd: std::os::fd::OwnedFd,
    /// Ifindex the socket is bound to. A same-name re-create of the
    /// interface changes the name's ifindex and strands the worker.
    pub(super) ifindex: i32,
    group: Arc<FanoutGroup>,
}

#[cfg(test)]
impl CaptureSocket {
    /// A stand-in for tests that need a registered worker but no capture:
    /// /dev/null bound to `ifindex`, in fanout group 1.
    pub(super) fn for_test(ifindex: i32) -> Self {
        CaptureSocket {
            fd: std::fs::File::open("/dev/null").unwrap().into(),
            ifindex,
            group: Arc::new(FanoutGroup { id: 1 }),
        }
    }
}

/// Differentiates worker types for unified handling
#[derive(Debug, Clone, PartialEq)]
pub(super) enum WorkerType {
    DataPlane { interface: String, core_id: u32 },
}

/// Holds all information about a single worker process
pub(super) struct Worker {
    pub(super) pid: u32,
    pub(super) worker_type: WorkerType,
    pub(super) child: Child,
    pub(super) ingress_cmd_stream: Option<Arc<tokio::sync::Mutex<UnixStream>>>,
    #[cfg_attr(feature = "testing", allow(dead_code))]
    pub(super) log_pipe: Option<std::os::unix::io::OwnedFd>,
    #[cfg_attr(feature = "testing", allow(dead_code))]
    pub(super) stats_pipe: Option<std::os::unix::io::OwnedFd>,
    /// The capture socket. The supervisor keeps it, and its fanout group,
    /// open until it reaps the worker.
    pub(super) capture: CaptureSocket,
    /// When the worker was started
    pub(super) started: std::time::Instant,
    /// Killed for a re-bind and not yet reaped: gets no commands, and the
    /// health tick restarts it without backoff once it has exited.
    pub(super) stopping: bool,
}

/// Per-interface worker configuration and state
pub(super) struct InterfaceWorkers {
    /// Number of workers for this interface (from pinning config or default 1)
    pub(super) num_workers: usize,
    /// Fanout group of this interface, while one of its sockets is open
    pub(super) fanout_group: Weak<FanoutGroup>,
    /// Specific core IDs to pin workers to (from config pinning section)
    /// If None, workers use sequential core IDs starting from 0
    pub(super) pinned_cores: Option<Vec<u32>>,
}

/// Centralized manager for all worker lifecycle operations
pub(super) struct WorkerManager {
    // Configuration
    pub(super) num_cores_per_interface: usize,
    pub(super) logger: Logger,
    /// Core pinning configuration from startup config (interface -> core list)
    pub(super) pinning: HashMap<String, Vec<u32>>,

    // Per-interface state
    pub(super) interfaces: HashMap<String, InterfaceWorkers>,

    // Worker state
    pub(super) workers: HashMap<u32, Worker>,
    pub(super) backoff_counters: HashMap<(String, u32), u64>,
    pub(super) worker_stats: Arc<Mutex<HashMap<u32, crate::WorkerReport>>>,

    /// Tracks workers currently being restarted (interface, core_id) -> backoff_ms
    pub(super) restarting: HashMap<(String, u32), u64>,

    /// Failed spawns pending retry: (interface, core_id) -> (backoff_ms,
    /// whether the interface was absent)
    pub(super) pending_spawns: HashMap<(String, u32), (u64, bool)>,

    /// Marked at each netlink link event: wakes the restarts that wait for
    /// an absent interface (see [`wait_before_restart`]).
    pub(super) link_events: tokio::sync::watch::Sender<()>,

    /// The decap listeners, one for each (interface, port) that a Decap
    /// rule names. The supervisor binds each and sends a copy to each
    /// worker of the interface with the rules.
    pub(super) decap_listeners: HashMap<(String, u16), DecapListener>,

    /// Set by [`WorkerManager::take_workers_for_shutdown`]: no worker starts
    /// any more.
    shutting_down: bool,
}

/// A decap listener that the supervisor opened, and the ifindex of the
/// device it is bound to. A re-created interface has another ifindex, so
/// its listener is opened again.
pub(super) struct DecapListener {
    fd: std::os::fd::OwnedFd,
    ifindex: i32,
}

/// Information about a worker that has exited, for async restart handling
pub(super) struct ExitedWorkerInfo {
    pub(super) interface: String,
    pub(super) core_id: u32,
    pub(super) graceful: bool,
    pub(super) backoff_ms: u64,
    /// The interface did not exist when the last spawn failed
    pub(super) absent: bool,
}

/// Wait before a restart: for the backoff of `info`, but if its interface is
/// absent, only until the interface exists. The interface is looked up by the
/// name in the rule at each link event, not compared with the event's name,
/// because that name can be an altname. Returns whether the interface came.
///
/// A worker that fails on an interface that exists waits for its whole
/// backoff, whatever happens to other links.
pub(super) async fn wait_before_restart(
    info: &ExitedWorkerInfo,
    mut link_events: tokio::sync::watch::Receiver<()>,
) -> bool {
    let present = || socket_helpers::get_interface_index(&info.interface).is_ok();
    link_events.mark_unchanged(); // before the look: no event is missed
    if info.graceful {
        return false;
    }
    let backoff = tokio::time::sleep(Duration::from_millis(info.backoff_ms));
    if present() {
        if !info.absent {
            backoff.await;
        }
        return info.absent;
    }
    tokio::pin!(backoff);
    loop {
        tokio::select! {
            () = &mut backoff => return false,
            Ok(()) = link_events.changed() => if present() {
                return true;
            }
        }
    }
}

/// Spawn a data plane worker process for the given interface and core.
///
/// Creates necessary IPC channels (command streams, log pipe, stats pipe) and
/// spawns the worker subprocess. The worker receives AF_PACKET socket from
/// the supervisor via SCM_RIGHTS for privilege separation.
///
/// IMPORTANT: The AF_PACKET socket (`capture`, from
/// [`WorkerManager::open_capture_socket`]) is created BEFORE spawning the
/// child process. This ensures that if socket creation fails (e.g.,
/// interface doesn't exist), no orphaned child process is left running.
///
/// With `pin_cpu`, the worker pins itself to `core_id`; otherwise `core_id`
/// only identifies it and the scheduler places it.
pub async fn spawn_data_plane_worker(
    core_id: u32,
    interface: String,
    capture: CaptureSocket,
    pin_cpu: bool,
    logger: &Logger,
) -> Result<SpawnedWorker> {
    let fanout_group_id = capture.group.id;
    logger.debug(
        Facility::Supervisor,
        &format!(
            "Spawning worker for interface '{}' core {} (fanout_group_id={})",
            interface, core_id, fanout_group_id
        ),
    );

    // Create pipe for worker stderr (for JSON logging).
    // Keep as OwnedFd to ensure cleanup on error paths. Every end is
    // close-on-exec, so no other worker spawned later inherits one; the child
    // keeps only its own write end, made inheritable in pre_exec below.
    #[cfg(not(feature = "testing"))]
    let (log_read_fd, log_write_fd) = {
        let (read_fd, write_fd) = nix::unistd::pipe2(nix::fcntl::OFlag::O_CLOEXEC)?;
        (Some(read_fd), Some(write_fd))
    };
    #[cfg(feature = "testing")]
    let (log_read_fd, log_write_fd): (
        Option<std::os::unix::io::OwnedFd>,
        Option<std::os::unix::io::OwnedFd>,
    ) = (None, None);

    // Create pipe for worker stats (JSON stats reporting).
    // Keep as OwnedFd to ensure cleanup on error paths.
    #[cfg(not(feature = "testing"))]
    let (stats_read_fd, stats_write_fd) = {
        let (read_fd, write_fd) = nix::unistd::pipe2(nix::fcntl::OFlag::O_CLOEXEC)?;
        (Some(read_fd), Some(write_fd))
    };
    #[cfg(feature = "testing")]
    let (stats_read_fd, stats_write_fd): (
        Option<std::os::unix::io::OwnedFd>,
        Option<std::os::unix::io::OwnedFd>,
    ) = (None, None);

    // Extract raw FD values for the pre_exec closure (raw FDs are Copy).
    // The OwnedFds above ensure cleanup if spawn fails.
    #[cfg(not(feature = "testing"))]
    let (log_read_raw, log_write_raw) = (
        log_read_fd.as_ref().map(|fd| fd.as_raw_fd()),
        log_write_fd.as_ref().map(|fd| fd.as_raw_fd()),
    );
    #[cfg(not(feature = "testing"))]
    let stats_read_raw = stats_read_fd.as_ref().map(|fd| fd.as_raw_fd());
    #[cfg(not(feature = "testing"))]
    let stats_write_raw = stats_write_fd.as_ref().map(|fd| fd.as_raw_fd());
    // pre_exec renumbers onto fds 3 (start-up socket) and 2 (log pipe); a
    // stats fd with either number would be overwritten before exec.
    #[cfg(not(feature = "testing"))]
    if let Some(fd @ (2 | 3)) = stats_write_raw {
        anyhow::bail!("stats pipe write end is fd {fd}, which the worker's stdio setup overwrites");
    }

    // Create the supervisor-worker communication socket pair
    let (supervisor_sock, worker_sock) = UnixStream::pair()?;

    // The child gets worker_sock as FD 3; the parent closes its copy after spawn.
    let worker_sock_owned: std::os::fd::OwnedFd = worker_sock.into_std()?.into();
    let worker_fd = worker_sock_owned.as_raw_fd();

    let mut command = Command::new(std::env::current_exe()?);
    command
        .arg("worker")
        .arg("--core-id")
        .arg(core_id.to_string())
        .arg("--data-plane")
        .arg("--input-interface-name")
        .arg(&interface)
        .arg("--fanout-group-id")
        .arg(fanout_group_id.to_string())
        .process_group(0);
    if pin_cpu {
        command.arg("--pin-cpu");
    }

    // Pass stats pipe FD via environment variable
    #[cfg(not(feature = "testing"))]
    if let Some(write_fd) = stats_write_raw {
        command.env("MCR_STATS_PIPE_FD", write_fd.to_string());
    }

    // Ensure worker_sock becomes FD 3 in the child, and redirect stderr to pipe.
    // The closure captures raw FD values (Copy) so OwnedFds remain in parent for cleanup.
    // SAFETY: between fork and exec, a child of a process with threads may only
    // make async-signal-safe calls. The closure makes only such calls (dup2,
    // close, fcntl) and does not allocate: `last_os_error` only reads errno.
    unsafe {
        command.pre_exec(move || {
            if worker_fd != 3 {
                if libc::dup2(worker_fd, 3) == -1 {
                    return Err(std::io::Error::last_os_error());
                }
                if libc::close(worker_fd) == -1 {
                    return Err(std::io::Error::last_os_error());
                }
            }

            #[cfg(not(feature = "testing"))]
            if let Some(write_fd) = log_write_raw {
                if libc::dup2(write_fd, 2) == -1 {
                    return Err(std::io::Error::last_os_error());
                }
                if libc::close(write_fd) == -1 {
                    return Err(std::io::Error::last_os_error());
                }
                if let Some(read_fd) = log_read_raw {
                    if libc::close(read_fd) == -1 {
                        return Err(std::io::Error::last_os_error());
                    }
                }
            }

            #[cfg(not(feature = "testing"))]
            if let Some(read_fd) = stats_read_raw {
                if libc::close(read_fd) == -1 {
                    return Err(std::io::Error::last_os_error());
                }
            }

            // The stats write end is passed by number, so it must survive
            // exec. Cleared here, in the child only, so that no other worker
            // spawned while this fd is open inherits it.
            #[cfg(not(feature = "testing"))]
            if let Some(write_fd) = stats_write_raw {
                if libc::fcntl(write_fd, libc::F_SETFD, 0) == -1 {
                    return Err(std::io::Error::last_os_error());
                }
            }

            Ok(())
        });
    }

    let child = command.spawn()?;
    drop(worker_sock_owned);

    // Close write ends in parent by dropping the OwnedFds.
    // Read ends are kept for log/stats consumption.
    drop(log_write_fd);
    drop(stats_write_fd);

    // log_read_fd and stats_read_fd are already OwnedFd
    let log_pipe = log_read_fd;
    let stats_pipe = stats_read_fd;

    // Send command socket to the child process
    let ingress_cmd_supervisor_stream =
        socket_helpers::create_and_send_socketpair(&supervisor_sock).await?;

    // Send the pre-created AF_PACKET socket to the worker
    socket_helpers::send_fd(&supervisor_sock, capture.fd.as_raw_fd()).await?;

    Ok(SpawnedWorker {
        child,
        capture,
        ingress_cmd_stream: ingress_cmd_supervisor_stream,
        log_pipe,
        stats_pipe,
    })
}

/// Open the capture socket of a new worker of `interface` with the manager
/// locked, then spawn the worker without the lock. During the shutdown this
/// never returns: the task of the caller ends with the runtime.
pub(super) async fn spawn_worker(
    manager: &Mutex<WorkerManager>,
    core_id: u32,
    interface: &str,
    logger: &Logger,
) -> Result<SpawnedWorker> {
    let opened = {
        let mut mgr = manager.lock().unwrap();
        if mgr.shutting_down {
            None
        } else {
            Some((mgr.open_capture_socket(interface)?, mgr.pins_cpu(interface)))
        }
    };
    let Some((capture, pin_cpu)) = opened else {
        return std::future::pending().await;
    };
    spawn_data_plane_worker(core_id, interface.to_string(), capture, pin_cpu, logger).await
}

/// Tell `workers` to stop, wait until they exit, and kill those that still
/// run after `timeout`.
///
/// The caller must not hold the lock of the [`WorkerManager`]. A restart that
/// comes due meanwhile takes this lock. If it blocks the runtime thread that
/// drives the timers, the waits in here never end.
pub(super) async fn shutdown_workers(
    mut workers: HashMap<u32, Worker>,
    timeout: Duration,
    logger: &Logger,
) {
    log_info!(
        logger,
        Facility::Supervisor,
        "Graceful shutdown initiated, signaling workers"
    );

    let mut shutdown_tasks = Vec::new();

    for worker in workers.values() {
        let cmd_bytes = frame(&serde_json::to_vec(&RelayCommand::Shutdown).unwrap()).unwrap();

        if let Some(ingress_stream) = &worker.ingress_cmd_stream {
            let stream_mutex = ingress_stream.clone();
            let worker_type_desc = format!("{:?}", worker.worker_type);
            let cmd_bytes_clone = cmd_bytes.clone();

            let task = tokio::spawn(async move {
                let mut stream = stream_mutex.lock().await;
                if let Err(e) = send_frame(&mut *stream, &cmd_bytes_clone).await {
                    eprintln!(
                        "[Supervisor] Failed to send Shutdown to {} ingress: {}",
                        worker_type_desc, e
                    );
                }
            });
            shutdown_tasks.push(task);
        }
    }

    let send_timeout = Duration::from_secs(1);
    let await_all = async {
        for task in shutdown_tasks {
            let _ = task.await;
        }
    };
    match tokio::time::timeout(send_timeout, await_all).await {
        Ok(_) => {
            eprintln!("[Supervisor] All shutdown commands sent successfully");
        }
        Err(_) => {
            eprintln!("[Supervisor] Warning: Timeout sending shutdown commands");
        }
    }

    let grace_period = Duration::from_millis(500);
    eprintln!(
        "[Supervisor] Waiting {:?} grace period for workers to process shutdown",
        grace_period
    );
    tokio::time::sleep(grace_period).await;

    let num_workers = workers.len();
    log_info!(
        logger,
        Facility::Supervisor,
        &format!(
            "Waiting for {} workers to exit (timeout: {:?})",
            num_workers, timeout
        )
    );

    let shutdown_start = tokio::time::Instant::now();
    let mut exited_count = 0;

    while !workers.is_empty() {
        if shutdown_start.elapsed() >= timeout {
            log_warning!(
                logger,
                Facility::Supervisor,
                &format!(
                    "Shutdown timeout exceeded, {} workers still running, force killing",
                    workers.len()
                )
            );

            for (pid, worker) in workers.iter_mut() {
                log_warning!(
                    logger,
                    Facility::Supervisor,
                    &format!("Force killing worker {} ({:?})", pid, worker.worker_type)
                );
                let _ = worker.child.kill().await;
            }
            break;
        }

        let mut exited_pids = Vec::new();
        for (pid, worker) in &mut workers {
            match worker.child.try_wait() {
                Ok(Some(status)) => {
                    log_info!(
                        logger,
                        Facility::Supervisor,
                        &format!(
                            "Worker {} ({:?}) exited with status: {}",
                            pid, worker.worker_type, status
                        )
                    );
                    exited_pids.push(*pid);
                    exited_count += 1;
                }
                Ok(None) => continue,
                Err(e) => {
                    log_warning!(
                        logger,
                        Facility::Supervisor,
                        &format!("Error checking worker {}: {}", pid, e)
                    );
                    exited_pids.push(*pid);
                }
            }
        }

        for pid in exited_pids {
            workers.remove(&pid);
        }

        tokio::time::sleep(Duration::from_millis(100)).await;
    }

    log_info!(
        logger,
        Facility::Supervisor,
        &format!("All workers exited ({} total)", exited_count)
    );
}

impl WorkerManager {
    /// Create a new WorkerManager with the given configuration
    pub(super) fn new(
        num_cores_per_interface: usize,
        logger: Logger,
        pinning: HashMap<String, Vec<u32>>,
    ) -> Self {
        Self {
            num_cores_per_interface,
            logger,
            pinning,
            interfaces: HashMap::new(),
            workers: HashMap::new(),
            backoff_counters: HashMap::new(),
            worker_stats: Arc::new(Mutex::new(HashMap::new())),
            restarting: HashMap::new(),
            pending_spawns: HashMap::new(),
            link_events: tokio::sync::watch::channel(()).0,
            decap_listeners: HashMap::new(),
            shutting_down: false,
        }
    }

    /// Copies of the decap listeners that the Decap rules in `rules` need
    /// on `interface`, by port. A listener is opened and bound when a rule
    /// first needs it. A port that does not bind is logged and left out: no
    /// worker unwraps on it until a later rule change binds it.
    pub(super) fn decap_listeners_for(
        &mut self,
        interface: &str,
        rules: &[crate::ForwardingRule],
    ) -> Vec<(u16, std::os::fd::OwnedFd)> {
        let ports: std::collections::BTreeSet<u16> = rules
            .iter()
            .filter(|r| {
                r.input_interface == interface && matches!(r.egress, crate::EgressMode::Decap)
            })
            .map(|r| r.input_port)
            .collect();
        let mut listeners = Vec::new();
        for port in ports {
            let key = (interface.to_string(), port);
            if self
                .decap_listeners
                .get(&key)
                .is_some_and(|l| !socket_helpers::ifindex_names(interface, l.ifindex))
            {
                self.decap_listeners.remove(&key);
            }
            if !self.decap_listeners.contains_key(&key) {
                match socket_helpers::open_decap_listener(interface, port) {
                    Ok((fd, ifindex)) => {
                        log_info!(
                            self.logger,
                            Facility::Supervisor,
                            &format!("decap listener bound: if={interface} port={port}")
                        );
                        self.decap_listeners
                            .insert(key.clone(), DecapListener { fd, ifindex });
                    }
                    Err(e) => {
                        log_error!(
                            self.logger,
                            Facility::Supervisor,
                            &format!(
                                "decap listener bind failed: if={interface} port={port}: {e}; \
                                 nothing unwraps"
                            )
                        );
                        continue;
                    }
                }
            }
            match self.decap_listeners[&key].fd.try_clone() {
                Ok(fd) => listeners.push((port, fd)),
                Err(e) => log_error!(
                    self.logger,
                    Facility::Supervisor,
                    &format!("decap listener: if={interface} port={port}: {e}")
                ),
            }
        }
        listeners
    }

    /// Close the decap listeners that no Decap rule in `rules`, the
    /// complete rule set, names. A worker closes its copy when its last
    /// rule on the port goes, so the port is then free.
    pub(super) fn prune_decap_listeners(&mut self, rules: &[crate::ForwardingRule]) {
        self.decap_listeners.retain(|(interface, port), _| {
            rules.iter().any(|r| {
                matches!(r.egress, crate::EgressMode::Decap)
                    && r.input_interface == *interface
                    && r.input_port == *port
            })
        });
    }

    /// Whether `interface`'s workers are pinned to their cores: only a
    /// `pinning` entry pins. Pinning the others to cores counted from 0 would
    /// put every interface's first worker on the same core.
    pub(super) fn pins_cpu(&self, interface: &str) -> bool {
        self.pinning.contains_key(interface)
    }

    /// Register an interface and its number of workers, if it is new
    pub(super) fn get_or_create_interface(&mut self, interface: &str, is_pinned: bool) {
        if self.interfaces.contains_key(interface) {
            return;
        }

        let pinned_cores = self.pinning.get(interface).cloned();

        let num_workers = if let Some(ref cores) = pinned_cores {
            cores.len()
        } else if is_pinned {
            self.num_cores_per_interface
        } else {
            1
        };

        self.interfaces.insert(
            interface.to_string(),
            InterfaceWorkers {
                num_workers,
                fanout_group: Weak::new(),
                pinned_cores: pinned_cores.clone(),
            },
        );

        if let Some(ref cores) = pinned_cores {
            log_debug!(
                self.logger,
                Facility::Supervisor,
                &format!(
                    "Registered interface '{}', pinned to cores {:?}",
                    interface, cores
                )
            );
        } else {
            log_debug!(
                self.logger,
                Facility::Supervisor,
                &format!(
                    "Registered interface '{}', workers={}",
                    interface, num_workers
                )
            );
        }
    }

    /// Open a capture socket for a new worker of `interface`. The socket
    /// joins the fanout group of the interface while a socket of that group
    /// is open. Otherwise it makes a new group, and the kernel selects an ID
    /// that no other group in the network namespace has. The caller holds
    /// the manager for the whole call, so two workers that start at the same
    /// time cannot both make a group.
    pub(super) fn open_capture_socket(&mut self, interface: &str) -> Result<CaptureSocket> {
        let existing = self
            .interfaces
            .get(interface)
            .and_then(|i| i.fanout_group.upgrade());
        let (fd, ifindex, id) = socket_helpers::create_af_packet_socket(
            interface,
            existing.as_ref().map(|g| g.id),
            &self.logger,
        )?;
        let group = existing.unwrap_or_else(|| Arc::new(FanoutGroup { id }));
        if let Some(i) = self.interfaces.get_mut(interface) {
            i.fanout_group = Arc::downgrade(&group);
        }
        Ok(CaptureSocket { fd, ifindex, group })
    }

    /// Check if workers exist (or are being restarted) for a given interface
    pub(super) fn has_workers_for_interface(&self, interface: &str) -> bool {
        self.workers.values().any(|w| {
            matches!(&w.worker_type, WorkerType::DataPlane { interface: iface, .. } if iface == interface)
        }) || self.is_restarting_for_interface(interface)
    }

    /// Spawn a data plane worker for the given interface and core
    pub(super) async fn spawn_data_plane_for_interface(
        &mut self,
        interface: &str,
        core_id: u32,
    ) -> Result<()> {
        let capture = self.open_capture_socket(interface)?;
        let spawned = spawn_data_plane_worker(
            core_id,
            interface.to_string(),
            capture,
            self.pins_cpu(interface),
            &self.logger,
        )
        .await?;

        let pid = spawned
            .child
            .id()
            .ok_or_else(|| anyhow::anyhow!("Worker process exited immediately after spawn"))?;
        let ingress_cmd_stream_arc = Arc::new(tokio::sync::Mutex::new(spawned.ingress_cmd_stream));

        self.workers.insert(
            pid,
            Worker {
                pid,
                worker_type: WorkerType::DataPlane {
                    interface: interface.to_string(),
                    core_id,
                },
                child: spawned.child,
                ingress_cmd_stream: Some(ingress_cmd_stream_arc),
                log_pipe: spawned.log_pipe,
                stats_pipe: spawned.stats_pipe,
                capture: spawned.capture,
                started: std::time::Instant::now(),
                stopping: false,
            },
        );

        log_debug!(
            self.logger,
            Facility::Supervisor,
            &format!(
                "Worker spawned for interface '{}' (PID={}, core={})",
                interface, pid, core_id
            )
        );

        self.backoff_counters
            .insert((interface.to_string(), core_id), INITIAL_BACKOFF_MS);

        #[cfg(not(feature = "testing"))]
        if let Some(pipe_fd) = self.workers.get(&pid).and_then(|w| w.log_pipe.as_ref()) {
            self.spawn_log_consumer(pid, pipe_fd)?;
        }

        #[cfg(not(feature = "testing"))]
        if let Some(pipe_fd) = self.workers.get(&pid).and_then(|w| w.stats_pipe.as_ref()) {
            self.spawn_stats_consumer(pid, pipe_fd)?;
        }

        Ok(())
    }

    /// Plan which workers need spawning for an interface (non-async).
    ///
    /// Returns None if workers already exist, or Some(core_ids) with the
    /// list of core IDs to spawn. The caller should drop the lock, spawn
    /// workers using `spawn_worker()`, then call
    /// `register_spawned_worker()` to register them.
    pub(super) fn plan_workers_for_interface(
        &mut self,
        interface: &str,
        is_pinned: bool,
    ) -> Option<Vec<u32>> {
        if self.has_workers_for_interface(interface) {
            return None;
        }

        self.get_or_create_interface(interface, is_pinned);

        let (num_workers, pinned_cores) = self
            .interfaces
            .get(interface)
            .map(|i| (i.num_workers, i.pinned_cores.clone()))
            .unwrap_or((1, None));

        log_debug!(
            self.logger,
            Facility::Supervisor,
            &format!(
                "Planning {} worker(s) for interface '{}'{}",
                num_workers,
                interface,
                if pinned_cores.is_some() {
                    " (pinned)"
                } else {
                    ""
                }
            )
        );

        let core_ids = if let Some(cores) = pinned_cores {
            cores
        } else {
            (0..num_workers as u32).collect()
        };

        Some(core_ids)
    }

    /// Spawn workers for an interface (if not already spawned).
    ///
    /// If the interface does not exist, its workers become pending spawns: the
    /// health tick starts them when it appears. Any other failure is an error.
    ///
    /// Note: This method holds &mut self across .await points. It is safe to call
    /// from contexts that don't need to remain responsive (e.g. startup), but
    /// should NOT be called from inside the main select! loop. Use
    /// plan_workers_for_interface() + tokio::spawn for non-blocking spawning.
    pub(super) async fn ensure_workers_for_interface(
        &mut self,
        interface: &str,
        is_pinned: bool,
    ) -> Result<bool> {
        let plan = self.plan_workers_for_interface(interface, is_pinned);
        let core_ids = match plan {
            Some(p) => p,
            None => return Ok(false),
        };

        let mut absent = false;
        for core_id in core_ids {
            let Err(e) = self
                .spawn_data_plane_for_interface(interface, core_id)
                .await
            else {
                continue;
            };
            if socket_helpers::get_interface_index(interface).is_ok() {
                return Err(e);
            }
            self.track_failed_spawn(interface, core_id);
            absent = true;
        }
        if absent {
            log_warning!(
                self.logger,
                Facility::Supervisor,
                &format!(
                    "Interface '{interface}' does not exist; its workers start when it appears"
                )
            );
        }

        Ok(true)
    }

    /// Detect exited workers (non-blocking) and return info needed for async restart.
    ///
    /// This is the fast detection phase: calls try_wait() on all workers,
    /// removes dead workers, updates backoff counters, and marks entries in
    /// `self.restarting`. The caller handles the slow work (sleep + spawn)
    /// outside the select! loop via tokio::spawn.
    pub(super) fn detect_exited_workers(&mut self) -> Vec<ExitedWorkerInfo> {
        let mut exited_workers = Vec::new();
        for (pid, worker) in &mut self.workers {
            match worker.child.try_wait() {
                Ok(Some(status)) => {
                    exited_workers.push((
                        *pid,
                        worker.worker_type.clone(),
                        status,
                        worker.stopping,
                        worker.started.elapsed() >= STABLE_RUN,
                    ));
                }
                Ok(None) => continue,
                Err(e) => {
                    log_warning!(
                        self.logger,
                        Facility::Supervisor,
                        &format!("Error checking worker {}: {}", pid, e)
                    );
                    continue;
                }
            }
        }

        let mut result = Vec::new();
        for (pid, worker_type, status, stopping, stable) in exited_workers {
            self.workers.remove(&pid);

            let WorkerType::DataPlane { interface, core_id } = worker_type;
            let backoff_key = (interface.clone(), core_id);
            // Status 0 soon after the start backs off too: it could repeat.
            let graceful = stopping || (status.success() && stable);

            let backoff_ms = if stopping {
                log_info!(
                    self.logger,
                    Facility::Supervisor,
                    &format!(
                        "Data Plane worker PID {} (interface={}, core={}) stopped for re-bind, restarting immediately",
                        pid, interface, core_id
                    )
                );
                self.backoff_counters
                    .insert(backoff_key.clone(), INITIAL_BACKOFF_MS);
                0
            } else if graceful {
                log_info!(
                    self.logger,
                    Facility::Supervisor,
                    &format!(
                        "Data Plane worker PID {} (interface={}, core={}) exited gracefully, restarting immediately",
                        pid, interface, core_id
                    )
                );
                // Reset backoff for graceful exits
                self.backoff_counters
                    .insert(backoff_key.clone(), INITIAL_BACKOFF_MS);
                0 // no sleep needed
            } else if stable {
                log_warning!(
                    self.logger,
                    Facility::Supervisor,
                    &format!(
                        "Data Plane worker PID {} (interface={}, core={}) failed (status: {}), restarting immediately",
                        pid, interface, core_id, status
                    )
                );
                self.backoff_counters
                    .insert(backoff_key.clone(), INITIAL_BACKOFF_MS);
                0
            } else {
                let backoff = self
                    .backoff_counters
                    .entry(backoff_key.clone())
                    .or_insert(INITIAL_BACKOFF_MS);
                let current_backoff = *backoff;
                log_warning!(
                    self.logger,
                    Facility::Supervisor,
                    &format!(
                        "Data Plane worker PID {} (interface={}, core={}) failed (status: {}), restarting after {}ms",
                        pid, interface, core_id, status, current_backoff
                    )
                );
                *backoff = (*backoff * 2).min(MAX_BACKOFF_MS);
                current_backoff
            };

            // Mark as restarting so get_worker_info() reports it
            self.restarting.insert(backoff_key, backoff_ms);

            result.push(ExitedWorkerInfo {
                interface,
                core_id,
                graceful,
                backoff_ms,
                absent: false,
            });
        }

        result
    }

    /// Track a failed initial spawn attempt for retry with exponential backoff.
    /// Returns the backoff duration in milliseconds.
    pub(super) fn track_failed_spawn(&mut self, interface: &str, core_id: u32) -> u64 {
        let key = (interface.to_string(), core_id);

        // Calculate backoff using existing exponential pattern
        let backoff = self
            .backoff_counters
            .entry(key.clone())
            .or_insert(INITIAL_BACKOFF_MS);
        let current_backoff = *backoff;
        *backoff = (*backoff * 2).min(MAX_BACKOFF_MS);

        // Track as pending spawn and in restarting (for ListWorkers visibility)
        let absent = socket_helpers::get_interface_index(interface).is_err();
        self.pending_spawns
            .insert(key.clone(), (current_backoff, absent));
        self.restarting.insert(key, current_backoff);

        current_backoff
    }

    /// Drain pending spawn retries, returning them as ExitedWorkerInfo for unified handling.
    pub(super) fn drain_pending_spawns(&mut self) -> Vec<ExitedWorkerInfo> {
        self.pending_spawns
            .drain()
            .map(
                |((interface, core_id), (backoff_ms, absent))| ExitedWorkerInfo {
                    interface,
                    core_id,
                    graceful: false, // always apply backoff
                    backoff_ms,
                    absent,
                },
            )
            .collect()
    }

    /// Drain pending spawns for a specific interface (called on netlink interface-up event).
    ///
    /// This enables immediate retry when an interface appears, rather than waiting
    /// for the next health check tick.
    pub(super) fn drain_pending_spawns_for_interface(
        &mut self,
        interface: &str,
    ) -> Vec<ExitedWorkerInfo> {
        let keys_to_remove: Vec<_> = self
            .pending_spawns
            .keys()
            .filter(|(iface, _)| iface == interface)
            .cloned()
            .collect();

        keys_to_remove
            .into_iter()
            .filter_map(|key| {
                let (backoff_ms, absent) = self.pending_spawns.remove(&key)?;
                // Also remove from restarting since we're handling it now
                self.restarting.remove(&key);
                Some(ExitedWorkerInfo {
                    interface: key.0,
                    core_id: key.1,
                    graceful: true, // Skip backoff - interface just came up
                    backoff_ms,
                    absent,
                })
            })
            .collect()
    }

    /// Register a newly spawned worker after async restart completes.
    ///
    /// Inserts the worker, clears the restarting entry, and spawns
    /// log/stats consumers.
    pub(super) fn register_spawned_worker(
        &mut self,
        mut spawned: SpawnedWorker,
        interface: &str,
        core_id: u32,
    ) -> Result<u32> {
        if self.shutting_down {
            // It started while the shutdown took the workers, and has no rules.
            let _ = spawned.child.start_kill();
            anyhow::bail!("the supervisor is shutting down");
        }
        let pid = spawned
            .child
            .id()
            .ok_or_else(|| anyhow::anyhow!("Worker process exited immediately after spawn"))?;

        let ingress_cmd_stream_arc = Arc::new(tokio::sync::Mutex::new(spawned.ingress_cmd_stream));

        self.workers.insert(
            pid,
            Worker {
                pid,
                worker_type: WorkerType::DataPlane {
                    interface: interface.to_string(),
                    core_id,
                },
                child: spawned.child,
                ingress_cmd_stream: Some(ingress_cmd_stream_arc),
                log_pipe: spawned.log_pipe,
                stats_pipe: spawned.stats_pipe,
                capture: spawned.capture,
                started: std::time::Instant::now(),
                stopping: false,
            },
        );

        // Clear restarting state
        self.restarting.remove(&(interface.to_string(), core_id));

        // The backoff is kept: a worker that starts can still fail at once.
        // It is reset when a worker that ran for STABLE_RUN exits.

        log_debug!(
            self.logger,
            Facility::Supervisor,
            &format!(
                "Worker registered for interface '{}' (PID={}, core={})",
                interface, pid, core_id
            )
        );

        #[cfg(not(feature = "testing"))]
        if let Some(pipe_fd) = self.workers.get(&pid).and_then(|w| w.log_pipe.as_ref()) {
            self.spawn_log_consumer(pid, pipe_fd)?;
        }

        #[cfg(not(feature = "testing"))]
        if let Some(pipe_fd) = self.workers.get(&pid).and_then(|w| w.stats_pipe.as_ref()) {
            self.spawn_stats_consumer(pid, pipe_fd)?;
        }

        Ok(pid)
    }

    /// Stop the workers whose capture socket is bound to an ifindex that no
    /// longer names their interface (it was deleted, or re-created or
    /// renamed so the name moved to another device), as judged by
    /// [`socket_helpers::ifindex_names`]. That check is also what keeps a
    /// worker already re-bound to a re-created device running. `interface`
    /// and `ifindex` only narrow which workers are looked at: EnsureWorkers
    /// passes the rule's interface; a netlink RTM_DELLINK passes the index it
    /// removed, and no name, since the worker may know the device by an
    /// altname the message does not carry.
    ///
    /// A stopped worker is marked `stopping` and SIGKILLed; the health tick
    /// reaps it and restarts it through the normal path, which replays its
    /// rules from `master_rules`. Waiting for the reap before the restart
    /// matters: PACKET_FANOUT refuses to join a group whose existing member
    /// is bound to another device. Returns the PIDs stopped.
    pub(super) fn stop_stale_workers(
        &mut self,
        interface: Option<&str>,
        ifindex: Option<i32>,
    ) -> Vec<u32> {
        let mut stopped = Vec::new();
        for w in self.workers.values_mut() {
            let WorkerType::DataPlane {
                interface: iface, ..
            } = &w.worker_type;
            if w.stopping
                || interface.is_some_and(|i| i != iface)
                || ifindex.is_some_and(|i| i != w.capture.ifindex)
                || socket_helpers::ifindex_names(iface, w.capture.ifindex)
            {
                continue;
            }
            w.stopping = true;
            if let Err(e) = w.child.start_kill() {
                log_warning!(
                    self.logger,
                    Facility::Supervisor,
                    &format!("Failed to stop worker {} for re-bind: {}", w.pid, e)
                );
            }
            log_info!(
                self.logger,
                Facility::Supervisor,
                &format!(
                    "Interface '{}' no longer has ifindex {}; stopping worker PID {} to re-bind",
                    iface, w.capture.ifindex, w.pid
                )
            );
            stopped.push(w.pid);
        }
        stopped
    }

    /// Check if an interface has workers currently being restarted
    pub(super) fn is_restarting_for_interface(&self, interface: &str) -> bool {
        self.restarting.keys().any(|(iface, _)| iface == interface)
    }

    /// Take all workers out for [`shutdown_workers`]. No worker starts or
    /// registers after this.
    pub(super) fn take_workers_for_shutdown(&mut self) -> HashMap<u32, Worker> {
        self.shutting_down = true;
        std::mem::take(&mut self.workers)
    }

    /// Get all data plane command streams for broadcasting
    pub(super) fn get_all_dp_cmd_streams(&self) -> Vec<CmdStream> {
        self.workers
            .values()
            .filter(|w| !w.stopping)
            .filter_map(|w| w.ingress_cmd_stream.clone())
            .collect()
    }

    /// Get all data plane command streams with interface name
    pub(super) fn get_all_dp_cmd_streams_with_interface(&self) -> Vec<CmdStreamWithInterface> {
        self.workers
            .values()
            .filter(|w| !w.stopping)
            .filter_map(|w| {
                let WorkerType::DataPlane { interface, .. } = &w.worker_type;
                w.ingress_cmd_stream
                    .as_ref()
                    .map(|stream| (interface.clone(), stream.clone()))
            })
            .collect()
    }

    /// Get worker info for all workers (for ListWorkers command)
    ///
    /// Includes both running workers and workers currently being restarted.
    pub(super) fn get_worker_info(&self) -> Vec<crate::WorkerInfo> {
        let restarting = |interface: &str, backoff_ms| crate::WorkerStatus::Restarting {
            backoff_ms,
            waiting_for_interface: socket_helpers::get_interface_index(interface)
                .is_err()
                .then(|| interface.to_string()),
        };
        let mut info: Vec<crate::WorkerInfo> = self
            .workers
            .values()
            .map(|w| {
                let WorkerType::DataPlane { interface, core_id } = &w.worker_type;
                crate::WorkerInfo {
                    pid: w.pid,
                    worker_type: "DataPlane".to_string(),
                    core_id: Some(*core_id),
                    interface: Some(interface.clone()),
                    status: if w.stopping {
                        restarting(interface, 0)
                    } else {
                        crate::WorkerStatus::Running
                    },
                }
            })
            .collect();

        // Add entries for workers currently being restarted
        for ((interface, core_id), backoff_ms) in &self.restarting {
            info.push(crate::WorkerInfo {
                pid: 0,
                worker_type: "DataPlane".to_string(),
                core_id: Some(*core_id),
                interface: Some(interface.clone()),
                status: restarting(interface, *backoff_ms),
            });
        }

        info
    }

    /// Spawn async task to consume JSON logs from worker's stderr pipe
    #[cfg(not(feature = "testing"))]
    pub(super) fn spawn_log_consumer(
        &self,
        worker_pid: u32,
        pipe_fd: &std::os::unix::io::OwnedFd,
    ) -> Result<()> {
        use tokio::io::{AsyncBufReadExt, BufReader};

        // try_clone dups close-on-exec, so later workers do not inherit it.
        let std_file = std::fs::File::from(pipe_fd.try_clone()?);
        let tokio_file = tokio::fs::File::from_std(std_file);
        let reader = BufReader::new(tokio_file);
        let mut lines = reader.lines();

        tokio::spawn(async move {
            while let Ok(Some(line)) = lines.next_line().await {
                eprintln!("[Worker {}] {}", worker_pid, line);
            }
            eprintln!("[Supervisor] Worker {} log stream closed", worker_pid);
        });

        Ok(())
    }

    /// Spawn async task to consume JSON stats from worker's stats pipe
    #[cfg(not(feature = "testing"))]
    pub(super) fn spawn_stats_consumer(
        &self,
        worker_pid: u32,
        pipe_fd: &std::os::unix::io::OwnedFd,
    ) -> Result<()> {
        use tokio::io::{AsyncBufReadExt, BufReader};

        // try_clone dups close-on-exec, so later workers do not inherit it.
        let std_file = std::fs::File::from(pipe_fd.try_clone()?);
        let tokio_file = tokio::fs::File::from_std(std_file);
        let reader = BufReader::new(tokio_file);
        let mut lines = reader.lines();

        let worker_stats = self.worker_stats.clone();

        tokio::spawn(async move {
            while let Ok(Some(line)) = lines.next_line().await {
                match serde_json::from_str::<crate::WorkerReport>(&line) {
                    Ok(stats) => {
                        worker_stats.lock().unwrap().insert(worker_pid, stats);
                    }
                    Err(e) => {
                        eprintln!(
                            "[Supervisor] Failed to parse stats from worker {}: {}",
                            worker_pid, e
                        );
                    }
                }
            }
            eprintln!("[Supervisor] Worker {} stats stream closed", worker_pid);
            worker_stats.lock().unwrap().remove(&worker_pid);
        });

        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::logging::{MPSCRingBuffer, Severity};
    use crate::worker::packet_parser::VNET_HDR_LEN;
    use crate::worker::rx_ring::{RxRing, FRAMES};
    use std::sync::atomic::AtomicU8;
    use std::sync::{Arc, RwLock};

    fn create_test_logger() -> Logger {
        let ringbuffer = Arc::new(MPSCRingBuffer::new(16));
        let global_min_level = Arc::new(AtomicU8::new(Severity::Debug as u8));
        let facility_min_levels = Arc::new(RwLock::new(std::collections::HashMap::new()));
        Logger::from_mpsc(ringbuffer, global_min_level, facility_min_levels)
    }

    fn create_test_manager() -> WorkerManager {
        WorkerManager::new(1, create_test_logger(), HashMap::new())
    }

    /// A Decap rule on `interface` and UDP `port`.
    fn decap_rule(id: &str, interface: &str, port: u16) -> crate::ForwardingRule {
        crate::ForwardingRule {
            rule_id: id.to_string(),
            name: None,
            input_interface: interface.to_string(),
            input_group: std::net::Ipv4Addr::UNSPECIFIED,
            input_port: port,
            input_protocol: 17,
            input_source: None,
            outputs: vec![],
            egress: crate::EgressMode::Decap,
            ttl_policy: crate::TtlPolicy::Preserve,
            source: crate::RuleSource::Dynamic,
        }
    }

    /// The local UDP port of a socket.
    fn local_port(fd: &std::os::fd::OwnedFd) -> u16 {
        let addr = socket2::SockRef::from(fd).local_addr().unwrap();
        addr.as_socket().unwrap().port()
    }

    /// The supervisor binds one decap listener for each (interface, port)
    /// that a Decap rule names, gives each worker a copy, and closes it
    /// when no rule names it.
    #[test]
    fn decap_listeners_are_one_per_interface_and_port() {
        let mut mgr = create_test_manager();
        let mut rules = vec![
            decap_rule("a", "lo", 27321),
            decap_rule("b", "lo", 27321),
            decap_rule("c", "lo", 27322),
            decap_rule("other-if", "mcr-no-such0", 27323),
        ];
        rules[1].input_source = Some("10.0.0.1".parse().unwrap());

        let first = mgr.decap_listeners_for("lo", &rules);
        let ports: Vec<u16> = first.iter().map(|(p, _)| *p).collect();
        assert_eq!(ports, vec![27321, 27322]);
        for (port, fd) in &first {
            assert_eq!(local_port(fd), *port, "bound to the rule's port");
        }
        assert_eq!(mgr.decap_listeners.len(), 2);
        let held = |mgr: &WorkerManager, port| {
            mgr.decap_listeners[&("lo".to_string(), port)]
                .fd
                .as_raw_fd()
        };
        let before = held(&mgr, 27321);

        // A second worker of the interface gets copies of the same sockets.
        let second = mgr.decap_listeners_for("lo", &rules);
        assert_eq!(second.len(), 2);
        assert_eq!(held(&mgr, 27321), before, "not opened again");

        rules.retain(|r| r.input_port != 27322);
        mgr.prune_decap_listeners(&rules);
        assert_eq!(
            mgr.decap_listeners.keys().collect::<Vec<_>>(),
            vec![&("lo".to_string(), 27321)]
        );
        mgr.prune_decap_listeners(&[]);
        assert!(mgr.decap_listeners.is_empty());
    }

    /// A port that does not bind gives the worker no listener, and is tried
    /// again at the next rule change.
    #[test]
    fn a_decap_listener_that_does_not_bind_is_left_out() {
        let mut mgr = create_test_manager();
        let rules = [decap_rule("x", "mcr-no-such0", 27324)];
        assert!(mgr.decap_listeners_for("mcr-no-such0", &rules).is_empty());
        assert!(mgr.decap_listeners.is_empty());
    }

    /// A worker whose start was under way when the shutdown took the workers
    /// is killed, not registered: the shutdown would not wait for it. No
    /// later start gets as far as opening a socket: `mcr-nosuch0` would give
    /// an error there.
    #[tokio::test]
    async fn no_worker_starts_during_the_shutdown() {
        let manager = Mutex::new(create_test_manager());
        let (ingress_cmd_stream, _worker_end) = UnixStream::pair().unwrap();
        let mut command = tokio::process::Command::new("sleep");
        let child = command.arg("30").spawn().unwrap();
        let pid = child.id().unwrap();
        let spawned = SpawnedWorker {
            child,
            capture: CaptureSocket::for_test(1),
            ingress_cmd_stream,
            log_pipe: None,
            stats_pipe: None,
        };

        assert!(manager
            .lock()
            .unwrap()
            .take_workers_for_shutdown()
            .is_empty());
        assert!(manager
            .lock()
            .unwrap()
            .register_spawned_worker(spawned, "lo", 0)
            .is_err());
        assert!(manager.lock().unwrap().workers.is_empty());
        // Reaped or a zombie: not running
        let stat = || std::fs::read_to_string(format!("/proc/{pid}/stat"));
        let deadline = std::time::Instant::now() + Duration::from_secs(5);
        while stat().is_ok_and(|s| !s.contains(") Z")) {
            assert!(std::time::Instant::now() < deadline, "the worker runs");
            tokio::time::sleep(Duration::from_millis(10)).await;
        }

        let logger = create_test_logger();
        let start = spawn_worker(&manager, 0, "mcr-nosuch0", &logger);
        let returned = tokio::time::timeout(Duration::from_millis(50), start).await;
        assert!(returned.is_err(), "the start went on");
    }

    /// How long `wait_before_restart` waits, in ms, and what it returns. The
    /// backoff is 1 s, and a link event comes after 100 ms.
    async fn waited(interface: &str, absent: bool) -> (u128, bool) {
        let info = ExitedWorkerInfo {
            interface: interface.to_string(),
            core_id: 0,
            graceful: false,
            backoff_ms: 1000,
            absent,
        };
        let events = tokio::sync::watch::channel(()).0;
        let start = std::time::Instant::now();
        let (came, ()) = tokio::join!(wait_before_restart(&info, events.subscribe()), async {
            tokio::time::sleep(Duration::from_millis(100)).await;
            events.send_replace(());
        });
        (start.elapsed().as_millis(), came)
    }

    /// The backoff is cut short only by the interface of the worker, and
    /// only if the interface was absent.
    #[tokio::test]
    async fn only_the_return_of_its_interface_ends_a_backoff() {
        let (ms, came) = waited("lo", true).await;
        assert!(came && ms < 500, "it is back already: {ms} ms");
        let (ms, came) = waited("lo", false).await;
        assert!(!came && ms >= 1000, "it was never absent: {ms} ms");
        let (ms, came) = waited("mcr-nosuch0", true).await;
        assert!(!came && ms >= 1000, "another link changed: {ms} ms");
    }

    #[test]
    fn test_track_failed_spawn_initial_backoff() {
        let mut mgr = create_test_manager();

        let backoff = mgr.track_failed_spawn("eth0", 0);

        assert_eq!(backoff, INITIAL_BACKOFF_MS);
        assert!(mgr.pending_spawns.contains_key(&("eth0".to_string(), 0)));
        assert!(mgr.restarting.contains_key(&("eth0".to_string(), 0)));
    }

    #[test]
    fn test_track_failed_spawn_exponential_backoff() {
        let mut mgr = create_test_manager();

        // First failure: 250ms
        let backoff1 = mgr.track_failed_spawn("eth0", 0);
        assert_eq!(backoff1, 250);

        // Drain to simulate retry
        mgr.drain_pending_spawns();

        // Second failure: 500ms
        let backoff2 = mgr.track_failed_spawn("eth0", 0);
        assert_eq!(backoff2, 500);

        mgr.drain_pending_spawns();

        // Third failure: 1000ms
        let backoff3 = mgr.track_failed_spawn("eth0", 0);
        assert_eq!(backoff3, 1000);
    }

    #[test]
    fn test_track_failed_spawn_max_backoff() {
        let mut mgr = create_test_manager();

        // Simulate many failures to reach max backoff
        for _ in 0..10 {
            mgr.track_failed_spawn("eth0", 0);
            mgr.drain_pending_spawns();
        }

        let backoff = mgr.track_failed_spawn("eth0", 0);
        assert_eq!(backoff, MAX_BACKOFF_MS);
    }

    #[test]
    fn test_drain_pending_spawns_empties_map() {
        let mut mgr = create_test_manager();

        mgr.track_failed_spawn("eth0", 0);
        mgr.track_failed_spawn("eth1", 0);

        assert_eq!(mgr.pending_spawns.len(), 2);

        let drained = mgr.drain_pending_spawns();

        assert_eq!(drained.len(), 2);
        assert!(mgr.pending_spawns.is_empty());
    }

    #[test]
    fn test_drain_pending_spawns_returns_correct_info() {
        let mut mgr = create_test_manager();

        mgr.track_failed_spawn("eth0", 0);

        let drained = mgr.drain_pending_spawns();

        assert_eq!(drained.len(), 1);
        assert_eq!(drained[0].interface, "eth0");
        assert_eq!(drained[0].core_id, 0);
        assert_eq!(drained[0].backoff_ms, INITIAL_BACKOFF_MS);
        assert!(!drained[0].graceful); // Should apply backoff
    }

    #[test]
    fn test_drain_pending_spawns_for_interface_filters_correctly() {
        let mut mgr = create_test_manager();

        mgr.track_failed_spawn("eth0", 0);
        mgr.track_failed_spawn("eth0", 1);
        mgr.track_failed_spawn("eth1", 0);

        let drained = mgr.drain_pending_spawns_for_interface("eth0");

        assert_eq!(drained.len(), 2);
        assert!(drained.iter().all(|info| info.interface == "eth0"));

        // eth1 should still be pending
        assert_eq!(mgr.pending_spawns.len(), 1);
        assert!(mgr.pending_spawns.contains_key(&("eth1".to_string(), 0)));
    }

    #[test]
    fn test_drain_pending_spawns_for_interface_removes_from_restarting() {
        let mut mgr = create_test_manager();

        mgr.track_failed_spawn("eth0", 0);

        assert!(mgr.restarting.contains_key(&("eth0".to_string(), 0)));

        mgr.drain_pending_spawns_for_interface("eth0");

        assert!(!mgr.restarting.contains_key(&("eth0".to_string(), 0)));
    }

    #[test]
    fn test_drain_pending_spawns_for_interface_sets_graceful_true() {
        let mut mgr = create_test_manager();

        mgr.track_failed_spawn("eth0", 0);

        let drained = mgr.drain_pending_spawns_for_interface("eth0");

        assert_eq!(drained.len(), 1);
        assert!(drained[0].graceful); // Should skip backoff since interface just came up
    }

    #[test]
    fn test_drain_pending_spawns_for_interface_nonexistent() {
        let mut mgr = create_test_manager();

        mgr.track_failed_spawn("eth0", 0);

        let drained = mgr.drain_pending_spawns_for_interface("eth1");

        assert!(drained.is_empty());
        // eth0 should still be pending
        assert_eq!(mgr.pending_spawns.len(), 1);
    }

    #[test]
    fn test_pending_spawns_visible_in_restarting() {
        let mut mgr = create_test_manager();

        mgr.track_failed_spawn("eth0", 0);

        // is_restarting_for_interface should return true
        assert!(mgr.is_restarting_for_interface("eth0"));
        assert!(!mgr.is_restarting_for_interface("eth1"));
    }

    #[test]
    fn test_multiple_cores_same_interface() {
        let mut mgr = create_test_manager();

        mgr.track_failed_spawn("eth0", 0);
        mgr.track_failed_spawn("eth0", 1);
        mgr.track_failed_spawn("eth0", 2);

        assert_eq!(mgr.pending_spawns.len(), 3);

        let drained = mgr.drain_pending_spawns_for_interface("eth0");

        assert_eq!(drained.len(), 3);
        let core_ids: Vec<u32> = drained.iter().map(|info| info.core_id).collect();
        assert!(core_ids.contains(&0));
        assert!(core_ids.contains(&1));
        assert!(core_ids.contains(&2));
    }

    // ── Re-bind stop ──

    fn test_worker(child: Child, interface: &str, ifindex: i32) -> Worker {
        Worker {
            pid: child.id().unwrap(),
            worker_type: WorkerType::DataPlane {
                interface: interface.to_string(),
                core_id: 0,
            },
            child,
            ingress_cmd_stream: None,
            log_pipe: None,
            stats_pipe: None,
            capture: CaptureSocket {
                fd: std::fs::File::open("/dev/null").unwrap().into(),
                ifindex,
                group: Arc::new(FanoutGroup { id: 1 }),
            },
            started: std::time::Instant::now(),
            stopping: false,
        }
    }

    /// A worker that ran for STABLE_RUN and then failed is restarted at once.
    /// One that fails again and again soon after its start waits longer each
    /// time, until one has run for STABLE_RUN.
    #[tokio::test]
    async fn only_a_worker_that_fails_soon_after_its_start_waits() {
        let mut mgr = create_test_manager();
        let mut waits = Vec::new();
        // The third one exits with status 0, which must not loop either.
        for (i, stable) in [true, false, false, false, true, false]
            .into_iter()
            .enumerate()
        {
            let child = Command::new(if i == 2 { "true" } else { "false" })
                .spawn()
                .unwrap();
            let mut worker = test_worker(child, "eth9", 1);
            if stable {
                worker.started -= STABLE_RUN;
            }
            worker.child.wait().await.unwrap();
            mgr.workers.insert(worker.pid, worker);
            waits.push(mgr.detect_exited_workers()[0].backoff_ms);
        }
        assert_eq!(waits, [0, 250, 500, 1000, 0, 250]);
    }

    /// A worker bound to an ifindex its interface no longer has is stopped
    /// and restarted with no backoff; one whose ifindex still names the
    /// interface is left alone; a worker that failed on its own still backs
    /// off. "lo" is ifindex 1 in every network namespace; i32::MAX names no
    /// device.
    #[tokio::test]
    async fn stale_worker_is_stopped_and_restarted_without_backoff() {
        let mut mgr = create_test_manager();
        let spawn = |prog: &str, args: &[&str]| Command::new(prog).args(args).spawn().unwrap();
        let live = test_worker(spawn("sleep", &["30"]), "lo", 1);
        let stale = test_worker(spawn("sleep", &["30"]), "lo", i32::MAX);
        let failed = test_worker(spawn("false", &[]), "eth9", 1);
        let (live_pid, stale_pid, failed_pid) = (live.pid, stale.pid, failed.pid);
        for w in [live, stale, failed] {
            mgr.workers.insert(w.pid, w);
        }

        assert_eq!(mgr.stop_stale_workers(Some("lo"), None), vec![stale_pid]);
        assert!(mgr.workers[&stale_pid].stopping);
        assert!(!mgr.workers[&live_pid].stopping);
        // Stopping workers get no further commands.
        assert!(mgr.get_all_dp_cmd_streams().is_empty());

        for pid in [stale_pid, failed_pid] {
            mgr.workers
                .get_mut(&pid)
                .unwrap()
                .child
                .wait()
                .await
                .unwrap();
        }
        let exited = mgr.detect_exited_workers();
        assert_eq!(exited.len(), 2);
        let stale_info = exited.iter().find(|i| i.interface == "lo").unwrap();
        assert!(stale_info.graceful);
        assert_eq!(stale_info.backoff_ms, 0);
        let failed_info = exited.iter().find(|i| i.interface == "eth9").unwrap();
        assert!(!failed_info.graceful);
        assert_eq!(failed_info.backoff_ms, INITIAL_BACKOFF_MS);

        mgr.workers
            .get_mut(&live_pid)
            .unwrap()
            .child
            .start_kill()
            .unwrap();
    }

    // ── Fanout groups, in a private network namespace ──
    //
    // Needs CAP_NET_ADMIN and CAP_NET_RAW in a network namespace of its own:
    // `unshare -Urn <test binary> --ignored <name>`, or root.

    /// An IPv4 multicast frame that the first tap filter accepts, numbered
    /// `n` in its last byte.
    fn numbered_frame(n: u8) -> Vec<u8> {
        let mut f = vec![
            0x01, 0x00, 0x5e, 0x01, 0x02, 0x03, 2, 0, 0, 0, 0, 1, 0x08, 0x00,
        ];
        f.extend_from_slice(&[0x45, 0, 0, 29, 0, 0, 0, 0, 64, 17, 0, 0]);
        f.extend_from_slice(&[10, 0, 0, 1, 239, 1, 2, 3]);
        f.extend_from_slice(&[0; 8]);
        f.push(n);
        f
    }

    /// The numbers of the frames waiting in a receive ring.
    fn received(ring: &mut RxRing) -> Vec<u8> {
        let mut got = Vec::new();
        ring.take(VNET_HDR_LEN, FRAMES, |frame, _| {
            if frame.len() == VNET_HDR_LEN + numbered_frame(0).len() {
                got.push(frame[frame.len() - 1]);
            }
            true
        });
        got
    }

    fn ring_of(capture: &CaptureSocket) -> RxRing {
        RxRing::map(capture.fd.as_raw_fd()).unwrap()
    }

    /// A plain packet socket that sends on `interface` and receives nothing.
    fn sender_on(interface: &str) -> std::os::fd::OwnedFd {
        let socket = socket2::Socket::new(socket2::Domain::PACKET, socket2::Type::RAW, None);
        let socket = socket.unwrap();
        // SAFETY: an all-zero sockaddr_ll is valid; the fields used are set.
        let mut addr: libc::sockaddr_ll = unsafe { std::mem::zeroed() };
        addr.sll_family = libc::AF_PACKET as u16;
        addr.sll_ifindex = socket_helpers::get_interface_index(interface).unwrap();
        // SAFETY: `addr` is a sockaddr_ll of the size passed.
        let rc = unsafe {
            libc::bind(
                socket.as_raw_fd(),
                (&addr as *const libc::sockaddr_ll).cast(),
                std::mem::size_of::<libc::sockaddr_ll>() as libc::socklen_t,
            )
        };
        assert_eq!(rc, 0, "bind: {}", std::io::Error::last_os_error());
        socket.into()
    }

    /// Pin the calling thread to `cpu`. False if the CPU is not available.
    fn run_on(cpu: usize) -> bool {
        // SAFETY: an all-zero cpu_set_t is an empty set; CPU_SET writes in it.
        let mut set: libc::cpu_set_t = unsafe { std::mem::zeroed() };
        // SAFETY: `set` is a valid cpu_set_t. CPU_SET checks the index of the word
        // that it writes, so a `cpu` that is too large panics.
        unsafe { libc::CPU_SET(cpu, &mut set) };
        // SAFETY: `set` is a valid cpu_set_t and its size is passed.
        unsafe { libc::sched_setaffinity(0, std::mem::size_of::<libc::cpu_set_t>(), &set) == 0 }
    }

    /// Each supervisor gives each interface a fanout group of its own, with
    /// an ID that the kernel selected. Two managers (as two supervisors in
    /// one network namespace) each open two capture sockets on one
    /// interface. The two sockets of a manager share one group, so each
    /// frame goes to one of them, and the frames of two feeds reach both.
    /// The groups of the two managers differ, so each manager receives every
    /// frame once. A worker that is restarted after its sibling joins the
    /// group that the sibling keeps open; when no socket of the group is
    /// open, the next socket makes a new group.
    #[test]
    #[ignore]
    fn each_supervisor_gives_an_interface_its_own_fanout_group() {
        std::thread::spawn(|| {
            // SAFETY: unshare(2) with a flag constant; it moves only this thread.
            assert_eq!(unsafe { libc::unshare(libc::CLONE_NEWNET) }, 0);
            for cmd in [
                "ip link add fo0 type veth peer name fo1",
                "ip link set fo0 up",
                "ip link set fo1 up",
            ] {
                let out = std::process::Command::new("sh")
                    .args(["-c", cmd])
                    .output()
                    .unwrap();
                assert!(out.status.success(), "{cmd}: {:?}", out);
            }
            let managers = [create_test_manager(), create_test_manager()];
            let mut groups = Vec::new();
            for mut mgr in managers {
                mgr.get_or_create_interface("fo0", false);
                let a = mgr.open_capture_socket("fo0").unwrap();
                let b = mgr.open_capture_socket("fo0").unwrap();
                assert_eq!(a.group.id, b.group.id, "one group for one interface");
                groups.push((mgr, a, b));
            }
            assert_ne!(
                groups[0].1.group.id, groups[1].1.group.id,
                "two supervisors, two groups"
            );

            let sender = sender_on("fo1");
            for n in 0..64u8 {
                let mut f = numbered_frame(n);
                f[29] = 1 + n % 2; // two sources, that two workers get
                                   // SAFETY: send reads f.len() bytes from f.
                let sent = unsafe { libc::send(sender.as_raw_fd(), f.as_ptr().cast(), f.len(), 0) };
                assert_eq!(
                    sent,
                    f.len() as isize,
                    "{}",
                    std::io::Error::last_os_error()
                );
            }
            std::thread::sleep(Duration::from_millis(200));

            for (_, a, b) in &groups {
                let (got_a, got_b) = (received(&mut ring_of(a)), received(&mut ring_of(b)));
                let mut all = [got_a.clone(), got_b.clone()].concat();
                all.sort();
                assert_eq!(
                    all,
                    (0..64).collect::<Vec<u8>>(),
                    "each frame once: {got_a:?} {got_b:?}"
                );
                assert_eq!(
                    (got_a.len(), got_b.len()),
                    (32, 32),
                    "a feed for each: {got_a:?} {got_b:?}"
                );
            }

            // A restart joins the group a sibling keeps open; with the
            // group closed, a new socket makes a new group.
            let (mut mgr, a, b) = groups.remove(0);
            let id = a.group.id;
            drop(a);
            assert_eq!(mgr.open_capture_socket("fo0").unwrap().group.id, id);
            drop(b);
            assert!(mgr.interfaces["fo0"].fanout_group.upgrade().is_none());
            let next = mgr.open_capture_socket("fo0").unwrap();
            assert_ne!(next.group.id, id, "a closed group is not reused");
        })
        .join()
        .unwrap();
    }

    /// One socket of the group gets all packets of a feed (one source to one
    /// destination), whole or in fragments, also when they arrive on two
    /// CPUs. So the packets stay in order, and the worker can join the
    /// fragments. The feeds of several sources reach both sockets.
    #[test]
    #[ignore]
    fn each_feed_goes_to_one_worker() {
        std::thread::spawn(|| {
            use std::io::Write;
            nix::sched::unshare(nix::sched::CloneFlags::CLONE_NEWNET).unwrap();
            let out = std::process::Command::new("sh")
                .args([
                    "-c",
                    "ip link add fo0 type veth peer name fo1 && ip link set fo0 up && ip link set fo1 up",
                ])
                .output()
                .unwrap();
            assert!(out.status.success(), "{out:?}");
            let mut mgr = create_test_manager();
            mgr.get_or_create_interface("fo0", false);
            let sockets = [(); 2].map(|()| mgr.open_capture_socket("fo0").unwrap());
            let mut rings = sockets
                .each_ref()
                .map(ring_of);
            let mut sender = std::fs::File::from(sender_on("fo1"));

            // The flags and offset of a whole packet, the same with DF, and
            // of the first and last fragment of a datagram
            const KINDS: [[u8; 2]; 4] = [[0, 0], [0x40, 0], [0x20, 0], [0, 1]];
            let mut feeds = [0, 0]; // for each socket
            for source in 1..=8 {
                for n in 0..32u8 {
                    // Each kind on each CPU
                    run_on(usize::from(n / 4 % 2));
                    let mut f = numbered_frame(n);
                    f[20..22].copy_from_slice(&KINDS[usize::from(n % 4)]);
                    f[29] = source;
                    sender.write_all(&f).unwrap();
                }
                std::thread::sleep(Duration::from_millis(50));
                let got = rings.each_mut().map(received);
                let one = usize::from(got[0].is_empty());
                assert_eq!(got[one], (0..32).collect::<Vec<u8>>(), "all, in order");
                assert!(got[1 - one].is_empty(), "source {source}: {got:?}");
                feeds[one] += 1;
            }
            assert!(feeds.iter().all(|n| *n >= 2), "feeds for each: {feeds:?}");
        })
        .join()
        .unwrap();
    }
}
