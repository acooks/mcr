// SPDX-License-Identifier: Apache-2.0 OR MIT
use anyhow::{Context, Result};
use nix::sched::{sched_setaffinity, CpuSet};
use nix::unistd::{getpid, Gid, Uid};
use std::os::unix::io::{FromRawFd, OwnedFd, RawFd};
use tokio::io::{AsyncWrite, AsyncWriteExt};
use tokio::net::UnixStream;
use tokio::sync::Mutex;

pub mod command_reader;
pub mod data_plane_integrated;
pub mod esp_reassembly;
pub mod packet_parser;
pub mod rx_ring;
pub mod stats_writer;
pub mod tap_filter;
pub mod unified_loop;

use crate::logging::{Facility, Logger};
use crate::{DataPlaneConfig, RelayCommand};
// Unified single-threaded data plane with io_uring
use data_plane_integrated::run_unified_data_plane as data_plane_task;

use caps::{CapSet, Capability};
use nix::sys::socket::{recvmsg, MsgFlags};
use std::collections::HashSet;
use std::os::unix::io::AsRawFd;

/// Channel set for ingress thread communication
pub struct IngressChannelSet {
    pub cmd_stream_fd: OwnedFd,
    /// Pre-configured AF_PACKET socket received from supervisor.
    /// This socket is created and configured (bound, fanout set) by the supervisor
    /// with CAP_NET_RAW privileges, allowing the worker to drop all privileges.
    pub af_packet_fd: OwnedFd,
    /// The decap listener, sized before the worker dropped privileges.
    pub decap_listener: Option<OwnedFd>,
}

// ... other code ...

async fn recv_fd(sock: &UnixStream) -> Result<RawFd> {
    let mut data = [0u8; 1];
    let mut iov = [std::io::IoSliceMut::new(&mut data)];
    let mut cmsg_buf = nix::cmsg_space!([RawFd; 2]);

    // Retry loop to handle race condition where supervisor hasn't sent FD yet
    loop {
        sock.ready(tokio::io::Interest::READABLE).await?;
        match sock.try_io(tokio::io::Interest::READABLE, || {
            recvmsg::<()>(
                sock.as_raw_fd(),
                &mut iov,
                Some(&mut cmsg_buf),
                MsgFlags::empty(),
            )
            .map_err(|e| {
                // Convert nix::errno::Errno to std::io::Error properly
                // so that error kinds like WouldBlock are preserved
                std::io::Error::from_raw_os_error(e as i32)
            })
        }) {
            Ok(msg) => {
                for cmsg in msg.cmsgs()? {
                    if let nix::sys::socket::ControlMessageOwned::ScmRights(fds) = cmsg {
                        if let Some(&fd) = fds.first() {
                            return Ok(fd);
                        }
                    }
                }
                anyhow::bail!("No file descriptor received in SCM_RIGHTS message");
            }
            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                // Socket not ready yet, wait and retry
                continue;
            }
            Err(e) => return Err(e.into()),
        }
    }
}

/// The capabilities a worker keeps when it drops to `nobody`. Forward
/// and ESP egress sockets are raw sockets, which need CAP_NET_RAW. A
/// worker can keep only a capability the supervisor gives it, so each
/// one here must also be in the systemd unit and the `just set-caps`
/// recipe.
const WORKER_CAPABILITIES: [Capability; 1] = [Capability::CAP_NET_RAW];

fn drop_privileges(uid: Uid, gid: Gid, caps_to_keep: Option<&HashSet<Capability>>) -> Result<()> {
    let current_uid = nix::unistd::getuid();
    let current_gid = nix::unistd::getgid();

    // Skip privilege dropping if we're already running as the target uid/gid
    // In this case, we're not actually dropping privileges, so don't try to set capabilities
    // (which requires root privileges)
    if current_uid == uid && current_gid == gid {
        return Ok(());
    }

    // Get the username for initgroups
    let user = nix::unistd::User::from_uid(uid)?
        .ok_or_else(|| anyhow::anyhow!("User not found for uid {}", uid))?;

    // Initialize supplementary groups for the target user (requires CAP_SETGID)
    nix::unistd::initgroups(&std::ffi::CString::new(user.name.as_str())?, gid)
        .context("Failed to initialize supplementary groups")?;

    // Set the GID (requires CAP_SETGID)
    nix::unistd::setgid(gid).context("Failed to set GID")?;

    if let Some(caps) = caps_to_keep {
        // PR_SET_KEEPCAPS preserves Permitted capabilities across setuid().
        // Without this, setuid(non-root) clears all capability sets.
        unsafe {
            if libc::prctl(libc::PR_SET_KEEPCAPS, 1) != 0 {
                return Err(anyhow::anyhow!("Failed to set PR_SET_KEEPCAPS"));
            }
        }

        // Set UID while keepcaps is active — Permitted set is preserved
        nix::unistd::setuid(uid).context("Failed to set UID")?;

        // Now restrict capabilities to only what we need.
        // Permitted is kept (due to keepcaps). Effective is cleared only
        // when the old UID was root, and Effective must stay a subset of
        // Permitted, so reduce Effective first.
        caps::set(None, CapSet::Effective, caps)?;
        caps::set(None, CapSet::Permitted, caps)?;
        caps::set(None, CapSet::Inheritable, caps)?;

        for cap in caps {
            caps::raise(None, CapSet::Ambient, *cap)
                .with_context(|| format!("Failed to raise {:?} in Ambient set", cap))?;
        }

        // Clear keepcaps flag (no longer needed)
        unsafe {
            libc::prctl(libc::PR_SET_KEEPCAPS, 0);
        }
    } else {
        // No capabilities to keep — just drop to target UID
        nix::unistd::setuid(uid).context("Failed to set UID")?;
    }

    Ok(())
}

fn set_cpu_affinity(core_id: usize) -> Result<()> {
    let mut cpu_set = CpuSet::new();
    cpu_set.set(core_id)?;
    sched_setaffinity(getpid(), &cpu_set).context("Failed to set CPU affinity")
}

// --- Relay Command Sender ---

pub struct UnixSocketRelayCommandSender<T: AsyncWrite + Unpin> {
    stream: Mutex<T>,
}

impl<T: AsyncWrite + Unpin> UnixSocketRelayCommandSender<T> {
    pub fn new(stream: T) -> Self {
        Self {
            stream: Mutex::new(stream),
        }
    }

    pub async fn send(&self, command: RelayCommand) -> Result<()> {
        let mut stream = self.stream.lock().await;
        let bytes = serde_json::to_vec(&command)?;
        stream.write_all(&bytes).await?;
        Ok(())
    }
}

// --- Worker Lifecycle Abstraction for Testing ---

pub trait WorkerLifecycle: Send + 'static {
    fn drop_privileges(
        &self,
        uid: Uid,
        gid: Gid,
        caps_to_keep: Option<&HashSet<Capability>>,
    ) -> Result<()>;
    fn set_cpu_affinity(&self, core_id: usize) -> Result<()>;
    fn run_data_plane_task(
        &self,
        config: DataPlaneConfig,
        ingress_channels: IngressChannelSet,
        logger: Logger,
    ) -> Result<()>;
}

pub struct DefaultWorkerLifecycle;

impl WorkerLifecycle for DefaultWorkerLifecycle {
    fn drop_privileges(
        &self,
        uid: Uid,
        gid: Gid,
        caps_to_keep: Option<&HashSet<Capability>>,
    ) -> Result<()> {
        drop_privileges(uid, gid, caps_to_keep)
    }

    fn set_cpu_affinity(&self, core_id: usize) -> Result<()> {
        set_cpu_affinity(core_id)
    }

    fn run_data_plane_task(
        &self,
        config: DataPlaneConfig,
        ingress_channels: IngressChannelSet,
        logger: Logger,
    ) -> Result<()> {
        data_plane_task(config, ingress_channels, logger)
    }
}

pub async fn run_data_plane<T: WorkerLifecycle>(
    config: DataPlaneConfig,
    lifecycle: T,
) -> Result<()> {
    // AF_PACKET socket is created by the supervisor and passed to us via SCM_RIGHTS.
    // This allows workers to drop ALL privileges before they receive the
    // pre-configured socket: receiving a file descriptor needs no capability.

    let core_id = config
        .core_id
        .ok_or_else(|| anyhow::anyhow!("Data plane worker requires core_id"))?;
    if config.pin_cpu {
        lifecycle.set_cpu_affinity(core_id as usize)?;
    }

    // Always drop privileges to nobody:nobody (uid=65534, gid=65534)
    // This is a standard Linux pattern for unprivileged daemons.
    const NOBODY_UID: u32 = 65534;
    const NOBODY_GID: u32 = 65534;

    // The decap listener's queue must be forced past rmem_max, which needs
    // CAP_NET_ADMIN, so it is made now; the worker binds it when a decap
    // rule names a port.
    let decap_listener = crate::supervisor::socket_helpers::decap_listener_socket();

    // Drop privileges but retain CAP_NET_RAW — needed for ESP egress sockets
    // (create_raw_esp_socket creates SOCK_RAW for protocol 50 on demand).
    // The pre-configured AF_PACKET ingress socket doesn't need capabilities,
    // but ESP rules require creating new raw sockets at runtime.
    //
    // This must come before the logger, which starts a thread: capset
    // changes only the calling thread, so a thread made earlier keeps the
    // supervisor's CAP_SETUID and CAP_SETGID when the supervisor is not root.
    let caps_to_keep: HashSet<Capability> = WORKER_CAPABILITIES.into_iter().collect();
    lifecycle.drop_privileges(
        Uid::from_raw(NOBODY_UID),
        Gid::from_raw(NOBODY_GID),
        Some(&caps_to_keep),
    )?;

    // For testing, use MPSC ring buffer logging
    #[cfg(feature = "testing")]
    use crate::logging::TestLogging;
    #[cfg(feature = "testing")]
    let logging = TestLogging::new();

    #[cfg(feature = "testing")]
    let logger = logging
        .logger(Facility::DataPlane)
        .ok_or_else(|| anyhow::anyhow!("Failed to get logger for DataPlane facility"))?;

    // For production, create a minimal stderr logger
    #[cfg(not(feature = "testing"))]
    let logger = Logger::stderr_json();

    logger.debug(
        Facility::DataPlane,
        &format!("Worker started on core {}", core_id),
    );

    let decap_listener = decap_listener
        .map_err(|e| {
            logger.error(Facility::DataPlane, &format!("decap listener: {e}"));
        })
        .ok();
    if let Some(fd) = &decap_listener {
        let queue = socket2::SockRef::from(fd).recv_buffer_size().unwrap_or(0);
        let wanted = 2 * crate::supervisor::socket_helpers::RECV_BUFFER_SIZE as usize;
        let msg = format!("decap listener queue: {queue} bytes (wanted {wanted})");
        if queue < wanted {
            logger.warning(Facility::DataPlane, &msg);
        } else {
            logger.info(Facility::DataPlane, &msg);
        }
    }

    logger.debug(Facility::DataPlane, "Privileges dropped");

    // Get FD 3 from supervisor and set it to non-blocking before wrapping in tokio UnixStream
    let supervisor_sock = unsafe {
        let std_sock = std::os::unix::net::UnixStream::from_raw_fd(3);
        std_sock.set_nonblocking(true)?;
        UnixStream::from_std(std_sock)?
    };

    // Receive FDs from supervisor
    let ingress_cmd_fd = recv_fd(&supervisor_sock).await?;
    let af_packet_fd = recv_fd(&supervisor_sock).await?;

    // Convert raw FDs to OwnedFd for channel sets
    let ingress_cmd_owned = unsafe { std::os::fd::OwnedFd::from_raw_fd(ingress_cmd_fd) };
    let af_packet_owned = unsafe { std::os::fd::OwnedFd::from_raw_fd(af_packet_fd) };

    // Create channel sets (no more mpsc or tokio bridge!)
    let ingress_channels = IngressChannelSet {
        cmd_stream_fd: ingress_cmd_owned,
        af_packet_fd: af_packet_owned,
        decap_listener,
    };

    // Call run_data_plane_task directly - synchronous and blocking (io_uring-based design)
    lifecycle.run_data_plane_task(config, ingress_channels, logger)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{ForwardingRule, RelayCommand};

    use tokio::io::AsyncReadExt;

    /// The capabilities on the `<key>=` line of the systemd unit.
    fn unit_capabilities(key: &str) -> HashSet<Capability> {
        let unit = include_str!("../../packaging/systemd/mcrd.service");
        let line = unit
            .lines()
            .find_map(|l| l.strip_prefix(key)?.strip_prefix('='))
            .unwrap_or_else(|| panic!("mcrd.service has no {key}= line"));
        line.split_whitespace()
            .map(|c| c.parse().unwrap())
            .collect()
    }

    /// The capabilities that the `just set-caps` recipe gives.
    fn set_caps_capabilities() -> HashSet<Capability> {
        let justfile = include_str!("../../justfile");
        let spec = justfile
            .lines()
            .find_map(|l| l.split("setcap '").nth(1))
            .expect("justfile has no setcap '...' line");
        let names = spec.split('=').next().unwrap();
        names
            .split(',')
            .map(|c| c.to_uppercase().parse().unwrap())
            .collect()
    }

    /// A worker can keep only the capabilities that the supervisor has, and
    /// it needs CAP_SETUID and CAP_SETGID to change to `nobody`. Thus each
    /// way to start mcrd without root must give all of them.
    #[test]
    fn each_capability_method_gives_what_the_worker_needs() {
        let mut needed: HashSet<Capability> = WORKER_CAPABILITIES.into_iter().collect();
        needed.insert(Capability::CAP_SETUID);
        needed.insert(Capability::CAP_SETGID);
        for (method, given) in [
            (
                "mcrd.service AmbientCapabilities",
                unit_capabilities("AmbientCapabilities"),
            ),
            (
                "mcrd.service CapabilityBoundingSet",
                unit_capabilities("CapabilityBoundingSet"),
            ),
            ("just set-caps", set_caps_capabilities()),
        ] {
            let missing: Vec<_> = needed.difference(&given).collect();
            assert!(missing.is_empty(), "{method} does not give {missing:?}");
        }
    }

    /// The worker drops its privileges when the supervisor runs as the
    /// unit's user, not root, with only the unit's capabilities.
    ///
    /// UID 65534 must exist in the namespace. Run it as
    /// `unshare --map-auto --map-root-user <test binary> --ignored
    /// worker_drops_privileges_as_the_unit_user`.
    #[test]
    #[ignore = "needs a user namespace that maps UID 65534"]
    fn worker_drops_privileges_as_the_unit_user() {
        use nix::sys::wait::{waitpid, WaitStatus};
        use nix::unistd::{fork, ForkResult};

        // glibc sends a UID or group change to each thread of the process
        // and aborts if one thread cannot make it. The test harness has
        // other threads, so the steps run in a child with one thread.
        match unsafe { fork() }.unwrap() {
            ForkResult::Child => {
                let ok = std::panic::catch_unwind(drop_privileges_as_the_unit_user).is_ok();
                unsafe { libc::_exit(if ok { 0 } else { 1 }) };
            }
            ForkResult::Parent { child } => {
                assert_eq!(waitpid(child, None).unwrap(), WaitStatus::Exited(child, 0));
            }
        }
    }

    fn drop_privileges_as_the_unit_user() {
        use nix::unistd::{getgid, getuid, setresgid, setresuid};
        const UNIT_USER: u32 = 1;

        // Become what systemd starts: a user that is not root, with the
        // unit's bounding set and the unit's ambient capabilities.
        let unit = unit_capabilities("AmbientCapabilities");
        for cap in caps::all().difference(&unit_capabilities("CapabilityBoundingSet")) {
            caps::drop(None, CapSet::Bounding, *cap).unwrap();
        }
        assert_eq!(unsafe { libc::prctl(libc::PR_SET_KEEPCAPS, 1) }, 0);
        let gid = Gid::from_raw(UNIT_USER);
        setresgid(gid, gid, gid).unwrap();
        let uid = Uid::from_raw(UNIT_USER);
        setresuid(uid, uid, uid).unwrap();
        caps::set(None, CapSet::Permitted, &unit).unwrap();
        caps::set(None, CapSet::Effective, &unit).unwrap();
        caps::set(None, CapSet::Inheritable, &unit).unwrap();
        for cap in &unit {
            caps::raise(None, CapSet::Ambient, *cap).unwrap();
        }
        assert_eq!(unsafe { libc::prctl(libc::PR_SET_KEEPCAPS, 0) }, 0);

        let keep: HashSet<Capability> = WORKER_CAPABILITIES.into_iter().collect();
        drop_privileges(Uid::from_raw(65534), Gid::from_raw(65534), Some(&keep))
            .expect("worker privilege drop as the unit user");

        assert_eq!(getuid().as_raw(), 65534);
        assert_eq!(getgid().as_raw(), 65534);
        assert_eq!(caps::read(None, CapSet::Permitted).unwrap(), keep);
        assert_eq!(caps::read(None, CapSet::Effective).unwrap(), keep);
        assert_eq!(caps::read(None, CapSet::Ambient).unwrap(), keep);
    }

    /// **Tier 1 Unit Test**
    ///
    /// - **Purpose:** Verify the serialization and transport of a `RelayCommand` over a Unix socket.
    /// - **Method:** A duplex channel (`tokio::io::duplex`) is used to create an in-memory Unix-like stream.
    ///   A `RelayCommand` is serialized to JSON, sent through the stream by the `UnixSocketRelayCommandSender`,
    ///   and then read and deserialized on the other end. The test asserts that the received command is
    ///   identical to the one that was sent.
    /// - **Tier:** 1 (Logic)
    #[tokio::test]
    async fn test_unix_socket_relay_command_sender() {
        let (mut client_stream, server_stream) = tokio::io::duplex(1024);
        let sender = UnixSocketRelayCommandSender::new(server_stream);

        let command = RelayCommand::AddRule(ForwardingRule {
            rule_id: "test-rule-1".to_string(),
            name: None,
            input_interface: "eth0".to_string(),
            input_group: "224.0.0.1".parse().unwrap(),
            input_port: 5000,
            input_protocol: 17,
            input_source: None,
            outputs: vec![],
            egress: crate::EgressMode::Republish,
            ttl_policy: crate::TtlPolicy::Decrement,
            source: crate::RuleSource::Static,
        });

        sender.send(command.clone()).await.unwrap();
        drop(sender); // Drop the sender to close the server_stream

        let mut buffer = Vec::new();
        client_stream.read_to_end(&mut buffer).await.unwrap();

        let received_command: RelayCommand = serde_json::from_slice(&buffer).unwrap();
        assert_eq!(command, received_command);
    }
}
