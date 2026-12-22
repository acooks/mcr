// SPDX-License-Identifier: Apache-2.0 OR MIT
//! MSDP TCP Connection Management
//!
//! This module handles TCP connections for MSDP (port 639).
//! It implements the active/passive connection model of RFC 3618 §11:
//! the peer with the lower IP address makes the active TCP open, and the
//! peer with the higher IP address listens.

use std::collections::HashMap;
use std::io;
use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4};
use std::time::Instant;

use tokio::io::{AsyncReadExt, AsyncWriteExt, ReadHalf, WriteHalf};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::mpsc;

use super::msdp::{MsdpHeader, MsdpKeepaliveBuilder, MsdpPeerSet, MsdpSaBuilder, MSDP_PORT};
use super::{PacketBuilder, ProtocolEvent};

/// Maximum MSDP message size (64KB should be plenty)
const MAX_MESSAGE_SIZE: usize = 65535;

/// Buffer size for reading from TCP socket
const READ_BUFFER_SIZE: usize = 8192;

/// Return true if the local router makes the active TCP open to `peer`.
///
/// RFC 3618 §11: "The peer with the higher IP address will listen." Thus
/// the peer with the lower address connects. With equal addresses, neither
/// side connects.
pub fn is_active_side(local: Ipv4Addr, peer: Ipv4Addr) -> bool {
    local < peer
}

/// Read half of an MSDP connection (used by reader task)
pub struct MsdpConnectionReader {
    /// The peer's address
    pub peer_addr: Ipv4Addr,
    /// Read half of TCP stream
    pub reader: ReadHalf<TcpStream>,
    /// Read buffer for incomplete messages
    pub read_buffer: Vec<u8>,
}

impl MsdpConnectionReader {
    /// Read and parse MSDP messages from the connection
    ///
    /// Returns a vector of (message_type, payload) tuples for complete messages
    pub async fn read_messages(&mut self) -> io::Result<Vec<(u8, Vec<u8>)>> {
        let mut buf = [0u8; READ_BUFFER_SIZE];
        let n = self.reader.read(&mut buf).await?;

        if n == 0 {
            // Connection closed
            return Err(io::Error::new(
                io::ErrorKind::ConnectionReset,
                "connection closed",
            ));
        }

        // Append to read buffer
        self.read_buffer.extend_from_slice(&buf[..n]);

        take_messages(&mut self.read_buffer)
    }
}

/// Remove the complete messages from the front of `buffer`, and return the
/// type and payload of each. An incomplete message stays in the buffer. The
/// bytes are from a remote peer. An error means that the stream has no valid
/// framing from there on, so the caller must close the connection.
fn take_messages(buffer: &mut Vec<u8>) -> io::Result<Vec<(u8, Vec<u8>)>> {
    let mut messages = Vec::new();
    while let Some(header) = MsdpHeader::parse(buffer) {
        let msg_len = header.length as usize;
        // The length includes the header (RFC 3618 §12.1).
        if msg_len < MsdpHeader::SIZE {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("message length {} is less than the header", msg_len),
            ));
        }
        if msg_len > MAX_MESSAGE_SIZE {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("message too large: {} bytes", msg_len),
            ));
        }
        if buffer.len() < msg_len {
            break;
        }
        messages.push((header.msg_type, buffer[MsdpHeader::SIZE..msg_len].to_vec()));
        buffer.drain(..msg_len);
    }
    Ok(messages)
}

/// Write half of an MSDP connection (used by runner for sending)
pub struct MsdpConnectionWriter {
    /// The peer's address
    pub peer_addr: Ipv4Addr,
    /// Write half of TCP stream
    pub writer: WriteHalf<TcpStream>,
    /// Whether we initiated this connection (active) or received it (passive)
    pub is_active: bool,
    /// When the connection was established
    pub established_at: Instant,
}

impl MsdpConnectionWriter {
    /// Send an MSDP message
    pub async fn send_message(&mut self, data: &[u8]) -> io::Result<()> {
        self.writer.write_all(data).await?;
        self.writer.flush().await
    }

    /// Send a keepalive message
    pub async fn send_keepalive(&mut self) -> io::Result<()> {
        let builder = MsdpKeepaliveBuilder::new();
        let packet = builder.build();
        self.send_message(&packet).await
    }

    /// Send an SA message
    pub async fn send_sa(
        &mut self,
        rp_address: Ipv4Addr,
        entries: &[(Ipv4Addr, Ipv4Addr)],
    ) -> io::Result<()> {
        let mut builder = MsdpSaBuilder::new(rp_address);
        for &(source, group) in entries {
            builder.add_entry(source, group);
        }
        let packet = builder.build();
        self.send_message(&packet).await
    }
}

/// Split a TcpStream into reader and writer parts for an MSDP connection
fn split_connection(
    peer_addr: Ipv4Addr,
    stream: TcpStream,
    is_active: bool,
) -> (MsdpConnectionReader, MsdpConnectionWriter) {
    let (reader, writer) = tokio::io::split(stream);

    let conn_reader = MsdpConnectionReader {
        peer_addr,
        reader,
        read_buffer: Vec::with_capacity(READ_BUFFER_SIZE),
    };

    let conn_writer = MsdpConnectionWriter {
        peer_addr,
        writer,
        is_active,
        established_at: Instant::now(),
    };

    (conn_reader, conn_writer)
}

/// Start the MSDP TCP listener
///
/// This function starts listening on port 639 for incoming MSDP connections.
/// Returns a JoinHandle for the listener task and a channel to send stop signal.
pub async fn start_msdp_listener(
    local_address: Ipv4Addr,
    _event_tx: mpsc::Sender<ProtocolEvent>,
) -> io::Result<(
    tokio::task::JoinHandle<()>,
    mpsc::Sender<()>,
    mpsc::Receiver<(TcpStream, SocketAddr)>,
)> {
    let listen_addr = SocketAddr::V4(SocketAddrV4::new(local_address, MSDP_PORT));
    let listener = TcpListener::bind(listen_addr).await?;

    let (stop_tx, mut stop_rx) = mpsc::channel::<()>(1);
    let (conn_tx, conn_rx) = mpsc::channel::<(TcpStream, SocketAddr)>(16);

    let handle = tokio::spawn(async move {
        loop {
            tokio::select! {
                _ = stop_rx.recv() => {
                    break;
                }
                result = listener.accept() => {
                    match result {
                        Ok((stream, addr)) => {
                            // Send the new connection to be processed
                            if conn_tx.send((stream, addr)).await.is_err() {
                                // Receiver dropped, stop listening
                                break;
                            }
                        }
                        Err(e) => {
                            // Log error but continue listening
                            eprintln!("MSDP listener error: {}", e);
                        }
                    }
                }
            }
        }
    });

    Ok((handle, stop_tx, conn_rx))
}

/// Process messages from an MSDP connection reader
///
/// This function reads messages from a connection reader and sends events to the state machine.
/// The reader is owned directly (not shared), so no locking is needed.
pub async fn process_reader_messages(
    mut reader: MsdpConnectionReader,
    event_tx: mpsc::Sender<ProtocolEvent>,
) -> io::Result<()> {
    let peer_addr = reader.peer_addr;

    loop {
        let messages = match reader.read_messages().await {
            Ok(msgs) => msgs,
            Err(e) => {
                return Err(e);
            }
        };

        for (msg_type, payload) in messages {
            let event = ProtocolEvent::Msdp(super::msdp::MsdpEvent::MessageReceived {
                peer: peer_addr,
                msg_type,
                payload,
            });

            if event_tx.send(event).await.is_err() {
                // Event channel closed
                return Err(io::Error::new(
                    io::ErrorKind::BrokenPipe,
                    "event channel closed",
                ));
            }
        }
    }
}

/// Commands that can be sent to the MSDP TCP runner
#[derive(Debug)]
pub enum MsdpTcpCommand {
    /// Attempt to connect to a peer
    Connect { peer: Ipv4Addr },
    /// Send a keepalive to a peer
    SendKeepalive { peer: Ipv4Addr },
    /// Send an SA message to a peer
    SendSa {
        peer: Ipv4Addr,
        rp_address: Ipv4Addr,
        entries: Vec<(Ipv4Addr, Ipv4Addr)>,
    },
    /// Flood SA to all peers (except excluded)
    FloodSa {
        rp_address: Ipv4Addr,
        entries: Vec<(Ipv4Addr, Ipv4Addr)>,
        exclude_peer: Option<Ipv4Addr>,
    },
    /// Disconnect a peer
    Disconnect { peer: Ipv4Addr },
    /// Shutdown the TCP runner
    Shutdown,
}

/// MSDP TCP Runner - manages all TCP connections for MSDP
///
/// This task runs in the background and handles:
/// - Accepting incoming connections
/// - Initiating outgoing connections
/// - Sending keepalives and SA messages
/// - Reading messages and forwarding to state machine
pub struct MsdpTcpRunner {
    /// Local address for MSDP
    local_address: Ipv4Addr,
    /// Addresses of the configured peers
    configured_peers: MsdpPeerSet,
    /// Channel to receive commands
    cmd_rx: mpsc::Receiver<MsdpTcpCommand>,
    /// Channel to send protocol events
    event_tx: mpsc::Sender<ProtocolEvent>,
    /// Write halves of active connections (for sending)
    writers: HashMap<Ipv4Addr, MsdpConnectionWriter>,
    /// Handles to connection reader tasks
    reader_tasks: HashMap<Ipv4Addr, tokio::task::JoinHandle<()>>,
    /// Number of the current session of each peer. A reader that ends late
    /// must not end the session that replaced its own.
    session_ids: HashMap<Ipv4Addr, u64>,
    next_session_id: u64,
    /// How a reader task tells the runner that its session ended
    ended_tx: mpsc::UnboundedSender<SessionEnd>,
    ended_rx: mpsc::UnboundedReceiver<SessionEnd>,
}

/// A reader task has stopped: the peer closed the connection, or sent
/// something that is not MSDP.
struct SessionEnd {
    peer: Ipv4Addr,
    session_id: u64,
    reason: String,
}

impl MsdpTcpRunner {
    /// Create a new MSDP TCP runner
    pub fn new(
        local_address: Ipv4Addr,
        configured_peers: MsdpPeerSet,
        cmd_rx: mpsc::Receiver<MsdpTcpCommand>,
        event_tx: mpsc::Sender<ProtocolEvent>,
    ) -> Self {
        let (ended_tx, ended_rx) = mpsc::unbounded_channel();
        Self {
            local_address,
            configured_peers,
            cmd_rx,
            event_tx,
            writers: HashMap::new(),
            reader_tasks: HashMap::new(),
            session_ids: HashMap::new(),
            next_session_id: 0,
            ended_tx,
            ended_rx,
        }
    }

    /// Determine if we should initiate connection to a peer (RFC 3618 §11)
    fn should_initiate_connection(&self, peer_addr: Ipv4Addr) -> bool {
        is_active_side(self.local_address, peer_addr)
    }

    /// Run the MSDP TCP runner
    pub async fn run(mut self, mut incoming_rx: mpsc::Receiver<(TcpStream, SocketAddr)>) {
        loop {
            tokio::select! {
                // Handle commands from supervisor
                cmd = self.cmd_rx.recv() => {
                    // The supervisor dropped its sender: nothing uses the runner.
                    let Some(cmd) = cmd else { break };
                    match cmd {
                        MsdpTcpCommand::Shutdown => {
                            // Close all connections and exit
                            for (peer, _) in self.writers.drain() {
                                if let Some(handle) = self.reader_tasks.remove(&peer) {
                                    handle.abort();
                                }
                            }
                            break;
                        }
                        MsdpTcpCommand::Connect { peer } => {
                            self.handle_connect(peer).await;
                        }
                        MsdpTcpCommand::SendKeepalive { peer } => {
                            self.handle_send_keepalive(peer).await;
                        }
                        MsdpTcpCommand::SendSa { peer, rp_address, entries } => {
                            self.handle_send_sa(peer, rp_address, &entries).await;
                        }
                        MsdpTcpCommand::FloodSa { rp_address, entries, exclude_peer } => {
                            self.handle_flood_sa(rp_address, &entries, exclude_peer).await;
                        }
                        MsdpTcpCommand::Disconnect { peer } => {
                            self.handle_disconnect(peer).await;
                        }
                    }
                }
                // Handle incoming connections from listener
                Some((stream, addr)) = incoming_rx.recv() => {
                    self.handle_incoming_connection(stream, addr).await;
                }
                Some(end) = self.ended_rx.recv() => {
                    if self.session_ids.get(&end.peer) == Some(&end.session_id) {
                        self.end_session(end.peer, end.reason).await;
                    }
                }
            }
        }
    }

    async fn handle_connect(&mut self, peer: Ipv4Addr) {
        // Check if already connected
        if self.writers.contains_key(&peer) {
            return;
        }

        // Only initiate if we have the lower IP
        if !self.should_initiate_connection(peer) {
            return;
        }

        // A Connect command can arrive after the peer was removed.
        if !self.configured_peers.contains(peer) {
            return;
        }

        let peer_addr = SocketAddr::V4(SocketAddrV4::new(peer, MSDP_PORT));

        // Bind to our local address to ensure correct source IP
        // This is important in shared namespaces where multiple IPs are available
        let local_addr = SocketAddr::V4(SocketAddrV4::new(self.local_address, 0));

        let connect_result = async {
            let socket = socket2::Socket::new(
                socket2::Domain::IPV4,
                socket2::Type::STREAM,
                Some(socket2::Protocol::TCP),
            )?;
            socket.set_nonblocking(true)?;
            socket.bind(&local_addr.into())?;

            // Convert to tokio TcpStream via std
            let std_stream: std::net::TcpStream = socket.into();
            let tokio_socket = tokio::net::TcpSocket::from_std_stream(std_stream);
            tokio_socket.connect(peer_addr).await
        }
        .await;

        match connect_result {
            Ok(stream) => {
                self.start_session(peer, stream, true).await;
            }
            Err(e) => {
                // Notify state machine of failure
                let _ = self
                    .event_tx
                    .send(ProtocolEvent::Msdp(
                        super::msdp::MsdpEvent::TcpConnectionFailed {
                            peer,
                            reason: e.to_string(),
                        },
                    ))
                    .await;
            }
        }
    }

    async fn handle_incoming_connection(&mut self, stream: TcpStream, addr: SocketAddr) {
        let peer = match addr {
            SocketAddr::V4(v4) => *v4.ip(),
            SocketAddr::V6(_) => return, // MSDP doesn't support IPv6
        };

        // Accept only configured peers. Drop the stream to close the
        // connection before any state is made for the address.
        if !self.configured_peers.contains(peer) {
            return;
        }

        // RFC 3618 §11: the peer with the higher address listens. If the
        // peer has the higher address, it must not connect to us. Drop the
        // stream to close its connection; we make the active open. RFC 3618
        // has no call collision procedure.
        if self.should_initiate_connection(peer) {
            return;
        }

        // We are the passive side. A new connection from the peer replaces
        // the old one: the peer opened it again.
        self.drop_session(peer);
        self.start_session(peer, stream, false).await;
    }

    async fn start_session(&mut self, peer: Ipv4Addr, stream: TcpStream, is_active: bool) {
        let (reader, writer) = split_connection(peer, stream, is_active);
        let session_id = self.next_session_id;
        self.next_session_id += 1;
        self.session_ids.insert(peer, session_id);
        self.writers.insert(peer, writer);

        // The reader task owns the reader half, so no lock is needed.
        let event_tx = self.event_tx.clone();
        let ended_tx = self.ended_tx.clone();
        let handle = tokio::spawn(async move {
            if let Err(e) = process_reader_messages(reader, event_tx).await {
                let _ = ended_tx.send(SessionEnd {
                    peer,
                    session_id,
                    reason: e.to_string(),
                });
            }
        });
        self.reader_tasks.insert(peer, handle);

        // Notify state machine
        let _ = self
            .event_tx
            .send(ProtocolEvent::Msdp(
                super::msdp::MsdpEvent::TcpConnectionEstablished { peer, is_active },
            ))
            .await;
    }

    /// Drop both halves of the connection to `peer`, which closes it. While
    /// one half is kept, the peer sees no close and `handle_connect` makes no
    /// new connection.
    fn drop_session(&mut self, peer: Ipv4Addr) {
        self.session_ids.remove(&peer);
        if let Some(handle) = self.reader_tasks.remove(&peer) {
            handle.abort();
        }
        self.writers.remove(&peer);
    }

    /// Close the connection to `peer` and tell the state machine.
    async fn end_session(&mut self, peer: Ipv4Addr, reason: String) {
        self.drop_session(peer);
        let _ = self
            .event_tx
            .send(ProtocolEvent::Msdp(
                super::msdp::MsdpEvent::TcpConnectionClosed { peer, reason },
            ))
            .await;
    }

    async fn handle_send_keepalive(&mut self, peer: Ipv4Addr) {
        if let Some(writer) = self.writers.get_mut(&peer) {
            if let Err(e) = writer.send_keepalive().await {
                self.end_session(peer, format!("keepalive send failed: {}", e))
                    .await;
            }
        }
    }

    async fn handle_send_sa(
        &mut self,
        peer: Ipv4Addr,
        rp_address: Ipv4Addr,
        entries: &[(Ipv4Addr, Ipv4Addr)],
    ) {
        if let Some(writer) = self.writers.get_mut(&peer) {
            if let Err(e) = writer.send_sa(rp_address, entries).await {
                self.end_session(peer, format!("SA send failed: {}", e))
                    .await;
            }
        }
    }

    async fn handle_flood_sa(
        &mut self,
        rp_address: Ipv4Addr,
        entries: &[(Ipv4Addr, Ipv4Addr)],
        exclude_peer: Option<Ipv4Addr>,
    ) {
        // Collect peers to send to (can't mutably borrow while iterating)
        let peers_to_send: Vec<Ipv4Addr> = self
            .writers
            .keys()
            .filter(|&&peer| Some(peer) != exclude_peer)
            .copied()
            .collect();

        for peer in peers_to_send {
            if let Some(writer) = self.writers.get_mut(&peer) {
                // Fire and forget - don't fail the flood for one peer
                let _ = writer.send_sa(rp_address, entries).await;
            }
        }
    }

    async fn handle_disconnect(&mut self, peer: Ipv4Addr) {
        self.end_session(peer, "disconnected by request".to_string())
            .await;
    }
}

/// Start the MSDP TCP subsystem
///
/// The runner accepts a connection only from an address in
/// `configured_peers`.
///
/// Returns:
/// - A channel sender for commands to the TCP runner
/// - A future that runs the TCP listener
/// - A future that runs the TCP runner
pub async fn start_msdp_tcp(
    local_address: Ipv4Addr,
    configured_peers: MsdpPeerSet,
    event_tx: mpsc::Sender<ProtocolEvent>,
) -> io::Result<(
    mpsc::Sender<MsdpTcpCommand>,
    impl std::future::Future<Output = ()>,
    impl std::future::Future<Output = ()>,
)> {
    // Create command channel
    let (cmd_tx, cmd_rx) = mpsc::channel::<MsdpTcpCommand>(64);

    // Start listener
    let listen_addr = SocketAddr::V4(SocketAddrV4::new(local_address, MSDP_PORT));
    let listener = TcpListener::bind(listen_addr).await?;

    // Create channel for incoming connections
    let (incoming_tx, incoming_rx) = mpsc::channel::<(TcpStream, SocketAddr)>(16);

    // Listener task
    let listener_task = async move {
        loop {
            match listener.accept().await {
                Ok((stream, addr)) => {
                    if incoming_tx.send((stream, addr)).await.is_err() {
                        // Receiver dropped, stop listening
                        break;
                    }
                }
                Err(_e) => {
                    // Log error but continue
                    // eprintln!("MSDP listener error: {}", e);
                }
            }
        }
    };

    // Runner task
    let runner = MsdpTcpRunner::new(local_address, configured_peers, cmd_rx, event_tx);
    let runner_task = async move {
        runner.run(incoming_rx).await;
    };

    Ok((cmd_tx, listener_task, runner_task))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::protocols::msdp::{MsdpEvent, MSDP_KEEPALIVE, MSDP_SA};

    #[test]
    fn test_is_active_side_uses_numeric_address_order() {
        // The lower address connects. The order is numeric, not textual.
        let a: Ipv4Addr = "10.0.0.9".parse().unwrap();
        let b: Ipv4Addr = "10.0.0.10".parse().unwrap();
        assert!(is_active_side(a, b));
        assert!(!is_active_side(b, a));
        assert!(is_active_side(
            "9.255.255.255".parse().unwrap(),
            "10.0.0.0".parse().unwrap()
        ));
        assert!(!is_active_side(a, a));
    }

    /// Make a connected loopback TCP pair. Return (server side, client side).
    async fn loopback_pair() -> (TcpStream, TcpStream) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let client = TcpStream::connect(addr).await.unwrap();
        let (server, _) = listener.accept().await.unwrap();
        (server, client)
    }

    /// Make a runner at `local` with the configured peers `peers`.
    fn test_runner(
        local: &str,
        peers: &[&str],
    ) -> (
        MsdpTcpRunner,
        mpsc::Receiver<ProtocolEvent>,
        mpsc::Sender<MsdpTcpCommand>,
    ) {
        let mut state = crate::protocols::msdp::MsdpState::new();
        for peer in peers {
            state.add_peer(crate::protocols::msdp::MsdpPeerConfig::new(
                peer.parse().unwrap(),
            ));
        }
        let (cmd_tx, cmd_rx) = mpsc::channel(16);
        let (event_tx, event_rx) = mpsc::channel(16);
        let runner = MsdpTcpRunner::new(
            local.parse().unwrap(),
            state.configured_peers(),
            cmd_rx,
            event_tx,
        );
        (runner, event_rx, cmd_tx)
    }

    /// Return true if the peer end of a connection reads end of stream.
    async fn peer_sees_close(client: &mut TcpStream) -> bool {
        let mut buf = [0u8; 1];
        let n = tokio::time::timeout(std::time::Duration::from_secs(5), client.read(&mut buf))
            .await
            .expect("peer connection was not closed")
            .unwrap_or(0);
        n == 0
    }

    #[tokio::test]
    async fn runner_closes_incoming_connection_from_unknown_peer() {
        // 192.0.2.1 has the lower address, so it may connect, but it is
        // not a configured peer.
        let (mut runner, mut event_rx, _cmd_tx) = test_runner("192.0.2.2", &["192.0.2.3"]);
        let (server, mut client) = loopback_pair().await;

        runner
            .handle_incoming_connection(server, "192.0.2.1:40000".parse().unwrap())
            .await;

        assert!(runner.writers.is_empty());
        assert!(runner.reader_tasks.is_empty());
        assert!(event_rx.try_recv().is_err(), "no event expected");
        assert!(peer_sees_close(&mut client).await);
    }

    #[tokio::test]
    async fn runner_closes_incoming_connection_from_higher_address_peer() {
        let (mut runner, mut event_rx, _cmd_tx) = test_runner("192.0.2.2", &["192.0.2.3"]);
        let (server, mut client) = loopback_pair().await;

        // The peer has the higher address. It must listen, not connect.
        runner
            .handle_incoming_connection(server, "192.0.2.3:40000".parse().unwrap())
            .await;

        assert!(runner.writers.is_empty());
        assert!(runner.reader_tasks.is_empty());
        assert!(event_rx.try_recv().is_err(), "no event expected");

        // The connection is closed: the peer reads end of stream.
        assert!(peer_sees_close(&mut client).await);
    }

    #[tokio::test]
    async fn runner_accepts_incoming_connection_from_lower_address_peer() {
        let (mut runner, mut event_rx, _cmd_tx) = test_runner("192.0.2.2", &["192.0.2.1"]);
        let peer: Ipv4Addr = "192.0.2.1".parse().unwrap();
        // Keep the peer ends open, so that no reader sees end of stream.
        let mut clients = Vec::new();

        for _ in 0..2 {
            // A second connection from the same peer replaces the first.
            let (server, client) = loopback_pair().await;
            clients.push(client);
            runner
                .handle_incoming_connection(server, SocketAddr::V4(SocketAddrV4::new(peer, 40000)))
                .await;

            assert_eq!(runner.writers.len(), 1);
            assert!(!runner.writers[&peer].is_active);
            match event_rx.try_recv() {
                Ok(ProtocolEvent::Msdp(MsdpEvent::TcpConnectionEstablished {
                    peer: p,
                    is_active,
                })) => {
                    assert_eq!(p, peer);
                    assert!(!is_active);
                }
                other => panic!("unexpected event: {:?}", other.map(|_| ())),
            }
        }
    }

    #[tokio::test]
    async fn runner_disconnect_closes_session_and_stops_floods() {
        let (mut runner, mut event_rx, _cmd_tx) = test_runner("192.0.2.2", &["192.0.2.1"]);
        let peer: Ipv4Addr = "192.0.2.1".parse().unwrap();
        let (server, mut client) = loopback_pair().await;
        runner
            .handle_incoming_connection(server, SocketAddr::V4(SocketAddrV4::new(peer, 40000)))
            .await;
        assert!(runner.writers.contains_key(&peer));
        let _ = event_rx.try_recv();

        // The supervisor sends Disconnect when the peer is removed.
        runner.handle_disconnect(peer).await;
        assert!(runner.writers.is_empty());
        assert!(runner.reader_tasks.is_empty());

        // A flood after the removal does not reach the peer: it reads end
        // of stream, not an SA.
        runner
            .handle_flood_sa(
                "192.0.2.2".parse().unwrap(),
                &[("10.0.0.5".parse().unwrap(), "239.1.1.1".parse().unwrap())],
                None,
            )
            .await;
        assert!(peer_sees_close(&mut client).await);
    }

    #[tokio::test]
    async fn runner_does_not_connect_to_unconfigured_peer() {
        // A Connect command that arrives after the peer was removed.
        let (mut runner, mut event_rx, _cmd_tx) = test_runner("127.0.0.2", &[]);

        runner.handle_connect("127.0.0.3".parse().unwrap()).await;

        assert!(runner.writers.is_empty());
        assert!(event_rx.try_recv().is_err(), "no connect attempt expected");
    }

    #[tokio::test]
    async fn runner_does_not_connect_to_lower_address_peer() {
        let (mut runner, mut event_rx, _cmd_tx) = test_runner("127.0.0.3", &["127.0.0.2"]);

        // We have the higher address, so we listen and make no attempt.
        runner.handle_connect("127.0.0.2".parse().unwrap()).await;

        assert!(runner.writers.is_empty());
        assert!(event_rx.try_recv().is_err(), "no connect attempt expected");
    }

    #[tokio::test]
    async fn runner_connects_to_higher_address_peer() {
        let (mut runner, mut event_rx, _cmd_tx) = test_runner("127.0.0.2", &["127.0.0.3"]);
        let peer: Ipv4Addr = "127.0.0.3".parse().unwrap();

        // We have the lower address, so we make the active open. Nothing
        // listens on 127.0.0.3:639, so the attempt fails. The failure event
        // shows that an attempt was made.
        runner.handle_connect(peer).await;

        match event_rx.try_recv() {
            Ok(ProtocolEvent::Msdp(
                MsdpEvent::TcpConnectionFailed { peer: p, .. }
                | MsdpEvent::TcpConnectionEstablished { peer: p, .. },
            )) => assert_eq!(p, peer),
            other => panic!("expected a connect attempt, got {:?}", other.map(|_| ())),
        }
    }

    #[test]
    fn test_msdp_header_parse() {
        // Valid SA header
        let data = [0x01, 0x00, 0x14]; // Type=1, Length=20
        let header = MsdpHeader::parse(&data).unwrap();
        assert_eq!(header.msg_type, MSDP_SA);
        assert_eq!(header.length, 20);

        // Valid Keepalive header
        let data = [0x04, 0x00, 0x03]; // Type=4, Length=3
        let header = MsdpHeader::parse(&data).unwrap();
        assert_eq!(header.msg_type, MSDP_KEEPALIVE);
        assert_eq!(header.length, 3);

        // Too short
        let data = [0x01, 0x00];
        assert!(MsdpHeader::parse(&data).is_none());
    }

    /// The next event that is not a received message.
    async fn next_state_event(events: &mut mpsc::Receiver<ProtocolEvent>) -> MsdpEvent {
        loop {
            let event = tokio::time::timeout(std::time::Duration::from_secs(5), events.recv())
                .await
                .expect("no event in 5 s")
                .unwrap();
            match event {
                ProtocolEvent::Msdp(MsdpEvent::MessageReceived { .. }) => {}
                ProtocolEvent::Msdp(event) => return event,
                _ => panic!("not an MSDP event"),
            }
        }
    }

    /// A message that is not valid closes the connection: the peer reads the
    /// end of the stream, and the state machine is told.
    #[tokio::test]
    async fn a_bad_message_closes_the_connection_to_the_peer() {
        let (mut runner, mut events, _cmd_tx) = test_runner("127.0.0.3", &["127.0.0.2"]);
        let peer: Ipv4Addr = "127.0.0.2".parse().unwrap();
        let (server, mut client) = loopback_pair().await;
        runner.start_session(peer, server, false).await;
        let (_incoming_tx, incoming_rx) = mpsc::channel(1);
        tokio::spawn(runner.run(incoming_rx));

        client.write_all(&[4, 0, 0]).await.unwrap();
        assert!(peer_sees_close(&mut client).await);
        assert!(matches!(
            next_state_event(&mut events).await,
            MsdpEvent::TcpConnectionEstablished { .. }
        ));
        assert!(matches!(
            next_state_event(&mut events).await,
            MsdpEvent::TcpConnectionClosed { peer: p, .. } if p == peer
        ));
    }

    /// After the peer closes a connection that this side made, a Connect
    /// command tries again. Nothing listens at the address, so the attempt
    /// shows as a failure.
    #[tokio::test]
    async fn a_connection_that_the_peer_closed_can_be_made_again() {
        let (mut runner, mut events, cmd_tx) = test_runner("127.0.0.2", &["127.0.0.3"]);
        let peer: Ipv4Addr = "127.0.0.3".parse().unwrap();
        let (server, client) = loopback_pair().await;
        runner.start_session(peer, server, true).await;
        let (_incoming_tx, incoming_rx) = mpsc::channel(1);
        tokio::spawn(runner.run(incoming_rx));

        drop(client);
        next_state_event(&mut events).await; // established
        assert!(matches!(
            next_state_event(&mut events).await,
            MsdpEvent::TcpConnectionClosed { .. }
        ));
        cmd_tx.send(MsdpTcpCommand::Connect { peer }).await.unwrap();
        assert!(matches!(
            next_state_event(&mut events).await,
            MsdpEvent::TcpConnectionFailed { .. } | MsdpEvent::TcpConnectionEstablished { .. }
        ));
    }

    /// The end of a connection that was replaced does not close the new one.
    #[tokio::test]
    async fn a_late_end_of_an_old_session_keeps_the_new_one() {
        let (mut runner, mut events, cmd_tx) = test_runner("127.0.0.3", &["127.0.0.2"]);
        let peer: Ipv4Addr = "127.0.0.2".parse().unwrap();
        let (old, _old_client) = loopback_pair().await;
        runner.start_session(peer, old, false).await;
        let old_id = runner.session_ids[&peer];
        let (new, mut client) = loopback_pair().await;
        runner.drop_session(peer);
        runner.start_session(peer, new, false).await;
        runner
            .ended_tx
            .send(SessionEnd {
                peer,
                session_id: old_id,
                reason: "late".to_string(),
            })
            .unwrap();
        let (_incoming_tx, incoming_rx) = mpsc::channel(1);
        tokio::spawn(runner.run(incoming_rx));
        next_state_event(&mut events).await;
        next_state_event(&mut events).await; // both established

        // Commands and ends come from two channels in any order, so give the
        // late end time to arrive.
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
        cmd_tx
            .send(MsdpTcpCommand::SendKeepalive { peer })
            .await
            .unwrap();
        let mut keepalive = [0u8; 3];
        tokio::time::timeout(
            std::time::Duration::from_secs(5),
            client.read_exact(&mut keepalive),
        )
        .await
        .expect("no keepalive in 5 s")
        .unwrap();
        assert_eq!(keepalive, [MSDP_KEEPALIVE, 0, 3]);
    }

    /// RFC 3618 §12.1: the length includes the 3-byte type and length fields,
    /// so a smaller value is not valid.
    #[test]
    fn a_length_smaller_than_the_header_is_an_error() {
        for len in 0..3u8 {
            let mut buffer = vec![4, 0, len, 0, 0];
            assert_eq!(
                take_messages(&mut buffer).unwrap_err().kind(),
                io::ErrorKind::InvalidData
            );
        }
    }

    proptest::proptest! {
        /// Messages come out as they went in, wherever the stream is cut.
        #[test]
        fn messages_survive_any_split(
            sent in proptest::collection::vec(
                (proptest::prelude::any::<u8>(), proptest::collection::vec(proptest::prelude::any::<u8>(), 0..64)), 0..8),
            cut in 1..40usize,
        ) {
            let mut stream = Vec::new();
            for (t, payload) in &sent {
                stream.push(*t);
                stream.extend_from_slice(&((payload.len() + 3) as u16).to_be_bytes());
                stream.extend_from_slice(payload);
            }
            let (mut buffer, mut got) = (Vec::new(), Vec::new());
            for part in stream.chunks(cut) {
                buffer.extend_from_slice(part);
                got.extend(take_messages(&mut buffer).unwrap());
            }
            proptest::prop_assert_eq!(got, sent);
            proptest::prop_assert!(buffer.is_empty());
        }

        #[test]
        fn no_stream_makes_the_framing_panic(
            // Small lengths, so that many inputs hold complete messages.
            parts in proptest::collection::vec((0..8u8, 0..20u16, proptest::collection::vec(proptest::prelude::any::<u8>(), 0..20)), 0..8),
        ) {
            let mut buffer = Vec::new();
            for (t, len, bytes) in &parts {
                buffer.push(*t);
                buffer.extend_from_slice(&len.to_be_bytes());
                buffer.extend_from_slice(bytes);
            }
            let _ = take_messages(&mut buffer);
        }
    }
}
