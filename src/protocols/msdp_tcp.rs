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
use std::sync::Arc;
use std::time::Instant;

use tokio::io::{AsyncReadExt, AsyncWriteExt, ReadHalf, WriteHalf};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::mpsc;
use tokio::sync::Mutex;

use super::msdp::{MsdpHeader, MsdpKeepaliveBuilder, MsdpPeerSet, MsdpSaBuilder, MSDP_PORT};
use super::{PacketBuilder, ProtocolEvent, TimerRequest};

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

        // Parse complete messages
        let mut messages = Vec::new();
        while self.read_buffer.len() >= MsdpHeader::SIZE {
            // Parse header
            let header = match MsdpHeader::parse(&self.read_buffer) {
                Some(h) => h,
                None => break,
            };

            // Check if we have the complete message
            let msg_len = header.length as usize;
            if msg_len > MAX_MESSAGE_SIZE {
                // Message too large - protocol error
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!("message too large: {} bytes", msg_len),
                ));
            }

            if self.read_buffer.len() < msg_len {
                // Incomplete message, wait for more data
                break;
            }

            // Extract the complete message
            let msg_type = header.msg_type;
            let payload = self.read_buffer[MsdpHeader::SIZE..msg_len].to_vec();
            messages.push((msg_type, payload));

            // Remove processed message from buffer
            self.read_buffer.drain(..msg_len);
        }

        Ok(messages)
    }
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

/// A single MSDP peer TCP connection
pub struct MsdpConnection {
    /// The peer's address
    pub peer_addr: Ipv4Addr,
    /// TCP stream
    pub stream: TcpStream,
    /// Read buffer for incomplete messages
    pub read_buffer: Vec<u8>,
    /// Whether we initiated this connection (active) or received it (passive)
    pub is_active: bool,
    /// When the connection was established
    pub established_at: Instant,
}

impl MsdpConnection {
    /// Create a new connection from an established TCP stream
    pub fn new(peer_addr: Ipv4Addr, stream: TcpStream, is_active: bool) -> Self {
        Self {
            peer_addr,
            stream,
            read_buffer: Vec::with_capacity(READ_BUFFER_SIZE),
            is_active,
            established_at: Instant::now(),
        }
    }

    /// Read and parse MSDP messages from the connection
    ///
    /// Returns a vector of (message_type, payload) tuples for complete messages
    pub async fn read_messages(&mut self) -> io::Result<Vec<(u8, Vec<u8>)>> {
        let mut buf = [0u8; READ_BUFFER_SIZE];
        let n = self.stream.read(&mut buf).await?;

        if n == 0 {
            // Connection closed
            return Err(io::Error::new(
                io::ErrorKind::ConnectionReset,
                "connection closed",
            ));
        }

        // Append to read buffer
        self.read_buffer.extend_from_slice(&buf[..n]);

        // Parse complete messages
        let mut messages = Vec::new();
        while self.read_buffer.len() >= MsdpHeader::SIZE {
            // Parse header
            let header = match MsdpHeader::parse(&self.read_buffer) {
                Some(h) => h,
                None => break,
            };

            // Check if we have the complete message
            let msg_len = header.length as usize;
            if msg_len > MAX_MESSAGE_SIZE {
                // Message too large - protocol error
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!("message too large: {} bytes", msg_len),
                ));
            }

            if self.read_buffer.len() < msg_len {
                // Incomplete message, wait for more data
                break;
            }

            // Extract the complete message
            let msg_type = header.msg_type;
            let payload = self.read_buffer[MsdpHeader::SIZE..msg_len].to_vec();
            messages.push((msg_type, payload));

            // Remove processed message from buffer
            self.read_buffer.drain(..msg_len);
        }

        Ok(messages)
    }

    /// Send an MSDP message
    pub async fn send_message(&mut self, data: &[u8]) -> io::Result<()> {
        self.stream.write_all(data).await?;
        self.stream.flush().await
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

/// MSDP Connection Manager
///
/// Manages all TCP connections to MSDP peers, including:
/// - Listening for incoming connections (passive)
/// - Initiating outgoing connections (active)
/// - Connection collision detection and resolution
pub struct MsdpConnectionManager {
    /// Our local address for MSDP
    pub local_address: Ipv4Addr,
    /// Active connections, keyed by peer address
    pub connections: HashMap<Ipv4Addr, Arc<Mutex<MsdpConnection>>>,
    /// Channel to send protocol events to the state machine
    pub event_tx: mpsc::Sender<ProtocolEvent>,
    /// Channel to request timer scheduling
    pub timer_tx: mpsc::Sender<TimerRequest>,
    /// Whether the manager is running
    pub running: bool,
}

impl MsdpConnectionManager {
    /// Create a new connection manager
    pub fn new(
        local_address: Ipv4Addr,
        event_tx: mpsc::Sender<ProtocolEvent>,
        timer_tx: mpsc::Sender<TimerRequest>,
    ) -> Self {
        Self {
            local_address,
            connections: HashMap::new(),
            event_tx,
            timer_tx,
            running: false,
        }
    }

    /// Determine if we should initiate (active) connection to a peer
    ///
    /// RFC 3618 §11: the peer with the lower IP address initiates the connection
    pub fn should_initiate_connection(&self, peer_addr: Ipv4Addr) -> bool {
        is_active_side(self.local_address, peer_addr)
    }

    /// Attempt to connect to a peer (active connection)
    pub async fn connect_to_peer(&mut self, peer_addr: Ipv4Addr) -> io::Result<()> {
        // Check if we already have a connection
        if self.connections.contains_key(&peer_addr) {
            return Ok(());
        }

        // Only initiate if we have the lower IP
        if !self.should_initiate_connection(peer_addr) {
            // We should wait for the peer to connect to us
            return Ok(());
        }

        let socket_addr = SocketAddr::V4(SocketAddrV4::new(peer_addr, MSDP_PORT));

        match TcpStream::connect(socket_addr).await {
            Ok(stream) => {
                let conn = MsdpConnection::new(peer_addr, stream, true);
                self.connections
                    .insert(peer_addr, Arc::new(Mutex::new(conn)));

                // Notify state machine
                let _ = self
                    .event_tx
                    .send(ProtocolEvent::Msdp(
                        super::msdp::MsdpEvent::TcpConnectionEstablished {
                            peer: peer_addr,
                            is_active: true,
                        },
                    ))
                    .await;

                Ok(())
            }
            Err(e) => {
                // Notify state machine of failure
                let _ = self
                    .event_tx
                    .send(ProtocolEvent::Msdp(
                        super::msdp::MsdpEvent::TcpConnectionFailed {
                            peer: peer_addr,
                            reason: e.to_string(),
                        },
                    ))
                    .await;

                Err(e)
            }
        }
    }

    /// Handle an incoming connection
    pub async fn handle_incoming_connection(
        &mut self,
        stream: TcpStream,
        peer_socket: SocketAddr,
    ) -> io::Result<()> {
        let peer_addr = match peer_socket {
            SocketAddr::V4(v4) => *v4.ip(),
            SocketAddr::V6(_) => {
                // MSDP doesn't support IPv6
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "MSDP does not support IPv6",
                ));
            }
        };

        // RFC 3618 §11: the peer with the higher address listens. If the
        // peer has the higher address, it must not connect to us. Close its
        // connection; we make the active open. RFC 3618 has no call
        // collision procedure.
        if self.should_initiate_connection(peer_addr) {
            return Err(io::Error::new(
                io::ErrorKind::ConnectionRefused,
                "MSDP peer with higher address must listen, not connect",
            ));
        }

        // We are the passive side. A new connection from the peer replaces
        // the old one: the peer opened it again.
        self.connections.remove(&peer_addr);

        // Accept the incoming connection
        let conn = MsdpConnection::new(peer_addr, stream, false);
        self.connections
            .insert(peer_addr, Arc::new(Mutex::new(conn)));

        // Notify state machine
        let _ = self
            .event_tx
            .send(ProtocolEvent::Msdp(
                super::msdp::MsdpEvent::TcpConnectionEstablished {
                    peer: peer_addr,
                    is_active: false,
                },
            ))
            .await;

        Ok(())
    }

    /// Remove a connection
    pub fn remove_connection(&mut self, peer_addr: Ipv4Addr) {
        self.connections.remove(&peer_addr);
    }

    /// Get a connection to a peer
    pub fn get_connection(&self, peer_addr: Ipv4Addr) -> Option<Arc<Mutex<MsdpConnection>>> {
        self.connections.get(&peer_addr).cloned()
    }

    /// Send a keepalive to a peer
    pub async fn send_keepalive(&self, peer_addr: Ipv4Addr) -> io::Result<()> {
        if let Some(conn) = self.connections.get(&peer_addr) {
            let mut conn = conn.lock().await;
            conn.send_keepalive().await
        } else {
            Err(io::Error::new(
                io::ErrorKind::NotConnected,
                "peer not connected",
            ))
        }
    }

    /// Send an SA message to a peer
    pub async fn send_sa(
        &self,
        peer_addr: Ipv4Addr,
        rp_address: Ipv4Addr,
        entries: &[(Ipv4Addr, Ipv4Addr)],
    ) -> io::Result<()> {
        if let Some(conn) = self.connections.get(&peer_addr) {
            let mut conn = conn.lock().await;
            conn.send_sa(rp_address, entries).await
        } else {
            Err(io::Error::new(
                io::ErrorKind::NotConnected,
                "peer not connected",
            ))
        }
    }

    /// Send an SA message to all connected peers (for flooding)
    pub async fn flood_sa(
        &self,
        rp_address: Ipv4Addr,
        entries: &[(Ipv4Addr, Ipv4Addr)],
        exclude_peer: Option<Ipv4Addr>,
    ) -> Vec<io::Result<Ipv4Addr>> {
        let mut results = Vec::new();

        for (&peer_addr, conn) in &self.connections {
            // Don't flood back to the peer we learned from
            if Some(peer_addr) == exclude_peer {
                continue;
            }

            let mut conn = conn.lock().await;
            match conn.send_sa(rp_address, entries).await {
                Ok(()) => results.push(Ok(peer_addr)),
                Err(e) => results.push(Err(e)),
            }
        }

        results
    }

    /// Get list of connected peer addresses
    pub fn connected_peers(&self) -> Vec<Ipv4Addr> {
        self.connections.keys().copied().collect()
    }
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
}

impl MsdpTcpRunner {
    /// Create a new MSDP TCP runner
    pub fn new(
        local_address: Ipv4Addr,
        configured_peers: MsdpPeerSet,
        cmd_rx: mpsc::Receiver<MsdpTcpCommand>,
        event_tx: mpsc::Sender<ProtocolEvent>,
    ) -> Self {
        Self {
            local_address,
            configured_peers,
            cmd_rx,
            event_tx,
            writers: HashMap::new(),
            reader_tasks: HashMap::new(),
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
                Some(cmd) = self.cmd_rx.recv() => {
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
                else => {
                    // Both channels closed, exit
                    break;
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
                // Split the connection into reader and writer
                let (reader, writer) = split_connection(peer, stream, true);
                self.writers.insert(peer, writer);

                // Spawn reader task - owns the reader half directly, no lock needed
                let event_tx = self.event_tx.clone();
                let handle = tokio::spawn(async move {
                    if let Err(e) = process_reader_messages(reader, event_tx.clone()).await {
                        // Connection closed or error - send event
                        let _ = event_tx
                            .send(ProtocolEvent::Msdp(
                                super::msdp::MsdpEvent::TcpConnectionClosed {
                                    peer,
                                    reason: e.to_string(),
                                },
                            ))
                            .await;
                    }
                });
                self.reader_tasks.insert(peer, handle);

                // Notify state machine
                let _ = self
                    .event_tx
                    .send(ProtocolEvent::Msdp(
                        super::msdp::MsdpEvent::TcpConnectionEstablished {
                            peer,
                            is_active: true,
                        },
                    ))
                    .await;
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
        if let Some(handle) = self.reader_tasks.remove(&peer) {
            handle.abort();
        }
        self.writers.remove(&peer);

        // Accept the connection
        // Split the connection into reader and writer
        let (reader, writer) = split_connection(peer, stream, false);
        self.writers.insert(peer, writer);

        // Spawn reader task - owns the reader half directly, no lock needed
        let event_tx = self.event_tx.clone();
        let handle = tokio::spawn(async move {
            if let Err(e) = process_reader_messages(reader, event_tx.clone()).await {
                let _ = event_tx
                    .send(ProtocolEvent::Msdp(
                        super::msdp::MsdpEvent::TcpConnectionClosed {
                            peer,
                            reason: e.to_string(),
                        },
                    ))
                    .await;
            }
        });
        self.reader_tasks.insert(peer, handle);

        // Notify state machine
        let _ = self
            .event_tx
            .send(ProtocolEvent::Msdp(
                super::msdp::MsdpEvent::TcpConnectionEstablished {
                    peer,
                    is_active: false,
                },
            ))
            .await;
    }

    async fn handle_send_keepalive(&mut self, peer: Ipv4Addr) {
        if let Some(writer) = self.writers.get_mut(&peer) {
            if let Err(e) = writer.send_keepalive().await {
                // Send failure event
                let _ = self
                    .event_tx
                    .send(ProtocolEvent::Msdp(
                        super::msdp::MsdpEvent::TcpConnectionClosed {
                            peer,
                            reason: format!("keepalive send failed: {}", e),
                        },
                    ))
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
                let _ = self
                    .event_tx
                    .send(ProtocolEvent::Msdp(
                        super::msdp::MsdpEvent::TcpConnectionClosed {
                            peer,
                            reason: format!("SA send failed: {}", e),
                        },
                    ))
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
        if let Some(handle) = self.reader_tasks.remove(&peer) {
            handle.abort();
        }
        self.writers.remove(&peer);

        // Notify state machine
        let _ = self
            .event_tx
            .send(ProtocolEvent::Msdp(
                super::msdp::MsdpEvent::TcpConnectionClosed {
                    peer,
                    reason: "disconnected by request".to_string(),
                },
            ))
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
    fn test_should_initiate_connection() {
        let (event_tx, _event_rx) = mpsc::channel(16);
        let (timer_tx, _timer_rx) = mpsc::channel(16);

        let manager = MsdpConnectionManager::new("10.0.0.2".parse().unwrap(), event_tx, timer_tx);

        // RFC 3618 §11: the peer with the higher address listens.
        // Peer has higher IP: we connect
        assert!(manager.should_initiate_connection("10.0.0.3".parse().unwrap()));

        // We have higher IP: we listen
        assert!(!manager.should_initiate_connection("10.0.0.1".parse().unwrap()));

        // Equal IPs (edge case) - should not initiate
        assert!(!manager.should_initiate_connection("10.0.0.2".parse().unwrap()));
    }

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

    #[tokio::test]
    async fn test_connection_manager_creation() {
        let (event_tx, _event_rx) = mpsc::channel(16);
        let (timer_tx, _timer_rx) = mpsc::channel(16);

        let manager = MsdpConnectionManager::new("10.0.0.1".parse().unwrap(), event_tx, timer_tx);

        assert!(manager.connections.is_empty());
        assert_eq!(
            manager.local_address,
            "10.0.0.1".parse::<Ipv4Addr>().unwrap()
        );
        assert!(!manager.running);
    }
}
