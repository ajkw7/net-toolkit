//! Reticulum wire framing (HDLC and KISS) and packet interface transports:
//! `MemoryInterface`, `TcpClientInterface`, `TcpServerInterface`,
//! `TcpListenerInterface`, `UdpInterface`, and `MultiInterface`, which joins
//! several interfaces into one. See [`crate::rns::auto`] for `AutoInterface`.

use crate::rns::{MTU, RnsError, RnsResult};
use socket2::{SockRef, TcpKeepalive};
use std::collections::{HashMap, VecDeque};
use std::io::{Error, ErrorKind, Read, Write};
use std::net::{Shutdown, SocketAddr, TcpListener, TcpStream, ToSocketAddrs, UdpSocket};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{Receiver, RecvTimeoutError, Sender, SyncSender, channel, sync_channel};
use std::sync::{Arc, Mutex, MutexGuard};
use std::thread;
use std::time::{Duration, Instant};

/// HDLC frame delimiter byte.
pub const HDLC_FLAG: u8 = 0x7E;
/// HDLC escape byte.
pub const HDLC_ESC: u8 = 0x7D;
/// HDLC escape XOR mask.
pub const HDLC_ESC_MASK: u8 = 0x20;

/// KISS frame end byte.
pub const KISS_FEND: u8 = 0xC0;
/// KISS frame escape byte.
pub const KISS_FESC: u8 = 0xDB;
/// KISS escaped frame end byte.
pub const KISS_TFEND: u8 = 0xDC;
/// KISS escaped frame escape byte.
pub const KISS_TFESC: u8 = 0xDD;
/// KISS data command byte.
pub const KISS_CMD_DATA: u8 = 0x00;

/// Maximum framed packet size accepted by HDLC/KISS decoders.
pub const MAX_FRAME_BYTES: usize = MTU + 128;

/// Packets buffered between an interface's reader threads and the node.
pub(crate) const INBOX_LEN: usize = 4096;
/// How often background threads check whether they should stop.
pub(crate) const STOP_CHECK: Duration = Duration::from_millis(200);

const CONNECT_TIMEOUT: Duration = Duration::from_secs(5);
const RECONNECT_WAIT: Duration = Duration::from_secs(5);
const WRITE_TIMEOUT: Duration = Duration::from_secs(10);
/// Clients a [`TcpListenerInterface`] serves at once.
const MAX_TCP_CLIENTS: usize = 128;

/// Encodes one raw packet using HDLC framing.
pub fn hdlc_escape(payload: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(payload.len() + 8);
    out.push(HDLC_FLAG);
    for &b in payload {
        if b == HDLC_FLAG || b == HDLC_ESC {
            out.push(HDLC_ESC);
            out.push(b ^ HDLC_ESC_MASK);
        } else {
            out.push(b);
        }
    }
    out.push(HDLC_FLAG);
    out
}

/// Stateful HDLC stream decoder enforcing [`MAX_FRAME_BYTES`].
#[derive(Debug, Default)]
pub struct HdlcDecoder {
    in_frame: bool,
    escape: bool,
    buf: Vec<u8>,
}

impl HdlcDecoder {
    /// Feeds raw bytes from a stream and returns all completed decoded frames.
    pub fn push(&mut self, data: &[u8]) -> Vec<Vec<u8>> {
        let mut frames = Vec::new();
        for &b in data {
            if b == HDLC_FLAG {
                if self.in_frame && !self.buf.is_empty() {
                    frames.push(std::mem::take(&mut self.buf));
                }
                self.in_frame = true;
                self.escape = false;
                self.buf.clear();
                continue;
            }
            if !self.in_frame {
                continue;
            }
            let decoded = if self.escape {
                self.escape = false;
                b ^ HDLC_ESC_MASK
            } else if b == HDLC_ESC {
                self.escape = true;
                continue;
            } else {
                b
            };
            if self.buf.len() >= MAX_FRAME_BYTES {
                self.buf.clear();
                self.in_frame = false;
                self.escape = false;
                continue;
            }
            self.buf.push(decoded);
        }
        frames
    }
}

/// Encodes one raw packet using KISS framing.
pub fn kiss_escape(payload: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(payload.len() + 8);
    out.push(KISS_FEND);
    out.push(KISS_CMD_DATA);
    for &b in payload {
        match b {
            KISS_FEND => {
                out.push(KISS_FESC);
                out.push(KISS_TFEND);
            }
            KISS_FESC => {
                out.push(KISS_FESC);
                out.push(KISS_TFESC);
            }
            _ => out.push(b),
        }
    }
    out.push(KISS_FEND);
    out
}

/// Stateful KISS stream decoder enforcing [`MAX_FRAME_BYTES`].
#[derive(Debug, Default)]
pub struct KissDecoder {
    in_frame: bool,
    escape: bool,
    command: Option<u8>,
    buf: Vec<u8>,
}

impl KissDecoder {
    /// Feeds raw bytes from a stream and returns all completed data frames.
    pub fn push(&mut self, data: &[u8]) -> Vec<Vec<u8>> {
        let mut frames = Vec::new();
        for &b in data {
            if b == KISS_FEND {
                if self.in_frame && self.command == Some(KISS_CMD_DATA) && !self.buf.is_empty() {
                    frames.push(std::mem::take(&mut self.buf));
                }
                self.in_frame = true;
                self.escape = false;
                self.command = None;
                self.buf.clear();
                continue;
            }
            if !self.in_frame {
                continue;
            }
            if self.command.is_none() {
                self.command = Some(b);
                continue;
            }
            let decoded = if self.escape {
                self.escape = false;
                match b {
                    KISS_TFEND => KISS_FEND,
                    KISS_TFESC => KISS_FESC,
                    other => other,
                }
            } else if b == KISS_FESC {
                self.escape = true;
                continue;
            } else {
                b
            };
            if self.buf.len() >= MAX_FRAME_BYTES {
                self.buf.clear();
                self.in_frame = false;
                self.escape = false;
                self.command = None;
                continue;
            }
            self.buf.push(decoded);
        }
        frames
    }
}

/// Identifies the neighbour an interface received a packet from, so replies can
/// go back the same way instead of to every neighbour.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub struct RouteId(pub u64);

/// Synchronous packet transport interface for Reticulum wire frames.
pub trait PacketInterface: Send + Sync {
    /// Transmits a single raw Reticulum packet to every neighbour.
    fn send(&self, packet: &[u8]) -> RnsResult<()>;
    /// Attempts to receive a single raw Reticulum packet, waiting up to `timeout`.
    fn recv_timeout(&self, timeout: Duration) -> RnsResult<Option<Vec<u8>>>;

    /// Transmits to the neighbour behind `route` only. Interfaces with a
    /// single neighbour have no use for `route`.
    fn send_to(&self, packet: &[u8], _route: RouteId) -> RnsResult<()> {
        self.send(packet)
    }
    /// Like [`PacketInterface::recv_timeout`], also reporting where the packet came from.
    fn recv_from(&self, timeout: Duration) -> RnsResult<Option<(Vec<u8>, RouteId)>> {
        Ok(self
            .recv_timeout(timeout)?
            .map(|pkt| (pkt, RouteId::default())))
    }
}

/// Locks `mutex`, recovering the data if another thread panicked with it held.
pub(crate) fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

pub(crate) fn is_timeout(e: &Error) -> bool {
    matches!(e.kind(), ErrorKind::WouldBlock | ErrorKind::TimedOut)
}

fn not_connected() -> RnsError {
    RnsError::Io(Error::new(ErrorKind::NotConnected, "not connected"))
}

/// Receives from a reader-thread channel.
pub(crate) fn recv_inbox(
    inbox: &Mutex<Receiver<(Vec<u8>, RouteId)>>,
    timeout: Duration,
) -> RnsResult<Option<(Vec<u8>, RouteId)>> {
    match lock(inbox).recv_timeout(timeout) {
        Ok(item) => Ok(Some(item)),
        Err(RecvTimeoutError::Timeout) => Ok(None),
        Err(RecvTimeoutError::Disconnected) => Err(not_connected()),
    }
}

/// Remembers our latest announce, so a neighbour that appears after it was
/// sent still gets to hear it.
#[derive(Debug, Default)]
pub(crate) struct LastAnnounce(Mutex<Option<Vec<u8>>>);

impl LastAnnounce {
    /// Stores `packet` if it is an announce.
    pub(crate) fn note(&self, packet: &[u8]) {
        if packet.first().is_some_and(|flags| flags & 0x03 == 1) {
            *lock(&self.0) = Some(packet.to_vec());
        }
    }

    pub(crate) fn get(&self) -> Option<Vec<u8>> {
        lock(&self.0).clone()
    }
}

/// In-process packet channel pair for deterministic tests.
pub struct MemoryInterface {
    tx: Mutex<Sender<Vec<u8>>>,
    rx: Mutex<Receiver<Vec<u8>>>,
}

impl MemoryInterface {
    /// Creates a connected pair of in-memory interfaces `(a, b)`.
    pub fn pair() -> (Arc<Self>, Arc<Self>) {
        let (a_tx, b_rx) = channel();
        let (b_tx, a_rx) = channel();
        let a = Arc::new(Self {
            tx: Mutex::new(a_tx),
            rx: Mutex::new(a_rx),
        });
        let b = Arc::new(Self {
            tx: Mutex::new(b_tx),
            rx: Mutex::new(b_rx),
        });
        (a, b)
    }
}

impl PacketInterface for MemoryInterface {
    fn send(&self, packet: &[u8]) -> RnsResult<()> {
        let tx = self
            .tx
            .lock()
            .map_err(|_| RnsError::Io(std::io::Error::other("memory tx poisoned")))?;
        tx.send(packet.to_vec()).map_err(|_| {
            RnsError::Io(std::io::Error::new(
                std::io::ErrorKind::BrokenPipe,
                "peer dropped",
            ))
        })
    }

    fn recv_timeout(&self, timeout: Duration) -> RnsResult<Option<Vec<u8>>> {
        let rx = self
            .rx
            .lock()
            .map_err(|_| RnsError::Io(std::io::Error::other("memory rx poisoned")))?;
        match rx.recv_timeout(timeout) {
            Ok(pkt) => Ok(Some(pkt)),
            Err(std::sync::mpsc::RecvTimeoutError::Timeout) => Ok(None),
            Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => Ok(None),
        }
    }
}

#[derive(Debug)]
enum FrameDecoder {
    Hdlc(HdlcDecoder),
    Kiss(KissDecoder),
}

struct TcpReader {
    decoder: FrameDecoder,
    queued: VecDeque<Vec<u8>>,
    last_attempt: Option<Instant>,
}

/// TCP client interface compatible with RNS `TCPClientInterface`, using HDLC
/// framing or, on request, KISS.
pub struct TcpClientInterface {
    /// `host:port` to reconnect to, if this interface reconnects.
    target: Option<String>,
    kiss: bool,
    stream: Mutex<Option<Arc<TcpStream>>>,
    /// Held while writing, so frames are never interleaved.
    write_lock: Mutex<()>,
    reader: Mutex<TcpReader>,
    last_announce: LastAnnounce,
}

impl TcpClientInterface {
    fn build(target: Option<String>, kiss: bool, stream: Option<TcpStream>) -> Self {
        let decoder = if kiss {
            FrameDecoder::Kiss(KissDecoder::default())
        } else {
            FrameDecoder::Hdlc(HdlcDecoder::default())
        };
        Self {
            target,
            kiss,
            stream: Mutex::new(stream.map(Arc::new)),
            write_lock: Mutex::new(()),
            reader: Mutex::new(TcpReader {
                decoder,
                queued: VecDeque::new(),
                last_attempt: None,
            }),
            last_announce: LastAnnounce::default(),
        }
    }

    /// Connects to a remote TCP server interface at `addr`. The interface
    /// stays closed once the connection is lost; see [`Self::persistent`].
    pub fn connect(addr: SocketAddr) -> RnsResult<Self> {
        let stream = TcpStream::connect_timeout(&addr, CONNECT_TIMEOUT)?;
        Self::from_stream(stream)
    }

    /// Creates an interface that connects to `host:port` as soon as it is
    /// polled for packets, and reconnects whenever the connection is lost.
    pub fn persistent(host: &str, port: u16, kiss: bool) -> Self {
        let host = host.trim_start_matches('[').trim_end_matches(']');
        let target = if host.contains(':') {
            format!("[{host}]:{port}")
        } else {
            format!("{host}:{port}")
        };
        Self::build(Some(target), kiss, None)
    }

    /// Wraps an already-accepted `TcpStream`.
    pub fn from_stream(stream: TcpStream) -> RnsResult<Self> {
        configure_stream(&stream)?;
        Ok(Self::build(None, false, Some(stream)))
    }

    /// Whether the connection is currently up.
    pub fn is_connected(&self) -> bool {
        lock(&self.stream).is_some()
    }

    fn disconnect(&self, broken: &Arc<TcpStream>) {
        let mut current = lock(&self.stream);
        if current.as_ref().is_some_and(|s| Arc::ptr_eq(s, broken)) {
            let _ = broken.shutdown(Shutdown::Both);
            *current = None;
        }
    }

    /// Returns the connection, first re-establishing it if that is due.
    fn connected_stream(&self, reader: &mut TcpReader) -> RnsResult<Arc<TcpStream>> {
        if let Some(stream) = lock(&self.stream).clone() {
            return Ok(stream);
        }
        let target = self.target.as_ref().ok_or_else(not_connected)?;
        if reader
            .last_attempt
            .is_some_and(|at| at.elapsed() < RECONNECT_WAIT)
        {
            return Err(not_connected());
        }
        reader.last_attempt = Some(Instant::now());
        let mut last_err = not_connected();
        for addr in target.to_socket_addrs()? {
            match TcpStream::connect_timeout(&addr, CONNECT_TIMEOUT) {
                Ok(stream) => {
                    configure_stream(&stream)?;
                    let stream = Arc::new(stream);
                    reader.decoder = if self.kiss {
                        FrameDecoder::Kiss(KissDecoder::default())
                    } else {
                        FrameDecoder::Hdlc(HdlcDecoder::default())
                    };
                    *lock(&self.stream) = Some(stream.clone());
                    log::info!("connected to {target}");
                    if let Some(announce) = self.last_announce.get() {
                        self.send(&announce)?;
                    }
                    return Ok(stream);
                }
                Err(e) => last_err = e.into(),
            }
        }
        log::warn!("could not connect to {target}: {last_err}");
        Err(last_err)
    }
}

fn configure_stream(stream: &TcpStream) -> RnsResult<()> {
    stream.set_nodelay(true)?;
    // A socket accepted from a non-blocking listener inherits that on some platforms.
    stream.set_nonblocking(false)?;
    stream.set_write_timeout(Some(WRITE_TIMEOUT))?;
    let keepalive = TcpKeepalive::new()
        .with_time(Duration::from_secs(5))
        .with_interval(Duration::from_secs(2));
    SockRef::from(stream).set_tcp_keepalive(&keepalive)?;
    Ok(())
}

impl PacketInterface for TcpClientInterface {
    fn send(&self, packet: &[u8]) -> RnsResult<()> {
        self.last_announce.note(packet);
        let stream = lock(&self.stream).clone().ok_or_else(not_connected)?;
        let framed = if self.kiss {
            kiss_escape(packet)
        } else {
            hdlc_escape(packet)
        };
        let result = {
            let _guard = lock(&self.write_lock);
            (&*stream).write_all(&framed)
        };
        if result.is_err() {
            // Part of a frame may have gone out, so the stream is unusable.
            self.disconnect(&stream);
        }
        Ok(result?)
    }

    /// Fails with an error, rather than returning `Ok(None)`, while disconnected.
    fn recv_timeout(&self, timeout: Duration) -> RnsResult<Option<Vec<u8>>> {
        let deadline = Instant::now() + timeout;
        let mut reader = lock(&self.reader);
        loop {
            if let Some(frame) = reader.queued.pop_front() {
                return Ok(Some(frame));
            }
            let stream = self.connected_stream(&mut reader)?;
            let left = deadline.saturating_duration_since(Instant::now());
            if left.is_zero() {
                return Ok(None);
            }
            stream.set_read_timeout(Some(left.max(Duration::from_millis(1))))?;
            let mut buf = [0u8; 8192];
            match (&*stream).read(&mut buf) {
                Ok(0) => {
                    self.disconnect(&stream);
                    return Err(RnsError::Io(Error::new(
                        ErrorKind::UnexpectedEof,
                        "connection closed by peer",
                    )));
                }
                Ok(n) => {
                    let data = buf.get(..n).unwrap_or(&[]);
                    let frames = match &mut reader.decoder {
                        FrameDecoder::Hdlc(d) => d.push(data),
                        FrameDecoder::Kiss(d) => d.push(data),
                    };
                    reader.queued.extend(frames);
                }
                Err(e) if is_timeout(&e) => return Ok(None),
                Err(e) if e.kind() == ErrorKind::Interrupted => {}
                Err(e) => {
                    self.disconnect(&stream);
                    return Err(e.into());
                }
            }
        }
    }
}

type Clients = Arc<Mutex<HashMap<RouteId, Arc<TcpClientInterface>>>>;

/// TCP server interface that keeps accepting clients in the background,
/// compatible with RNS `TCPServerInterface`.
pub struct TcpListenerInterface {
    local_addr: SocketAddr,
    clients: Clients,
    inbox: Mutex<Receiver<(Vec<u8>, RouteId)>>,
    last_announce: Arc<LastAnnounce>,
    stop: Arc<AtomicBool>,
}

impl TcpListenerInterface {
    /// Listens on `addr`.
    pub fn bind(addr: SocketAddr) -> RnsResult<Self> {
        let listener = TcpListener::bind(addr)?;
        listener.set_nonblocking(true)?;
        let local_addr = listener.local_addr()?;
        let clients = Clients::default();
        let last_announce = Arc::new(LastAnnounce::default());
        let stop = Arc::new(AtomicBool::new(false));
        let (tx, rx) = sync_channel(INBOX_LEN);
        let worker = (clients.clone(), last_announce.clone(), stop.clone());
        thread::spawn(move || accept_loop(&listener, &worker.0, &worker.1, &worker.2, &tx));
        Ok(Self {
            local_addr,
            clients,
            inbox: Mutex::new(rx),
            last_announce,
            stop,
        })
    }

    /// Returns the bound local socket address.
    pub fn local_addr(&self) -> SocketAddr {
        self.local_addr
    }
}

impl Drop for TcpListenerInterface {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
    }
}

fn accept_loop(
    listener: &TcpListener,
    clients: &Clients,
    last_announce: &LastAnnounce,
    stop: &Arc<AtomicBool>,
    tx: &SyncSender<(Vec<u8>, RouteId)>,
) {
    let mut next_route = 0u64;
    while !stop.load(Ordering::SeqCst) {
        let stream = match listener.accept() {
            Ok((stream, _)) => stream,
            Err(e) => {
                if !is_timeout(&e) {
                    log::warn!("accepting a TCP client failed: {e}");
                }
                thread::sleep(Duration::from_millis(50));
                continue;
            }
        };
        if lock(clients).len() >= MAX_TCP_CLIENTS {
            log::warn!("refusing TCP client: already serving {MAX_TCP_CLIENTS}");
            continue;
        }
        let Ok(client) = TcpClientInterface::from_stream(stream).map(Arc::new) else {
            continue;
        };
        next_route += 1;
        let route = RouteId(next_route);
        lock(clients).insert(route, client.clone());
        if let Some(announce) = last_announce.get() {
            let _ = client.send(&announce);
        }
        let (clients, stop, tx) = (clients.clone(), stop.clone(), tx.clone());
        thread::spawn(move || {
            while !stop.load(Ordering::SeqCst) && client.is_connected() {
                if let Ok(Some(pkt)) = client.recv_timeout(STOP_CHECK)
                    && tx.send((pkt, route)).is_err()
                {
                    break;
                }
            }
            lock(&clients).remove(&route);
        });
    }
}

impl PacketInterface for TcpListenerInterface {
    fn send(&self, packet: &[u8]) -> RnsResult<()> {
        self.last_announce.note(packet);
        let clients: Vec<_> = lock(&self.clients).values().cloned().collect();
        for client in clients {
            let _ = client.send(packet);
        }
        Ok(())
    }

    fn recv_timeout(&self, timeout: Duration) -> RnsResult<Option<Vec<u8>>> {
        Ok(self.recv_from(timeout)?.map(|(pkt, _)| pkt))
    }

    fn send_to(&self, packet: &[u8], route: RouteId) -> RnsResult<()> {
        let client = lock(&self.clients).get(&route).cloned();
        client.ok_or_else(not_connected)?.send(packet)
    }

    fn recv_from(&self, timeout: Duration) -> RnsResult<Option<(Vec<u8>, RouteId)>> {
        recv_inbox(&self.inbox, timeout)
    }
}

/// Joins several interfaces into one.
pub struct MultiInterface {
    members: Vec<Arc<dyn PacketInterface>>,
    inbox: Mutex<Receiver<(Vec<u8>, RouteId)>>,
    stop: Arc<AtomicBool>,
}

/// Bits of a [`RouteId`] left to each member of a [`MultiInterface`].
const MEMBER_SHIFT: u32 = 48;

impl MultiInterface {
    /// Starts receiving from all `members`.
    pub fn new(members: Vec<Arc<dyn PacketInterface>>) -> Self {
        let (tx, rx) = sync_channel(INBOX_LEN);
        let stop = Arc::new(AtomicBool::new(false));
        for (idx, member) in members.iter().cloned().enumerate() {
            let (tx, stop) = (tx.clone(), stop.clone());
            thread::spawn(move || {
                while !stop.load(Ordering::SeqCst) {
                    match member.recv_from(STOP_CHECK) {
                        Ok(Some((pkt, RouteId(inner)))) => {
                            let route = RouteId(((idx as u64) << MEMBER_SHIFT) | inner);
                            if tx.send((pkt, route)).is_err() {
                                break;
                            }
                        }
                        Ok(None) => {}
                        Err(e) => {
                            log::debug!("interface receive error: {e}");
                            thread::sleep(STOP_CHECK);
                        }
                    }
                }
            });
        }
        Self {
            members,
            inbox: Mutex::new(rx),
            stop,
        }
    }
}

impl Drop for MultiInterface {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
    }
}

impl PacketInterface for MultiInterface {
    /// Succeeds if at least one member could send.
    fn send(&self, packet: &[u8]) -> RnsResult<()> {
        let mut result = Err(not_connected());
        for member in &self.members {
            match member.send(packet) {
                Ok(()) => result = Ok(()),
                Err(e) => {
                    log::debug!("interface send error: {e}");
                    if result.is_err() {
                        result = Err(e);
                    }
                }
            }
        }
        result
    }

    fn recv_timeout(&self, timeout: Duration) -> RnsResult<Option<Vec<u8>>> {
        Ok(self.recv_from(timeout)?.map(|(pkt, _)| pkt))
    }

    fn send_to(&self, packet: &[u8], RouteId(route): RouteId) -> RnsResult<()> {
        let inner = RouteId(route & ((1 << MEMBER_SHIFT) - 1));
        self.members
            .get((route >> MEMBER_SHIFT) as usize)
            .ok_or_else(not_connected)?
            .send_to(packet, inner)
    }

    fn recv_from(&self, timeout: Duration) -> RnsResult<Option<(Vec<u8>, RouteId)>> {
        recv_inbox(&self.inbox, timeout)
    }
}

/// TCP server handing out one [`TcpClientInterface`] per accepted client.
/// [`TcpListenerInterface`] serves all of its clients by itself.
pub struct TcpServerInterface {
    listener: TcpListener,
    local_addr: SocketAddr,
}

impl TcpServerInterface {
    /// Binds a TCP server listener on `addr`.
    pub fn bind(addr: SocketAddr) -> RnsResult<Self> {
        let listener = TcpListener::bind(addr)?;
        let local_addr = listener.local_addr()?;
        Ok(Self {
            listener,
            local_addr,
        })
    }

    /// Returns the bound local socket address.
    pub fn local_addr(&self) -> SocketAddr {
        self.local_addr
    }

    /// Accepts one incoming TCP client and wraps it as a [`TcpClientInterface`].
    pub fn accept(&self) -> RnsResult<TcpClientInterface> {
        let (stream, _) = self.listener.accept()?;
        TcpClientInterface::from_stream(stream)
    }
}

/// Receives one datagram. Returns `Ok(None)` when the socket's read timeout
/// expires, and also for the connection resets Windows reports on a UDP socket
/// after an earlier datagram turned out to be undeliverable.
pub(crate) fn recv_datagram(socket: &UdpSocket) -> RnsResult<Option<(Vec<u8>, SocketAddr)>> {
    let mut buf = [0u8; 2048];
    match socket.recv_from(&mut buf) {
        Ok((n, from)) => Ok(buf.get(..n).map(|data| (data.to_vec(), from))),
        Err(e) if is_timeout(&e) || e.kind() == ErrorKind::ConnectionReset => Ok(None),
        Err(e) => Err(e.into()),
    }
}

/// Direct UDP packet interface compatible with RNS `UDPInterface`.
pub struct UdpInterface {
    socket: UdpSocket,
    target: SocketAddr,
}

impl UdpInterface {
    /// Binds a UDP socket on `bind_addr` forwarding packets to `target`.
    pub fn bind(bind_addr: SocketAddr, target: SocketAddr) -> RnsResult<Self> {
        let socket = UdpSocket::bind(bind_addr)?;
        // `forward_ip` is commonly a broadcast address.
        if bind_addr.is_ipv4() {
            socket.set_broadcast(true)?;
        }
        Ok(Self { socket, target })
    }

    /// Returns the bound local address.
    pub fn local_addr(&self) -> RnsResult<SocketAddr> {
        Ok(self.socket.local_addr()?)
    }
}

impl PacketInterface for UdpInterface {
    fn send(&self, packet: &[u8]) -> RnsResult<()> {
        self.socket.send_to(packet, self.target)?;
        Ok(())
    }

    fn recv_timeout(&self, timeout: Duration) -> RnsResult<Option<Vec<u8>>> {
        self.socket.set_read_timeout(Some(timeout))?;
        recv_datagram(&self.socket).map(|got| got.map(|(pkt, _)| pkt))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hdlc_and_kiss_round_trip() {
        let payload = vec![0x01, HDLC_FLAG, HDLC_ESC, KISS_FEND, KISS_FESC, 0xFF];
        let mut hdlc = HdlcDecoder::default();
        let h_frames = hdlc.push(&hdlc_escape(&payload));
        assert_eq!(h_frames, vec![payload.clone()]);

        let mut kiss = KissDecoder::default();
        let k_frames = kiss.push(&kiss_escape(&payload));
        assert_eq!(k_frames, vec![payload]);
    }

    #[test]
    fn memory_interface_transfers_packets() {
        let (a, b) = MemoryInterface::pair();
        a.send(b"ping").unwrap();
        assert_eq!(
            b.recv_timeout(Duration::from_millis(100)).unwrap(),
            Some(b"ping".to_vec())
        );
    }

    #[test]
    fn closed_tcp_connection_is_an_error_not_an_empty_read() {
        let server = TcpServerInterface::bind("127.0.0.1:0".parse().unwrap()).unwrap();
        let client = TcpClientInterface::connect(server.local_addr()).unwrap();
        drop(server.accept().unwrap());
        assert!(client.recv_timeout(Duration::from_secs(2)).is_err());
        assert!(!client.is_connected());
        assert!(client.recv_timeout(Duration::from_millis(10)).is_err());
        assert!(client.send(b"x").is_err());
    }

    #[test]
    fn sending_does_not_wait_for_a_blocked_receive() {
        let server = TcpServerInterface::bind("127.0.0.1:0".parse().unwrap()).unwrap();
        let client = Arc::new(TcpClientInterface::connect(server.local_addr()).unwrap());
        let conn = server.accept().unwrap();
        let reader = client.clone();
        let handle = thread::spawn(move || reader.recv_timeout(Duration::from_secs(3)).unwrap());
        thread::sleep(Duration::from_millis(200));
        let started = Instant::now();
        client.send(b"ping").unwrap();
        assert!(started.elapsed() < Duration::from_secs(1));
        assert_eq!(
            conn.recv_timeout(Duration::from_secs(2)).unwrap(),
            Some(b"ping".to_vec())
        );
        conn.send(b"pong").unwrap();
        assert_eq!(handle.join().unwrap(), Some(b"pong".to_vec()));
    }

    #[test]
    fn persistent_client_reconnects_and_repeats_its_announce() {
        let server = TcpServerInterface::bind("127.0.0.1:0".parse().unwrap()).unwrap();
        let client = TcpClientInterface::persistent("127.0.0.1", server.local_addr().port(), false);
        let announce = [0x01, 0x00, 0xAA];
        assert!(client.send(&announce).is_err(), "not connected yet");
        assert_eq!(
            client.recv_timeout(Duration::from_millis(50)).unwrap(),
            None
        );
        let first = server.accept().unwrap();
        let wait = Duration::from_secs(2);
        assert_eq!(first.recv_timeout(wait).unwrap(), Some(announce.to_vec()));
        drop(first);
        let deadline = Instant::now() + RECONNECT_WAIT * 3;
        while !matches!(client.recv_timeout(Duration::from_millis(50)), Ok(None)) {
            assert!(Instant::now() < deadline, "never reconnected");
            thread::sleep(Duration::from_millis(50));
        }
        let second = server.accept().unwrap();
        assert_eq!(second.recv_timeout(wait).unwrap(), Some(announce.to_vec()));
    }

    #[test]
    fn multi_interface_answers_only_the_neighbour_that_asked() {
        let listener =
            Arc::new(TcpListenerInterface::bind("127.0.0.1:0".parse().unwrap()).unwrap());
        let (near, far) = MemoryInterface::pair();
        let multi = MultiInterface::new(vec![near, listener.clone()]);
        let a = TcpClientInterface::connect(listener.local_addr()).unwrap();
        let b = TcpClientInterface::connect(listener.local_addr()).unwrap();
        let wait = Duration::from_secs(3);
        let quiet = Duration::from_millis(200);

        b.send(b"from b").unwrap();
        let (pkt, route) = multi.recv_from(wait).unwrap().unwrap();
        assert_eq!(pkt, b"from b");
        multi.send_to(b"to b", route).unwrap();
        assert_eq!(b.recv_timeout(wait).unwrap(), Some(b"to b".to_vec()));
        assert_eq!(a.recv_timeout(quiet).unwrap(), None);
        assert_eq!(far.recv_timeout(quiet).unwrap(), None);

        a.send(b"from a").unwrap();
        multi.recv_from(wait).unwrap().unwrap();
        multi.send(b"to all").unwrap();
        assert_eq!(a.recv_timeout(wait).unwrap(), Some(b"to all".to_vec()));
        assert_eq!(b.recv_timeout(wait).unwrap(), Some(b"to all".to_vec()));
        assert_eq!(far.recv_timeout(wait).unwrap(), Some(b"to all".to_vec()));
    }

    #[test]
    fn tcp_server_and_client_transfer_packets() {
        let server = TcpServerInterface::bind("127.0.0.1:0".parse().unwrap()).unwrap();
        let addr = server.local_addr();
        let handle = std::thread::spawn(move || {
            let conn = server.accept().unwrap();
            let got = conn.recv_timeout(Duration::from_secs(2)).unwrap().unwrap();
            conn.send(&got).unwrap();
        });
        let client = TcpClientInterface::connect(addr).unwrap();
        client.send(b"hello-tcp").unwrap();
        assert_eq!(
            client.recv_timeout(Duration::from_secs(2)).unwrap(),
            Some(b"hello-tcp".to_vec())
        );
        handle.join().unwrap();
    }
}
