//! In-process pure-Rust Reticulum file transfer node engine.
//!
//! Drives [`crate::rns`] over a [`PacketInterface`](crate::rns::interface::PacketInterface) and exposes the commands and
//! events [`crate::BridgeClient`] is built on. One thread handles incoming
//! packets, one the timers (retransmission, keepalives, expiry), and one the
//! cleanup of abandoned partial files.

mod links;
mod resources;
mod state;
mod transfer;

use crate::chunked_transfer;
use crate::error::{FtError, Result};
use crate::protocol::Event;
use crate::rns::TRUNCATED_HASH_LEN;
use crate::rns::config_file::{default_config_dir, start_interfaces};
use crate::rns::crypto::{Identity, destination_hash, hex_encode, name_hash};
use crate::rns::interface::{PacketInterface, RouteId};
use crate::rns::packet::Packet;
use crate::rns::stamp::STAMP_LEN;
use serde_json::{Value, json};
use state::NodeState;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{Receiver, Sender, channel};
use std::sync::{Arc, Mutex, MutexGuard, OnceLock, PoisonError};
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

/// Reticulum application name for file transfers.
pub const APP_NAME: &str = "net_file_transfer";
/// Reticulum destination aspect for file transfers.
pub const ASPECT: &str = "transfer";

const PARTIAL_SWEEP_INTERVAL: Duration = Duration::from_secs(3600);
const TICK_INTERVAL: Duration = Duration::from_millis(20);

/// Configuration for an in-process [`RnsNode`].
#[derive(Clone)]
pub struct TransferConfig {
    /// Directory where received files and `.partial/` staging live.
    pub receive_dir: PathBuf,
    /// Path to the raw 64-byte identity file.
    pub identity_path: PathBuf,
    /// Reticulum config directory (`NETFT_RNS_CONFIG_DIR`) whose `config` file
    /// lists the interfaces to use.
    pub rns_config_dir: PathBuf,
    /// Chunk size in bytes per Reticulum `Resource`.
    pub chunk_size: u64,
    /// Maximum accepted file/resource size in bytes.
    pub max_resource_size: u64,
    /// Maximum concurrent active links.
    pub max_concurrent_links: usize,
    /// Whether outbound links prove our identity via `LINKIDENTIFY` before offering a file.
    pub identify_sender: bool,
    /// Age in seconds after which abandoned `.partial/` directories are swept (0 disables).
    pub partial_max_age_secs: u64,
    /// Fail-closed timeout waiting for a local accept/reject decision on `file_offer`.
    pub accept_timeout: Duration,
    /// Optional injected packet interface (used by tests and explicit TCP/UDP wiring).
    pub interface: Option<Arc<dyn PacketInterface>>,
}

impl std::fmt::Debug for TransferConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TransferConfig")
            .field("receive_dir", &self.receive_dir)
            .field("identity_path", &self.identity_path)
            .field("rns_config_dir", &self.rns_config_dir)
            .field("chunk_size", &self.chunk_size)
            .field("max_resource_size", &self.max_resource_size)
            .field("max_concurrent_links", &self.max_concurrent_links)
            .field("identify_sender", &self.identify_sender)
            .field("partial_max_age_secs", &self.partial_max_age_secs)
            .field("accept_timeout", &self.accept_timeout)
            .field("has_interface", &self.interface.is_some())
            .finish()
    }
}

impl TransferConfig {
    /// Builds a configuration reading `NETFT_*` environment variables with defaults.
    pub fn from_env() -> Self {
        let home = std::env::var("HOME")
            .or_else(|_| std::env::var("USERPROFILE"))
            .unwrap_or_else(|_| ".".to_string());
        let base = PathBuf::from(home).join(".netft");

        let receive_dir = std::env::var("NETFT_RECEIVE_DIR")
            .map(PathBuf::from)
            .unwrap_or_else(|_| base.join("received"));
        let identity_path = std::env::var("NETFT_IDENTITY_PATH")
            .map(PathBuf::from)
            .unwrap_or_else(|_| base.join("identity"));
        let chunk_size = std::env::var("NETFT_CHUNK_SIZE")
            .ok()
            .and_then(|s| s.parse::<u64>().ok())
            .filter(|&v| v >= 1)
            .unwrap_or(1024 * 1024 - 1);
        let max_resource_size = std::env::var("NETFT_MAX_RESOURCE_SIZE")
            .ok()
            .and_then(|s| s.parse::<u64>().ok())
            .filter(|&v| v >= 1)
            .unwrap_or(2 * 1024 * 1024 * 1024);
        let max_concurrent_links = std::env::var("NETFT_MAX_CONCURRENT_LINKS")
            .ok()
            .and_then(|s| s.parse::<usize>().ok())
            .filter(|&v| v >= 1)
            .unwrap_or(32);
        let identify_sender = std::env::var("NETFT_IDENTIFY_SENDER")
            .map(|v| v == "1")
            .unwrap_or(false);
        let partial_max_age_secs = std::env::var("NETFT_PARTIAL_MAX_AGE")
            .ok()
            .and_then(|s| s.parse::<u64>().ok())
            .unwrap_or(7 * 24 * 60 * 60);

        Self {
            receive_dir,
            identity_path,
            rns_config_dir: default_config_dir(),
            chunk_size,
            max_resource_size,
            max_concurrent_links,
            identify_sender,
            partial_max_age_secs,
            accept_timeout: Duration::from_secs(10),
            interface: None,
        }
    }

    /// Attaches an explicit [`crate::rns::interface::PacketInterface`] instead of
    /// the ones configured in `rns_config_dir`.
    pub fn with_interface(mut self, iface: Arc<dyn PacketInterface>) -> Self {
        self.interface = Some(iface);
        self
    }
}

/// Pure-Rust in-process Reticulum file transfer node.
pub struct RnsNode {
    core: Arc<Core>,
    /// Local destination hash (16 bytes).
    pub dest_hash: [u8; TRUNCATED_HASH_LEN],
    /// Local identity hash (lowercase hex).
    pub identity_hash_hex: String,
    /// Local destination hash (lowercase hex).
    pub destination_hash_hex: String,
    workers: Mutex<Vec<thread::JoinHandle<()>>>,
}

/// What the node's threads share.
struct Core {
    config: TransferConfig,
    identity: Identity,
    dest_hash: [u8; TRUNCATED_HASH_LEN],
    /// Name hash that announces of file transfer destinations carry.
    name_hash: [u8; crate::rns::NAME_HASH_LEN],
    iface: Arc<dyn PacketInterface>,
    state: Mutex<NodeState>,
    events_tx: Sender<Event>,
    running: AtomicBool,
    /// Proof of work that announces must carry, once it was found.
    stamp: OnceLock<[u8; STAMP_LEN]>,
    stamp_search_started: AtomicBool,
    announce_wanted: AtomicBool,
}

impl RnsNode {
    /// Starts a new in-process node and returns `(node, event_receiver)`.
    pub fn start(config: TransferConfig) -> Result<(Arc<Self>, Receiver<Event>)> {
        let identity = Identity::load_or_create(&config.identity_path)
            .map_err(|e| FtError::Protocol(format!("identity load/create failed: {e}")))?;
        let dest_hash = destination_hash(APP_NAME, &[ASPECT], &identity.identity_hash());
        let identity_hash_hex = hex_encode(&identity.identity_hash());
        let destination_hash_hex = hex_encode(&dest_hash);
        let iface = match config.interface.clone() {
            Some(iface) => iface,
            None => start_interfaces(&config.rns_config_dir)
                .map_err(|e| FtError::Protocol(format!("no usable network interface: {e}")))?,
        };

        let (events_tx, events_rx) = channel();
        let _ = events_tx.send(Event::Ready {
            identity_hash: identity_hash_hex.clone(),
            destination_hash: destination_hash_hex.clone(),
        });
        let core = Arc::new(Core {
            config,
            identity,
            dest_hash,
            name_hash: name_hash(APP_NAME, &[ASPECT]),
            iface,
            state: Mutex::new(NodeState::default()),
            events_tx,
            running: AtomicBool::new(true),
            stamp: OnceLock::new(),
            stamp_search_started: AtomicBool::new(false),
            announce_wanted: AtomicBool::new(false),
        });

        let mut workers = Vec::new();
        let worker = core.clone();
        workers.push(thread::spawn(move || worker.pump_packets()));
        let worker = core.clone();
        workers.push(thread::spawn(move || worker.timer_loop()));
        if core.config.partial_max_age_secs > 0 {
            let worker = core.clone();
            workers.push(thread::spawn(move || worker.sweep_loop()));
        }
        let node = Arc::new(Self {
            core,
            dest_hash,
            identity_hash_hex,
            destination_hash_hex,
            workers: Mutex::new(workers),
        });
        Ok((node, events_rx))
    }

    /// Dispatches one JSON command identically to the former bridge protocol.
    pub fn handle_command(&self, cmd: &str, params: &Value) -> Result<Value> {
        match cmd {
            "ping" => Ok(json!({})),
            "announce" => {
                self.announce()?;
                Ok(json!({}))
            }
            "link.open" => {
                let dest_hex = params
                    .get("dest_hash")
                    .and_then(|v| v.as_str())
                    .ok_or_else(|| FtError::Protocol("link.open missing dest_hash".into()))?;
                let link_id = self.open_link(dest_hex)?;
                Ok(json!({ "link_id": link_id }))
            }
            "resource.send" => {
                let link_id = params
                    .get("link_id")
                    .and_then(|v| v.as_str())
                    .ok_or_else(|| FtError::Protocol("resource.send missing link_id".into()))?;
                let file_path = params
                    .get("file_path")
                    .and_then(|v| v.as_str())
                    .ok_or_else(|| FtError::Protocol("resource.send missing file_path".into()))?;
                let resource_id = self.send_file(link_id, PathBuf::from(file_path))?;
                Ok(json!({ "resource_id": resource_id }))
            }
            "resource.accept" => {
                let resource_id = params
                    .get("resource_id")
                    .and_then(|v| v.as_str())
                    .ok_or_else(|| {
                        FtError::Protocol("resource.accept missing resource_id".into())
                    })?;
                self.decide_resource(resource_id, true)?;
                Ok(json!({}))
            }
            "resource.reject" => {
                let resource_id = params
                    .get("resource_id")
                    .and_then(|v| v.as_str())
                    .ok_or_else(|| {
                        FtError::Protocol("resource.reject missing resource_id".into())
                    })?;
                self.decide_resource(resource_id, false)?;
                Ok(json!({}))
            }
            other => Err(FtError::Protocol(format!("unknown command: {other}"))),
        }
    }

    /// Broadcasts a signed Reticulum `ANNOUNCE` for this node's destination.
    ///
    /// The first time ever for an identity, the announce goes out a few seconds
    /// later, as Reticulum demands a proof of work that takes time to compute.
    /// It is kept in a file next to the identity.
    pub fn announce(&self) -> Result<()> {
        self.core.announce()
    }

    /// Initiates an encrypted Link to a previously announced `dest_hash_hex`.
    pub fn open_link(&self, dest_hash_hex: &str) -> Result<String> {
        self.core.open_link(dest_hash_hex)
    }

    /// Begins a chunked resumable file transfer over an established `link_id`.
    pub fn send_file(&self, link_id: &str, file_path: PathBuf) -> Result<String> {
        self.core.send_file(link_id, file_path)
    }

    /// Resolves a pending incoming `resource.incoming` offer decision.
    pub fn decide_resource(&self, resource_id: &str, accepted: bool) -> Result<()> {
        self.core.decide_resource(resource_id, accepted)
    }

    /// Closes all links and stops the background threads.
    pub fn shutdown(&self) {
        if self.core.running.swap(false, Ordering::SeqCst) {
            self.core.close_all_links();
        }
        let workers =
            std::mem::take(&mut *self.workers.lock().unwrap_or_else(PoisonError::into_inner));
        for handle in workers {
            let _ = handle.join();
        }
    }
}

impl Core {
    fn lock(&self) -> MutexGuard<'_, NodeState> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn running(&self) -> bool {
        self.running.load(Ordering::SeqCst)
    }

    fn emit(&self, event: Event) {
        let _ = self.events_tx.send(event);
    }

    fn emit_concluded(&self, resource_id: String, path: Option<String>, complete: bool) {
        self.emit(Event::ResourceConcluded {
            resource_id,
            status: if complete { "complete" } else { "failed" }.to_string(),
            path,
        });
    }

    fn emit_failed(&self, resource_id: String) {
        self.emit_concluded(resource_id, None, false);
    }

    /// Sends `pkt` to the neighbour behind `route`, or to all of them. Losses
    /// are made up for by retransmission, so most callers ignore the result.
    fn transmit(&self, pkt: &Packet, route: Option<RouteId>) -> Result<()> {
        let raw = pkt
            .to_bytes()
            .map_err(|e| FtError::Protocol(format!("packet serialize failed: {e}")))?;
        let sent = match route {
            Some(route) => self.iface.send_to(&raw, route),
            None => self.iface.send(&raw),
        };
        sent.map_err(|e| {
            log::debug!("interface send failed: {e}");
            FtError::Protocol(format!("interface send failed: {e}"))
        })
    }

    fn pump_packets(self: &Arc<Self>) {
        while self.running() {
            match self.iface.recv_from(Duration::from_millis(50)) {
                Ok(Some((raw, route))) => {
                    if let Ok(pkt) = Packet::from_bytes(&raw) {
                        self.handle_packet(&pkt, route);
                    }
                }
                Ok(None) => {}
                Err(e) => {
                    log::debug!("interface recv error: {e}");
                    thread::sleep(Duration::from_millis(50));
                }
            }
        }
    }

    fn timer_loop(self: &Arc<Self>) {
        while self.running() {
            thread::sleep(TICK_INTERVAL);
            let now = Instant::now();
            self.check_links(now);
            self.check_resources(now);
            self.check_requests(now);
        }
    }

    fn sweep_loop(&self) {
        let mut last_sweep = Instant::now();
        while self.running() {
            thread::sleep(Duration::from_millis(250));
            if last_sweep.elapsed() < PARTIAL_SWEEP_INTERVAL {
                continue;
            }
            last_sweep = Instant::now();
            let now = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map_or(0, |d| d.as_secs());
            let deleted = chunked_transfer::sweep_partials(
                &self.config.receive_dir,
                self.config.partial_max_age_secs,
                &|| self.lock().active_file_ids(),
                now,
            );
            if !deleted.is_empty() {
                log::info!("deleted {} abandoned partial transfer(s)", deleted.len());
            }
        }
    }
}
