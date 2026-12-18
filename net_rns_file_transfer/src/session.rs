//! Owns the `BridgeClient` (the Python subprocess) and the event loop
//! that forwards its events to an attached `Sender` and/or `Receiver`.

use crate::bridge_client::BridgeClient;
use crate::error::{FtError, Result};
use crate::protocol::Event;
use crate::receiver::Receiver;
use crate::sender::Sender;
use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

/// How many respawn attempts [`Session::run_with_reconnect`] makes after
/// the bridge process dies, before giving up and returning an error —
/// bounds retry against a persistently-failing respawn (e.g. `python3`
/// missing, or `rns_bridge` itself broken) instead of looping forever.
const RECONNECT_ATTEMPTS: u32 = 5;
/// Wait between respawn attempts — see [`RECONNECT_ATTEMPTS`].
const RECONNECT_INTERVAL: Duration = Duration::from_secs(2);

/// A single connection to the bridge subprocess, with an optional attached sender and/or receiver.
pub struct Session {
    bridge: BridgeClient,
    net_dir: std::path::PathBuf,
    /// This session's RNS identity hash (hex), from the bridge's `ready` event.
    pub identity_hash: String,
    /// This session's destination hash (hex) — the value to give peers for `link.open`.
    pub destination_hash: String,
    sender: Option<Sender>,
    receiver: Option<Receiver>,

    /// Events that arrived before `Ready`, or before a sender/receiver
    /// existed to dispatch them to. Replayed to each as it attaches
    /// (see `attach_sender`/`attach_receiver`), the same way
    /// `Sender::pending_events` replays events seen mid-handshake.
    pending_events: Vec<Event>,
}

/// One bridge process, spawned and confirmed ready — shared by
/// [`Session::start`] and [`Session::reconnect`], since respawning after
/// a crash needs exactly the same "spawn, then wait for `Ready`" dance
/// the first launch does.
struct ReadyBridge {
    bridge: BridgeClient,
    identity_hash: String,
    destination_hash: String,
    pending_events: Vec<Event>,
}

/// Spawns the bridge and blocks until its `ready` event arrives, which
/// carries its identity/destination hashes. Any other event seen while
/// waiting (an early announce, etc.) is queued rather than dropped.
fn spawn_and_wait_ready(net_dir: &Path) -> Result<ReadyBridge> {
    let bridge = BridgeClient::spawn(net_dir)?;

    let mut pending_events = Vec::new();
    let deadline = std::time::Instant::now() + Duration::from_secs(15);
    loop {
        if std::time::Instant::now() > deadline {
            return Err(FtError::Timeout("bridge ready"));
        }
        match bridge.events.recv_timeout(Duration::from_millis(200)) {
            Ok(Event::Ready {
                identity_hash,
                destination_hash,
            }) => {
                return Ok(ReadyBridge {
                    bridge,
                    identity_hash,
                    destination_hash,
                    pending_events,
                });
            }
            Ok(other) => pending_events.push(other),
            Err(std::sync::mpsc::RecvTimeoutError::Timeout) => {}
            Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => {
                // Without this arm, recv_timeout on a disconnected channel
                // returns immediately, busy-spinning until the deadline.
                return Err(FtError::Protocol(
                    "bridge process exited before becoming ready".to_string(),
                ));
            }
        }
    }
}

impl Session {
    /// Spawns the bridge and blocks until its `ready` event arrives,
    /// which carries our identity/destination hashes. Any other event
    /// seen while waiting (an early announce, etc.) is queued in
    /// `pending_events` rather than dropped.
    pub fn start(net_dir: &Path) -> Result<Self> {
        let ready = spawn_and_wait_ready(net_dir)?;
        Ok(Self {
            bridge: ready.bridge,
            net_dir: net_dir.to_path_buf(),
            identity_hash: ready.identity_hash,
            destination_hash: ready.destination_hash,
            sender: None,
            receiver: None,
            pending_events: ready.pending_events,
        })
    }

    /// Direct access to the underlying bridge client, e.g. to issue commands not wrapped by `Sender`/`Receiver`.
    pub fn bridge_mut(&mut self) -> &mut BridgeClient {
        &mut self.bridge
    }

    /// Attaches `sender` to this session's event dispatch, replaying any
    /// events that arrived before it existed. Errors if a sender is
    /// already attached — a second attach would silently drop the
    /// previous sender's in-flight state and replay `pending_events`
    /// into the new one as if it were the first, orphaning whatever
    /// transfer the previous sender was tracking with no way to observe
    /// its eventual outcome.
    pub fn attach_sender(&mut self, mut sender: Sender) -> Result<()> {
        if self.sender.is_some() {
            return Err(FtError::Protocol(
                "attach_sender called twice on the same Session".to_string(),
            ));
        }
        // See `Sender::wait_for_link_established`: events from during the
        // handshake, before this sender existed, are queued rather than
        // dropped — replay them now.
        let pending = sender.take_pending_events();

        self.sender = Some(sender);

        // Replay session-level startup events first, then events captured
        // during Sender::open_link's handshake.
        for event in &self.pending_events {
            if let Some(sender) = self.sender.as_mut() {
                sender.on_event(event);
            }
        }

        for event in pending {
            self.dispatch(&event);
            if self.receiver.is_none() {
                self.pending_events.push(event);
            }
        }
        Ok(())
    }

    /// Starts sending `file` over `link_id` using the already-attached
    /// sender, for a multi-file transfer that reuses one link's
    /// handshake across several sequential [`Session::run`] calls.
    /// Fails if no sender is attached — call [`Session::attach_sender`] first.
    pub fn start_next_file(&mut self, link_id: &str, file: &Path) -> Result<()> {
        let sender = self
            .sender
            .as_mut()
            .ok_or_else(|| FtError::Protocol("no sender attached".to_string()))?;
        sender.start_send(&mut self.bridge, link_id, file)
    }

    /// Whether the attached sender's most recent transfer (as started
    /// by [`Session::start_next_file`]) finished successfully. `false`
    /// if no sender is attached, or if the transfer is still running,
    /// failed, or never actually completed (e.g. `Session::run`
    /// returned early because `running` was cleared).
    pub fn sender_succeeded(&self) -> bool {
        self.sender.as_ref().is_some_and(|s| s.succeeded())
    }

    /// Attaches `receiver` to this session's event dispatch, replaying
    /// any events that arrived before it existed. Errors if a receiver
    /// is already attached — same reasoning as [`Session::attach_sender`]'s:
    /// this replay is only correct the first time.
    pub fn attach_receiver(&mut self, receiver: Receiver) -> Result<()> {
        if self.receiver.is_some() {
            return Err(FtError::Protocol(
                "attach_receiver called twice on the same Session".to_string(),
            ));
        }
        self.receiver = Some(receiver);

        // Only through the receiver, not the full `dispatch` — see the
        // matching comment in `attach_sender`. A duplicate replay here
        // would re-run `handle_incoming` for any queued `resource.incoming`,
        // sending a second accept/reject for a resource_id already decided.
        for event in &self.pending_events {
            if let Some(receiver) = self.receiver.as_mut()
                && let Some(path) = receiver.on_event(&mut self.bridge, event)
            {
                log::info!(
                    "saved incoming file to {}",
                    crate::progress::sanitize_for_terminal(&path)
                );
            }
        }
        Ok(())
    }

    /// Drains bridge events and forwards them. `until_sender_done`
    /// exits once the attached sender finishes; otherwise (receive mode)
    /// this runs until `running` is cleared.
    ///
    /// `running` matters because `BridgeClient` only kills its Python
    /// subprocess in `Drop`, which never runs if the process is torn down
    /// by a raw Ctrl+C — the default SIGINT (Unix) / console-close
    /// (Windows) disposition terminates immediately without unwinding.
    /// Returning normally here once a Ctrl+C handler clears `running`
    /// lets `Session`/`BridgeClient` drop normally and clean up the child.
    pub fn run(&mut self, until_sender_done: bool, running: Arc<AtomicBool>) -> Result<()> {
        self.run_inner(until_sender_done, running, false)
    }

    /// Same as [`Session::run`], but respawns the bridge subprocess
    /// (internally, via `reconnect`) instead of returning an error the
    /// moment it exits unexpectedly. Opt-in, not `run`'s default: silently
    /// retrying instead of failing fast is a policy choice this library
    /// shouldn't make for every caller — same reasoning
    /// `net_mdns::Responder::new_with_auto_rename` gives for being
    /// separate from `Responder::new`.
    pub fn run_with_reconnect(
        &mut self,
        until_sender_done: bool,
        running: Arc<AtomicBool>,
    ) -> Result<()> {
        self.run_inner(until_sender_done, running, true)
    }

    fn run_inner(
        &mut self,
        until_sender_done: bool,
        running: Arc<AtomicBool>,
        auto_reconnect: bool,
    ) -> Result<()> {
        while running.load(Ordering::SeqCst) {
            match self.bridge.events.recv_timeout(Duration::from_millis(100)) {
                Ok(event) => self.dispatch(&event),
                Err(std::sync::mpsc::RecvTimeoutError::Timeout) => {}
                Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => {
                    if auto_reconnect {
                        self.reconnect(&running)?;
                    } else {
                        return Err(FtError::Protocol(
                            "bridge process exited unexpectedly".to_string(),
                        ));
                    }
                }
            }

            if until_sender_done
                && let Some(sender) = &self.sender
                && sender.is_done()
            {
                return Ok(());
            }
        }

        Ok(())
    }

    /// Marks any attached sender/receiver's in-flight transfer failed
    /// (the old Link/Resource only existed inside the dead process — see
    /// `Sender`/`Receiver::mark_disconnected`), then respawns the bridge
    /// subprocess and waits for it to become ready again, retrying up to
    /// [`RECONNECT_ATTEMPTS`] times, [`RECONNECT_INTERVAL`] apart. The
    /// new process reuses the same on-disk identity (`config::IDENTITY_PATH`
    /// in `rns_bridge`), so `identity_hash`/`destination_hash` come back
    /// unchanged — a peer that already has this session's destination
    /// hash doesn't need to be told about the reconnect.
    fn reconnect(&mut self, running: &AtomicBool) -> Result<()> {
        self.bridge.shutdown();
        self.pending_events.clear();
        if let Some(sender) = self.sender.as_mut() {
            sender.mark_disconnected();
        }
        if let Some(receiver) = self.receiver.as_mut() {
            receiver.mark_disconnected();
        }

        let mut last_err = None;
        for attempt in 0..RECONNECT_ATTEMPTS {
            if !running.load(Ordering::SeqCst) {
                return Err(FtError::Protocol(
                    "session stopped during reconnect".to_string(),
                ));
            }
            if attempt > 0 {
                std::thread::sleep(RECONNECT_INTERVAL);
                if !running.load(Ordering::SeqCst) {
                    return Err(FtError::Protocol(
                        "session stopped during reconnect".to_string(),
                    ));
                }
            }
            match spawn_and_wait_ready(&self.net_dir) {
                Ok(ready) => {
                    self.bridge = ready.bridge;
                    self.identity_hash = ready.identity_hash;
                    self.destination_hash = ready.destination_hash;
                    for event in &ready.pending_events {
                        self.dispatch(event);
                    }
                    log::info!("reconnected to a fresh bridge process");
                    return Ok(());
                }
                Err(err) => {
                    log::warn!("bridge reconnect attempt {} failed: {err:#}", attempt + 1);
                    last_err = Some(err);
                }
            }
        }
        Err(last_err.expect(
            "the loop runs at least once (RECONNECT_ATTEMPTS >= 1) and only exits without an \
             early return by first setting last_err on that same iteration",
        ))
    }

    fn dispatch(&mut self, event: &Event) {
        if let Some(sender) = self.sender.as_mut() {
            sender.on_event(event);
        }
        if let Some(receiver) = self.receiver.as_mut()
            && let Some(path) = receiver.on_event(&mut self.bridge, event)
        {
            log::info!(
                "saved incoming file to {}",
                crate::progress::sanitize_for_terminal(&path)
            );
        }
    }
}
