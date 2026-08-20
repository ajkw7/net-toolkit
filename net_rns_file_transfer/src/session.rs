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

/// A single connection to the bridge subprocess, with an optional attached sender and/or receiver.
pub struct Session {
    bridge: BridgeClient,
    /// This session's RNS identity hash (hex), from the bridge's `ready` event.
    pub identity_hash: String,
    /// This session's destination hash (hex) — the value to give peers for `link.open`.
    pub destination_hash: String,
    sender: Option<Sender>,
    receiver: Option<Receiver>,

    /// Events that arrived on the bridge's event channel before
    /// `Ready`, or before a sender/receiver existed to dispatch them
    /// to (there's no `Session` yet during `start`'s wait loop).
    /// Replayed to each of the sender/receiver individually as it
    /// attaches (see `attach_sender`/`attach_receiver`), the same way
    /// `Sender::pending_events` replays events seen mid-handshake.
    pending_events: Vec<Event>,
}

impl Session {
    /// Spawns the bridge and blocks until its `ready` event arrives,
    /// which carries our identity/destination hashes. Any other event
    /// seen while waiting (an early announce, etc.) is queued in
    /// `pending_events` rather than dropped.
    pub fn start(net_dir: &Path) -> Result<Self> {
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
                    return Ok(Self {
                        bridge,
                        identity_hash,
                        destination_hash,
                        sender: None,
                        receiver: None,
                        pending_events,
                    });
                }
                Ok(other) => pending_events.push(other),
                Err(std::sync::mpsc::RecvTimeoutError::Timeout) => {}
                Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => {
                    // Without this arm, recv_timeout on a disconnected
                    // channel returns immediately instead of waiting out
                    // its timeout, busy-spinning until the deadline.
                    return Err(FtError::Protocol(
                        "bridge process exited before becoming ready".to_string(),
                    ));
                }
            }
        }
    }

    /// Direct access to the underlying bridge client, e.g. to issue commands not wrapped by `Sender`/`Receiver`.
    pub fn bridge_mut(&mut self) -> &mut BridgeClient {
        &mut self.bridge
    }

    /// Attaches `sender` to this session's event dispatch, replaying any events that arrived before it existed.
    pub fn attach_sender(&mut self, mut sender: Sender) {
        // The replay below only ever runs from this call site, so a second
        // attach would silently drop the previous sender's in-flight state
        // and replay `pending_events` into the new one as if it were the
        // first — attach is meant to happen at most once per sender.
        debug_assert!(
            self.sender.is_none(),
            "attach_sender called twice on the same Session"
        );
        // See `Sender::wait_for_link_established`'s doc comment: events
        // that arrived during the link handshake, before this sender
        // existed to dispatch through, are queued rather than dropped —
        // replay them now so nothing is lost.
        let pending = sender.take_pending_events();

        self.sender = Some(sender);

        for event in pending {
            self.dispatch(&event);
        }

        // Only through the sender, not the full `dispatch` — if a
        // receiver is already attached too, its own `attach_receiver`
        // call does its own targeted replay of this same list. Going
        // through `dispatch` here would additionally hand every one of
        // these events to that receiver a second time (once now, once
        // when it was first attached), e.g. re-sending an already
        // decided `resource.accept`/`resource.reject` call to the bridge.
        for event in &self.pending_events {
            if let Some(sender) = self.sender.as_mut() {
                sender.on_event(event);
            }
        }
    }

    /// Starts sending `file` over `link_id` using the already-attached
    /// sender, for a multi-file transfer that reuses one link's
    /// handshake across several sequential [`Session::run`] calls (see
    /// `main.rs::run_send`). Fails if no sender is attached — call
    /// [`Session::attach_sender`] first.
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

    /// Attaches `receiver` to this session's event dispatch, replaying any events that arrived before it existed.
    pub fn attach_receiver(&mut self, receiver: Receiver) {
        // Same reasoning as `attach_sender`'s: this replay of
        // `pending_events` is only correct the first time a receiver is attached.
        debug_assert!(
            self.receiver.is_none(),
            "attach_receiver called twice on the same Session"
        );
        self.receiver = Some(receiver);

        // Only through the receiver, not the full `dispatch` — see the
        // matching comment in `attach_sender`. A duplicate replay to the
        // receiver in particular would re-run `handle_incoming` for any
        // queued `resource.incoming`, prompting the accept policy again
        // and sending a second accept/reject call to the bridge for a
        // resource_id it already decided.
        for event in &self.pending_events {
            if let Some(receiver) = self.receiver.as_mut()
                && let Some(path) = receiver.on_event(&mut self.bridge, event)
            {
                log::info!("saved incoming file to {path}");
            }
        }
    }

    /// Drains bridge events and forwards them. `until_sender_done`
    /// exits once the attached sender finishes; otherwise (receive mode)
    /// this runs until `running` is cleared.
    ///
    /// `running` matters because `BridgeClient` only kills its Python
    /// subprocess in its `Drop` impl — which never runs if the process
    /// is torn down by a raw Ctrl+C, since the default SIGINT (Unix)
    /// / console-close (Windows) disposition terminates immediately
    /// without unwinding. Returning normally from here instead, once
    /// a Ctrl+C handler clears `running`, lets `Session`/`BridgeClient`
    /// drop the ordinary way and actually clean up the child process.
    pub fn run(&mut self, until_sender_done: bool, running: Arc<AtomicBool>) -> Result<()> {
        while running.load(Ordering::SeqCst) {
            match self.bridge.events.recv_timeout(Duration::from_millis(100)) {
                Ok(event) => self.dispatch(&event),
                Err(std::sync::mpsc::RecvTimeoutError::Timeout) => {}
                Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => {
                    return Err(FtError::Protocol(
                        "bridge process exited unexpectedly".to_string(),
                    ));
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

    fn dispatch(&mut self, event: &Event) {
        if let Some(sender) = self.sender.as_mut() {
            sender.on_event(event);
        }
        if let Some(receiver) = self.receiver.as_mut()
            && let Some(path) = receiver.on_event(&mut self.bridge, event)
        {
            log::info!("saved incoming file to {path}");
        }
    }
}
