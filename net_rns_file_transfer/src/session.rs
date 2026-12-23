//! Owns the in-process [`BridgeClient`] and the event loop that forwards
//! events to an attached [`Sender`] and/or [`Receiver`].

use crate::bridge_client::BridgeClient;
use crate::error::{FtError, Result};
use crate::node::TransferConfig;
use crate::protocol::Event;
use crate::receiver::Receiver;
use crate::sender::Sender;
use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

/// A single in-process Reticulum file transfer session with an optional
/// attached sender and/or receiver.
pub struct Session {
    bridge: BridgeClient,
    /// This session's RNS identity hash (hex), from the node's `ready` event.
    pub identity_hash: String,
    /// This session's destination hash (hex) — the value peers pass to `link.open`.
    pub destination_hash: String,
    sender: Option<Sender>,
    receiver: Option<Receiver>,
    pending_events: Vec<Event>,
}

struct ReadyBridge {
    bridge: BridgeClient,
    identity_hash: String,
    destination_hash: String,
    pending_events: Vec<Event>,
}

fn start_and_wait_ready(config: TransferConfig) -> Result<ReadyBridge> {
    let bridge = BridgeClient::start(config)?;
    let mut pending_events = Vec::new();
    let deadline = std::time::Instant::now() + Duration::from_secs(15);
    loop {
        if std::time::Instant::now() > deadline {
            return Err(FtError::Timeout("node ready"));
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
                return Err(FtError::Protocol(
                    "node exited before becoming ready".to_string(),
                ));
            }
        }
    }
}

impl Session {
    /// Starts an in-process Reticulum session using `config`.
    pub fn start(config: TransferConfig) -> Result<Self> {
        let ready = start_and_wait_ready(config)?;
        Ok(Self {
            bridge: ready.bridge,
            identity_hash: ready.identity_hash,
            destination_hash: ready.destination_hash,
            sender: None,
            receiver: None,
            pending_events: ready.pending_events,
        })
    }

    /// Starts an in-process Reticulum session configured from `NETFT_*` environment variables.
    pub fn start_default() -> Result<Self> {
        Self::start(TransferConfig::from_env())
    }

    /// Direct access to the underlying [`BridgeClient`].
    pub fn bridge_mut(&mut self) -> &mut BridgeClient {
        &mut self.bridge
    }

    /// Attaches `sender` to this session's event dispatch, replaying any early events.
    pub fn attach_sender(&mut self, mut sender: Sender) -> Result<()> {
        if self.sender.is_some() {
            return Err(FtError::Protocol(
                "attach_sender called twice on the same Session".to_string(),
            ));
        }
        let pending = sender.take_pending_events();
        self.sender = Some(sender);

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

    /// Starts sending `file` over `link_id` using the already-attached sender.
    pub fn start_next_file(&mut self, link_id: &str, file: &Path) -> Result<()> {
        let sender = self
            .sender
            .as_mut()
            .ok_or_else(|| FtError::Protocol("no sender attached".to_string()))?;
        sender.start_send(&mut self.bridge, link_id, file)
    }

    /// Whether the attached sender's most recent transfer succeeded.
    pub fn sender_succeeded(&self) -> bool {
        self.sender.as_ref().is_some_and(|s| s.succeeded())
    }

    /// Attaches `receiver` to this session's event dispatch, replaying any early events.
    pub fn attach_receiver(&mut self, receiver: Receiver) -> Result<()> {
        if self.receiver.is_some() {
            return Err(FtError::Protocol(
                "attach_receiver called twice on the same Session".to_string(),
            ));
        }
        self.receiver = Some(receiver);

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

    /// Drains node events and forwards them until `running` is cleared or
    /// (when `until_sender_done` is `true`) the attached sender finishes.
    pub fn run(&mut self, until_sender_done: bool, running: Arc<AtomicBool>) -> Result<()> {
        while running.load(Ordering::SeqCst) {
            match self.bridge.events.recv_timeout(Duration::from_millis(50)) {
                Ok(event) => self.dispatch(&event),
                Err(std::sync::mpsc::RecvTimeoutError::Timeout) => {}
                Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => {
                    return Err(FtError::Protocol(
                        "node event channel disconnected".to_string(),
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
            log::info!(
                "saved incoming file to {}",
                crate::progress::sanitize_for_terminal(&path)
            );
        }
    }
}
