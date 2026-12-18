//! Sends one file to a peer. All the actual work — link handshake,
//! chunking, acking, integrity — happens in `bridge.py`/RNS.Resource;
//! this just issues the two commands and reports progress.

use crate::bridge_client::BridgeClient;
use crate::error::{FtError, Result};
use crate::progress::ProgressBar;
use crate::protocol::{Event, cmd};
use serde_json::json;
use std::path::Path;
use std::time::Duration;

const CALL_TIMEOUT: Duration = Duration::from_secs(10);
const LINK_TIMEOUT: Duration = Duration::from_secs(20);

/// Sends one file, or several sequentially by reusing one link's handshake, to a peer.
pub struct Sender {
    link_id: Option<String>,
    resource_id: Option<String>,
    bar: ProgressBar,
    done: bool,
    failed: bool,

    /// Events pulled off `bridge.events` by `wait_for_link_established`
    /// that weren't the `LinkEstablished` it was waiting for. See that
    /// method's doc comment for why these can't just be dropped.
    pending_events: Vec<Event>,
}

impl Default for Sender {
    fn default() -> Self {
        Self::new()
    }
}

impl Sender {
    /// Creates a sender with no link or transfer yet in progress.
    pub fn new() -> Self {
        Self {
            link_id: None,
            resource_id: None,
            bar: ProgressBar::new("sending", 100),
            done: false,
            failed: false,
            pending_events: Vec::new(),
        }
    }

    /// Hands back (and clears) any events `wait_for_link_established`
    /// set aside during the link handshake. `Session::attach_sender`
    /// calls this once, right after attaching, and replays them
    /// through the normal dispatch path — so nothing that arrived
    /// during the handshake is silently lost.
    pub fn take_pending_events(&mut self) -> Vec<Event> {
        std::mem::take(&mut self.pending_events)
    }

    /// Whether the current transfer has finished, successfully or not.
    pub fn is_done(&self) -> bool {
        self.done || self.failed
    }

    /// Whether the transfer succeeded, as opposed to [`Sender::is_done`]
    /// which is also true after a failure or a mid-transfer link close.
    pub fn succeeded(&self) -> bool {
        self.done
    }

    /// Marks an in-flight transfer failed and forgets this sender's link.
    /// For use after the bridge subprocess is replaced, since the RNS
    /// Link and Resource this sender was tracking only existed inside
    /// the old process. A no-op if the transfer had already finished
    /// before the disconnect.
    pub fn mark_disconnected(&mut self) {
        // resource_id is Some only once start_send got one from the bridge
        // — an idle sender never sent anything to fail.
        if self.resource_id.is_some() && !self.done && !self.failed {
            self.bar
                .finish_with_message("bridge connection lost; transfer must be restarted");
            self.failed = true;
        }
        self.link_id = None;
        self.resource_id = None;
    }

    /// Opens a Link to `dest_hash`, waits for it to establish, then
    /// starts the resource send. Blocks for the duration of the whole
    /// handshake (link is usually sub-second on a live network).
    ///
    /// Splits into [`Sender::open_link`] + [`Sender::start_send`] so a
    /// multi-file transfer (see [`crate::Session::start_next_file`]) can
    /// reuse one link's handshake across several sequential sends
    /// instead of paying it again per file.
    pub fn send(&mut self, bridge: &mut BridgeClient, dest_hash: &str, file: &Path) -> Result<()> {
        let link_id = self.open_link(bridge, dest_hash)?;
        self.start_send(bridge, &link_id, file)
    }

    /// Opens a Link to `dest_hash` and blocks until it establishes (or
    /// the handshake times out/fails). Returns the link id, to be
    /// reused across one or more [`Sender::start_send`] calls.
    pub fn open_link(&mut self, bridge: &mut BridgeClient, dest_hash: &str) -> Result<String> {
        validate_dest_hash(dest_hash)?;
        let result = bridge.call(
            cmd::LINK_OPEN,
            json!({ "dest_hash": dest_hash }),
            CALL_TIMEOUT,
        )?;
        let link_id = result
            .get("link_id")
            .and_then(|v| v.as_str())
            .ok_or_else(|| FtError::Protocol("link.open missing link_id".into()))?
            .to_string();

        let link_id = self.wait_for_link_established(bridge, &link_id)?;
        self.link_id = Some(link_id.clone());
        Ok(link_id)
    }

    /// Starts sending `file` over an already-established `link_id`,
    /// resetting this `Sender`'s per-transfer state (progress bar,
    /// resource id, done/failed flags) first — so it's safe to call
    /// again on the same `Sender` for a second file once
    /// [`Sender::is_done`] reports the previous one finished.
    pub fn start_send(
        &mut self,
        bridge: &mut BridgeClient,
        link_id: &str,
        file: &Path,
    ) -> Result<()> {
        let file_path = file
            .to_str()
            .ok_or_else(|| FtError::Protocol("file path is not valid UTF-8".to_string()))?;

        let label = file
            .file_name()
            .map(|name| name.to_string_lossy().into_owned())
            .unwrap_or_else(|| "sending".to_string());

        self.link_id = Some(link_id.to_string());
        self.resource_id = None;
        self.done = false;
        self.failed = false;
        self.bar = ProgressBar::new(label, 100);

        let outcome = bridge
            .call(
                cmd::RESOURCE_SEND,
                json!({ "link_id": link_id, "file_path": file_path }),
                CALL_TIMEOUT,
            )
            .and_then(|result| {
                result
                    .get("resource_id")
                    .and_then(|v| v.as_str())
                    .map(str::to_string)
                    .ok_or_else(|| FtError::Protocol("resource.send missing resource_id".into()))
            });

        match outcome {
            Ok(resource_id) => {
                self.resource_id = Some(resource_id);
                Ok(())
            }
            Err(err) => {
                // Leave the sender in a terminal (failed) state rather than
                // the ambiguous not-started-yet state `is_done()` would
                // otherwise report — no resource_id was ever assigned, so
                // no later event could ever mark this done, and a caller
                // polling `is_done()` (e.g. `Session::run`) would wait
                // forever. A caller retrying the same file after this
                // error should call `start_send` again, which resets all
                // of this state fresh.
                self.bar.finish_with_message("failed to start transfer");
                self.failed = true;
                Err(err)
            }
        }
    }

    /// Any event on `bridge.events` that isn't the `LinkEstablished` this
    /// is waiting for is stashed in `pending_events`, since `Session::run`'s
    /// dispatch loop isn't running yet during this handshake.
    fn wait_for_link_established(
        &mut self,
        bridge: &mut BridgeClient,
        link_id: &str,
    ) -> Result<String> {
        let deadline = std::time::Instant::now() + LINK_TIMEOUT;
        while std::time::Instant::now() < deadline {
            match bridge.events.recv_timeout(Duration::from_millis(200)) {
                Ok(event) => {
                    if let Event::LinkEstablished {
                        link_id: established,
                        ..
                    } = &event
                        && established == link_id
                    {
                        return Ok(established.clone());
                    }
                    if let Event::LinkClosed { link_id: closed } = &event
                        && closed == link_id
                    {
                        return Err(FtError::Protocol(format!(
                            "link {link_id} closed before it established"
                        )));
                    }
                    self.pending_events.push(event);
                }
                Err(std::sync::mpsc::RecvTimeoutError::Timeout) => {}
                Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => {
                    // Without this arm, recv_timeout on a disconnected channel
                    // returns immediately, busy-spinning until the deadline.
                    return Err(FtError::Protocol(
                        "bridge process exited unexpectedly".to_string(),
                    ));
                }
            }
        }
        Err(FtError::Timeout("link establishment"))
    }

    /// Feeds one event to the sender's progress tracking. Call this from
    /// the session's event dispatch loop for every `Event` received.
    pub fn on_event(&mut self, event: &Event) {
        // Checked before the resource_id guard below: the bridge isn't
        // guaranteed to emit a matching resource.concluded if the link
        // dies mid-transfer, so is_done() would otherwise never fire.
        if let Event::LinkClosed { link_id } = event
            && Some(link_id.as_str()) == self.link_id.as_deref()
            && !self.done
            && !self.failed
        {
            self.bar
                .finish_with_message("link closed before transfer completed");
            self.failed = true;
            return;
        }

        let Some(rid) = self.resource_id.as_deref() else {
            return;
        };
        match event {
            Event::ResourceProgress {
                resource_id,
                progress,
                ..
            } if resource_id == rid => {
                self.bar.update((progress * 100.0) as u32);
            }
            Event::ResourceConcluded {
                resource_id,
                status,
                ..
            } if resource_id == rid && !self.done && !self.failed => {
                if status == "complete" {
                    self.bar.finish_with_message("transfer complete");
                    self.done = true;
                } else {
                    self.bar.finish_with_message("transfer failed");
                    self.failed = true;
                }
            }
            _ => {}
        }
    }
}

fn validate_dest_hash(dest_hash: &str) -> Result<()> {
    if dest_hash.is_empty()
        || !dest_hash.len().is_multiple_of(2)
        || !dest_hash.bytes().all(|b| b.is_ascii_hexdigit())
    {
        return Err(FtError::BadDestinationHash(dest_hash.to_string()));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mark_disconnected_fails_an_in_flight_transfer_and_forgets_its_link() {
        let mut sender = Sender::new();
        sender.link_id = Some("link_1".to_string());
        sender.resource_id = Some("res_1".to_string());

        sender.mark_disconnected();

        assert!(sender.failed);
        assert!(!sender.done);
        assert!(sender.link_id.is_none());
        assert!(sender.resource_id.is_none());
    }

    #[test]
    fn mark_disconnected_does_not_override_an_already_finished_transfer() {
        let mut sender = Sender::new();
        sender.done = true;

        sender.mark_disconnected();

        assert!(sender.done);
        assert!(!sender.failed);
    }

    #[test]
    fn mark_disconnected_on_an_idle_sender_is_a_no_op_beyond_clearing_ids() {
        let mut sender = Sender::new();
        sender.mark_disconnected();
        assert!(!sender.done);
        assert!(!sender.failed);
    }

    #[test]
    fn on_event_does_not_let_a_late_resource_concluded_override_an_earlier_link_closed_failure() {
        let mut sender = Sender::new();
        sender.link_id = Some("link_1".to_string());
        sender.resource_id = Some("res_1".to_string());

        sender.on_event(&Event::LinkClosed {
            link_id: "link_1".to_string(),
        });
        assert!(sender.failed);
        assert!(!sender.done);

        // A late resource.concluded for the same resource, reporting
        // success, must not flip the outcome back to "succeeded" — the
        // bridge isn't guaranteed to emit one at all once the link died,
        // but if it does, the first terminal event must win.
        sender.on_event(&Event::ResourceConcluded {
            resource_id: "res_1".to_string(),
            status: "complete".to_string(),
            path: None,
        });

        assert!(sender.failed, "the earlier failure must stick");
        assert!(!sender.done, "a late 'complete' must not override it");
    }

    #[test]
    fn validate_dest_hash_rejects_non_hex() {
        assert!(matches!(
            validate_dest_hash("zzzz"),
            Err(FtError::BadDestinationHash(_))
        ));
        assert!(matches!(
            validate_dest_hash("abc"),
            Err(FtError::BadDestinationHash(_))
        ));
        assert!(validate_dest_hash("0123abcd").is_ok());
    }
}
