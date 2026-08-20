//! Typed shapes for the line-delimited JSON protocol spoken with
//! `rns_bridge/bridge.py` over stdin/stdout. Kept as plain serde
//! structs/enums so `bridge_client.rs` never hand-parses JSON.

use serde::{Deserialize, Serialize};
use serde_json::Value;

/// A request sent to the bridge. `cmd` selects the handler; `params`
/// carries its arguments as a flat JSON object (matches `bridge.py`'s
/// `**params` dispatch).
#[derive(Debug, Serialize)]
pub struct Request {
    /// Correlates this request to its `Inbound::Response`.
    pub id: u64,
    /// Command name; see the [`cmd`] module for the valid values.
    pub cmd: &'static str,
    /// Command-specific arguments, flattened into the request's top-level JSON object.
    #[serde(flatten)]
    pub params: Value,
}

/// Either a `response` (correlated to a `Request.id`) or an unprompted
/// `event`.
#[derive(Debug, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum Inbound {
    /// A reply to a specific `Request`, correlated via `id`.
    Response {
        /// The `Request.id` this replies to.
        // `None` for the bridge's response to a request it couldn't
        // even parse enough to read an id from (bridge.py's `_respond`
        // is called with `req_id=None` in that case) — there's no
        // pending request to correlate it to either way.
        id: Option<u64>,
        /// Whether the command succeeded.
        ok: bool,
        /// The command's return value on success; unused when `ok` is `false`.
        #[serde(default)]
        result: Value,
        /// The error message on failure; unused when `ok` is `true`.
        #[serde(default)]
        error: Option<String>,
    },
    /// An unprompted event from the bridge.
    Event(Event),
}

/// An unprompted message from the bridge: announces and link/resource
/// lifecycle. Mirrors `bridge.py`'s `_event` calls.
#[derive(Debug, Deserialize, Clone)]
#[serde(tag = "event", rename_all = "snake_case")]
pub enum Event {
    /// Sent once, right after the bridge starts, before any other event.
    Ready {
        /// This bridge's RNS identity hash (hex).
        identity_hash: String,
        /// This bridge's destination hash (hex) — the value peers pass to `link.open`.
        destination_hash: String,
    },
    /// A peer's destination was seen announcing on the network; needed before we can `link.open` to it.
    #[serde(rename = "announce.received")]
    AnnounceReceived {
        /// The announcing peer's destination hash (hex).
        dest_hash: String,
        /// Application data the peer attached to its announce (hex-encoded), if any.
        app_data: Option<String>,
    },
    /// A Link (RNS's encrypted, reliable channel) finished establishing.
    #[serde(rename = "link.established")]
    LinkEstablished {
        /// Bridge-assigned id for this link, used in later commands/events.
        link_id: String,
        /// `"in"` for a peer-initiated link, `"out"` for one opened via `link.open`.
        direction: String,
    },
    /// A Link closed, by either peer or the establishment watchdog timing out.
    #[serde(rename = "link.closed")]
    LinkClosed {
        /// The closed link's id, as previously reported by `LinkEstablished`.
        link_id: String,
    },
    /// A peer is offering to send a file over a link; accept or reject it via `resource.accept`/`resource.reject`.
    #[serde(rename = "resource.incoming")]
    ResourceIncoming {
        /// Bridge-assigned id for this transfer, used in `resource.accept`/`resource.reject` and later `resource.progress`/`resource.concluded` events.
        resource_id: String,
        /// The link this resource is being offered over.
        link_id: String,
        // `None` until the sender's metadata has actually been
        // received — RNS only hands the bridge a `ResourceAdvertisement`
        // at this point (transfer size and hashes, no filename), not
        // the underlying file's name. See rns_bridge/resource.py's
        // `listen_for_incoming` doc comment.
        /// The sender's filename, not yet known at this point (see below).
        file_name: Option<String>,
        /// Transfer size in bytes.
        size: u64,
    },
    /// Periodic progress update for an in-flight send or receive.
    #[serde(rename = "resource.progress")]
    ResourceProgress {
        /// The transfer this update is for.
        resource_id: String,
        /// Fraction complete; not clamped by the bridge to `0.0..=1.0` (see `ProgressBar::update`).
        progress: f64,
        /// Which chunk (`rns_bridge/chunked_transfer.py`) is currently
        /// in flight, 0-based. `None` from a bridge too old to send it
        /// — treat as "file-level progress only", not an error.
        #[serde(default)]
        chunk_index: Option<u64>,
        /// How many chunks this transfer was split into. `None` under
        /// the same conditions as `chunk_index`.
        #[serde(default)]
        chunk_count: Option<u64>,
        /// That one chunk's own fraction complete — `progress` is the
        /// *overall* transfer's fraction, this is just the chunk
        /// currently in flight's. `None` under the same conditions as
        /// `chunk_index`.
        #[serde(default)]
        chunk_progress: Option<f64>,
    },
    /// A transfer finished, successfully or not.
    #[serde(rename = "resource.concluded")]
    ResourceConcluded {
        /// The transfer that concluded.
        resource_id: String,
        /// `"complete"` or `"failed"`.
        status: String,
        /// Path the file was written to, if this was an inbound transfer that completed.
        path: Option<String>,
    },
}

/// One [`Event::ResourceProgress`], typed for a caller that wants more
/// than the printed progress bar [`crate::Sender`]/[`crate::Receiver`]
/// already show — see [`crate::session::Session::run_with_progress`].
#[derive(Debug, Clone, PartialEq)]
pub struct TransferProgress {
    /// The transfer this update is for.
    pub resource_id: String,
    /// Overall fraction complete; not clamped by the bridge to `0.0..=1.0`
    /// (see `progress::ProgressBar::update`'s doc comment).
    pub fraction: f64,
    /// Which chunk is currently in flight, 0-based — `None` when a
    /// transfer isn't chunked, or the bridge is too old to report it.
    pub chunk_index: Option<u64>,
    /// How many chunks this transfer was split into.
    pub chunk_count: Option<u64>,
    /// That one chunk's own fraction complete, as opposed to `fraction`'s
    /// whole-transfer view.
    pub chunk_progress: Option<f64>,
}

impl TransferProgress {
    /// Builds a `TransferProgress` from `event` — `Some` only for
    /// [`Event::ResourceProgress`], `None` for every other event kind.
    pub fn from_event(event: &Event) -> Option<Self> {
        let Event::ResourceProgress {
            resource_id,
            progress,
            chunk_index,
            chunk_count,
            chunk_progress,
        } = event
        else {
            return None;
        };
        Some(Self {
            resource_id: resource_id.clone(),
            fraction: *progress,
            chunk_index: *chunk_index,
            chunk_count: *chunk_count,
            chunk_progress: *chunk_progress,
        })
    }
}

/// `Request.cmd` values understood by `bridge.py`'s dispatch table.
pub mod cmd {
    /// Opens a Link to a peer's destination hash.
    pub const LINK_OPEN: &str = "link.open";
    /// Starts sending a file over an already-established link.
    pub const RESOURCE_SEND: &str = "resource.send";
    /// Accepts a pending `resource.incoming` offer.
    pub const RESOURCE_ACCEPT: &str = "resource.accept";
    /// Rejects a pending `resource.incoming` offer.
    pub const RESOURCE_REJECT: &str = "resource.reject";
    /// Announces our destination on the network.
    pub const ANNOUNCE: &str = "announce";
    /// No-op liveness check.
    pub const PING: &str = "ping";
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn resource_progress_deserializes_chunk_fields_from_a_current_bridge() {
        let json = r#"{
            "type": "event",
            "event": "resource.progress",
            "resource_id": "r1",
            "progress": 0.625,
            "chunk_index": 2,
            "chunk_count": 4,
            "chunk_progress": 0.5
        }"#;
        let Inbound::Event(Event::ResourceProgress {
            resource_id,
            progress,
            chunk_index,
            chunk_count,
            chunk_progress,
        }) = serde_json::from_str(json).unwrap()
        else {
            unreachable!("expected Event::ResourceProgress");
        };
        assert_eq!(resource_id, "r1");
        assert_eq!(progress, 0.625);
        assert_eq!(chunk_index, Some(2));
        assert_eq!(chunk_count, Some(4));
        assert_eq!(chunk_progress, Some(0.5));
    }

    #[test]
    fn resource_progress_without_chunk_fields_still_deserializes() {
        // An older bridge that predates chunk-level reporting — the new
        // fields must default to None, not fail the whole message.
        let json = r#"{
            "type": "event",
            "event": "resource.progress",
            "resource_id": "r1",
            "progress": 0.5
        }"#;
        let Inbound::Event(Event::ResourceProgress {
            chunk_index,
            chunk_count,
            chunk_progress,
            ..
        }) = serde_json::from_str(json).unwrap()
        else {
            unreachable!("expected Event::ResourceProgress");
        };
        assert_eq!(chunk_index, None);
        assert_eq!(chunk_count, None);
        assert_eq!(chunk_progress, None);
    }

    #[test]
    fn transfer_progress_from_event_extracts_resource_progress_fields() {
        let event = Event::ResourceProgress {
            resource_id: "r1".to_string(),
            progress: 0.75,
            chunk_index: Some(3),
            chunk_count: Some(4),
            chunk_progress: Some(1.0),
        };
        let progress = TransferProgress::from_event(&event).unwrap();
        assert_eq!(progress.resource_id, "r1");
        assert_eq!(progress.fraction, 0.75);
        assert_eq!(progress.chunk_index, Some(3));
        assert_eq!(progress.chunk_count, Some(4));
        assert_eq!(progress.chunk_progress, Some(1.0));
    }

    #[test]
    fn transfer_progress_from_event_is_none_for_other_event_kinds() {
        let event = Event::LinkClosed {
            link_id: "l1".to_string(),
        };
        assert_eq!(TransferProgress::from_event(&event), None);
    }
}
