//! Receiving is entirely event-driven: `bridge.py` already accepts
//! incoming Links automatically and hands us `resource.incoming` /
//! `resource.progress` / `resource.concluded` events. This module's job
//! is applying the accept policy — relaying that decision to the
//! bridge via `resource.accept`/`resource.reject` so a declined
//! transfer is actually rejected before the bridge writes it to disk,
//! not just suppressed in our own reporting — and reporting outcomes.

use crate::bridge_client::BridgeClient;
use crate::progress::ProgressBar;
use crate::protocol::{Event, cmd};
use serde_json::json;
use std::collections::HashMap;
use std::time::Duration;

// Must exceed the bridge's own `RESOURCE_ACCEPT_TIMEOUT` (10s — see the
// comment in `handle_incoming`) with margin, the same way sender.rs's
// `LINK_TIMEOUT` (20s) exceeds the bridge's `LINK_ESTABLISH_TIMEOUT`
// (15s). Otherwise this call can time out — and get tracked as
// declined below — while the decision it carried still lands inside
// the bridge's own window and gets accepted: `_resource_decide`
// (bridge.py) sets its event and returns immediately, but that `{}`
// response has to travel back through the same stdout reader that
// dispatches every other event, including a flood of `resource.progress`
// lines from an unrelated concurrent transfer — so the ack can lag well
// behind the decision actually taking effect. The bridge then delivers a
// real `resource.concluded` for a resource_id this side already wrote
// off, and `handle_concluded` silently drops it instead of reporting
// the saved file's path.
const DECISION_CALL_TIMEOUT: Duration = Duration::from_secs(15);

/// Caps `Receiver::declined` so a long-lived receive session against a
/// peer that repeatedly offers files the user declines can't grow it
/// without bound — declining never gets a terminal event back from the
/// bridge (see `handle_incoming`), so nothing else prunes it.
const MAX_DECLINED_TRACKED: usize = 1024;

/// Decides whether an incoming file offer should be accepted, given its
/// name and size. Callers wire this to either "always accept", an
/// allowlist, or an interactive prompt.
pub type AcceptPolicy = Box<dyn Fn(&str, u64) -> bool + Send>;

/// Applies the accept policy to incoming file offers and tracks their progress.
pub struct Receiver {
    accept_policy: AcceptPolicy,
    active: HashMap<String, ProgressBar>, // resource_id -> progress bar
    declined: std::collections::HashSet<String>, // resource_id, so completion isn't misreported as saved
    resource_links: HashMap<String, String>, // resource_id -> link_id, for cleanup on link.closed
}

impl Receiver {
    /// Creates a receiver that decides whether to accept each incoming offer via `accept_policy`.
    pub fn new(accept_policy: AcceptPolicy) -> Self {
        Self {
            accept_policy,
            active: HashMap::new(),
            declined: std::collections::HashSet::new(),
            resource_links: HashMap::new(),
        }
    }

    /// Feeds one event from the bridge's event stream to the receiver.
    /// Returns `Some(path)` when a file finishes successfully.
    pub fn on_event(&mut self, bridge: &mut BridgeClient, event: &Event) -> Option<String> {
        match event {
            Event::ResourceIncoming {
                resource_id,
                link_id,
                file_name,
                size,
            } => {
                self.handle_incoming(bridge, resource_id, link_id, file_name.as_deref(), *size);
                None
            }
            Event::ResourceProgress {
                resource_id,
                progress,
                ..
            } => {
                if let Some(bar) = self.active.get_mut(resource_id) {
                    bar.update((progress * 100.0) as u32);
                }
                None
            }
            Event::ResourceConcluded {
                resource_id,
                status,
                path,
            } => self.handle_concluded(resource_id, status, path.as_deref()),
            Event::LinkClosed { link_id } => {
                self.handle_link_closed(link_id);
                None
            }
            _ => None,
        }
    }

    /// Marks every active transfer failed and clears all tracked state —
    /// called by [`crate::Session::reconnect`] after the bridge
    /// subprocess was replaced, since the RNS Links and Resources this
    /// receiver was tracking only ever existed inside the old process.
    pub fn mark_disconnected(&mut self) {
        for (_, bar) in self.active.drain() {
            bar.finish_with_message("bridge connection lost; transfer must be restarted");
        }
        self.resource_links.clear();
        self.declined.clear();
    }

    /// Cleans up every resource that was still tracked against
    /// `link_id` when its link closed, so a dropped link doesn't leave
    /// `active`/`declined`/`resource_links` entries behind forever.
    fn handle_link_closed(&mut self, link_id: &str) {
        let orphaned: Vec<String> = self
            .resource_links
            .iter()
            .filter(|(_, l)| l.as_str() == link_id)
            .map(|(resource_id, _)| resource_id.clone())
            .collect();

        for resource_id in orphaned {
            self.resource_links.remove(&resource_id);
            self.declined.remove(&resource_id);
            if let Some(bar) = self.active.remove(&resource_id) {
                bar.finish_with_message("link closed before transfer completed");
            }
        }
    }

    fn handle_incoming(
        &mut self,
        bridge: &mut BridgeClient,
        resource_id: &str,
        link_id: &str,
        file_name: Option<&str>,
        size: u64,
    ) {
        // RNS only hands the bridge a `ResourceAdvertisement` at this
        // point (see rns_bridge/resource.py's `listen_for_incoming` doc
        // comment) — no filename is known yet, only the transfer size.
        // The accept policy still gets a say based on size alone; the
        // real name (if the sender attached one via metadata) only
        // becomes known once `resource.concluded` reports the path it
        // was actually written to.
        let display_name = file_name.unwrap_or("(name unknown until received)");

        self.resource_links
            .insert(resource_id.to_string(), link_id.to_string());
        let accepted = (self.accept_policy)(display_name, size);

        // `Bridge._on_resource_advertised` (rns_bridge/bridge.py) blocks
        // RNS's own resource-started callback for up to
        // config.RESOURCE_ACCEPT_TIMEOUT (10s) waiting for exactly this
        // call, so the transfer is actually rejected at the RNS layer
        // before any bytes are written — not just suppressed in our own
        // reporting. Its own timeout fails *closed* (rejects), so if
        // this call arrives too late or fails outright, the bridge has
        // already rejected the transfer and no further event for
        // `resource_id` will ever arrive — tracking it as accepted here
        // would leave `active`'s entry stuck forever.
        let cmd = if accepted {
            cmd::RESOURCE_ACCEPT
        } else {
            cmd::RESOURCE_REJECT
        };
        let relayed = bridge.call(
            cmd,
            json!({ "resource_id": resource_id }),
            DECISION_CALL_TIMEOUT,
        );
        if let Err(err) = &relayed {
            log::warn!("failed to send {cmd} decision for {resource_id}: {err:#}");
        }

        if !accepted || relayed.is_err() {
            log::info!("declined '{display_name}' ({size} bytes)");
            // No Resource is ever constructed on the bridge side for a
            // declined advertisement, so no further event — progress,
            // concluded, or otherwise — will arrive for this resource_id.
            self.resource_links.remove(resource_id);
            if self.declined.len() >= MAX_DECLINED_TRACKED {
                self.declined.clear();
            }
            self.declined.insert(resource_id.to_string());
            debug_assert!(
                self.declined.len() <= MAX_DECLINED_TRACKED,
                "declined set exceeded its documented cap"
            );
            return;
        }
        log::info!("receiving ({size} bytes)");
        self.active
            .insert(resource_id.to_string(), ProgressBar::new(display_name, 100));
    }

    fn handle_concluded(
        &mut self,
        resource_id: &str,
        status: &str,
        path: Option<&str>,
    ) -> Option<String> {
        self.resource_links.remove(resource_id);
        let bar = self.active.remove(resource_id);
        if self.declined.remove(resource_id) {
            // Bridge delivers the file to disk regardless of our policy
            // decision (see the note in `handle_incoming`), but we must
            // not report a declined transfer as "saved".
            return None;
        }
        match status {
            "complete" => {
                if let Some(bar) = bar {
                    bar.finish_with_message("saved");
                }
                path.map(|p| p.to_string())
            }
            _ => {
                if let Some(bar) = bar {
                    bar.finish_with_message("transfer failed");
                }
                None
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn always_accept() -> AcceptPolicy {
        Box::new(|_name, _size| true)
    }

    #[test]
    fn mark_disconnected_clears_all_tracked_state() {
        let mut receiver = Receiver::new(always_accept());
        receiver
            .active
            .insert("res_1".to_string(), ProgressBar::new("f", 100));
        receiver
            .resource_links
            .insert("res_1".to_string(), "link_1".to_string());
        receiver.declined.insert("res_2".to_string());

        receiver.mark_disconnected();

        assert!(receiver.active.is_empty());
        assert!(receiver.resource_links.is_empty());
        assert!(receiver.declined.is_empty());
    }

    #[test]
    fn mark_disconnected_on_an_idle_receiver_is_a_no_op() {
        let mut receiver = Receiver::new(always_accept());
        receiver.mark_disconnected();
        assert!(receiver.active.is_empty());
    }
}
