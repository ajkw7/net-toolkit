//! Receiving is entirely event-driven: [`crate::node`] already accepts
//! incoming Links automatically and hands us `resource.incoming` /
//! `resource.progress` / `resource.concluded` events. This module
//! applies the accept policy — relaying the decision via
//! `resource.accept`/`resource.reject` so a declined transfer is
//! actually rejected before the bridge writes it to disk, not just
//! suppressed in our own reporting — and reports outcomes.

use crate::bridge_client::BridgeClient;
use crate::progress::ProgressBar;
use crate::protocol::{Event, cmd};
use serde_json::json;
use std::collections::HashMap;
use std::time::Duration;

// Must exceed `TransferConfig::accept_timeout` (10s by default) with margin.
// Otherwise this call could time out, tracked as declined below, while the
// decision still lands in time and the transfer goes ahead: its
// `resource.concluded` would then be dropped by `handle_concluded` instead
// of reporting the saved file's path.
const DECISION_CALL_TIMEOUT: Duration = Duration::from_secs(15);

/// Caps `Receiver::declined` so a peer that repeatedly offers files the
/// user declines can't grow it without bound — declining never gets a
/// terminal event back from the bridge (see `handle_incoming`), so
/// nothing else prunes it.
const MAX_DECLINED_TRACKED: usize = 1024;

/// Caps `Receiver::closed` for the same reason `MAX_DECLINED_TRACKED`
/// caps `declined`: a resource_id recorded here (see `handle_link_closed`)
/// is only ever removed once a matching `resource.concluded` shows up, and
/// a peer that repeatedly opens links and lets them close before
/// concluding could otherwise grow it without bound.
const MAX_CLOSED_TRACKED: usize = 1024;

/// Caps `Receiver::active` / `Receiver::resource_links` so a peer holding an
/// open link cannot accumulate unboundedly many concurrent active transfers.
const MAX_ACTIVE_RECEIVES: usize = 1024;

/// Decides whether an incoming file offer should be accepted, given its
/// name and size. Callers wire this to either "always accept", an
/// allowlist, or an interactive prompt.
pub type AcceptPolicy = Box<dyn Fn(&str, u64) -> bool + Send>;

/// Who is offering a file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SenderIdentity {
    /// The sender proved to hold the private key of the RNS identity with
    /// this hash (32 lowercase hex digits).
    Verified(String),
    /// The sender didn't identify itself; it could be anyone. This is what
    /// senders do unless `NETFT_IDENTIFY_SENDER=1` is set.
    Unidentified,
}

/// An incoming file offer, as an [`OfferPolicy`] sees it.
#[derive(Debug, Clone, Copy)]
#[non_exhaustive]
pub struct IncomingOffer<'a> {
    /// The name the sender gave the file, safe to print.
    pub file_name: &'a str,
    /// Size in bytes.
    pub size: u64,
    /// Who is offering it.
    pub sender: &'a SenderIdentity,
}

/// Like [`AcceptPolicy`], but also given the sender's identity.
pub type OfferPolicy = Box<dyn Fn(&IncomingOffer<'_>) -> bool + Send>;

/// Applies the accept policy to incoming file offers and tracks their progress.
pub struct Receiver {
    policy: OfferPolicy,
    active: HashMap<String, ProgressBar>, // resource_id -> progress bar
    declined: std::collections::HashSet<String>, // resource_id, so completion isn't misreported as saved
    resource_links: HashMap<String, String>, // resource_id -> link_id, for cleanup on link.closed
    // resource_id, so a `resource.concluded` that arrives *after* its link
    // already closed isn't reported as a successful save. The bridge's
    // `resource.concluded` callback does real disk I/O (writing/reassembling
    // chunks) while
    // `link.closed` fires independently off RNS's own link-closed callback,
    // so a link timing out or being torn down while that I/O is still in
    // flight can genuinely deliver `link.closed` first.
    closed: std::collections::HashSet<String>,
}

impl Receiver {
    /// Creates a receiver that decides whether to accept each incoming offer via `accept_policy`.
    pub fn new(accept_policy: AcceptPolicy) -> Self {
        Self::with_offer_policy(Box::new(move |offer| {
            accept_policy(offer.file_name, offer.size)
        }))
    }

    /// [`Receiver::new`] with a policy that also sees who is offering.
    pub fn with_offer_policy(policy: OfferPolicy) -> Self {
        Self {
            policy,
            active: HashMap::new(),
            declined: std::collections::HashSet::new(),
            resource_links: HashMap::new(),
            closed: std::collections::HashSet::new(),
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
                sender_identity,
            } => {
                self.handle_incoming(
                    bridge,
                    resource_id,
                    link_id,
                    file_name.as_deref(),
                    *size,
                    sender_identity.as_deref(),
                );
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

    /// Marks every active transfer failed and clears all tracked state.
    /// For use after the bridge is replaced, since the RNS Links and
    /// Resources this receiver was tracking only existed inside the old
    /// one.
    pub fn mark_disconnected(&mut self) {
        for (_, bar) in self.active.drain() {
            bar.finish_with_message("bridge connection lost; transfer must be restarted");
        }
        self.resource_links.clear();
        self.declined.clear();
        self.closed.clear();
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
                // A `resource.concluded` for this resource_id may still be
                // in flight (see `closed`'s doc comment) — remember that
                // its link already closed so `handle_concluded` doesn't
                // report a stale "complete" as a successful save.
                if self.closed.len() >= MAX_CLOSED_TRACKED {
                    self.closed.clear();
                }
                self.closed.insert(resource_id);
            }
        }
        debug_assert!(
            self.closed.len() <= MAX_CLOSED_TRACKED,
            "closed set exceeded its documented cap"
        );
    }

    /// The policy's decision about an offer, and the name to show for it.
    fn decide(
        &self,
        file_name: Option<&str>,
        size: u64,
        sender: &SenderIdentity,
    ) -> (bool, String) {
        // The sender's real filename, declared in its `file_offer`
        // request (see `protocol::Event::ResourceIncoming`'s doc comment)
        // — `file_name` is only `None` as a hedge against a peer bridge
        // that omits it, not something this crate's own bridge produces.
        // Sanitize control/escape sequences before passing to the policy
        // (the interactive y/N gate), logs, or progress bar.
        let display_name = file_name
            .map(crate::progress::sanitize_for_terminal)
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| "(name unknown until received)".to_string());
        let accepted = self.active.len() < MAX_ACTIVE_RECEIVES
            && (self.policy)(&IncomingOffer {
                file_name: &display_name,
                size,
                sender,
            });
        (accepted, display_name)
    }

    fn handle_incoming(
        &mut self,
        bridge: &mut BridgeClient,
        resource_id: &str,
        link_id: &str,
        file_name: Option<&str>,
        size: u64,
        sender_identity: Option<&str>,
    ) {
        let sender = parse_sender_identity(sender_identity);
        self.resource_links
            .insert(resource_id.to_string(), link_id.to_string());
        let (accepted, display_name) = self.decide(file_name, size, &sender);

        // The node holds back its answer to the offer for up to
        // `TransferConfig::accept_timeout` (10s) waiting for exactly this
        // call, so rejection happens before any bytes are
        // sent, not just in our own reporting. That timeout fails
        // *closed* (rejects): if this call arrives too late or fails, the
        // bridge has already rejected the transfer and no further event
        // for `resource_id` will ever arrive — tracking it as accepted
        // here would leave `active`'s entry stuck forever.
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
        self.active.insert(
            resource_id.to_string(),
            ProgressBar::new(&display_name, 100),
        );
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
        if self.closed.remove(resource_id) {
            // `handle_link_closed` already reported this resource's link
            // closing before the transfer completed (see `closed`'s doc
            // comment); a late "complete" here is stale and must not be
            // reported as a successful save on top of that.
            log::info!("ignoring late resource.concluded for {resource_id} (link already closed)");
            return None;
        }
        match status {
            "complete" => {
                let bar = bar?;
                bar.finish_with_message("saved");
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

/// Validates that a peer-supplied sender identity hash is exactly 32 ASCII hex digits.
fn parse_sender_identity(raw: Option<&str>) -> SenderIdentity {
    match raw {
        Some(hash) if hash.len() == 32 && hash.bytes().all(|b| b.is_ascii_hexdigit()) => {
            SenderIdentity::Verified(hash.to_ascii_lowercase())
        }
        _ => SenderIdentity::Unidentified,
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
        receiver.closed.insert("res_3".to_string());

        receiver.mark_disconnected();

        assert!(receiver.active.is_empty());
        assert!(receiver.resource_links.is_empty());
        assert!(receiver.declined.is_empty());
        assert!(receiver.closed.is_empty());
    }

    #[test]
    fn mark_disconnected_on_an_idle_receiver_is_a_no_op() {
        let mut receiver = Receiver::new(always_accept());
        receiver.mark_disconnected();
        assert!(receiver.active.is_empty());
    }

    #[test]
    fn late_concluded_after_link_closed_is_not_reported_as_saved() {
        // Event-ordering bug: `resource.concluded` for a file's final chunk
        // does real disk I/O on the bridge side, while
        // `link.closed` fires independently off RNS's own link-closed
        // callback. A link that times out or gets torn down while that I/O
        // is still in flight can genuinely deliver `link.closed` before the
        // matching `resource.concluded` for the same resource_id. Before
        // this fix, `handle_concluded` still returned `Some(path)` in that
        // case, and `Session::dispatch` logs that as "saved incoming file"
        // even though the transfer had already been reported as failed via
        // "link closed before transfer completed".
        let mut receiver = Receiver::new(always_accept());
        receiver
            .active
            .insert("res_1".to_string(), ProgressBar::new("f", 100));
        receiver
            .resource_links
            .insert("res_1".to_string(), "link_1".to_string());

        receiver.handle_link_closed("link_1");
        assert!(!receiver.active.contains_key("res_1"));

        let result = receiver.handle_concluded("res_1", "complete", Some("/tmp/f"));

        assert_eq!(
            result, None,
            "a resource whose link already closed must not be reported as saved"
        );
    }

    #[test]
    fn concluded_before_link_closed_still_reports_success() {
        // Sanity check on the fix above: the ordinary (non-racing) case —
        // `resource.concluded` arriving while the link is still open — must
        // keep working exactly as before.
        let mut receiver = Receiver::new(always_accept());
        receiver
            .active
            .insert("res_1".to_string(), ProgressBar::new("f", 100));
        receiver
            .resource_links
            .insert("res_1".to_string(), "link_1".to_string());

        let result = receiver.handle_concluded("res_1", "complete", Some("/tmp/f"));

        assert_eq!(result, Some("/tmp/f".to_string()));
    }

    #[test]
    fn sanitized_display_name_strips_terminal_escapes_before_accept_policy() {
        let raw = "safe\x1b[31m\r\n.txt";
        let sanitized = crate::progress::sanitize_for_terminal(raw);
        assert_eq!(sanitized, "safe[31m.txt");
        assert!(crate::progress::sanitize_for_terminal("\x1b\r\n").is_empty());
    }

    #[test]
    fn offer_policy_sees_the_sender_and_the_sanitized_name() {
        let friend = SenderIdentity::Verified("00112233445566778899aabbccddeeff".to_string());
        let stranger = SenderIdentity::Verified("ff".repeat(16));
        let expected = friend.clone();
        let receiver = Receiver::with_offer_policy(Box::new(move |offer| {
            assert_eq!((offer.file_name, offer.size), ("[31ma.txt", 7));
            *offer.sender == expected
        }));

        let accepts = |sender| receiver.decide(Some("\x1b[31ma.txt"), 7, sender).0;
        assert!(accepts(&friend));
        assert!(!accepts(&stranger));
        assert!(!accepts(&SenderIdentity::Unidentified));
    }

    #[test]
    fn plain_accept_policy_still_gets_name_and_size() {
        let receiver = Receiver::new(Box::new(|name, size| name == "a.txt" && size == 7));
        let decide = |size| receiver.decide(Some("a.txt"), size, &SenderIdentity::Unidentified);
        assert_eq!(decide(7), (true, "a.txt".to_string()));
        assert!(!decide(8).0);
    }

    #[test]
    fn unknown_or_duplicate_concluded_is_ignored() {
        let mut receiver = Receiver::new(always_accept());
        assert_eq!(
            receiver.handle_concluded("unknown_res", "complete", Some("/tmp/f")),
            None
        );
    }

    #[test]
    fn active_capacity_constant_is_bounded() {
        assert_eq!(MAX_ACTIVE_RECEIVES, 1024);
    }
}
