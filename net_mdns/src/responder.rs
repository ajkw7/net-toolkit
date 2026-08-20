//! [`Responder`]: joins mDNS multicast, probes for name conflicts (RFC
//! 6762 §8.1) before claiming any of its names, and then answers queries
//! for whatever [`ServiceRecord`]s it's registered with, sending a
//! "goodbye" (TTL 0) announcement for each when it's dropped (RFC 6762
//! §10.1).
//!
//! Scope, deliberate simplifications rather than protocol errors:
//! - Probing runs RFC 6762 §8.2/§8.2.1's full simultaneous-probe
//!   tiebreaking (populating each probe's Authority Section with the
//!   rdata this host would use, comparing against another simultaneous
//!   prober's own Authority Section, and deferring for a second before
//!   re-probing if we lose) — but a conflict against an *already
//!   established* responder (one that answers with a real, non-probe
//!   response, not just another simultaneous probe) still fails
//!   [`Responder::new`] outright (see [`MdnsError::NameConflict`]), since
//!   no tiebreak can apply there: the RFC says a probing host "MUST defer
//!   to the existing host" unconditionally in that case.
//! - Automatic renaming on a conflict (retrying with e.g.
//!   `"My Printer (2)"`) isn't [`Responder::new`]'s own default behavior
//!   — optional per the RFC ("a responder MAY be configured..."), and
//!   picking a fallback name is a policy decision this library shouldn't
//!   make silently on a caller's behalf — but a caller that wants it can
//!   opt in explicitly via [`Responder::new_with_auto_rename`], rather
//!   than having to hand-roll the retry loop itself.
//! - Every matching query gets a randomized 20-120ms delay before its
//!   reply (RFC 6762 §6) rather than answering instantly — spreading out
//!   replies so multiple responders on one segment answering the same
//!   query don't all key up in the same instant. A question's QU
//!   (unicast-response-requested) bit is honored: that reply goes
//!   straight back to the querier instead of the whole multicast group.

use std::hash::BuildHasher;
use std::net::{Ipv4Addr, SocketAddr};
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use dns_parser::{Packet, QueryType, Question};

use crate::error::MdnsError;
use crate::record::{self, OTHER_TTL_SECS, ServiceRecord};
use crate::socket::MdnsSocket;

/// Generous upper bound on one mDNS datagram — see `browse`'s matching constant.
const RECV_BUF_LEN: usize = 9000;

/// How long a single `recv` call blocks before [`Responder::run`]'s
/// loop rechecks `running` — the same shape `net_sniffer`'s capture
/// loop uses `read_timeout` for, so clearing `running` is noticed
/// promptly instead of only after the next packet happens to arrive.
const POLL_INTERVAL: Duration = Duration::from_millis(200);

/// RFC 6762 §8.1: probe 3 times, 250ms apart, before treating a name as free.
const PROBE_COUNT: u32 = 3;
/// See [`PROBE_COUNT`].
const PROBE_INTERVAL: Duration = Duration::from_millis(250);
/// RFC 6762 §8.2: on losing a simultaneous-probe tiebreak, wait this long
/// before restarting the probe sequence from scratch — long enough that a
/// genuine competing prober will have finished claiming the name (so our
/// retry sees its real defending response instead of racing it again),
/// while a stale/echoed probe packet (the scenario this delay actually
/// guards against) will have nothing left to answer with.
const DEFER_INTERVAL: Duration = Duration::from_secs(1);

/// RFC 6762 §6's jitter window: replies go out 20-120ms after the query
/// that triggered them, not instantly.
const JITTER_MIN_MS: u64 = 20;
/// See [`JITTER_MIN_MS`].
const JITTER_MAX_MS: u64 = 120;

/// Advertises one or more [`ServiceRecord`]s over mDNS: joins the
/// multicast group at construction, then [`Responder::run`] answers
/// matching queries until told to stop. Sends a goodbye announcement
/// for every registered record when dropped.
pub struct Responder {
    socket: MdnsSocket,
    records: Vec<ServiceRecord>,
}

impl Responder {
    /// Binds the mDNS multicast socket, then probes for (RFC 6762 §8.1)
    /// and rejects any name conflict before registering `records` to
    /// answer for — see [`MdnsError::NameConflict`]. Doesn't announce or
    /// respond to anything until [`Responder::run`] is called.
    pub fn new(records: Vec<ServiceRecord>) -> Result<Self, MdnsError> {
        let socket = MdnsSocket::bind(Ipv4Addr::UNSPECIFIED)?;
        probe_for_conflicts(
            &socket,
            &records,
            &claimed_names(&records),
            PROBE_COUNT,
            PROBE_INTERVAL,
            DEFER_INTERVAL,
        )?;
        Ok(Self { socket, records })
    }

    /// Same as [`Responder::new`], but on an instance-name conflict,
    /// retries with that record's `instance_name` suffixed
    /// (`"My Printer"` → `"My Printer (2)"`, `"(3)"`, ...) instead of
    /// returning [`MdnsError::NameConflict`] outright, up to
    /// `max_attempts` probe attempts total.
    ///
    /// Deliberately a separate, explicitly-named method rather than
    /// [`Responder::new`]'s own default behavior: picking a fallback name
    /// is a policy choice this library shouldn't make silently on a
    /// caller's behalf (see the module doc comment), so opting into it
    /// has to be a caller's own explicit choice, by name, not something
    /// that just happens by default. Only a conflict on an *instance*
    /// name is retried this way — a conflict on a shared `host` name
    /// still fails outright, since renaming a host isn't something this
    /// library should improvise either (unlike an instance name, a host
    /// name is often tied to identity/configuration outside this
    /// library's view, e.g. a hostname a caller already advertises
    /// elsewhere).
    pub fn new_with_auto_rename(
        mut records: Vec<ServiceRecord>,
        max_attempts: u32,
    ) -> Result<Self, MdnsError> {
        let base_names: Vec<String> = records.iter().map(|r| r.instance_name.clone()).collect();
        let mut suffix = vec![1u32; records.len()];
        let attempts = max_attempts.max(1);
        let mut last_conflict: Option<MdnsError> = None;

        for attempt in 0..attempts {
            match Self::new(records.clone()) {
                Ok(responder) => return Ok(responder),
                Err(MdnsError::NameConflict(conflict)) => {
                    let Some((idx, renamed)) =
                        next_rename(&records, &base_names, &suffix, &conflict)
                    else {
                        return Err(MdnsError::NameConflict(conflict)); // a host-name conflict
                    };
                    last_conflict = Some(MdnsError::NameConflict(conflict));
                    if attempt + 1 >= attempts {
                        break;
                    }
                    if let Some(count) = suffix.get_mut(idx) {
                        *count += 1;
                    }
                    if let Some(record) = records.get_mut(idx) {
                        record.instance_name = renamed;
                    }
                }
                Err(e) => return Err(e),
            }
        }
        Err(last_conflict.expect(
            "the loop runs at least once (attempts >= 1) and only exits without an early \
             return by first setting last_conflict on that same iteration",
        ))
    }

    /// Answers matching queries until `running` is cleared, checking at
    /// least every `POLL_INTERVAL`.
    pub fn run(&self, running: &AtomicBool) -> Result<(), MdnsError> {
        let mut buf = [0u8; RECV_BUF_LEN];
        while running.load(Ordering::SeqCst) {
            let Some((n, from)) = self.socket.recv(&mut buf, POLL_INTERVAL)? else {
                continue;
            };
            let Some(bytes) = buf.get(..n) else {
                continue;
            };
            let Ok(packet) = Packet::parse(bytes) else {
                continue;
            };
            if !packet.header.query {
                continue;
            }
            for question in &packet.questions {
                self.answer(question, from)?;
            }
        }
        Ok(())
    }

    /// Sends the full record set (PTR/SRV/TXT/A/AAAA) for every
    /// registered [`ServiceRecord`] `question` matches — a PTR (or
    /// `ANY`) query for the service type, or an SRV/TXT/A/AAAA/`ANY`
    /// query for the instance name or host directly. `from` is where the
    /// query came from, used only if `question.prefer_unicast` asks for
    /// a direct reply instead of the usual multicast one.
    fn answer(&self, question: &Question, from: SocketAddr) -> Result<(), MdnsError> {
        let matching: Vec<&ServiceRecord> = self
            .records
            .iter()
            .filter(|record| self.question_matches(question, record))
            .collect();
        if matching.is_empty() {
            return Ok(());
        }

        // One shared delay for the whole batch: these all answer the same
        // query, so they belong in the same jitter window rather than
        // each independently re-rolling and trickling out over up to
        // several times JITTER_MAX_MS.
        std::thread::sleep(jitter_delay());

        for record in matching {
            let response = record::build_response(record, OTHER_TTL_SECS)?;
            if question.prefer_unicast {
                self.socket.send_to(&response, from)?;
            } else {
                self.socket.send(&response)?;
            }
        }
        Ok(())
    }

    fn question_matches(&self, question: &Question, record: &ServiceRecord) -> bool {
        let qname = question.qname.to_string();
        match question.qtype {
            QueryType::PTR => qname == record.service_name(),
            QueryType::SRV | QueryType::TXT | QueryType::A | QueryType::AAAA => {
                qname == record.full_instance_name() || qname == record.host
            }
            QueryType::All => {
                qname == record.service_name()
                    || qname == record.full_instance_name()
                    || qname == record.host
            }
            _ => false,
        }
    }
}

/// The names a set of [`ServiceRecord`]s actually claims exclusively:
/// each record's full instance name and host, deduplicated (several
/// records commonly share one `host`). `service_name()` is deliberately
/// excluded — it's shared by every instance of a service type across the
/// whole network by design (e.g. every printer answers for
/// `"_ipp._tcp.local"`), so it's never something to probe for.
fn claimed_names(records: &[ServiceRecord]) -> Vec<String> {
    let mut names = Vec::new();
    for record in records {
        for name in [record.full_instance_name(), record.host.clone()] {
            if !names.contains(&name) {
                names.push(name);
            }
        }
    }
    names
}

/// The pure retry decision behind [`Responder::new_with_auto_rename`]:
/// `conflict` is the name [`Responder::new`] just failed on; `base_names`/
/// `suffix` are parallel to `records` (each record's original, unsuffixed
/// instance name, and how many times it's been renamed so far — 1 means
/// "not yet renamed"). Returns the conflicting record's index and its
/// next candidate name (`"{base_name} ({suffix + 1})"`), or `None` if
/// `conflict` doesn't match any record's *current* instance name — either
/// a conflict on a shared `host` name instead (not retryable this way;
/// see [`Responder::new_with_auto_rename`]'s doc comment), or a stale/
/// unrelated conflict string.
fn next_rename(
    records: &[ServiceRecord],
    base_names: &[String],
    suffix: &[u32],
    conflict: &str,
) -> Option<(usize, String)> {
    let idx = records
        .iter()
        .position(|r| r.full_instance_name() == conflict)?;
    let name = base_names.get(idx)?;
    let count = suffix.get(idx)?;
    Some((idx, format!("{name} ({})", count + 1)))
}

/// Probes for `names` per RFC 6762 §8.1: sends `probe_count` `QTYPE ANY`
/// queries `probe_interval` apart, each carrying `records`' own proposed
/// rdata for that name in its Authority Section (§8.2), listening after
/// each for either a committed responder's response (an unconditional
/// conflict — see the module doc comment) or another host's simultaneous
/// probe for the same name, which is tiebroken instead of treated as a
/// conflict (§8.2/§8.2.1): losing means deferring for `defer_interval`
/// and restarting the whole probe sequence from scratch; winning or
/// tying (identical proposed records — "no conflict") means continuing
/// as if nothing happened. `probe_count`/`probe_interval`/
/// `defer_interval` are parameters (rather than always
/// [`PROBE_COUNT`]/[`PROBE_INTERVAL`]/[`DEFER_INTERVAL`]) so tests can
/// probe quickly instead of eating the real ~750ms-plus-defers cost.
///
/// A tiebreak loss restarts probing for every name in `names` together,
/// not just the one whose probe actually lost — simpler than tracking
/// each name's own independent probe/defer state machine, and still
/// correct (worst case, a few harmless extra re-probes of names that
/// never conflicted), just not maximally efficient.
///
/// Our own probes can't be mistaken for a conflict: only *incoming*
/// packets are inspected below — even with `set_multicast_loop_v4`
/// looping our own probe back to this same socket, comparing our own
/// proposed records against themselves always lands on
/// `Ordering::Equal`, §8.2.1's explicit "no conflict, identical sets"
/// case, never a loss.
fn probe_for_conflicts(
    socket: &MdnsSocket,
    records: &[ServiceRecord],
    names: &[String],
    probe_count: u32,
    probe_interval: Duration,
    defer_interval: Duration,
) -> Result<(), MdnsError> {
    if names.is_empty() {
        return Ok(());
    }

    let mut buf = [0u8; RECV_BUF_LEN];
    'probing: loop {
        for _ in 0..probe_count {
            for name in names {
                let proposed = record::proposed_records_for(records, name)?;
                socket.send(&record::build_probe_query(name, &proposed)?)?;
            }

            let deadline = Instant::now() + probe_interval;
            while let Some(remaining) = deadline.checked_duration_since(Instant::now()) {
                let Some((n, _from)) = socket.recv(&mut buf, remaining)? else {
                    break; // timed out waiting for the next datagram this round
                };
                let Some(bytes) = buf.get(..n) else {
                    continue;
                };
                let Ok(packet) = Packet::parse(bytes) else {
                    continue;
                };

                if packet.header.query {
                    if lost_simultaneous_probe(records, names, &packet)? {
                        std::thread::sleep(defer_interval);
                        continue 'probing;
                    }
                    continue;
                }

                if let Some(conflict) = find_conflicting_name(&packet, names) {
                    return Err(MdnsError::NameConflict(conflict));
                }
            }
        }
        return Ok(());
    }
}

/// The first name among `names` that `packet` (a response) has a record
/// for, if any — evidence that some other host already answers for it.
fn find_conflicting_name(packet: &Packet, names: &[String]) -> Option<String> {
    packet
        .answers
        .iter()
        .chain(&packet.nameservers)
        .chain(&packet.additional)
        .find_map(|record| {
            let record_name = record.name.to_string();
            names.iter().find(|&n| *n == record_name).cloned()
        })
}

/// RFC 6762 §8.2: checks `packet` (an incoming *query*, i.e. another
/// host's own probe) for a question naming one of our `names`, and if
/// its Authority Section proposes records for that name, tiebreaks our
/// `records`' own proposal against it. Returns `Ok(true)` only when we
/// actually lose one of these tiebreaks (our data is lexicographically
/// earlier); a question with no matching Authority Section data (an
/// ordinary query, not a simultaneous probe) never counts as a loss —
/// there's nothing to compare against, so it isn't a probe collision at
/// all.
fn lost_simultaneous_probe(
    records: &[ServiceRecord],
    names: &[String],
    packet: &Packet,
) -> Result<bool, MdnsError> {
    for question in &packet.questions {
        let qname = question.qname.to_string();
        if !names.contains(&qname) {
            continue;
        }
        let theirs: Vec<record::ProposedRecord> = packet
            .nameservers
            .iter()
            .filter(|rr| rr.name.to_string() == qname)
            .filter_map(record::proposed_record_from_rdata)
            .collect();
        if theirs.is_empty() {
            continue;
        }
        let ours = record::proposed_records_for(records, &qname)?;
        if record::compare_record_sets(&ours, &theirs) == std::cmp::Ordering::Less {
            return Ok(true);
        }
    }
    Ok(false)
}

/// Draws a fresh RFC 6762 §6 jitter delay. No `rand` dependency:
/// `RandomState`'s per-instance keys (the same mechanism that makes
/// `HashMap` iteration order unpredictable) hashed together with the
/// current instant are plenty of variability for spacing out replies —
/// nothing about this delay is a security property, only network
/// politeness.
fn jitter_delay() -> Duration {
    jitter_from_raw(std::collections::hash_map::RandomState::new().hash_one(Instant::now()))
}

/// Maps `raw` onto `[JITTER_MIN_MS, JITTER_MAX_MS]`, inclusive. A pure
/// function so the mapping itself is unit-testable without depending on
/// [`jitter_delay`]'s actual entropy source.
fn jitter_from_raw(raw: u64) -> Duration {
    let span_ms = JITTER_MAX_MS - JITTER_MIN_MS + 1;
    Duration::from_millis(JITTER_MIN_MS + raw % span_ms)
}

impl Drop for Responder {
    fn drop(&mut self) {
        for record in &self.records {
            match record::build_response(record, 0) {
                Ok(goodbye) => {
                    if let Err(err) = self.socket.send(&goodbye) {
                        log::warn!(
                            "failed to send mDNS goodbye for {}: {err}",
                            record.full_instance_name()
                        );
                    }
                }
                Err(err) => log::warn!(
                    "failed to build mDNS goodbye for {}: {err}",
                    record.full_instance_name()
                ),
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::Ipv4Addr as V4;

    fn record_with(instance_name: &str, host: &str) -> ServiceRecord {
        record_with_port(instance_name, host, 631)
    }

    fn record_with_port(instance_name: &str, host: &str, port: u16) -> ServiceRecord {
        ServiceRecord {
            instance_name: instance_name.to_string(),
            service_type: "_ipp._tcp".to_string(),
            domain: "local".to_string(),
            host: host.to_string(),
            port,
            txt: vec![],
            addresses_v4: vec![V4::new(192, 168, 1, 42)],
            addresses_v6: vec![],
        }
    }

    /// Builds an incoming-probe `Packet` for `theirs`' proposal under
    /// `name`, the way [`lost_simultaneous_probe`]'s tests need it: real
    /// wire bytes round-tripped through `Packet::parse`, not a hand-built
    /// struct, so the comparison exercises the actual decode path too.
    fn incoming_probe_packet(theirs: &[ServiceRecord], name: &str) -> Vec<u8> {
        let proposed = record::proposed_records_for(theirs, name).unwrap();
        record::build_probe_query(name, &proposed).unwrap()
    }

    #[test]
    fn lost_simultaneous_probe_detects_a_loss_when_our_data_is_earlier() {
        let ours = record_with_port("My Printer", "myhost.local", 100);
        let theirs = record_with_port("My Printer", "myhost.local", 200);
        let name = ours.full_instance_name();

        let bytes = incoming_probe_packet(std::slice::from_ref(&theirs), &name);
        let packet = Packet::parse(&bytes).unwrap();

        assert!(lost_simultaneous_probe(&[ours], &[name], &packet).unwrap());
    }

    #[test]
    fn lost_simultaneous_probe_ignores_a_probe_we_win() {
        let ours = record_with_port("My Printer", "myhost.local", 200);
        let theirs = record_with_port("My Printer", "myhost.local", 100);
        let name = ours.full_instance_name();

        let bytes = incoming_probe_packet(std::slice::from_ref(&theirs), &name);
        let packet = Packet::parse(&bytes).unwrap();

        assert!(!lost_simultaneous_probe(&[ours], &[name], &packet).unwrap());
    }

    #[test]
    fn lost_simultaneous_probe_treats_identical_proposals_as_no_conflict() {
        let record = record_with("My Printer", "myhost.local");
        let name = record.full_instance_name();

        let bytes = incoming_probe_packet(std::slice::from_ref(&record), &name);
        let packet = Packet::parse(&bytes).unwrap();

        assert!(!lost_simultaneous_probe(&[record], &[name], &packet).unwrap());
    }

    #[test]
    fn lost_simultaneous_probe_ignores_a_query_for_a_name_we_are_not_probing() {
        let theirs = record_with("Unrelated Printer", "otherhost.local");
        let their_name = theirs.full_instance_name();

        let bytes = incoming_probe_packet(std::slice::from_ref(&theirs), &their_name);
        let packet = Packet::parse(&bytes).unwrap();

        let our_names = vec!["My Printer._ipp._tcp.local".to_string()];
        assert!(!lost_simultaneous_probe(&[], &our_names, &packet).unwrap());
    }

    #[test]
    fn lost_simultaneous_probe_ignores_an_ordinary_query_with_no_authority_data() {
        let ours = record_with("My Printer", "myhost.local");
        let name = ours.full_instance_name();

        // A plain query (like `build_query` sends) has no Authority
        // Section proposal to tiebreak against — not a simultaneous
        // probe at all, just an ordinary question.
        let bytes = record::build_query(&name).unwrap();
        let packet = Packet::parse(&bytes).unwrap();

        assert!(!lost_simultaneous_probe(&[ours], &[name], &packet).unwrap());
    }

    #[test]
    fn claimed_names_excludes_the_shared_service_name() {
        let names = claimed_names(&[record_with("My Printer", "myhost.local")]);
        assert!(!names.contains(&"_ipp._tcp.local".to_string()));
    }

    #[test]
    fn claimed_names_includes_instance_and_host() {
        let names = claimed_names(&[record_with("My Printer", "myhost.local")]);
        assert_eq!(
            names,
            vec![
                "My Printer._ipp._tcp.local".to_string(),
                "myhost.local".to_string(),
            ]
        );
    }

    #[test]
    fn claimed_names_dedups_a_host_shared_by_multiple_records() {
        let names = claimed_names(&[
            record_with("Printer A", "shared.local"),
            record_with("Printer B", "shared.local"),
        ]);
        assert_eq!(
            names,
            vec![
                "Printer A._ipp._tcp.local".to_string(),
                "shared.local".to_string(),
                "Printer B._ipp._tcp.local".to_string(),
            ]
        );
    }

    #[test]
    fn next_rename_suggests_a_suffixed_name_on_an_instance_conflict() {
        let records = [record_with("My Printer", "myhost.local")];
        let base_names = vec!["My Printer".to_string()];
        let suffix = vec![1u32];

        let (idx, renamed) =
            next_rename(&records, &base_names, &suffix, "My Printer._ipp._tcp.local").unwrap();
        assert_eq!(idx, 0);
        assert_eq!(renamed, "My Printer (2)");
    }

    #[test]
    fn next_rename_increments_the_suffix_on_repeated_conflicts() {
        let records = [record_with("My Printer (3)", "myhost.local")];
        let base_names = vec!["My Printer".to_string()];
        let suffix = vec![3u32];

        let (idx, renamed) = next_rename(
            &records,
            &base_names,
            &suffix,
            "My Printer (3)._ipp._tcp.local",
        )
        .unwrap();
        assert_eq!(idx, 0);
        assert_eq!(renamed, "My Printer (4)");
    }

    #[test]
    fn next_rename_returns_none_for_a_host_name_conflict() {
        let records = [record_with("My Printer", "myhost.local")];
        let base_names = vec!["My Printer".to_string()];
        let suffix = vec![1u32];

        // "myhost.local" is the record's *host*, not its instance name —
        // not something auto-rename should improvise a fix for.
        assert!(next_rename(&records, &base_names, &suffix, "myhost.local").is_none());
    }

    #[test]
    fn next_rename_returns_none_for_an_unrelated_conflict_string() {
        let records = [record_with("My Printer", "myhost.local")];
        let base_names = vec!["My Printer".to_string()];
        let suffix = vec![1u32];

        assert!(
            next_rename(
                &records,
                &base_names,
                &suffix,
                "Someone Else._ipp._tcp.local"
            )
            .is_none()
        );
    }

    #[test]
    fn find_conflicting_name_detects_a_matching_answer() {
        let record = record_with("My Printer", "myhost.local");
        let response = record::build_response(&record, OTHER_TTL_SECS).unwrap();
        let packet = Packet::parse(&response).unwrap();

        let names = vec!["My Printer._ipp._tcp.local".to_string()];
        assert_eq!(
            find_conflicting_name(&packet, &names),
            Some("My Printer._ipp._tcp.local".to_string())
        );
    }

    #[test]
    fn find_conflicting_name_ignores_a_response_for_unrelated_names() {
        let record = record_with("Someone Else's Printer", "otherhost.local");
        let response = record::build_response(&record, OTHER_TTL_SECS).unwrap();
        let packet = Packet::parse(&response).unwrap();

        let names = vec!["My Printer._ipp._tcp.local".to_string()];
        assert_eq!(find_conflicting_name(&packet, &names), None);
    }

    #[test]
    fn jitter_from_raw_stays_within_the_rfc_window() {
        for raw in [0, 1, 17, u64::MAX / 2, u64::MAX - 1, u64::MAX] {
            let delay = jitter_from_raw(raw);
            assert!(delay >= Duration::from_millis(JITTER_MIN_MS));
            assert!(delay <= Duration::from_millis(JITTER_MAX_MS));
        }
    }

    #[test]
    fn jitter_from_raw_hits_both_ends_of_the_window() {
        assert_eq!(jitter_from_raw(0), Duration::from_millis(JITTER_MIN_MS));
        let span = JITTER_MAX_MS - JITTER_MIN_MS;
        assert_eq!(jitter_from_raw(span), Duration::from_millis(JITTER_MAX_MS));
    }
}
