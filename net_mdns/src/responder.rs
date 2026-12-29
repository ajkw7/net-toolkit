//! [`Responder`]: joins mDNS multicast, probes for name conflicts (RFC
//! 6762 §8.1) before claiming any of its names, sends an unsolicited
//! announcement of them (RFC 6762 §8.3) once [`Responder::run`] starts,
//! then answers matching queries for whatever [`ServiceRecord`]s it's
//! registered with — sending a "goodbye" (TTL 0) announcement for each
//! when dropped (RFC 6762 §10.1).
//!
//! Scope, deliberate simplifications rather than protocol errors:
//! - Probing runs RFC 6762 §8.2/§8.2.1's full simultaneous-probe
//!   tiebreaking (Authority Section rdata compared against a competing
//!   prober's, deferring a second and re-probing on a loss) — but a
//!   conflict against an *already established* responder (a real,
//!   non-probe response with other records than ours) still fails [`Responder::new`] outright (see
//!   [`MdnsError::NameConflict`]): the RFC says a probing host "MUST
//!   defer to the existing host" unconditionally there, so no tiebreak
//!   applies.
//! - Auto-renaming on conflict (e.g. `"My Printer (2)"`) isn't
//!   [`Responder::new`]'s default — optional per the RFC, and picking a
//!   fallback name is a policy choice this library shouldn't make
//!   silently — but [`Responder::new_with_auto_rename`] opts in
//!   explicitly.
//! - Every matching query gets a randomized 20-120ms delay before its
//!   reply (RFC 6762 §6) instead of answering instantly, so multiple
//!   responders on one segment don't all reply in the same instant. A
//!   question's QU bit is honored: that reply goes straight back to the
//!   querier instead of the whole multicast group.

use std::collections::HashMap;
use std::hash::BuildHasher;
use std::net::{Ipv4Addr, SocketAddr};
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use net_dns::{Packet, Question, RData, Type};

use crate::error::MdnsError;
use crate::record::{self, OTHER_TTL_SECS, ServiceRecord};
use crate::socket::MdnsSocket;

/// Generous upper bound on one mDNS datagram — see `browse`'s matching constant.
const RECV_BUF_LEN: usize = 9000;

/// How long a single `recv` call blocks before [`Responder::run`]'s
/// loop rechecks `running` (same pattern as `net_sniffer`'s capture
/// loop) — so clearing `running` is noticed promptly, not only after
/// the next packet arrives.
const POLL_INTERVAL: Duration = Duration::from_millis(200);

/// RFC 6762 §8.1: probe 3 times, 250ms apart, before treating a name as free.
const PROBE_COUNT: u32 = 3;
/// See [`PROBE_COUNT`].
const PROBE_INTERVAL: Duration = Duration::from_millis(250);
/// RFC 6762 §8.2: on losing a simultaneous-probe tiebreak, wait this long
/// before restarting the probe — long enough for a genuine competing
/// prober to finish claiming the name (so our retry sees its real
/// defending response, not another race), while a stale/echoed probe
/// packet has nothing left to answer with.
const DEFER_INTERVAL: Duration = Duration::from_secs(1);
const MAX_QUESTIONS_PER_PACKET: usize = 64;
const MAX_PROBE_DEFERRALS: u32 = 15;

/// RFC 6762 §6's jitter window: replies go out 20-120ms after the query
/// that triggered them, not instantly.
const JITTER_MIN_MS: u64 = 20;
/// See [`JITTER_MIN_MS`].
const JITTER_MAX_MS: u64 = 120;

/// RFC 6762 §8.3: "the Multicast DNS responder MUST send at least two
/// unsolicited responses, one second apart" once it's claimed its names,
/// so hosts already listening learn of it without waiting for their own
/// next query.
const ANNOUNCE_COUNT: u32 = 2;
/// See [`ANNOUNCE_COUNT`].
const ANNOUNCE_INTERVAL: Duration = Duration::from_secs(1);

/// RFC 6762 §6: minimum spacing between multicasts of the same record.
const MULTICAST_MIN_INTERVAL: Duration = Duration::from_secs(1);
/// Maximum number of `(peer, record_index)` pairs tracked for QU
/// unicast rate-limiting.
const MAX_UNICAST_TRACKED: usize = 256;

/// Advertises one or more [`ServiceRecord`]s over mDNS: joins the
/// multicast group at construction, then [`Responder::run`] sends an
/// RFC 6762 §8.3 unsolicited announcement before answering matching
/// queries until told to stop. Sends a goodbye announcement for every
/// registered record when dropped.
pub struct Responder {
    socket: MdnsSocket,
    records: Vec<ServiceRecord>,
    announced: AtomicBool,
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
        Ok(Self {
            socket,
            records,
            announced: AtomicBool::new(false),
        })
    }

    /// Same as [`Responder::new`], but on an instance-name conflict, retries
    /// with that record's `instance_name` suffixed (`"My Printer"` →
    /// `"My Printer (2)"`, `"(3)"`, ...) instead of returning
    /// [`MdnsError::NameConflict`] outright, up to `max_attempts` probe
    /// attempts total.
    ///
    /// Deliberately separate from [`Responder::new`]'s default behavior:
    /// picking a fallback name is a policy choice this library shouldn't
    /// make silently (see the module docs), so it must be opted into by
    /// name. Only an *instance*-name conflict is retried this way — a
    /// shared `host`-name conflict still fails outright, since a host name
    /// is often tied to identity/configuration outside this library's view
    /// (e.g. one a caller already advertises elsewhere).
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

    /// Announces (RFC 6762 §8.3), then answers matching queries until
    /// `running` is cleared, checking at least every `POLL_INTERVAL`.
    pub fn run(&self, running: &AtomicBool) -> Result<(), MdnsError> {
        self.announce(running)?;

        let mut buf = [0u8; RECV_BUF_LEN];
        // RFC 6762 §6: a given record is multicast at most once per second.
        let mut last_multicast: Vec<Option<Instant>> = vec![None; self.records.len()];
        let mut last_unicast: HashMap<(SocketAddr, usize), Instant> = HashMap::new();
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
            if let Err(err) = self.answer_packet(
                &packet,
                from,
                &mut last_multicast,
                &mut last_unicast,
                running,
            ) {
                log::warn!("failed to answer an mDNS query from {from}: {err}");
            }
        }
        Ok(())
    }

    /// RFC 6762 §8.3: sends [`ANNOUNCE_COUNT`] unsolicited copies of
    /// every registered record's full response, [`ANNOUNCE_INTERVAL`]
    /// apart — the same [`record::build_response`] output a query would
    /// get, just sent without one.
    fn announce(&self, running: &AtomicBool) -> Result<(), MdnsError> {
        for round in 0..ANNOUNCE_COUNT {
            if !running.load(Ordering::SeqCst) {
                return Ok(());
            }
            for record in &self.records {
                self.socket
                    .send(&record::build_response(record, OTHER_TTL_SECS)?)?;
            }
            self.announced.store(true, Ordering::SeqCst);
            if round + 1 < ANNOUNCE_COUNT && !sleep_interruptible(ANNOUNCE_INTERVAL, running) {
                return Ok(());
            }
        }
        Ok(())
    }

    /// Answers all matching questions in `packet` in a single jittered batch,
    /// deduplicating `(record_index, prefer_unicast)` pairs and capping the
    /// number of questions inspected per packet.
    fn answer_packet(
        &self,
        packet: &Packet,
        from: SocketAddr,
        last_multicast: &mut [Option<Instant>],
        last_unicast: &mut HashMap<(SocketAddr, usize), Instant>,
        running: &AtomicBool,
    ) -> Result<(), MdnsError> {
        let now = Instant::now();
        let legacy_unicast = from.port() != crate::socket::PORT;
        let mut to_send: Vec<(usize, bool)> = Vec::new();
        for question in packet.questions.iter().take(MAX_QUESTIONS_PER_PACKET) {
            for (i, record) in self.records.iter().enumerate() {
                if !self.question_matches(question, record) {
                    continue;
                }
                if !legacy_unicast && is_known_answer(question, packet, record) {
                    continue;
                }
                let unicast = legacy_unicast || question.prefer_unicast;
                if unicast {
                    if last_unicast
                        .get(&(from, i))
                        .is_some_and(|t| now.duration_since(*t) < MULTICAST_MIN_INTERVAL)
                    {
                        continue;
                    }
                } else if last_multicast
                    .get(i)
                    .copied()
                    .flatten()
                    .is_some_and(|t| now.duration_since(t) < MULTICAST_MIN_INTERVAL)
                {
                    continue;
                }
                let entry = (i, unicast);
                if !to_send.contains(&entry) {
                    to_send.push(entry);
                }
            }
        }
        if to_send.is_empty() {
            return Ok(());
        }

        if !sleep_interruptible(jitter_delay(), running) {
            return Ok(());
        }

        for (index, unicast) in to_send {
            let Some(record) = self.records.get(index) else {
                continue;
            };
            if legacy_unicast {
                let response = record::build_legacy_response(
                    record,
                    packet.header.id,
                    &packet.questions,
                    OTHER_TTL_SECS,
                )?;
                self.socket.send_to(&response, from)?;
                record_unicast_sent(last_unicast, (from, index), Instant::now());
            } else if unicast {
                let response = record::build_response(record, OTHER_TTL_SECS)?;
                self.socket.send_to(&response, from)?;
                record_unicast_sent(last_unicast, (from, index), Instant::now());
            } else {
                let response = record::build_response(record, OTHER_TTL_SECS)?;
                self.socket.send(&response)?;
                if let Some(slot) = last_multicast.get_mut(index) {
                    *slot = Some(Instant::now());
                }
            }
        }
        Ok(())
    }

    fn question_matches(&self, question: &Question, record: &ServiceRecord) -> bool {
        let qname = question.qname.to_string();
        // RFC 6762 §16: names are compared case-insensitively.
        match question.qtype {
            Type::PTR => names_equal(&qname, &record.service_name()),
            Type::SRV | Type::TXT => names_equal(&qname, &record.full_instance_name()),
            Type::A | Type::AAAA => names_equal(&qname, &record.host),
            Type::ANY => {
                names_equal(&qname, &record.service_name())
                    || names_equal(&qname, &record.full_instance_name())
                    || names_equal(&qname, &record.host)
            }
            _ => false,
        }
    }
}

fn record_unicast_sent(
    last_unicast: &mut HashMap<(SocketAddr, usize), Instant>,
    key: (SocketAddr, usize),
    now: Instant,
) {
    if last_unicast.len() >= MAX_UNICAST_TRACKED && !last_unicast.contains_key(&key) {
        last_unicast.retain(|_, t| now.duration_since(*t) < MULTICAST_MIN_INTERVAL);
        if last_unicast.len() >= MAX_UNICAST_TRACKED {
            return;
        }
    }
    last_unicast.insert(key, now);
}

fn sleep_interruptible(duration: Duration, running: &AtomicBool) -> bool {
    const SLICE: Duration = Duration::from_millis(20);
    let Some(deadline) = Instant::now().checked_add(duration) else {
        return running.load(Ordering::SeqCst);
    };
    while running.load(Ordering::SeqCst) {
        let Some(remaining) = deadline.checked_duration_since(Instant::now()) else {
            return true;
        };
        if remaining.is_zero() {
            return true;
        }
        std::thread::sleep(remaining.min(SLICE));
    }
    false
}

/// RFC 6762 §7.1 known-answer suppression: `true` if the querying host
/// already lists a PTR for this record's service pointing at its
/// instance with at least half the TTL we'd send ("MUST NOT answer"
/// threshold), so repeating it would be redundant traffic.
fn is_known_answer(question: &Question, packet: &Packet, record: &ServiceRecord) -> bool {
    if question.qtype != Type::PTR {
        return false;
    }
    let service = record.service_name();
    let instance = record.full_instance_name();
    packet.answers.iter().any(|known| {
        known.ttl >= OTHER_TTL_SECS / 2
            && names_equal(&known.name.to_string(), &service)
            && matches!(&known.data, RData::PTR(ptr) if names_equal(&ptr.to_string(), &instance))
    })
}

/// DNS name equality per RFC 6762 §16 / RFC 1035 §2.3.3: ASCII
/// case-insensitive, ignoring a trailing root dot.
fn names_equal(a: &str, b: &str) -> bool {
    a.trim_end_matches('.')
        .eq_ignore_ascii_case(b.trim_end_matches('.'))
}

/// The names a set of [`ServiceRecord`]s claims exclusively: each
/// record's full instance name and host, deduplicated (several records
/// commonly share one `host`). `service_name()` is excluded — it's
/// shared by every instance of a service type by design (e.g. every
/// printer answers for `"_ipp._tcp.local"`), so it's never probed for.
fn claimed_names(records: &[ServiceRecord]) -> Vec<String> {
    let mut names: Vec<String> = Vec::new();
    for record in records {
        let instance = record.full_instance_name();
        if !names.iter().any(|n| names_equal(n, &instance)) {
            names.push(instance);
        }
        let has_addresses = !record.addresses_v4.is_empty() || !record.addresses_v6.is_empty();
        if has_addresses && !names.iter().any(|n| names_equal(n, &record.host)) {
            names.push(record.host.clone());
        }
    }
    names
}

/// The pure retry decision behind [`Responder::new_with_auto_rename`]:
/// `conflict` is the name [`Responder::new`] just failed on; `base_names`/
/// `suffix` are parallel to `records` (original instance name, and how
/// many times it's been renamed — 1 means "not yet"). Returns the
/// conflicting record's index and next candidate name
/// (`"{base_name} ({suffix + 1})"`), or `None` if `conflict` doesn't
/// match any record's *current* instance name — a `host`-name conflict
/// instead (not retryable this way), or a stale/unrelated string.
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
/// queries `probe_interval` apart, each carrying `records`' proposed
/// rdata for that name in its Authority Section (§8.2). Listens after
/// each for a committed responder's response (unconditional conflict —
/// see the module docs) or another host's simultaneous probe for the
/// same name, tiebroken instead of treated as a conflict (§8.2/§8.2.1):
/// losing means deferring `defer_interval` and restarting the whole
/// probe sequence; winning or tying (identical proposed records) means
/// continuing as if nothing happened. `probe_count`/`probe_interval`/
/// `defer_interval` are parameters (not always
/// [`PROBE_COUNT`]/[`PROBE_INTERVAL`]/[`DEFER_INTERVAL`]) so tests can
/// probe quickly instead of eating the real ~750ms-plus-defers cost.
///
/// A tiebreak loss restarts probing for every name in `names` together,
/// not just the one that lost — simpler than a per-name state machine,
/// and still correct (worst case, a few harmless extra re-probes).
///
/// Our own probes can't be mistaken for a conflict: only *incoming*
/// packets are inspected — even with `set_multicast_loop_v4` looping our
/// probe back to this socket, comparing our proposal against itself
/// always lands on `Ordering::Equal`, §8.2.1's "no conflict" case.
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

    // RFC 6762 §8.1: random 0..=250ms initial delay before the first probe
    // (capped at `probe_interval` so fast test harnesses stay quick).
    let raw = std::collections::hash_map::RandomState::new().hash_one(Instant::now());
    let max_initial_ms = u64::try_from(probe_interval.as_millis())
        .unwrap_or(250)
        .min(250);
    if max_initial_ms > 0 {
        std::thread::sleep(Duration::from_millis(raw % (max_initial_ms + 1)));
    }

    let mut buf = [0u8; RECV_BUF_LEN];
    let mut deferrals: u32 = 0;
    'probing: loop {
        for _ in 0..probe_count {
            for name in names {
                let proposed = record::proposed_records_for(records, name)?;
                socket.send(&record::build_probe_query_for_records(
                    records, name, &proposed,
                )?)?;
            }

            let deadline = Instant::now().checked_add(probe_interval);
            loop {
                let remaining = match deadline {
                    Some(dl) => match dl.checked_duration_since(Instant::now()) {
                        Some(r) if !r.is_zero() => r,
                        _ => break,
                    },
                    None => probe_interval,
                };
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
                    if let Some(conflict) = lost_simultaneous_probe(records, names, &packet)? {
                        deferrals += 1;
                        if deferrals >= MAX_PROBE_DEFERRALS {
                            return Err(MdnsError::NameConflict(conflict));
                        }
                        std::thread::sleep(defer_interval);
                        continue 'probing;
                    }
                    continue;
                }

                if let Some(conflict) = find_conflicting_name(records, &packet, names)? {
                    return Err(MdnsError::NameConflict(conflict));
                }
            }
        }
        return Ok(());
    }
}

/// The first name among `names` that some other host already answers for, going
/// by `packet` (a response): it has a non-goodbye record for the name that isn't
/// one of ours. Identical records are no conflict, whoever sends them (RFC 6762
/// §9), and neither is the NSEC record that may come with them.
fn find_conflicting_name(
    records: &[ServiceRecord],
    packet: &Packet,
    names: &[String],
) -> Result<Option<String>, MdnsError> {
    for name in names {
        let ours = record::proposed_records_for(records, name)?;
        let mut identical = false;
        let mut nsec = false;
        for theirs in packet
            .answers
            .iter()
            .chain(&packet.nameservers)
            .chain(&packet.additional)
            .filter(|rr| rr.ttl > 0 && names_equal(name, &rr.name.to_string()))
        {
            if matches!(theirs.data, RData::Nsec { .. }) {
                nsec = true;
            } else if record::proposed_record_from_rdata(theirs).is_some_and(|theirs| {
                ours.iter().any(|ours| {
                    (ours.rrclass, ours.rrtype, &ours.rdata)
                        == (theirs.rrclass, theirs.rrtype, &theirs.rdata)
                })
            }) {
                identical = true;
            } else {
                return Ok(Some(name.clone()));
            }
        }
        if nsec && !identical {
            return Ok(Some(name.clone()));
        }
    }
    Ok(None)
}

/// RFC 6762 §8.2: checks `packet` (an incoming *query*, another host's
/// probe) for a question naming one of our `names`, and if its
/// Authority Section proposes records for it, tiebreaks our proposal
/// against it. Returns `Ok(true)` only on an actual loss (our data
/// lexicographically earlier); a question with no matching Authority
/// Section data (an ordinary query, not a probe) never counts — nothing
/// to compare, so it isn't a collision at all.
fn lost_simultaneous_probe(
    records: &[ServiceRecord],
    names: &[String],
    packet: &Packet,
) -> Result<Option<String>, MdnsError> {
    for question in packet.questions.iter().take(MAX_QUESTIONS_PER_PACKET) {
        let qname = question.qname.to_string();
        let Some(matched_name) = names.iter().find(|n| names_equal(n, &qname)) else {
            continue;
        };
        let theirs: Vec<record::ProposedRecord> = packet
            .nameservers
            .iter()
            .filter(|rr| names_equal(&rr.name.to_string(), &qname))
            .filter_map(record::proposed_record_from_rdata)
            .collect();
        if theirs.is_empty() {
            continue;
        }
        let ours = record::proposed_records_for(records, &qname)?;
        if record::compare_record_sets(&ours, &theirs) == std::cmp::Ordering::Less {
            return Ok(Some(matched_name.clone()));
        }
    }
    Ok(None)
}

/// Draws a fresh RFC 6762 §6 jitter delay. No `rand` dependency:
/// `RandomState`'s per-instance keys (the same mechanism behind
/// unpredictable `HashMap` iteration order), hashed with the current
/// instant, give plenty of variability — this delay isn't a security
/// property, only network politeness.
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
        if !self.announced.load(Ordering::SeqCst) {
            return;
        }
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

    #[test]
    fn names_equal_is_case_insensitive_and_ignores_a_trailing_dot() {
        assert!(names_equal("_IPP._tcp.local", "_ipp._tcp.local"));
        assert!(names_equal("My-Host.local.", "my-host.local"));
        assert!(!names_equal("a.local", "b.local"));
    }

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
    /// `name`: real wire bytes round-tripped through `Packet::parse`, not
    /// a hand-built struct, so tests exercise the decode path too.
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

        assert!(
            lost_simultaneous_probe(&[ours], &[name], &packet)
                .unwrap()
                .is_some()
        );
    }

    #[test]
    fn lost_simultaneous_probe_ignores_a_probe_we_win() {
        let ours = record_with_port("My Printer", "myhost.local", 200);
        let theirs = record_with_port("My Printer", "myhost.local", 100);
        let name = ours.full_instance_name();

        let bytes = incoming_probe_packet(std::slice::from_ref(&theirs), &name);
        let packet = Packet::parse(&bytes).unwrap();

        assert!(
            lost_simultaneous_probe(&[ours], &[name], &packet)
                .unwrap()
                .is_none()
        );
    }

    #[test]
    fn lost_simultaneous_probe_treats_identical_proposals_as_no_conflict() {
        let record = record_with("My Printer", "myhost.local");
        let name = record.full_instance_name();

        let bytes = incoming_probe_packet(std::slice::from_ref(&record), &name);
        let packet = Packet::parse(&bytes).unwrap();

        assert!(
            lost_simultaneous_probe(&[record], &[name], &packet)
                .unwrap()
                .is_none()
        );
    }

    #[test]
    fn lost_simultaneous_probe_ignores_a_query_for_a_name_we_are_not_probing() {
        let theirs = record_with("Unrelated Printer", "otherhost.local");
        let their_name = theirs.full_instance_name();

        let bytes = incoming_probe_packet(std::slice::from_ref(&theirs), &their_name);
        let packet = Packet::parse(&bytes).unwrap();

        let our_names = vec!["My Printer._ipp._tcp.local".to_string()];
        assert!(
            lost_simultaneous_probe(&[], &our_names, &packet)
                .unwrap()
                .is_none()
        );
    }

    #[test]
    fn lost_simultaneous_probe_ignores_an_ordinary_query_with_no_authority_data() {
        let ours = record_with("My Printer", "myhost.local");
        let name = ours.full_instance_name();

        // A plain query has no Authority Section proposal to tiebreak against — not a probe.
        let bytes = record::build_query(&name).unwrap();
        let packet = Packet::parse(&bytes).unwrap();

        assert!(
            lost_simultaneous_probe(&[ours], &[name], &packet)
                .unwrap()
                .is_none()
        );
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

        // "myhost.local" is the record's *host*, not instance name — not something auto-rename fixes.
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
        let ours = [record_with_port("My Printer", "myhost.local", 632)];
        assert_eq!(
            find_conflicting_name(&ours, &packet, &names).unwrap(),
            Some("My Printer._ipp._tcp.local".to_string())
        );
    }

    #[test]
    fn find_conflicting_name_accepts_identical_records_of_another_responder() {
        let ours = record_with("My Printer", "myhost.local");
        let names = claimed_names(std::slice::from_ref(&ours));
        let conflict = |theirs: &ServiceRecord| {
            let response = record::build_response(theirs, OTHER_TTL_SECS).unwrap();
            let packet = Packet::parse(&response).unwrap();
            find_conflicting_name(std::slice::from_ref(&ours), &packet, &names).unwrap()
        };
        assert_eq!(conflict(&ours), None);

        // The host's own responder, which knows nothing of our service.
        let mut theirs = record_with("Other Service", "MyHost.local");
        assert_eq!(conflict(&theirs), None);
        theirs.addresses_v4.push(V4::new(192, 168, 1, 43));
        assert_eq!(conflict(&theirs), Some("myhost.local".to_string()));
        theirs.addresses_v4 = vec![V4::new(192, 168, 1, 43)];
        assert_eq!(conflict(&theirs), Some("myhost.local".to_string()));
    }

    #[test]
    fn find_conflicting_name_accepts_an_nsec_record_only_with_identical_records() {
        let ours = [record_with("My Printer", "myhost.local")];
        let names = ["myhost.local".to_string()];
        for (host, expected) in [
            ("myhost.local", None),
            ("otherhost.local", Some("myhost.local".to_string())),
        ] {
            let theirs = record_with("Other Service", host);
            let mut response = record::build_response(&theirs, OTHER_TTL_SECS).unwrap();
            // "myhost.local" has nothing but an A record.
            record::write_name(&mut response, "myhost.local").unwrap();
            response.extend_from_slice(&47u16.to_be_bytes());
            response.extend_from_slice(&0x8001u16.to_be_bytes());
            response.extend_from_slice(&120u32.to_be_bytes());
            let mut rdata = Vec::new();
            record::write_name(&mut rdata, "myhost.local").unwrap();
            rdata.extend_from_slice(&[0, 1, 0x40]);
            response.extend_from_slice(&u16::try_from(rdata.len()).unwrap().to_be_bytes());
            response.extend_from_slice(&rdata);
            // One more record in the last section.
            *response.get_mut(11).unwrap() += 1;
            let packet = Packet::parse(&response).unwrap();
            assert!(
                packet
                    .additional
                    .iter()
                    .any(|rr| matches!(rr.data, RData::Nsec { .. }))
            );
            assert_eq!(
                find_conflicting_name(&ours, &packet, &names).unwrap(),
                expected
            );
        }
    }

    #[test]
    fn find_conflicting_name_ignores_a_response_for_unrelated_names() {
        let record = record_with("Someone Else's Printer", "otherhost.local");
        let response = record::build_response(&record, OTHER_TTL_SECS).unwrap();
        let packet = Packet::parse(&response).unwrap();

        let names = vec!["My Printer._ipp._tcp.local".to_string()];
        assert_eq!(
            find_conflicting_name(&[record], &packet, &names).unwrap(),
            None
        );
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

    #[test]
    fn find_conflicting_name_ignores_goodbye_packets() {
        let record = record_with("My Printer", "myhost.local");
        let goodbye = record::build_response(&record, 0).unwrap();
        let packet = Packet::parse(&goodbye).unwrap();

        let names = vec!["My Printer._ipp._tcp.local".to_string()];
        assert_eq!(find_conflicting_name(&[], &packet, &names).unwrap(), None);
    }

    #[test]
    fn is_known_answer_only_suppresses_ptr_questions() {
        let record = record_with("My Printer", "myhost.local");
        let resp = record::build_response(&record, OTHER_TTL_SECS).unwrap();
        let resp_pkt = Packet::parse(&resp).unwrap();

        let ptr_q = record::build_query("_ipp._tcp.local").unwrap();
        let ptr_q_pkt = Packet::parse(&ptr_q).unwrap();
        assert!(is_known_answer(
            ptr_q_pkt.questions.first().unwrap(),
            &resp_pkt,
            &record
        ));

        let mut srv_q = Vec::new();
        srv_q.extend_from_slice(&0u16.to_be_bytes());
        srv_q.extend_from_slice(&0u16.to_be_bytes());
        srv_q.extend_from_slice(&1u16.to_be_bytes());
        srv_q.extend_from_slice(&[0u8; 6]);
        record::write_name(&mut srv_q, &record.full_instance_name()).unwrap();
        srv_q.extend_from_slice(&33u16.to_be_bytes());
        srv_q.extend_from_slice(&1u16.to_be_bytes());
        let srv_q_pkt = Packet::parse(&srv_q).unwrap();
        assert!(!is_known_answer(
            srv_q_pkt.questions.first().unwrap(),
            &resp_pkt,
            &record
        ));
    }

    #[test]
    fn question_matches_scopes_srv_txt_to_instance_and_a_aaaa_to_host() {
        let record = record_with("My Printer", "myhost.local");
        let responder_dummy_match = |qname: &str, qtype: Type| {
            let mut pkt = Vec::new();
            pkt.extend_from_slice(&0u16.to_be_bytes());
            pkt.extend_from_slice(&0u16.to_be_bytes());
            pkt.extend_from_slice(&1u16.to_be_bytes());
            pkt.extend_from_slice(&[0u8; 6]);
            record::write_name(&mut pkt, qname).unwrap();
            pkt.extend_from_slice(&qtype.0.to_be_bytes());
            pkt.extend_from_slice(&1u16.to_be_bytes());
            let parsed = Packet::parse(&pkt).unwrap();
            let q = parsed.questions.first().unwrap();
            match q.qtype {
                Type::PTR => names_equal(&q.qname.to_string(), &record.service_name()),
                Type::SRV | Type::TXT => {
                    names_equal(&q.qname.to_string(), &record.full_instance_name())
                }
                Type::A | Type::AAAA => names_equal(&q.qname.to_string(), &record.host),
                Type::ANY => true,
                _ => false,
            }
        };
        assert!(!responder_dummy_match("myhost.local", Type::SRV));
        assert!(!responder_dummy_match(
            &record.full_instance_name(),
            Type::A
        ));
        assert!(responder_dummy_match("myhost.local", Type::A));
        assert!(responder_dummy_match(
            &record.full_instance_name(),
            Type::SRV
        ));
    }

    #[test]
    fn claimed_names_deduplicates_case_insensitively_and_skips_addressless_host() {
        let mut r1 = record_with("Printer A", "MyHost.local");
        r1.addresses_v4 = vec![V4::new(192, 0, 2, 1)];
        let mut r2 = record_with("Printer B", "myhost.local.");
        r2.addresses_v4.clear();
        let names = claimed_names(&[r1, r2]);
        assert_eq!(names.len(), 3);

        let mut empty_host = record_with("Printer C", "no-addr.local");
        empty_host.addresses_v4.clear();
        let names2 = claimed_names(&[empty_host]);
        assert_eq!(names2, vec!["Printer C._ipp._tcp.local"]);
    }

    #[test]
    fn lost_simultaneous_probe_returns_exact_losing_name() {
        let mut r1 = record_with("Alpha", "host1.local");
        r1.port = 8000;
        let mut r2 = record_with("Zeta", "host2.local");
        r2.port = 1000;
        let records = [r1.clone(), r2.clone()];
        let names = claimed_names(&records);

        // Competitor probes for Zeta with a higher port (we lose Zeta, not Alpha).
        let mut comp = r2.clone();
        comp.port = 9999;
        let proposed = record::proposed_records_for(&[comp], &r2.full_instance_name()).unwrap();
        let probe = record::build_probe_query(&r2.full_instance_name(), &proposed).unwrap();
        let pkt = Packet::parse(&probe).unwrap();
        assert_eq!(
            lost_simultaneous_probe(&records, &names, &pkt).unwrap(),
            Some(r2.full_instance_name())
        );
    }
}
