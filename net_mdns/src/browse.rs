//! [`browse`]: sends a real mDNS PTR query for a service type over
//! multicast (IPv4 always, IPv6 too when [`MdnsSocket`] joined it),
//! then collects whatever answers arrive within a timeout window into a
//! list of [`ServiceInstance`]s. [`Browser`] is the continuous
//! counterpart: instead of one fixed-timeout snapshot, it keeps
//! re-querying and maintaining a live view until told to stop.

use std::collections::HashMap;
use std::net::Ipv4Addr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use dns_parser::Packet;

use crate::error::MdnsError;
use crate::record::{self, ServiceInstance};
use crate::socket::MdnsSocket;

/// Generous upper bound on one mDNS datagram — well past a jumbo-frame
/// MTU, so nothing legitimate this crate could receive gets truncated.
const RECV_BUF_LEN: usize = 9000;

/// Sends a PTR query for `{service_type}.{domain}` (e.g.
/// `browse("_http._tcp", "local", ..)` queries `_http._tcp.local`) over
/// multicast, and returns every [`ServiceInstance`] any responder
/// answered with before `timeout` elapses.
///
/// Keeps listening for the full `timeout`, not just until the first
/// reply — real networks can have more than one responder for a
/// service type, and slower ones shouldn't lose out to whoever answered
/// first. A bare PTR answer with no SRV/TXT/A yet still produces a
/// [`ServiceInstance`] (its `host`/`port` are `None`, `txt`/
/// `addresses_v4`/`addresses_v6` empty) rather than being dropped —
/// that's a genuine, if incomplete, answer, not an error.
pub fn browse(
    service_type: &str,
    domain: &str,
    timeout: Duration,
) -> Result<Vec<ServiceInstance>, MdnsError> {
    let socket = MdnsSocket::bind(Ipv4Addr::UNSPECIFIED)?;
    let service_name = format!("{service_type}.{domain}");
    let query = record::build_query(&service_name)?;
    socket.send(&query)?;

    let mut instances: HashMap<String, ServiceInstance> = HashMap::new();
    let mut ptr_ttls = HashMap::new(); // scratch: this one-shot browse doesn't track expiry
    let deadline = Instant::now() + timeout;
    let mut buf = [0u8; RECV_BUF_LEN];

    while let Some(remaining) = deadline.checked_duration_since(Instant::now()) {
        let Some((n, _from)) = socket.recv(&mut buf, remaining)? else {
            break; // timed out waiting for the next datagram
        };
        let Some(bytes) = buf.get(..n) else {
            continue;
        };
        // This socket sees all mDNS traffic on the segment; skip anything
        // unparseable rather than failing the whole browse over it.
        let Ok(packet) = Packet::parse(bytes) else {
            continue;
        };
        if packet.header.query {
            continue; // someone else's query, not an answer
        }
        record::merge_records_into(&mut instances, &mut ptr_ttls, &packet);
    }

    Ok(instances.into_values().collect())
}

/// How long a single `recv` call blocks before [`Browser::run`]'s loop
/// rechecks `running` and whether it's time to re-query — the same shape
/// `Responder::run`'s own `POLL_INTERVAL` uses.
const POLL_INTERVAL: Duration = Duration::from_millis(200);

/// Fallback re-query cadence used only while no instance's PTR TTL is
/// known yet to schedule against — e.g. before the first answer arrives,
/// or if every previously-known instance has expired. Once at least one
/// PTR record has been seen, [`next_requery_at`]'s RFC 6762 §5.2 schedule
/// takes over instead.
const REQUERY_INTERVAL: Duration = Duration::from_secs(60);

/// RFC 6762 §5.2: re-query at 80%, 85%, 90%, and 95% of a record's TTL
/// (measured from when that TTL was last refreshed), backing off as the
/// record approaches its own expiry instead of polling on one fixed
/// cadence regardless of how stale a record actually is.
const REQUERY_FRACTIONS: [f64; 4] = [0.80, 0.85, 0.90, 0.95];

/// [`Browser`]'s live state: every currently known instance, when it's
/// due to expire absent a refresh, and its remaining RFC 6762 §5.2
/// re-query marks — all three keyed the same way and populated for
/// instances that have had a PTR, SRV, or TXT record actually seen (see
/// [`Browser::merge`]).
#[derive(Default)]
struct BrowserState {
    instances: HashMap<String, ServiceInstance>,
    expires_at: HashMap<String, Instant>,
    requery_at: HashMap<String, Vec<Instant>>,
}

/// Continuously discovers `{service_type}.{domain}` instances. Unlike
/// [`browse()`], which returns one fixed-timeout snapshot, [`Browser::run`]
/// keeps re-querying and updating a live view until told to stop;
/// [`Browser::instances`] returns the current snapshot, safe to call
/// from another thread while `run` drives the browser on its own.
///
/// Expiry is driven by whichever of PTR, SRV, or TXT was most recently
/// seen for an instance (RFC 6762 §10.1: a TTL of 0 is a "goodbye",
/// withdrawing the instance immediately) — an instance known so far only
/// from a bare A/AAAA record still isn't tracked, since address records
/// alone never establish an instance's identity in the first place (see
/// `crate::record::merge_records_into`'s doc comment), the same way
/// [`crate::responder::Responder`] only ever announces (and byes) full
/// DNS-SD service records, not bare ones.
///
/// A responder that joins *after* [`Browser::run`]'s one initial query
/// won't be discovered until the next re-query (verified manually: a
/// `Browser` started before a matching `Responder` existed didn't see it
/// until re-querying) — this crate's own [`crate::responder::Responder`]
/// doesn't send an RFC 6762 §8.3 unsolicited startup announcement, only
/// probes and then answers queries, so a freshly-started one has nothing
/// to proactively tell a `Browser` about itself with. That next re-query
/// lands at `REQUERY_INTERVAL` if nothing's been discovered yet, or
/// per the RFC 6762 §5.2 schedule (see `next_requery_at`) once at
/// least one instance's PTR TTL is known. Start a `Browser` before (or
/// well alongside) the responders it needs to see promptly.
pub struct Browser {
    socket: MdnsSocket,
    service_name: String,
    state: Arc<Mutex<BrowserState>>,
}

impl Browser {
    /// Binds the mDNS multicast socket for `{service_type}.{domain}` —
    /// nothing is sent or received until [`Browser::run`] is called.
    pub fn new(service_type: &str, domain: &str) -> Result<Self, MdnsError> {
        let socket = MdnsSocket::bind(Ipv4Addr::UNSPECIFIED)?;
        Ok(Self {
            socket,
            service_name: format!("{service_type}.{domain}"),
            state: Arc::new(Mutex::new(BrowserState::default())),
        })
    }

    /// A snapshot of every currently-live instance. Safe to call from
    /// any thread while [`Browser::run`] drives this browser on another.
    pub fn instances(&self) -> Vec<ServiceInstance> {
        self.lock_state().instances.values().cloned().collect()
    }

    /// Sends the initial query, then keeps re-querying — on the RFC 6762
    /// §5.2 80/85/90/95%-of-TTL schedule once at least one instance's PTR
    /// TTL is known, or every `REQUERY_INTERVAL` until then — and
    /// folding answers into the live view until `running` is cleared,
    /// checking at least every 200ms.
    pub fn run(&self, running: &AtomicBool) -> Result<(), MdnsError> {
        self.socket
            .send(&record::build_query(&self.service_name)?)?;
        let mut fallback_due = Instant::now() + REQUERY_INTERVAL;
        let mut buf = [0u8; RECV_BUF_LEN];

        while running.load(Ordering::SeqCst) {
            if let Some((n, _from)) = self.socket.recv(&mut buf, POLL_INTERVAL)?
                && let Some(bytes) = buf.get(..n)
                && let Ok(packet) = Packet::parse(bytes)
                && !packet.header.query
            {
                self.merge(&packet);
            }

            let now = Instant::now();
            let due = next_requery_at(&self.lock_state(), fallback_due);
            if now >= due {
                self.socket
                    .send(&record::build_query(&self.service_name)?)?;
                advance_requery_schedule(&mut self.lock_state(), now);
                fallback_due = now + REQUERY_INTERVAL;
            }

            self.sweep_expired();
        }
        Ok(())
    }

    fn lock_state(&self) -> std::sync::MutexGuard<'_, BrowserState> {
        self.state.lock().unwrap_or_else(|poisoned| {
            log::warn!("mDNS browser state lock poisoned; recovering");
            poisoned.into_inner()
        })
    }

    fn merge(&self, packet: &Packet) {
        merge_into_state(&mut self.lock_state(), packet, Instant::now());
    }

    fn sweep_expired(&self) {
        sweep_expired_from_state(&mut self.lock_state(), Instant::now());
    }
}

/// The pure logic behind [`Browser::merge`], factored out so it's
/// unit-testable without a live socket: folds `packet` into `state`,
/// then (re)sets or clears the expiry and RFC 6762 §5.2 re-query
/// schedule of every instance whose PTR record `packet` carried — a TTL
/// of 0 (goodbye) removes it immediately rather than waiting for
/// [`sweep_expired_from_state`] to notice it's stale.
fn merge_into_state(state: &mut BrowserState, packet: &Packet, now: Instant) {
    let BrowserState {
        instances,
        expires_at,
        requery_at,
    } = state;

    let mut instance_ttls = HashMap::new();
    record::merge_records_into(instances, &mut instance_ttls, packet);

    for (name, ttl) in instance_ttls {
        if ttl == 0 {
            instances.remove(&name);
            expires_at.remove(&name);
            requery_at.remove(&name);
        } else {
            expires_at.insert(name.clone(), now + Duration::from_secs(u64::from(ttl)));
            requery_at.insert(name, requery_schedule(ttl, now));
        }
    }
}

/// The RFC 6762 §5.2 re-query marks for a record with `ttl_secs`,
/// refreshed at `now`: `now + ttl_secs * frac` for each of
/// [`REQUERY_FRACTIONS`], ascending.
fn requery_schedule(ttl_secs: u32, now: Instant) -> Vec<Instant> {
    REQUERY_FRACTIONS
        .iter()
        .map(|frac| now + Duration::from_secs_f64(f64::from(ttl_secs) * frac))
        .collect()
}

/// The next time [`Browser::run`]'s loop should re-send its query: the
/// earliest still-pending re-query mark across every tracked instance, or
/// `fallback` if nothing's tracked yet (nothing discovered so far to
/// schedule against).
fn next_requery_at(state: &BrowserState, fallback: Instant) -> Instant {
    state
        .requery_at
        .values()
        .filter_map(|marks| marks.first().copied())
        .min()
        .unwrap_or(fallback)
}

/// Called right after a re-query actually fires: pops every mark at or
/// before `now` from every instance's schedule, since one shared query
/// (there's only one PTR question, not one per instance) satisfies any
/// instance whose mark was due, not just the earliest one.
fn advance_requery_schedule(state: &mut BrowserState, now: Instant) {
    for marks in state.requery_at.values_mut() {
        marks.retain(|&t| t > now);
    }
}

/// The pure logic behind [`Browser::sweep_expired`]: removes every
/// instance whose tracked expiry is at or before `now`.
fn sweep_expired_from_state(state: &mut BrowserState, now: Instant) {
    let BrowserState {
        instances,
        expires_at,
        requery_at,
    } = state;

    expires_at.retain(|name, &mut expiry| {
        let alive = expiry > now;
        if !alive {
            instances.remove(name);
            requery_at.remove(name);
        }
        alive
    });
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::record::{ServiceRecord, TxtEntry};
    use std::net::Ipv4Addr as V4;

    fn sample_record() -> ServiceRecord {
        ServiceRecord {
            instance_name: "My Printer".to_string(),
            service_type: "_ipp._tcp".to_string(),
            domain: "local".to_string(),
            host: "myhost.local".to_string(),
            port: 631,
            txt: vec![TxtEntry::new("path", "/ipp/print")],
            addresses_v4: vec![V4::new(192, 168, 1, 42)],
            addresses_v6: vec![],
        }
    }

    #[test]
    fn merge_into_state_tracks_expiry_from_the_ptr_ttl() {
        let record = sample_record();
        let response = record::build_response(&record, 120).unwrap();
        let packet = Packet::parse(&response).unwrap();
        let now = Instant::now();

        let mut state = BrowserState::default();
        merge_into_state(&mut state, &packet, now);

        assert_eq!(state.instances.len(), 1);
        assert_eq!(
            state.expires_at.get(&record.full_instance_name()),
            Some(&(now + Duration::from_secs(120)))
        );
    }

    #[test]
    fn merge_into_state_tracks_expiry_from_a_bare_srv_record_with_no_ptr() {
        let record = sample_record();
        let now = Instant::now();

        // No PTR at all here — just SRV, as if this Browser learned about
        // the instance some other way (e.g. an earlier PTR that has since
        // aged out of `instances` isn't actually possible today, but the
        // point is this shouldn't matter: any of PTR/SRV/TXT is enough).
        let mut srv_rdata = Vec::new();
        srv_rdata.extend_from_slice(&0u16.to_be_bytes());
        srv_rdata.extend_from_slice(&0u16.to_be_bytes());
        srv_rdata.extend_from_slice(&record.port.to_be_bytes());
        record::write_name(&mut srv_rdata, &record.host).unwrap();
        let mut srv_only = Vec::new();
        record::write_record(
            &mut srv_only,
            &record.full_instance_name(),
            33,
            90,
            &srv_rdata,
        )
        .unwrap();
        let message = record::build_message(0, 0x8400, (0, &[]), (1, &srv_only), (0, &[]));
        let packet = Packet::parse(&message).unwrap();

        let mut state = BrowserState::default();
        merge_into_state(&mut state, &packet, now);

        assert_eq!(state.instances.len(), 1);
        assert_eq!(
            state.expires_at.get(&record.full_instance_name()),
            Some(&(now + Duration::from_secs(90)))
        );
        assert_eq!(
            state.requery_at.get(&record.full_instance_name()),
            Some(&requery_schedule(90, now))
        );
    }

    #[test]
    fn merge_into_state_with_zero_ttl_removes_the_instance_immediately() {
        let record = sample_record();
        let now = Instant::now();

        let mut state = BrowserState::default();
        let announce_bytes = record::build_response(&record, 120).unwrap();
        merge_into_state(&mut state, &Packet::parse(&announce_bytes).unwrap(), now);
        assert_eq!(state.instances.len(), 1);

        let goodbye_bytes = record::build_response(&record, 0).unwrap();
        merge_into_state(&mut state, &Packet::parse(&goodbye_bytes).unwrap(), now);

        assert!(state.instances.is_empty());
        assert!(state.expires_at.is_empty());
        assert!(state.requery_at.is_empty());
    }

    #[test]
    fn sweep_expired_from_state_removes_only_what_has_actually_expired() {
        let record = sample_record();
        let now = Instant::now();

        let mut state = BrowserState::default();
        let response_bytes = record::build_response(&record, 1).unwrap();
        merge_into_state(&mut state, &Packet::parse(&response_bytes).unwrap(), now);
        assert_eq!(state.instances.len(), 1);

        // Not expired yet: the TTL hasn't elapsed relative to `now`.
        sweep_expired_from_state(&mut state, now);
        assert_eq!(state.instances.len(), 1);

        // Expired: well past the 1-second TTL.
        sweep_expired_from_state(&mut state, now + Duration::from_secs(2));
        assert!(state.instances.is_empty());
        assert!(state.expires_at.is_empty());
        assert!(state.requery_at.is_empty());
    }

    #[test]
    fn requery_schedule_lands_at_80_85_90_95_percent_of_the_ttl() {
        let now = Instant::now();
        let marks = requery_schedule(100, now);
        assert_eq!(
            marks,
            vec![
                now + Duration::from_secs(80),
                now + Duration::from_secs(85),
                now + Duration::from_secs(90),
                now + Duration::from_secs(95),
            ]
        );
    }

    #[test]
    fn merge_into_state_schedules_requery_marks_from_the_ptr_ttl() {
        let record = sample_record();
        let response = record::build_response(&record, 100).unwrap();
        let packet = Packet::parse(&response).unwrap();
        let now = Instant::now();

        let mut state = BrowserState::default();
        merge_into_state(&mut state, &packet, now);

        assert_eq!(
            state.requery_at.get(&record.full_instance_name()),
            Some(&requery_schedule(100, now))
        );
    }

    #[test]
    fn next_requery_at_returns_the_fallback_when_nothing_is_tracked() {
        let state = BrowserState::default();
        let fallback = Instant::now() + Duration::from_secs(60);
        assert_eq!(next_requery_at(&state, fallback), fallback);
    }

    #[test]
    fn next_requery_at_returns_the_earliest_mark_across_all_instances() {
        let now = Instant::now();
        let mut state = BrowserState::default();
        state
            .requery_at
            .insert("a".to_string(), requery_schedule(200, now));
        state
            .requery_at
            .insert("b".to_string(), requery_schedule(20, now));

        // "b"'s TTL is far shorter, so its first mark (80% of 20s) is soonest.
        assert_eq!(
            next_requery_at(&state, now + Duration::from_secs(999)),
            now + Duration::from_secs(16)
        );
    }

    #[test]
    fn advance_requery_schedule_pops_only_marks_at_or_before_now() {
        let now = Instant::now();
        let mut state = BrowserState::default();
        state
            .requery_at
            .insert("a".to_string(), requery_schedule(100, now));

        advance_requery_schedule(&mut state, now + Duration::from_secs(80));

        assert_eq!(
            state.requery_at.get("a"),
            Some(&vec![
                now + Duration::from_secs(85),
                now + Duration::from_secs(90),
                now + Duration::from_secs(95),
            ])
        );
    }
}
