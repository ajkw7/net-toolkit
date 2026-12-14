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
/// Keeps listening for the full `timeout`, not just the first reply — a
/// service type can have more than one responder, and slower ones
/// shouldn't lose out. A bare PTR answer with no SRV/TXT/A yet still
/// produces a [`ServiceInstance`] (empty/`None` fields) rather than
/// being dropped — an incomplete answer, not an error.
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
    let mut host_cache = record::HostAddressCache::default();
    let deadline = Instant::now().checked_add(timeout);
    let mut buf = [0u8; RECV_BUF_LEN];

    loop {
        let remaining = match deadline {
            Some(dl) => match dl.checked_duration_since(Instant::now()) {
                Some(r) if !r.is_zero() => r,
                _ => break,
            },
            None => Duration::from_secs(3600),
        };
        let Some((n, _from)) = socket.recv(&mut buf, remaining)? else {
            break; // timed out waiting for the next datagram
        };
        let Some(bytes) = buf.get(..n) else {
            continue;
        };
        // Skip unparseable packets from other segment traffic rather than failing the whole browse.
        let Ok(packet) = Packet::parse(bytes) else {
            continue;
        };
        if packet.header.query {
            continue; // someone else's query, not an answer
        }
        let mut instance_ttls = HashMap::new();
        record::merge_records_with_cache(
            &mut instances,
            &mut instance_ttls,
            None,
            Some(&mut host_cache),
            Some(Instant::now()),
            &packet,
            Some(&service_name),
        );
        for (name, ttl) in instance_ttls {
            if ttl == 0 {
                instances.remove(&name);
            }
        }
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

/// RFC 6762 §5.2: minimum 1-second spacing between consecutive multicast
/// re-queries so a peer advertising `ttl = 1` cannot trigger a query flood.
const MIN_REQUERY_INTERVAL: Duration = Duration::from_secs(1);

/// [`Browser`]'s live state: every currently known instance, when it's
/// due to expire absent a refresh, and its remaining RFC 6762 §5.2
/// re-query marks — all keyed the same way and populated for
/// instances that have had a PTR, SRV, or TXT record actually seen (see
/// [`Browser::merge`]).
#[derive(Default)]
struct BrowserState {
    instances: HashMap<String, ServiceInstance>,
    expires_at: HashMap<String, Instant>,
    srv_expires_at: HashMap<String, Instant>,
    requery_at: HashMap<String, Vec<Instant>>,
    host_cache: record::HostAddressCache,
}

/// Continuously discovers `{service_type}.{domain}` instances. Unlike
/// [`browse()`]'s one fixed-timeout snapshot, [`Browser::run`] keeps
/// re-querying and updating a live view until told to stop;
/// [`Browser::instances`] returns the current snapshot, safe to call
/// from another thread while `run` drives the browser.
///
/// Expiry is driven by whichever of PTR, SRV, or TXT was most recently
/// seen (RFC 6762 §10.1: TTL 0 is a "goodbye", withdrawing it
/// immediately) — an instance known only from a bare A/AAAA record
/// isn't tracked, since address records alone never establish identity
/// (see `crate::record::merge_records_into`'s docs).
///
/// A responder joining *after* the initial query is still discovered
/// promptly if this `Browser` is already running: this crate's own
/// [`crate::responder::Responder`] sends an RFC 6762 §8.3 unsolicited
/// announcement as soon as [`crate::responder::Responder::run`] starts,
/// which `merge_into_state` picks up like any other answer. A `Browser`
/// that isn't running yet (or a third-party responder that skips
/// announcing) still has to wait for the next re-query — at
/// `REQUERY_INTERVAL` until an instance's PTR TTL is known, then the
/// RFC 6762 §5.2 schedule. Start a `Browser` before (or alongside) the
/// responders it needs to discover promptly.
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
        let mut last_query = Instant::now();
        let mut fallback_due = last_query + REQUERY_INTERVAL;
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
            if now >= due && now.duration_since(last_query) >= MIN_REQUERY_INTERVAL {
                self.socket
                    .send(&record::build_query(&self.service_name)?)?;
                last_query = now;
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
        merge_into_state_for_service(
            &mut self.lock_state(),
            packet,
            Instant::now(),
            Some(&self.service_name),
        );
    }

    fn sweep_expired(&self) {
        sweep_expired_from_state(&mut self.lock_state(), Instant::now());
    }
}

/// The pure logic behind [`Browser::merge`], factored out so it's
/// unit-testable without a live socket: folds `packet` into `state`,
/// then (re)sets or clears each affected instance's expiry and RFC 6762
/// §5.2 re-query schedule — TTL 0 (goodbye) removes it immediately
/// rather than waiting for [`sweep_expired_from_state`].
#[cfg(test)]
fn merge_into_state(state: &mut BrowserState, packet: &Packet, now: Instant) {
    merge_into_state_for_service(state, packet, now, None);
}

fn merge_into_state_for_service(
    state: &mut BrowserState,
    packet: &Packet,
    now: Instant,
    service_filter: Option<&str>,
) {
    let BrowserState {
        instances,
        expires_at,
        srv_expires_at,
        requery_at,
        host_cache,
    } = state;

    let mut instance_ttls = HashMap::new();
    let mut srv_ttls = HashMap::new();
    record::merge_records_with_cache(
        instances,
        &mut instance_ttls,
        Some(&mut srv_ttls),
        Some(host_cache),
        Some(now),
        packet,
        service_filter,
    );

    for (name, srv_ttl) in srv_ttls {
        if srv_ttl == 0 {
            srv_expires_at.remove(&name);
        } else if let Some(exp) = now.checked_add(Duration::from_secs(u64::from(srv_ttl))) {
            srv_expires_at.insert(name, exp);
        }
    }

    for (name, ttl) in instance_ttls {
        if ttl == 0 {
            instances.remove(&name);
            expires_at.remove(&name);
            srv_expires_at.remove(&name);
            requery_at.remove(&name);
        } else {
            let candidate_exp = now
                .checked_add(Duration::from_secs(u64::from(ttl)))
                .unwrap_or(now);
            let effective_exp = match srv_expires_at.get(&name).copied() {
                Some(srv_exp) if srv_exp > now => candidate_exp.min(srv_exp),
                _ => candidate_exp,
            };
            expires_at.insert(name.clone(), effective_exp);
            let effective_ttl = effective_exp
                .saturating_duration_since(now)
                .as_secs()
                .min(u64::from(u32::MAX)) as u32;
            requery_at.insert(name, requery_schedule(effective_ttl.max(1), now));
        }
    }
}

/// The RFC 6762 §5.2 re-query marks for a record with `ttl_secs`,
/// refreshed at `now`: `now + ttl_secs * frac` for each of
/// [`REQUERY_FRACTIONS`], ascending, clamped to at least
/// [`MIN_REQUERY_INTERVAL`] from `now`.
fn requery_schedule(ttl_secs: u32, now: Instant) -> Vec<Instant> {
    REQUERY_FRACTIONS
        .iter()
        .filter_map(|frac| {
            let offset = Duration::from_secs_f64(f64::from(ttl_secs) * frac);
            now.checked_add(offset.max(MIN_REQUERY_INTERVAL))
        })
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

/// Called right after a re-query fires: pops every mark at or before
/// `now` from every instance's schedule — one shared query (one PTR
/// question, not one per instance) satisfies any instance whose mark
/// was due, not just the earliest.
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
        srv_expires_at,
        requery_at,
        host_cache,
        ..
    } = state;

    expires_at.retain(|name, &mut expiry| {
        let alive = expiry > now;
        if !alive {
            instances.remove(name);
            srv_expires_at.remove(name);
            requery_at.remove(name);
        }
        alive
    });
    host_cache.sweep_expired(now);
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
            state
                .expires_at
                .get(&record::normalize_name(&record.full_instance_name())),
            Some(&(now + Duration::from_secs(120)))
        );
    }

    #[test]
    fn merge_into_state_tracks_expiry_from_a_bare_srv_record_with_no_ptr() {
        let record = sample_record();
        let now = Instant::now();

        // No PTR here, just SRV — any of PTR/SRV/TXT should be enough to establish an instance.
        let mut srv_rdata = Vec::new();
        srv_rdata.extend_from_slice(&0u16.to_be_bytes());
        srv_rdata.extend_from_slice(&0u16.to_be_bytes());
        srv_rdata.extend_from_slice(&record.port.to_be_bytes());
        record::write_name(&mut srv_rdata, &record.host).unwrap();
        let mut srv_only = Vec::new();
        record::write_record(
            &mut srv_only,
            &mut record::NameCompressor::new(),
            &record.full_instance_name(),
            33,
            true,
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
            state
                .expires_at
                .get(&record::normalize_name(&record.full_instance_name())),
            Some(&(now + Duration::from_secs(90)))
        );
        assert_eq!(
            state
                .requery_at
                .get(&record::normalize_name(&record.full_instance_name())),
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
            state
                .requery_at
                .get(&record::normalize_name(&record.full_instance_name())),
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

    #[test]
    fn requery_schedule_enforces_one_second_minimum_floor() {
        let now = Instant::now();
        let marks = requery_schedule(1, now);
        assert_eq!(marks.len(), 4);
        for mark in marks {
            assert!(mark >= now + MIN_REQUERY_INTERVAL);
        }
    }

    #[test]
    fn msb_set_ttl_is_treated_as_zero_goodbye() {
        assert_eq!(record::sanitize_ttl(0x8000_0001), 0);
        assert_eq!(record::sanitize_ttl(120), 120);
    }
}
