//! DNS-SD (RFC 6763) service records: the data model
//! ([`ServiceInstance`] for what [`crate::browse()`] discovers,
//! [`ServiceRecord`] for what [`crate::responder`] advertises), and the
//! wire encoding/decoding underneath both.
//!
//! Decoding leans on `dns_parser` (already a real dependency this
//! workspace's `net_sniffer` uses for the same message format) rather
//! than re-parsing raw bytes. Encoding is hand-rolled: `dns_parser`'s
//! own `Builder` only supports the question section (queries), not
//! resource records, so there's nothing to reuse for building a
//! response. No name compression — every name is written in full. This
//! keeps the encoder simple and unconditionally correct (compression is
//! an optional wire-size optimization, never a correctness requirement),
//! at the cost of a larger packet than a "polished" responder would
//! send — never a concern for the handful of records one service
//! advertisement needs, which stays far under a single UDP datagram's
//! practical size.

use std::net::{Ipv4Addr, Ipv6Addr};

use dns_parser::{Packet, RData, ResourceRecord};

use crate::error::MdnsError;

/// Per RFC 6762 §10: a host-bound record (A/AAAA/SRV, or a PTR whose
/// rdata names a host) SHOULD use a 120-second TTL, since it's more
/// likely to go stale (a DHCP lease expiring, a machine changing
/// networks). Everything else (the DNS-SD "which instances exist" PTR,
/// TXT metadata) SHOULD use 75 minutes.
pub const HOST_TTL_SECS: u32 = 120;
/// See [`HOST_TTL_SECS`].
pub const OTHER_TTL_SECS: u32 = 75 * 60;

/// One TXT record entry (RFC 6763 §6.3): a key, and an optional value.
/// A key with no `=` in the wire form decodes to `value: None` — a
/// valueless "boolean" attribute (RFC 6763 §6.4) — which is distinct
/// from `value: Some(vec![])`, a key explicitly paired with an empty
/// value (RFC 6763 §6.5).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TxtEntry {
    /// The attribute name. Must not contain `=` or be empty.
    pub key: String,
    /// The attribute's value, or `None` for a valueless boolean attribute.
    pub value: Option<Vec<u8>>,
}

impl TxtEntry {
    /// A valueless boolean attribute.
    pub fn flag(key: impl Into<String>) -> Self {
        Self {
            key: key.into(),
            value: None,
        }
    }

    /// A key paired with a UTF-8 value.
    pub fn new(key: impl Into<String>, value: impl Into<String>) -> Self {
        Self {
            key: key.into(),
            value: Some(value.into().into_bytes()),
        }
    }
}

/// A discovered DNS-SD service instance ([`crate::browse()`]'s result).
/// Fields are `Option`/empty when a [`crate::browse()`] call's timeout
/// elapsed before that record arrived — a bare PTR answer with no
/// matching SRV/TXT/A yet is still a real (if incomplete) discovery,
/// not an error.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ServiceInstance {
    /// The full instance name, e.g. `"My Printer._ipp._tcp.local"`.
    pub instance_name: String,
    /// The SRV target hostname, e.g. `"printer.local"`, once resolved.
    pub host: Option<String>,
    /// The SRV target port, once resolved.
    pub port: Option<u16>,
    /// TXT record entries, once resolved.
    pub txt: Vec<TxtEntry>,
    /// Resolved IPv4 addresses for `host`.
    pub addresses_v4: Vec<Ipv4Addr>,
    /// Resolved IPv6 addresses for `host` — [`crate::browse()`] only ever
    /// transmits over IPv4 multicast, but a responder can still embed
    /// AAAA records in a reply delivered over that same IPv4 exchange,
    /// and those are surfaced here rather than silently dropped.
    pub addresses_v6: Vec<Ipv6Addr>,
}

impl ServiceInstance {
    fn empty(instance_name: String) -> Self {
        Self {
            instance_name,
            host: None,
            port: None,
            txt: Vec::new(),
            addresses_v4: Vec::new(),
            addresses_v6: Vec::new(),
        }
    }
}

/// A service instance to advertise via [`crate::responder::Responder`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ServiceRecord {
    /// The instance's own name, e.g. `"My Printer"` — just the label,
    /// not the full `instance.service.domain` name.
    pub instance_name: String,
    /// The DNS-SD service type, e.g. `"_ipp._tcp"`.
    pub service_type: String,
    /// The domain, conventionally `"local"` for mDNS (RFC 6762 mandates
    /// `.local` for the multicast domain).
    pub domain: String,
    /// The target hostname, e.g. `"myhost.local"`.
    pub host: String,
    /// The service's port.
    pub port: u16,
    /// TXT record entries advertised alongside the service.
    pub txt: Vec<TxtEntry>,
    /// `host`'s IPv4 addresses.
    pub addresses_v4: Vec<Ipv4Addr>,
    /// `host`'s IPv6 addresses.
    pub addresses_v6: Vec<Ipv6Addr>,
}

impl ServiceRecord {
    /// The full DNS-SD service name, e.g. `"_ipp._tcp.local"` — what a
    /// browser queries for and what this instance's PTR record answers.
    pub fn service_name(&self) -> String {
        format!("{}.{}", self.service_type, self.domain)
    }

    /// The full instance name, e.g. `"My Printer._ipp._tcp.local"`.
    pub fn full_instance_name(&self) -> String {
        format!(
            "{}.{}.{}",
            self.instance_name, self.service_type, self.domain
        )
    }
}

/// Writes `name` as length-prefixed labels terminated by a zero byte —
/// no compression (see the module docs). Errors on anything that can't
/// be represented on the wire: an empty name, a label over 63 bytes, or
/// a total encoded length over 255 bytes (RFC 1035 §3.1).
pub(crate) fn write_name(buf: &mut Vec<u8>, name: &str) -> Result<(), MdnsError> {
    if name.is_empty() {
        return Err(MdnsError::InvalidName(name.to_string()));
    }
    let mut encoded_len = 1usize; // the terminating zero byte
    for label in name.split('.') {
        if label.is_empty() || label.len() > 63 {
            return Err(MdnsError::InvalidName(name.to_string()));
        }
        encoded_len += label.len() + 1;
    }
    if encoded_len > 255 {
        return Err(MdnsError::InvalidName(name.to_string()));
    }
    for label in name.split('.') {
        buf.push(label.len() as u8);
        buf.extend_from_slice(label.as_bytes());
    }
    buf.push(0);
    Ok(())
}

/// Encodes `entries` as RFC 6763 §6.1 TXT rdata: each entry as a
/// length-prefixed `key` or `key=value` string. An empty `entries`
/// encodes as the spec's own convention for "no data": a single
/// zero-length string. Errors if any entry's `key` doesn't satisfy
/// [`TxtEntry`]'s own documented invariant (non-empty, no `=`) — that
/// invariant isn't enforced by the type itself (its fields are public,
/// so a caller can always build one directly), so this is the one place
/// it's actually checked before anything gets written to the wire.
pub(crate) fn encode_txt(entries: &[TxtEntry]) -> Result<Vec<u8>, MdnsError> {
    if entries.is_empty() {
        return Ok(vec![0]);
    }
    let mut out = Vec::new();
    for entry in entries {
        if entry.key.is_empty() || entry.key.contains('=') {
            return Err(MdnsError::InvalidTxtKey(entry.key.clone()));
        }
        let mut item = entry.key.clone().into_bytes();
        if let Some(value) = &entry.value {
            item.push(b'=');
            item.extend_from_slice(value);
        }
        let len: u8 = item
            .len()
            .try_into()
            .map_err(|_| MdnsError::TxtEntryTooLong(String::from_utf8_lossy(&item).into_owned()))?;
        out.push(len);
        out.extend_from_slice(&item);
    }
    Ok(out)
}

/// Reverses [`encode_txt`]. A raw TXT record with no `=` in an entry
/// decodes to [`TxtEntry::flag`]; a single zero-length entry (the "no
/// data" convention) decodes to an empty `Vec`, matching what
/// `encode_txt(&[])` produces.
fn decode_txt(record: &dns_parser::rdata::txt::Record) -> Vec<TxtEntry> {
    record
        .iter()
        .filter(|chunk| !chunk.is_empty())
        .map(|chunk| match chunk.iter().position(|&b| b == b'=') {
            Some(eq) => {
                let key = chunk
                    .get(..eq)
                    .expect("eq came from position() over this same chunk, so ..eq is in bounds");
                let value = chunk.get(eq + 1..).expect(
                    "eq came from position() over this same chunk, so eq + 1.. is in bounds",
                );
                TxtEntry {
                    key: String::from_utf8_lossy(key).into_owned(),
                    value: Some(value.to_vec()),
                }
            }
            None => TxtEntry::flag(String::from_utf8_lossy(chunk).into_owned()),
        })
        .collect()
}

/// Appends one resource record (name, type, class with the mDNS
/// cache-flush bit, TTL, and length-prefixed rdata) to `buf`.
pub(crate) fn write_record(
    buf: &mut Vec<u8>,
    name: &str,
    rtype: u16,
    ttl_secs: u32,
    rdata: &[u8],
) -> Result<(), MdnsError> {
    write_name(buf, name)?;
    buf.extend_from_slice(&rtype.to_be_bytes());
    buf.extend_from_slice(&(0x8001u16).to_be_bytes()); // class IN, cache-flush bit set
    buf.extend_from_slice(&ttl_secs.to_be_bytes());
    let rdlen: u16 = rdata
        .len()
        .try_into()
        .map_err(|_| MdnsError::InvalidName(name.to_string()))?;
    buf.extend_from_slice(&rdlen.to_be_bytes());
    buf.extend_from_slice(rdata);
    Ok(())
}

/// Builds an mDNS response message (header with `QR`+`AA` set, no
/// questions per RFC 6762 §6, and one resource record per answer) for
/// `record`: PTR (service enumeration), SRV, TXT, and one A/AAAA per
/// advertised address. `ttl_secs` is [`OTHER_TTL_SECS`] for a normal
/// response, or `0` for a "goodbye" packet announcing the service is
/// going away (RFC 6762 §10.1) — host-bound records (SRV/A/AAAA) always
/// use [`HOST_TTL_SECS`] normally, or `0` too when `ttl_secs` is `0`.
pub(crate) fn build_response(record: &ServiceRecord, ttl_secs: u32) -> Result<Vec<u8>, MdnsError> {
    let host_ttl = if ttl_secs == 0 { 0 } else { HOST_TTL_SECS };
    let service_name = record.service_name();
    let instance_name = record.full_instance_name();

    let mut answers = Vec::new();
    let mut answer_count: u16 = 0;

    write_record(
        &mut answers,
        &service_name,
        12, /* PTR */
        ttl_secs,
        &ptr_rdata(&instance_name)?,
    )?;
    answer_count += 1;

    write_record(
        &mut answers,
        &instance_name,
        33, /* SRV */
        host_ttl,
        &srv_rdata(record)?,
    )?;
    answer_count += 1;

    let txt_rdata = encode_txt(&record.txt)?;
    write_record(
        &mut answers,
        &instance_name,
        16, /* TXT */
        ttl_secs,
        &txt_rdata,
    )?;
    answer_count += 1;

    for addr in &record.addresses_v4 {
        write_record(
            &mut answers,
            &record.host,
            1, /* A */
            host_ttl,
            &addr.octets(),
        )?;
        answer_count += 1;
    }
    for addr in &record.addresses_v6 {
        write_record(
            &mut answers,
            &record.host,
            28, /* AAAA */
            host_ttl,
            &addr.octets(),
        )?;
        answer_count += 1;
    }

    Ok(build_message(
        0,
        0x8400,
        (0, &[]),
        (answer_count, &answers),
        (0, &[]),
    ))
}

/// The PTR rdata for `instance_name`: just its own name, length-prefixed
/// and terminated the same as any other DNS name — shared by
/// [`build_response`] and [`proposed_record_from_rdata`] (an RFC 6762
/// §8.2 probe this crate sends never actually proposes a PTR, since a
/// responder never probes for its own shared service-type record, but
/// an incoming probe's Authority Section could still carry one from
/// some other implementation, and [`proposed_record_from_rdata`] needs
/// to reconstruct its canonical rdata the same way to compare it).
fn ptr_rdata(instance_name: &str) -> Result<Vec<u8>, MdnsError> {
    let mut rdata = Vec::new();
    write_name(&mut rdata, instance_name)?;
    Ok(rdata)
}

/// The SRV rdata (priority, weight, port, target) for `record` — shared
/// by [`build_response`] and [`proposed_records_for`], so a probe
/// proposes exactly the same bytes a successful claim would later
/// announce.
fn srv_rdata(record: &ServiceRecord) -> Result<Vec<u8>, MdnsError> {
    let mut rdata = Vec::new();
    rdata.extend_from_slice(&0u16.to_be_bytes()); // priority
    rdata.extend_from_slice(&0u16.to_be_bytes()); // weight
    rdata.extend_from_slice(&record.port.to_be_bytes());
    write_name(&mut rdata, &record.host)?;
    Ok(rdata)
}

/// Builds a query message (header with no flags set, `QDCOUNT` = 1, a
/// single question) for `service_name` — used by [`crate::browse`].
pub(crate) fn build_query(service_name: &str) -> Result<Vec<u8>, MdnsError> {
    let mut question = Vec::new();
    write_name(&mut question, service_name)?;
    question.extend_from_slice(&12u16.to_be_bytes()); // QTYPE PTR
    question.extend_from_slice(&1u16.to_be_bytes()); // QCLASS IN, unicast-response bit clear
    Ok(build_message(0, 0x0000, (1, &question), (0, &[]), (0, &[])))
}

/// Builds an RFC 6762 §8.1 probe query (`QTYPE ANY`) for `name` — used by
/// [`crate::responder`] to check whether another host already answers for
/// a name before claiming it. Sent as an ordinary multicast (`QM`) question,
/// same as [`build_query`] — probing doesn't use the QU bit. `proposed`
/// populates the Authority Section with the rdata this host would use if
/// its probe succeeds (RFC 6762 §8.2: "each host populates the query
/// message's Authority Section with the record or records... it would be
/// proposing to use"), letting another simultaneously-probing host
/// tiebreak against it instead of both sides going unanswered.
pub(crate) fn build_probe_query(
    name: &str,
    proposed: &[ProposedRecord],
) -> Result<Vec<u8>, MdnsError> {
    let mut question = Vec::new();
    write_name(&mut question, name)?;
    question.extend_from_slice(&255u16.to_be_bytes()); // QTYPE ANY
    question.extend_from_slice(&1u16.to_be_bytes()); // QCLASS IN, unicast-response bit clear

    let mut authority = Vec::new();
    for record in proposed {
        write_record(
            &mut authority,
            name,
            record.rrtype,
            record.ttl,
            &record.rdata,
        )?;
    }
    let nscount: u16 = proposed
        .len()
        .try_into()
        .map_err(|_| MdnsError::InvalidName(name.to_string()))?;
    Ok(build_message(
        0,
        0x0000,
        (1, &question),
        (0, &[]),
        (nscount, &authority),
    ))
}

/// Assembles a full DNS message: a 12-byte header, then the
/// already-encoded questions/answers/nameservers (Authority Section)
/// bytes in that order — each a `(count, bytes)` pair, a flat buffer of
/// however many complete, self-contained records `count` says it holds.
/// `ARCOUNT` (the Additional Section) is always 0 — nothing this crate
/// builds ever populates it. Per RFC 6762 §18.3/18.4, the ID is always 0
/// for both mDNS queries and responses.
pub(crate) fn build_message(
    id: u16,
    flags: u16,
    questions: (u16, &[u8]),
    answers: (u16, &[u8]),
    nameservers: (u16, &[u8]),
) -> Vec<u8> {
    let (question_count, questions) = questions;
    let (answer_count, answers) = answers;
    let (nameserver_count, nameservers) = nameservers;

    let mut buf = Vec::with_capacity(12 + questions.len() + answers.len() + nameservers.len());
    buf.extend_from_slice(&id.to_be_bytes());
    buf.extend_from_slice(&flags.to_be_bytes());
    buf.extend_from_slice(&question_count.to_be_bytes());
    buf.extend_from_slice(&answer_count.to_be_bytes());
    buf.extend_from_slice(&nameserver_count.to_be_bytes());
    buf.extend_from_slice(&0u16.to_be_bytes()); // ARCOUNT
    buf.extend_from_slice(questions);
    buf.extend_from_slice(answers);
    buf.extend_from_slice(nameservers);
    buf
}

/// One record a host proposes to use for a given name, in canonical
/// (already name-uncompressed) wire rdata form — enough to run RFC 6762
/// §8.2/§8.2.1's simultaneous-probe tiebreaking comparison, and, paired
/// with the name it was collected for, to write into a probe's Authority
/// Section via [`build_probe_query`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ProposedRecord {
    pub rrtype: u16,
    pub rrclass: u16,
    pub ttl: u32,
    pub rdata: Vec<u8>,
}

/// Every record `records` would advertise under exactly `name` — SRV and
/// TXT for an instance name, A/AAAA (one per address, deduplicated) for
/// a host name — as [`ProposedRecord`]s ready for [`build_probe_query`]
/// or [`compare_record_sets`]. A shared record's own name (a service
/// type, e.g. `"_ipp._tcp.local"`) never matches here: PTR is
/// deliberately excluded from what [`crate::responder`]'s
/// `claimed_names` probes for in the first place, so it's never a name
/// this function is called with.
pub(crate) fn proposed_records_for(
    records: &[ServiceRecord],
    name: &str,
) -> Result<Vec<ProposedRecord>, MdnsError> {
    let mut proposed: Vec<ProposedRecord> = Vec::new();
    for record in records {
        if name == record.full_instance_name() {
            proposed.push(ProposedRecord {
                rrtype: 33, // SRV
                rrclass: 1, // IN
                ttl: HOST_TTL_SECS,
                rdata: srv_rdata(record)?,
            });
            proposed.push(ProposedRecord {
                rrtype: 16, // TXT
                rrclass: 1, // IN
                ttl: OTHER_TTL_SECS,
                rdata: encode_txt(&record.txt)?,
            });
        }
        if name == record.host {
            for addr in &record.addresses_v4 {
                push_unique_address(&mut proposed, 1, addr.octets().to_vec());
            }
            for addr in &record.addresses_v6 {
                push_unique_address(&mut proposed, 28, addr.octets().to_vec());
            }
        }
    }
    Ok(proposed)
}

/// Appends an A/AAAA [`ProposedRecord`] for `rdata` unless one with the
/// same `rrtype` and `rdata` is already present — several [`ServiceRecord`]s
/// can legitimately share one `host`, and this crate's own probe
/// shouldn't propose the same address twice just because it does.
fn push_unique_address(proposed: &mut Vec<ProposedRecord>, rrtype: u16, rdata: Vec<u8>) {
    let already_present = proposed
        .iter()
        .any(|p| p.rrtype == rrtype && p.rdata == rdata);
    if !already_present {
        proposed.push(ProposedRecord {
            rrtype,
            rrclass: 1, // IN
            ttl: HOST_TTL_SECS,
            rdata,
        });
    }
}

/// Reconstructs a [`ProposedRecord`] from an already-decoded incoming
/// resource record — the counterpart to [`proposed_records_for`] for a
/// record another host sent, so both sides of an RFC 6762 §8.2 tiebreak
/// compare canonical rdata built the same way. `None` for a record type
/// this crate doesn't itself advertise (PTR aside — see
/// [`proposed_records_for`]'s doc comment on why it's never one of
/// *our* proposals, but another implementation's incoming probe could
/// still carry one) — there's nothing of ours to compare it against
/// either way, so it can't participate in a tiebreak.
pub(crate) fn proposed_record_from_rdata(rr: &ResourceRecord) -> Option<ProposedRecord> {
    let (rrtype, rdata) = match &rr.data {
        RData::PTR(ptr) => (12u16, ptr_rdata(&ptr.0.to_string()).ok()?),
        RData::SRV(srv) => {
            let mut rdata = Vec::new();
            rdata.extend_from_slice(&srv.priority.to_be_bytes());
            rdata.extend_from_slice(&srv.weight.to_be_bytes());
            rdata.extend_from_slice(&srv.port.to_be_bytes());
            write_name(&mut rdata, &srv.target.to_string()).ok()?;
            (33u16, rdata)
        }
        RData::TXT(txt) => (16u16, encode_txt(&decode_txt(txt)).ok()?),
        RData::A(a) => (1u16, a.0.octets().to_vec()),
        RData::AAAA(aaaa) => (28u16, aaaa.0.octets().to_vec()),
        _ => return None,
    };
    Some(ProposedRecord {
        rrtype,
        rrclass: rr.cls as u16,
        ttl: rr.ttl,
        rdata,
    })
}

/// RFC 6762 §8.2/§8.2.1's simultaneous-probe tiebreak comparison between
/// `ours` and `theirs`: sorts each by (class, rrtype, rdata) ascending —
/// the RFC's own sort key — then compares pairwise, returning the first
/// difference found. `Ordering::Greater` means `ours` is
/// "lexicographically later" and wins (the other host must defer);
/// `Ordering::Less` means `theirs` wins (we must defer);
/// `Ordering::Equal` means the two sides are proposing identical record
/// sets — RFC 6762 §8.2.1's explicit "no conflict" case (e.g. two
/// redundant responders for the same service, deliberately configured
/// alike).
///
/// `Vec<u8>`'s own `Ord` already matches the RFC's rdata comparison rule
/// exactly: bytes compared as unsigned octets (the RFC calls this out
/// explicitly, since a naive signed comparison gives the wrong answer),
/// and if one side runs out of rdata first while otherwise matching, the
/// side with remaining data is deemed later — precisely how comparing
/// two Rust slices where one is a prefix of the other already behaves.
pub(crate) fn compare_record_sets(
    ours: &[ProposedRecord],
    theirs: &[ProposedRecord],
) -> std::cmp::Ordering {
    let sort_key = |r: &ProposedRecord| (r.rrclass, r.rrtype, r.rdata.clone());
    let mut ours = ours.to_vec();
    let mut theirs = theirs.to_vec();
    ours.sort_by_key(sort_key);
    theirs.sort_by_key(sort_key);

    for (a, b) in ours.iter().zip(theirs.iter()) {
        let cmp = (a.rrclass, a.rrtype, &a.rdata).cmp(&(b.rrclass, b.rrtype, &b.rdata));
        if cmp != std::cmp::Ordering::Equal {
            return cmp;
        }
    }
    ours.len().cmp(&theirs.len())
}

/// Caps how many distinct service instances one [`crate::browse`] call
/// will track across however many response packets it collects within
/// its timeout window — a flood of PTR records advertising many fake
/// instance names can't grow the map without bound. Once at capacity,
/// [`merge_records_into`] still updates already-tracked instances
/// (SRV/TXT/A filling one in further); it just stops creating new ones.
/// Generous: a real segment rarely advertises more than a few hundred
/// service instances in total.
const MAX_TRACKED_INSTANCES: usize = 4096;

/// Caps how many addresses [`merge_records_into`] will attach to a
/// single instance — a responder that keeps sending new (possibly
/// fabricated) A/AAAA records for the same hostname across many packets
/// within one [`crate::browse`] timeout window can't grow one
/// instance's address list without bound.
const MAX_ADDRESSES_PER_INSTANCE: usize = 64;

type AddressMap<A> = std::collections::HashMap<String, Vec<A>>;

/// Scans a parsed mDNS/DNS message's answer and additional sections for
/// DNS-SD records, folding them into `instances` (keyed by instance
/// name) — used by [`crate::browse`] to accumulate discoveries across
/// however many response packets arrive within its timeout window, and
/// by [`crate::browse::Browser`] to maintain a continuously updated set.
/// `instance_ttls` additionally records each PTR, SRV, or TXT record's
/// own TTL (RFC 6762 §10.1: 0 means "goodbye", withdrawing the instance
/// now) keyed by instance name — any of the three, not just PTR, is
/// evidence the instance is still alive, so an instance a `Browser`
/// only ever learned about via a bare SRV/TXT answer (no PTR seen yet)
/// still gets a tracked expiry, the same as one seen via PTR. A record
/// touching the same instance more than once within one packet (e.g.
/// both SRV and TXT, as `build_response` always sends) just overwrites
/// the entry with its own TTL — they're always equal in a real
/// response, so which one "wins" doesn't matter. [`crate::browse`]'s
/// one-shot use has a fixed overall timeout instead and doesn't care
/// about any of this, so it passes a scratch map it discards afterward.
pub(crate) fn merge_records_into(
    instances: &mut std::collections::HashMap<String, ServiceInstance>,
    instance_ttls: &mut std::collections::HashMap<String, u32>,
    packet: &Packet,
) {
    let (addresses_v4, addresses_v6) = collect_records(instances, instance_ttls, packet);
    attach_addresses(instances, &addresses_v4, &addresses_v6);
}

/// First pass over `packet`'s records: creates/updates instances from
/// PTR/SRV/TXT answers (capped at [`MAX_TRACKED_INSTANCES`]), and
/// collects A/AAAA addresses by hostname for [`attach_addresses`] to
/// apply afterward — a record's own name may not match any instance's
/// `host` yet if the SRV establishing that link hasn't been seen.
fn collect_records(
    instances: &mut std::collections::HashMap<String, ServiceInstance>,
    instance_ttls: &mut std::collections::HashMap<String, u32>,
    packet: &Packet,
) -> (AddressMap<Ipv4Addr>, AddressMap<Ipv6Addr>) {
    let mut addresses_v4: AddressMap<Ipv4Addr> = std::collections::HashMap::new();
    let mut addresses_v6: AddressMap<Ipv6Addr> = std::collections::HashMap::new();

    let records = packet
        .answers
        .iter()
        .chain(&packet.nameservers)
        .chain(&packet.additional);

    for record in records {
        let ResourceRecord {
            name, data, ttl, ..
        } = record;
        match data {
            RData::PTR(ptr) => {
                let instance_name = ptr.0.to_string();
                touch_instance(instances, instance_name.clone());
                instance_ttls.insert(instance_name, *ttl);
            }
            RData::SRV(srv) => {
                if let Some(entry) = touch_instance(instances, name.to_string()) {
                    entry.host = Some(srv.target.to_string());
                    entry.port = Some(srv.port);
                }
                instance_ttls.insert(name.to_string(), *ttl);
            }
            RData::TXT(txt) => {
                if let Some(entry) = touch_instance(instances, name.to_string()) {
                    entry.txt = decode_txt(txt);
                }
                instance_ttls.insert(name.to_string(), *ttl);
            }
            RData::A(a) => {
                addresses_v4.entry(name.to_string()).or_default().push(a.0);
            }
            RData::AAAA(aaaa) => {
                addresses_v6
                    .entry(name.to_string())
                    .or_default()
                    .push(aaaa.0);
            }
            _ => {}
        }
    }

    (addresses_v4, addresses_v6)
}

/// Looks up (or, if under [`MAX_TRACKED_INSTANCES`], creates)
/// `instance_name`'s entry. Returns `None` only when the map is at
/// capacity and `instance_name` isn't already tracked — the record that
/// would have populated it is then simply not recorded, rather than
/// growing the map further.
fn touch_instance(
    instances: &mut std::collections::HashMap<String, ServiceInstance>,
    instance_name: String,
) -> Option<&mut ServiceInstance> {
    if !instances.contains_key(&instance_name) && instances.len() >= MAX_TRACKED_INSTANCES {
        return None;
    }
    Some(
        instances
            .entry(instance_name.clone())
            .or_insert_with(|| ServiceInstance::empty(instance_name)),
    )
}

/// Second pass: attaches each collected address to every instance whose
/// `host` matches, deduplicating and capping each instance's address
/// lists at [`MAX_ADDRESSES_PER_INSTANCE`].
fn attach_addresses(
    instances: &mut std::collections::HashMap<String, ServiceInstance>,
    addresses_v4: &AddressMap<Ipv4Addr>,
    addresses_v6: &AddressMap<Ipv6Addr>,
) {
    for instance in instances.values_mut() {
        let Some(host) = &instance.host else {
            continue;
        };
        if let Some(v4) = addresses_v4.get(host) {
            extend_capped(&mut instance.addresses_v4, v4, MAX_ADDRESSES_PER_INSTANCE);
        }
        if let Some(v6) = addresses_v6.get(host) {
            extend_capped(&mut instance.addresses_v6, v6, MAX_ADDRESSES_PER_INSTANCE);
        }
    }
}

/// Appends the addresses in `new` to `existing` that aren't already
/// present, stopping once `existing` reaches `cap` — used by
/// [`attach_addresses`] to bound growth per instance per address family.
fn extend_capped<A: PartialEq + Copy>(existing: &mut Vec<A>, new: &[A], cap: usize) {
    for &addr in new {
        if existing.len() >= cap {
            return;
        }
        if !existing.contains(&addr) {
            existing.push(addr);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_record() -> ServiceRecord {
        ServiceRecord {
            instance_name: "My Printer".to_string(),
            service_type: "_ipp._tcp".to_string(),
            domain: "local".to_string(),
            host: "myhost.local".to_string(),
            port: 631,
            txt: vec![TxtEntry::new("path", "/ipp/print")],
            addresses_v4: vec![Ipv4Addr::new(192, 168, 1, 42)],
            addresses_v6: vec![],
        }
    }

    #[test]
    fn write_name_round_trips_through_dns_parser() {
        let mut buf = Vec::new();
        write_name(&mut buf, "_ipp._tcp.local").unwrap();
        buf.push(0); // pad so Name::scan has trailing bytes to reference, like a real message
        let name = dns_parser::Name::scan(&buf, &buf).unwrap();
        assert_eq!(name.to_string(), "_ipp._tcp.local");
    }

    #[test]
    fn write_name_rejects_empty_name() {
        let mut buf = Vec::new();
        assert!(matches!(
            write_name(&mut buf, ""),
            Err(MdnsError::InvalidName(_))
        ));
    }

    #[test]
    fn write_name_rejects_a_label_over_63_bytes() {
        let mut buf = Vec::new();
        let long_label = "a".repeat(64);
        assert!(matches!(
            write_name(&mut buf, &long_label),
            Err(MdnsError::InvalidName(_))
        ));
    }

    #[test]
    fn write_name_rejects_an_empty_label() {
        let mut buf = Vec::new();
        assert!(matches!(
            write_name(&mut buf, "a..b"),
            Err(MdnsError::InvalidName(_))
        ));
    }

    #[test]
    fn encode_txt_of_empty_entries_is_a_single_zero_byte() {
        assert_eq!(encode_txt(&[]).unwrap(), vec![0]);
    }

    #[test]
    fn encode_txt_rejects_a_key_containing_the_separator() {
        // Otherwise "bad=key"=value would round-trip as key="bad", value="key=value".
        let entries = vec![TxtEntry::new("bad=key", "value")];
        assert!(matches!(
            encode_txt(&entries),
            Err(MdnsError::InvalidTxtKey(key)) if key == "bad=key"
        ));
    }

    #[test]
    fn encode_txt_rejects_an_empty_key() {
        let entries = vec![TxtEntry::flag("")];
        assert!(
            matches!(encode_txt(&entries), Err(MdnsError::InvalidTxtKey(key)) if key.is_empty())
        );
    }

    #[test]
    fn encode_decode_txt_round_trips_flags_and_values() {
        let entries = vec![
            TxtEntry::new("path", "/ipp/print"),
            TxtEntry::flag("tls"),
            TxtEntry {
                key: "empty".to_string(),
                value: Some(vec![]),
            },
        ];
        let encoded = encode_txt(&entries).unwrap();

        // Decode via dns_parser's own public RData::parse, the same way
        // a received packet would be.
        let record = dns_parser::RData::parse(dns_parser::Type::TXT, &encoded, &encoded).unwrap();
        let dns_parser::RData::TXT(txt) = record else {
            unreachable!("RData::parse(Type::TXT, ..) always returns RData::TXT")
        };
        assert_eq!(decode_txt(&txt), entries);
    }

    #[test]
    fn build_query_contains_the_service_name_and_ptr_qtype() {
        let query = build_query("_ipp._tcp.local").unwrap();
        let packet = Packet::parse(&query).unwrap();
        assert!(packet.header.query);
        assert_eq!(packet.questions.len(), 1);
        let question = packet
            .questions
            .first()
            .expect("questions.len() == 1, checked above");
        assert_eq!(question.qname.to_string(), "_ipp._tcp.local");
        assert_eq!(question.qtype, dns_parser::QueryType::PTR);
    }

    #[test]
    fn build_probe_query_contains_the_name_and_any_qtype() {
        let query = build_probe_query("My Printer._ipp._tcp.local", &[]).unwrap();
        let packet = Packet::parse(&query).unwrap();
        assert!(packet.header.query);
        assert_eq!(packet.questions.len(), 1);
        let question = packet
            .questions
            .first()
            .expect("questions.len() == 1, checked above");
        assert_eq!(question.qname.to_string(), "My Printer._ipp._tcp.local");
        assert_eq!(question.qtype, dns_parser::QueryType::All);
        assert!(packet.nameservers.is_empty());
    }

    #[test]
    fn build_probe_query_carries_proposed_records_in_the_authority_section() {
        let record = sample_record();
        let proposed =
            proposed_records_for(std::slice::from_ref(&record), &record.full_instance_name())
                .unwrap();
        assert_eq!(proposed.len(), 2); // SRV, TXT

        let query = build_probe_query(&record.full_instance_name(), &proposed).unwrap();
        let packet = Packet::parse(&query).unwrap();
        assert_eq!(packet.nameservers.len(), 2);
        for authority in &packet.nameservers {
            assert_eq!(authority.name.to_string(), record.full_instance_name());
        }
    }

    #[test]
    fn proposed_records_for_matches_srv_and_txt_by_instance_name_and_addresses_by_host() {
        let record = sample_record();
        let records = [record.clone()];

        let instance_proposed =
            proposed_records_for(&records, &record.full_instance_name()).unwrap();
        let rrtypes: Vec<u16> = instance_proposed.iter().map(|p| p.rrtype).collect();
        assert_eq!(rrtypes, vec![33, 16]); // SRV, TXT

        let host_proposed = proposed_records_for(&records, &record.host).unwrap();
        assert_eq!(host_proposed.len(), 1); // one A record
        let only = host_proposed.first().expect("len() == 1, checked above");
        assert_eq!(only.rrtype, 1);
        let only_addr = record
            .addresses_v4
            .first()
            .expect("sample_record() always has one v4 address");
        assert_eq!(only.rdata, only_addr.octets());

        assert!(
            proposed_records_for(&records, "unrelated.local")
                .unwrap()
                .is_empty()
        );
    }

    #[test]
    fn proposed_records_for_dedups_an_address_shared_by_multiple_records() {
        let a = sample_record();
        let mut b = sample_record();
        b.instance_name = "Second Printer".to_string();
        let records = [a.clone(), b];

        let host_proposed = proposed_records_for(&records, &a.host).unwrap();
        assert_eq!(host_proposed.len(), 1); // same address from both records, not duplicated
    }

    #[test]
    fn compare_record_sets_orders_by_lexicographically_later_rdata() {
        let lower = vec![ProposedRecord {
            rrtype: 1,
            rrclass: 1,
            ttl: HOST_TTL_SECS,
            rdata: Ipv4Addr::new(169, 254, 99, 200).octets().to_vec(),
        }];
        let higher = vec![ProposedRecord {
            rrtype: 1,
            rrclass: 1,
            ttl: HOST_TTL_SECS,
            rdata: Ipv4Addr::new(169, 254, 200, 50).octets().to_vec(),
        }];
        // Matches RFC 6762 §8.2's own worked example exactly.
        assert_eq!(
            compare_record_sets(&lower, &higher),
            std::cmp::Ordering::Less
        );
        assert_eq!(
            compare_record_sets(&higher, &lower),
            std::cmp::Ordering::Greater
        );
    }

    #[test]
    fn compare_record_sets_treats_identical_sets_as_no_conflict() {
        let record = sample_record();
        let proposed =
            proposed_records_for(std::slice::from_ref(&record), &record.full_instance_name())
                .unwrap();
        assert_eq!(
            compare_record_sets(&proposed, &proposed.clone()),
            std::cmp::Ordering::Equal
        );
    }

    #[test]
    fn compare_record_sets_prefers_the_side_with_records_remaining() {
        let record = sample_record();
        let both =
            proposed_records_for(std::slice::from_ref(&record), &record.full_instance_name())
                .unwrap();
        // Picked by rrtype (16, TXT), not position: `compare_record_sets`
        // sorts by (class, rrtype, rdata) before comparing, so `one` must
        // match the *sort-order* prefix of `both` — TXT (16) sorts ahead
        // of SRV (33) — for this to actually exercise "one side runs out
        // of records with no difference found yet", not a same-position
        // rrtype mismatch that would differ for an unrelated reason.
        let one = vec![
            both.iter()
                .find(|p| p.rrtype == 16)
                .expect("proposed_records_for always includes a TXT record")
                .clone(),
        ];
        // §8.2.1: if one side runs out of records first with no
        // difference found, the side with records remaining wins.
        assert_eq!(
            compare_record_sets(&both, &one),
            std::cmp::Ordering::Greater
        );
        assert_eq!(compare_record_sets(&one, &both), std::cmp::Ordering::Less);
    }

    #[test]
    fn proposed_record_from_rdata_round_trips_srv_txt_and_addresses() {
        let record = sample_record();
        let response = build_response(&record, OTHER_TTL_SECS).unwrap();
        let packet = Packet::parse(&response).unwrap();

        let mut seen_rrtypes: Vec<u16> = Vec::new();
        for answer in &packet.answers {
            if let Some(proposed) = proposed_record_from_rdata(answer) {
                seen_rrtypes.push(proposed.rrtype);
            }
        }
        // PTR (12), SRV (33), TXT (16), A (1) all round-trip; only PTR
        // has no counterpart in `proposed_records_for`'s own output, but
        // it still reconstructs rather than returning `None`.
        assert_eq!(seen_rrtypes, vec![12, 33, 16, 1]);
    }

    #[test]
    fn build_response_round_trips_through_dns_parser_and_merge() {
        let record = sample_record();
        let response = build_response(&record, OTHER_TTL_SECS).unwrap();

        let packet = Packet::parse(&response).unwrap();
        assert!(!packet.header.query);
        assert!(packet.header.authoritative);
        assert_eq!(packet.questions.len(), 0);
        assert_eq!(packet.answers.len(), 4); // PTR, SRV, TXT, A

        let mut instances = std::collections::HashMap::new();
        merge_records_into(
            &mut instances,
            &mut std::collections::HashMap::new(),
            &packet,
        );

        assert_eq!(instances.len(), 1);
        let instance = instances.get(&record.full_instance_name()).unwrap();
        assert_eq!(instance.host.as_deref(), Some("myhost.local"));
        assert_eq!(instance.port, Some(631));
        assert_eq!(instance.txt, record.txt);
        assert_eq!(instance.addresses_v4, record.addresses_v4);
    }

    #[test]
    fn build_response_with_zero_ttl_is_a_goodbye_packet() {
        let record = sample_record();
        let response = build_response(&record, 0).unwrap();
        let packet = Packet::parse(&response).unwrap();
        for answer in &packet.answers {
            assert_eq!(answer.ttl, 0);
        }
    }

    #[test]
    fn merge_records_into_accumulates_across_multiple_packets() {
        let record = sample_record();
        let mut ptr_only = Vec::new();
        let mut ptr_rdata = Vec::new();
        write_name(&mut ptr_rdata, &record.full_instance_name()).unwrap();
        write_record(
            &mut ptr_only,
            &record.service_name(),
            12,
            OTHER_TTL_SECS,
            &ptr_rdata,
        )
        .unwrap();
        let ptr_only_message = build_message(0, 0x8400, (0, &[]), (1, &ptr_only), (0, &[]));
        let ptr_packet = Packet::parse(&ptr_only_message).unwrap();

        let mut instances = std::collections::HashMap::new();
        let mut ptr_ttls = std::collections::HashMap::new();
        merge_records_into(&mut instances, &mut ptr_ttls, &ptr_packet);
        assert_eq!(instances.len(), 1);
        assert!(instances.values().next().unwrap().host.is_none());
        assert_eq!(
            ptr_ttls.get(&record.full_instance_name()),
            Some(&OTHER_TTL_SECS)
        );

        let full = build_response(&record, OTHER_TTL_SECS).unwrap();
        let full_packet = Packet::parse(&full).unwrap();
        merge_records_into(&mut instances, &mut ptr_ttls, &full_packet);
        assert_eq!(instances.len(), 1);
        assert!(instances.values().next().unwrap().host.is_some());
    }

    #[test]
    fn merge_records_into_caps_the_number_of_tracked_instances() {
        let mut answers = Vec::new();
        let mut answer_count: u16 = 0;
        for i in 0..(MAX_TRACKED_INSTANCES + 1) {
            let mut ptr_rdata = Vec::new();
            write_name(&mut ptr_rdata, &format!("instance-{i}._flood._tcp.local")).unwrap();
            write_record(
                &mut answers,
                "_flood._tcp.local",
                12,
                OTHER_TTL_SECS,
                &ptr_rdata,
            )
            .unwrap();
            answer_count += 1;
        }
        let message = build_message(0, 0x8400, (0, &[]), (answer_count, &answers), (0, &[]));
        let packet = Packet::parse(&message).unwrap();

        let mut instances = std::collections::HashMap::new();
        merge_records_into(
            &mut instances,
            &mut std::collections::HashMap::new(),
            &packet,
        );

        assert_eq!(instances.len(), MAX_TRACKED_INSTANCES);
    }

    #[test]
    fn merge_records_into_caps_addresses_per_instance() {
        let record = sample_record();
        let mut instances = std::collections::HashMap::new();

        // First establish the instance -> host link via an SRV record.
        let mut srv_only = Vec::new();
        let mut srv_rdata = Vec::new();
        srv_rdata.extend_from_slice(&0u16.to_be_bytes());
        srv_rdata.extend_from_slice(&0u16.to_be_bytes());
        srv_rdata.extend_from_slice(&record.port.to_be_bytes());
        write_name(&mut srv_rdata, &record.host).unwrap();
        write_record(
            &mut srv_only,
            &record.full_instance_name(),
            33,
            HOST_TTL_SECS,
            &srv_rdata,
        )
        .unwrap();
        let srv_message = build_message(0, 0x8400, (0, &[]), (1, &srv_only), (0, &[]));
        merge_records_into(
            &mut instances,
            &mut std::collections::HashMap::new(),
            &Packet::parse(&srv_message).unwrap(),
        );

        // More distinct A records than the cap, across separate calls
        // (as if from separate packets within one browse() timeout).
        for i in 0..(MAX_ADDRESSES_PER_INSTANCE + 5) {
            let mut a_only = Vec::new();
            let ip = Ipv4Addr::from(u32::from(Ipv4Addr::new(10, 0, 0, 0)) + i as u32);
            write_record(&mut a_only, &record.host, 1, HOST_TTL_SECS, &ip.octets()).unwrap();
            let message = build_message(0, 0x8400, (0, &[]), (1, &a_only), (0, &[]));
            merge_records_into(
                &mut instances,
                &mut std::collections::HashMap::new(),
                &Packet::parse(&message).unwrap(),
            );
        }

        let instance = instances.get(&record.full_instance_name()).unwrap();
        assert_eq!(instance.addresses_v4.len(), MAX_ADDRESSES_PER_INSTANCE);
    }
}
