//! DNS-SD (RFC 6763) service records: the data model
//! ([`ServiceInstance`] for what [`crate::browse()`] discovers,
//! [`ServiceRecord`] for what [`crate::responder`] advertises), and the
//! wire encoding/decoding underneath both.
//!
//! Decoding uses `net_dns`; encoding is hand-rolled here. A record's own
//! NAME field (and a question's QNAME) is compressed against every name
//! already written earlier in the same message (`NameCompressor`, RFC 1035 §4.1.4) — names embedded inside
//! rdata (a PTR's or SRV's target) are not, staying self-contained via
//! plain `write_name` instead. See `NameCompressor`'s doc for why.

use std::net::{Ipv4Addr, Ipv6Addr};

use net_dns::{Packet, RData, ResourceRecord};

use crate::error::MdnsError;

/// Per RFC 6762 §10: a host-bound record (A/AAAA/SRV, or a PTR naming a
/// host) SHOULD use a 120s TTL — more likely to go stale (DHCP lease,
/// network change). Everything else (PTR enumerating instances, TXT
/// metadata) SHOULD use 75 minutes.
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
        format!(
            "{}.{}",
            self.service_type.trim_end_matches('.'),
            self.domain.trim_end_matches('.')
        )
    }

    /// The full instance name, e.g. `"My Printer._ipp._tcp.local"`.
    pub fn full_instance_name(&self) -> String {
        format!(
            "{}.{}.{}",
            self.instance_name,
            self.service_type.trim_end_matches('.'),
            self.domain.trim_end_matches('.')
        )
    }

    /// Splits the full instance name into DNS labels while keeping
    /// `instance_name` as a single literal label (RFC 6763 §4.1.1 allows
    /// dots in instance names, e.g. `"Node v1.2"`).
    pub(crate) fn full_instance_labels(&self) -> Vec<&str> {
        let mut labels = Vec::with_capacity(4);
        labels.push(self.instance_name.as_str());
        labels.extend(self.service_type.trim_end_matches('.').split('.'));
        labels.extend(self.domain.trim_end_matches('.').split('.'));
        labels
    }
}

/// Writes `name` as length-prefixed labels terminated by a zero byte —
/// no compression; use [`NameCompressor::write`] where that's wanted
/// (see the module docs for which names go through which). Errors on
/// anything that can't be represented on the wire: an empty name, a
/// label over 63 bytes, or a total encoded length over 255 bytes
/// (RFC 1035 §3.1).
pub(crate) fn names_equal(a: &str, b: &str) -> bool {
    a.trim_end_matches('.')
        .eq_ignore_ascii_case(b.trim_end_matches('.'))
}

pub(crate) fn normalize_name(name: &str) -> String {
    name.trim_end_matches('.').to_ascii_lowercase()
}

pub(crate) fn write_name(buf: &mut Vec<u8>, name: &str) -> Result<(), MdnsError> {
    let trimmed = name.strip_suffix('.').unwrap_or(name);
    if trimmed.is_empty() {
        return Err(MdnsError::InvalidName(trimmed.to_string()));
    }
    let labels: Vec<&str> = trimmed.split('.').collect();
    write_labels(buf, &labels, trimmed)
}

pub(crate) fn write_labels(
    buf: &mut Vec<u8>,
    labels: &[&str],
    display: &str,
) -> Result<(), MdnsError> {
    if labels.is_empty() {
        return Err(MdnsError::InvalidName(display.to_string()));
    }
    let mut encoded_len = 1usize; // the terminating zero byte
    for label in labels {
        if label.is_empty() || label.len() > 63 {
            return Err(MdnsError::InvalidName(display.to_string()));
        }
        encoded_len += label.len() + 1;
    }
    if encoded_len > 255 {
        return Err(MdnsError::InvalidName(display.to_string()));
    }
    for label in labels {
        buf.push(label.len() as u8);
        buf.extend_from_slice(label.as_bytes());
    }
    buf.push(0);
    Ok(())
}

/// Caps a compression pointer's representable offset (RFC 1035 §4.1.4:
/// the top two bits of a 16-bit pointer are the `11` tag, leaving 14
/// bits for the offset). Every message this crate builds is far smaller
/// than this in practice; the check exists so a hypothetically huge
/// message degrades to uncompressed names past this point rather than
/// silently emitting a corrupt pointer.
const MAX_COMPRESSION_OFFSET: u16 = 0x3FFF;
const COMPRESSION_POINTER_TAG: u16 = 0xC000;

/// Tracks where each domain name (or name suffix) has already been
/// written into one message under construction, so a later occurrence
/// can point back to it (RFC 1035 §4.1.4) instead of repeating the
/// labels — e.g. [`build_response`]'s SRV and TXT records share the
/// exact same instance name.
///
/// One compressor is scoped to exactly one message: pointers are only
/// valid within the message that defines the offset they reference, so
/// [`build_response`]/[`build_query`]/[`build_probe_query`] each start a
/// fresh one. Only a resource record's own NAME field (and a question's
/// QNAME) goes through this — not names embedded inside rdata (a PTR's
/// or SRV's target), which stay self-contained via the plain
/// [`write_name`] so their bytes don't depend on where they end up
/// embedded (needed by [`compare_record_sets`]'s byte-equality checks).
/// RFC 6762 §18.14 allows compressing those too; skipping it only costs
/// a few extra bytes on the wire, never correctness.
pub(crate) struct NameCompressor {
    // Keyed by the remaining labels' lowercase, dot-joined bytes (DNS
    // names compare case-insensitively) — not the original-case name,
    // so "Host.local" and "host.local" still share one entry.
    offsets: std::collections::HashMap<String, u16>,
}

impl NameCompressor {
    pub(crate) fn new() -> Self {
        Self {
            offsets: std::collections::HashMap::new(),
        }
    }

    /// Writes `name` into `buf`: literal labels up to the longest
    /// already-written suffix, if any, then a 2-byte pointer to it
    /// instead of repeating and re-terminating those labels. Records
    /// every newly-written suffix's offset for later names to point
    /// back to. Same validation as [`write_name`] (empty name, label
    /// length, total encoded length) — compression only changes what
    /// ends up on the wire, not what's a legal name.
    fn write(&mut self, buf: &mut Vec<u8>, name: &str) -> Result<(), MdnsError> {
        let trimmed = name.strip_suffix('.').unwrap_or(name);
        if trimmed.is_empty() {
            return Err(MdnsError::InvalidName(trimmed.to_string()));
        }
        let labels: Vec<&str> = trimmed.split('.').collect();
        self.write_labels(buf, &labels, trimmed)
    }

    fn write_labels(
        &mut self,
        buf: &mut Vec<u8>,
        labels: &[&str],
        display: &str,
    ) -> Result<(), MdnsError> {
        if labels.is_empty() {
            return Err(MdnsError::InvalidName(display.to_string()));
        }
        let mut encoded_len = 1usize; // the terminating zero byte, or what a pointer replaces
        for label in labels {
            if label.is_empty() || label.len() > 63 {
                return Err(MdnsError::InvalidName(display.to_string()));
            }
            encoded_len += label.len() + 1;
        }
        if encoded_len > 255 {
            return Err(MdnsError::InvalidName(display.to_string()));
        }

        // Longest already-written suffix: checking from the whole name
        // down, so the first hit found is already the longest one.
        let mut pointer_target = None;
        let mut literal_labels = labels.len();
        for (i, _) in labels.iter().enumerate() {
            let suffix = suffix_key(labels, i);
            if let Some(&offset) = self.offsets.get(&suffix) {
                pointer_target = Some(offset);
                literal_labels = i;
                break;
            }
        }

        for (i, &label) in labels.iter().enumerate().take(literal_labels) {
            if let Ok(offset) = u16::try_from(buf.len())
                && offset <= MAX_COMPRESSION_OFFSET
            {
                self.offsets.entry(suffix_key(labels, i)).or_insert(offset);
            }
            buf.push(label.len() as u8);
            buf.extend_from_slice(label.as_bytes());
        }

        match pointer_target {
            Some(offset) => {
                buf.extend_from_slice(&(COMPRESSION_POINTER_TAG | offset).to_be_bytes())
            }
            None => buf.push(0),
        }
        Ok(())
    }
}

/// `labels[start..]`, lowercased and dot-joined — [`NameCompressor`]'s
/// lookup key for one name suffix.
fn suffix_key(labels: &[&str], start: usize) -> String {
    labels
        .get(start..)
        .expect("start is always a valid index into labels, produced by iterating it")
        .join(".")
        .to_ascii_lowercase()
}

/// Encodes `entries` as RFC 6763 §6.1 TXT rdata: each entry as a
/// length-prefixed `key` or `key=value` string. Empty `entries` encodes
/// as the spec's "no data" convention: a single zero-length string.
/// Errors if a `key` violates [`TxtEntry`]'s invariant (non-empty, no
/// `=`) — the type's fields are public so that invariant isn't enforced
/// at construction, so this is the one place it's actually checked.
pub(crate) fn encode_txt(entries: &[TxtEntry]) -> Result<Vec<u8>, MdnsError> {
    if entries.is_empty() {
        return Ok(vec![0]);
    }
    let mut out = Vec::new();
    for entry in entries {
        if entry.key.is_empty()
            || !entry
                .key
                .bytes()
                .all(|b| (0x20..=0x7E).contains(&b) && b != b'=')
        {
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
fn decode_txt(record: &net_dns::Txt) -> Vec<TxtEntry> {
    record
        .iter()
        .filter(|chunk| !chunk.is_empty())
        .filter_map(|chunk| match chunk.iter().position(|&b| b == b'=') {
            // RFC 6763 §6.4: strings beginning with `=` have an empty key and MUST be ignored.
            Some(0) => None,
            Some(eq) => {
                let key = chunk
                    .get(..eq)
                    .expect("eq came from position() over this same chunk, so ..eq is in bounds");
                let value = chunk.get(eq + 1..).expect(
                    "eq came from position() over this same chunk, so eq + 1.. is in bounds",
                );
                Some(TxtEntry {
                    key: String::from_utf8_lossy(key).into_owned(),
                    value: Some(value.to_vec()),
                })
            }
            None => Some(TxtEntry::flag(String::from_utf8_lossy(chunk).into_owned())),
        })
        .collect()
}

/// Appends one resource record (name, type, class with the mDNS
/// cache-flush bit, TTL, and length-prefixed rdata) to `buf`, writing
/// `name` through `names` so it can share a compression pointer with an
/// identical/suffix-matching name already written earlier in the same
/// message.
pub(crate) fn write_record(
    buf: &mut Vec<u8>,
    names: &mut NameCompressor,
    name: &str,
    rtype: u16,
    cache_flush: bool,
    ttl_secs: u32,
    rdata: &[u8],
) -> Result<(), MdnsError> {
    names.write(buf, name)?;
    write_record_body(buf, name, rtype, cache_flush, ttl_secs, rdata)
}

fn write_record_body(
    buf: &mut Vec<u8>,
    display: &str,
    rtype: u16,
    cache_flush: bool,
    ttl_secs: u32,
    rdata: &[u8],
) -> Result<(), MdnsError> {
    buf.extend_from_slice(&rtype.to_be_bytes());
    let rrclass: u16 = if cache_flush { 0x8001 } else { 0x0001 };
    buf.extend_from_slice(&rrclass.to_be_bytes());
    buf.extend_from_slice(&ttl_secs.to_be_bytes());
    let rdlen: u16 = rdata
        .len()
        .try_into()
        .map_err(|_| MdnsError::MessageTooLarge(display.to_string()))?;
    buf.extend_from_slice(&rdlen.to_be_bytes());
    buf.extend_from_slice(rdata);
    Ok(())
}

/// Builds an mDNS response (header `QR`+`AA` set, no questions per RFC
/// 6762 §6, one resource record per answer) for `record`: PTR (service
/// enumeration), SRV, TXT, and one A/AAAA per advertised address.
/// `ttl_secs` is [`OTHER_TTL_SECS`] normally, or `0` for a "goodbye"
/// packet (RFC 6762 §10.1) — host-bound records (SRV/A/AAAA) use
/// [`HOST_TTL_SECS`], or `0` too when `ttl_secs` is `0`.
pub(crate) fn build_response(record: &ServiceRecord, ttl_secs: u32) -> Result<Vec<u8>, MdnsError> {
    build_response_inner(record, 0, &[], ttl_secs, true)
}

/// Builds an RFC 6762 §6.7 legacy unicast response (for queries from a
/// source port other than 5353): echoes the query `id` and `questions`
/// section, clears the cache-flush bit, and caps TTLs to 10 seconds.
pub(crate) fn build_legacy_response(
    record: &ServiceRecord,
    id: u16,
    questions: &[net_dns::Question],
    ttl_secs: u32,
) -> Result<Vec<u8>, MdnsError> {
    build_response_inner(record, id, questions, ttl_secs.min(10), false)
}

fn build_response_inner(
    record: &ServiceRecord,
    id: u16,
    questions: &[net_dns::Question],
    ttl_secs: u32,
    cache_flush: bool,
) -> Result<Vec<u8>, MdnsError> {
    let host_ttl = if ttl_secs == 0 {
        0
    } else if cache_flush {
        HOST_TTL_SECS
    } else {
        ttl_secs
    };
    let service_name = record.service_name();
    let instance_name = record.full_instance_name();
    let instance_labels = record.full_instance_labels();

    let qdcount: u16 = questions
        .len()
        .try_into()
        .map_err(|_| MdnsError::MessageTooLarge(instance_name.clone()))?;
    let answer_count: u16 = (3 + record.addresses_v4.len() + record.addresses_v6.len())
        .try_into()
        .map_err(|_| MdnsError::MessageTooLarge(instance_name.clone()))?;

    let mut buf = Vec::new();
    write_header_with_id(&mut buf, id, 0x8400, qdcount, answer_count, 0);
    let mut names = NameCompressor::new();

    for q in questions {
        let qname = q.qname.to_string();
        names.write(&mut buf, &qname)?;
        buf.extend_from_slice(&q.qtype.0.to_be_bytes());
        buf.extend_from_slice(&q.qclass.0.to_be_bytes());
    }

    write_record(
        &mut buf,
        &mut names,
        &service_name,
        12, /* PTR */
        false,
        ttl_secs,
        &ptr_rdata_labels(&instance_labels, &instance_name)?,
    )?;

    names.write_labels(&mut buf, &instance_labels, &instance_name)?;
    write_record_body(
        &mut buf,
        &instance_name,
        33, /* SRV */
        cache_flush,
        host_ttl,
        &srv_rdata(record)?,
    )?;

    let txt_rdata = encode_txt(&record.txt)?;
    names.write_labels(&mut buf, &instance_labels, &instance_name)?;
    write_record_body(
        &mut buf,
        &instance_name,
        16, /* TXT */
        cache_flush,
        ttl_secs,
        &txt_rdata,
    )?;

    write_address_records(&mut buf, &mut names, record, host_ttl, cache_flush)?;

    Ok(buf)
}

/// Writes one A record per `record.addresses_v4` and one AAAA per
/// `record.addresses_v6`, all under `record.host`.
fn write_address_records(
    buf: &mut Vec<u8>,
    names: &mut NameCompressor,
    record: &ServiceRecord,
    host_ttl: u32,
    cache_flush: bool,
) -> Result<(), MdnsError> {
    for addr in &record.addresses_v4 {
        write_record(
            buf,
            names,
            &record.host,
            1, /* A */
            cache_flush,
            host_ttl,
            &addr.octets(),
        )?;
    }
    for addr in &record.addresses_v6 {
        write_record(
            buf,
            names,
            &record.host,
            28, /* AAAA */
            cache_flush,
            host_ttl,
            &addr.octets(),
        )?;
    }
    Ok(())
}

/// The PTR rdata for `instance_name`: its own name, encoded the same as
/// any other DNS name.
fn ptr_rdata(instance_name: &str) -> Result<Vec<u8>, MdnsError> {
    let mut rdata = Vec::new();
    write_name(&mut rdata, instance_name)?;
    Ok(rdata)
}

fn ptr_rdata_labels(labels: &[&str], display: &str) -> Result<Vec<u8>, MdnsError> {
    let mut rdata = Vec::new();
    write_labels(&mut rdata, labels, display)?;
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
    let mut buf = Vec::new();
    write_header(&mut buf, 0x0000, 1, 0, 0);
    NameCompressor::new().write(&mut buf, service_name)?;
    buf.extend_from_slice(&12u16.to_be_bytes()); // QTYPE PTR
    buf.extend_from_slice(&1u16.to_be_bytes()); // QCLASS IN, unicast-response bit clear
    Ok(buf)
}

/// Builds an RFC 6762 §8.1 probe query (`QTYPE ANY`) for `name`, used by
/// [`crate::responder`] to check whether another host already answers
/// for it before claiming it. Sent as an ordinary multicast question,
/// same as [`build_query`] — probing doesn't use the QU bit. `proposed`
/// populates the Authority Section with the rdata this host would use
/// (RFC 6762 §8.2), letting a simultaneously-probing host tiebreak
/// against it instead of both sides going unanswered.
pub(crate) fn build_probe_query(
    name: &str,
    proposed: &[ProposedRecord],
) -> Result<Vec<u8>, MdnsError> {
    let trimmed = name.strip_suffix('.').unwrap_or(name);
    if trimmed.is_empty() {
        return Err(MdnsError::InvalidName(name.to_string()));
    }
    let labels: Vec<&str> = trimmed.split('.').collect();
    build_probe_query_labels(&labels, trimmed, proposed)
}

pub(crate) fn build_probe_query_for_records(
    records: &[ServiceRecord],
    name: &str,
    proposed: &[ProposedRecord],
) -> Result<Vec<u8>, MdnsError> {
    if let Some(rec) = records
        .iter()
        .find(|r| names_equal(&r.full_instance_name(), name))
    {
        let labels = rec.full_instance_labels();
        return build_probe_query_labels(&labels, &rec.full_instance_name(), proposed);
    }
    build_probe_query(name, proposed)
}

fn build_probe_query_labels(
    labels: &[&str],
    display: &str,
    proposed: &[ProposedRecord],
) -> Result<Vec<u8>, MdnsError> {
    let nscount: u16 = proposed
        .len()
        .try_into()
        .map_err(|_| MdnsError::MessageTooLarge(display.to_string()))?;

    let mut buf = Vec::new();
    write_header(&mut buf, 0x0000, 1, 0, nscount);
    let mut names = NameCompressor::new();
    names.write_labels(&mut buf, labels, display)?;
    buf.extend_from_slice(&255u16.to_be_bytes()); // QTYPE ANY
    buf.extend_from_slice(&1u16.to_be_bytes()); // QCLASS IN, unicast-response bit clear

    // Every authority record here names the same `name` (RFC 6762
    // §8.2's Authority Section proposes records for the one name being
    // probed), so every one past the first compresses down to a 2-byte
    // pointer.
    for record in proposed {
        names.write_labels(&mut buf, labels, display)?;
        write_record_body(
            &mut buf,
            display,
            record.rrtype,
            false,
            record.ttl,
            &record.rdata,
        )?;
    }
    Ok(buf)
}

/// Writes a message header's first 10 bytes — ID (always `0`, per RFC
/// 6762 §18.3/18.4) through `nscount`, leaving `qdcount`/`ancount`/
/// `nscount` for the caller since [`build_response`]/[`build_query`]/
/// [`build_probe_query`] each know theirs upfront. `ARCOUNT` is always
/// `0` (nothing this crate builds populates it).
fn write_header(buf: &mut Vec<u8>, flags: u16, qdcount: u16, ancount: u16, nscount: u16) {
    write_header_with_id(buf, 0, flags, qdcount, ancount, nscount);
}

fn write_header_with_id(
    buf: &mut Vec<u8>,
    id: u16,
    flags: u16,
    qdcount: u16,
    ancount: u16,
    nscount: u16,
) {
    buf.extend_from_slice(&id.to_be_bytes());
    buf.extend_from_slice(&flags.to_be_bytes());
    buf.extend_from_slice(&qdcount.to_be_bytes());
    buf.extend_from_slice(&ancount.to_be_bytes());
    buf.extend_from_slice(&nscount.to_be_bytes());
    buf.extend_from_slice(&0u16.to_be_bytes()); // ARCOUNT
}

/// Assembles a full DNS message: a 12-byte header, then the
/// already-encoded questions/answers/nameservers (Authority Section)
/// bytes in order — each a `(count, bytes)` pair of however many
/// complete records `count` claims. `ARCOUNT` is always 0 (nothing this
/// crate builds populates it); per RFC 6762 §18.3/18.4 the ID is always
/// 0 too.
///
/// Test-only: [`build_response`]/[`build_query`]/[`build_probe_query`]
/// write straight into one buffer via [`write_header`] instead, since
/// compression pointers need to know each record's real final offset —
/// this helper's separately-built section buffers can't express that.
/// Kept for tests that hand-assemble a message from raw section bytes.
#[cfg(test)]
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

/// One record a host proposes for a given name, in canonical wire rdata
/// form — enough to run RFC 6762 §8.2/§8.2.1's tiebreak comparison, and
/// to write into a probe's Authority Section via [`build_probe_query`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ProposedRecord {
    pub rrtype: u16,
    pub rrclass: u16,
    pub ttl: u32,
    pub rdata: Vec<u8>,
}

/// Every record `records` would advertise under exactly `name` — SRV and
/// TXT for an instance name, A/AAAA (deduplicated) for a host name — as
/// [`ProposedRecord`]s for [`build_probe_query`] or
/// [`compare_record_sets`]. A service type (PTR's own name) never
/// matches: [`crate::responder`]'s `claimed_names` excludes it, so
/// nothing here ever probes for it.
pub(crate) fn proposed_records_for(
    records: &[ServiceRecord],
    name: &str,
) -> Result<Vec<ProposedRecord>, MdnsError> {
    let mut proposed: Vec<ProposedRecord> = Vec::new();
    for record in records {
        if names_equal(name, &record.full_instance_name()) {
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
        if names_equal(name, &record.host) {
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

/// Appends an A/AAAA [`ProposedRecord`] for `rdata` unless already
/// present — several [`ServiceRecord`]s can share one `host`, and a
/// probe shouldn't propose the same address twice.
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

/// Reconstructs a [`ProposedRecord`] from a decoded incoming resource
/// record — the counterpart to [`proposed_records_for`] for a record
/// another host sent, so both sides of an RFC 6762 §8.2 tiebreak compare
/// rdata built the same way. `None` for a type this crate never
/// advertises itself (PTR aside — see [`proposed_records_for`]'s docs):
/// nothing of ours to compare it against, so it can't join a tiebreak.
pub(crate) fn proposed_record_from_rdata(rr: &ResourceRecord) -> Option<ProposedRecord> {
    let (rrtype, rdata) = match &rr.data {
        RData::PTR(ptr) => (12u16, ptr_rdata(&ptr.to_string()).ok()?),
        RData::SRV(srv) => {
            let mut rdata = Vec::new();
            rdata.extend_from_slice(&srv.priority.to_be_bytes());
            rdata.extend_from_slice(&srv.weight.to_be_bytes());
            rdata.extend_from_slice(&srv.port.to_be_bytes());
            write_name(&mut rdata, &srv.target.to_string()).ok()?;
            (33u16, rdata)
        }
        RData::TXT(txt) => {
            let mut rdata = Vec::new();
            let mut count = 0usize;
            for chunk in txt.iter() {
                let len = u8::try_from(chunk.len()).ok()?;
                rdata.push(len);
                rdata.extend_from_slice(chunk);
                count += 1;
            }
            if count == 0 {
                rdata.push(0);
            }
            (16u16, rdata)
        }
        RData::A(a) => (1u16, a.octets().to_vec()),
        RData::AAAA(aaaa) => (28u16, aaaa.octets().to_vec()),
        _ => return None,
    };
    Some(ProposedRecord {
        rrtype,
        rrclass: rr.cls.0,
        ttl: rr.ttl,
        rdata,
    })
}

/// RFC 6762 §8.2/§8.2.1's simultaneous-probe tiebreak: sorts `ours` and
/// `theirs` by (class, rrtype, rdata) ascending (the RFC's own sort key),
/// then compares pairwise, returning the first difference.
/// `Ordering::Greater` means `ours` wins (they defer); `Less` means we
/// defer; `Equal` means identical proposals — the RFC's "no conflict"
/// case (e.g. two redundant responders configured alike).
///
/// `Vec<u8>`'s `Ord` already matches the RFC's rdata rule: unsigned
/// octet comparison (the RFC calls out that a signed comparison is
/// wrong), and a shorter-but-matching prefix counts as earlier — exactly
/// how comparing Rust slices already behaves.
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
/// tracks across its timeout window — a flood of PTR records can't grow
/// the map without bound. At capacity, [`merge_records_into`] still
/// updates already-tracked instances; it just stops creating new ones.
/// Generous: a real segment rarely advertises more than a few hundred.
const MAX_TRACKED_INSTANCES: usize = 4096;

/// Caps how many addresses [`merge_records_into`] attaches to one
/// instance — a responder sending many (possibly fabricated) A/AAAA
/// records for the same hostname can't grow the list without bound.
const MAX_ADDRESSES_PER_INSTANCE: usize = 64;

const MAX_HOST_CACHE: usize = 256;

/// Persistent cross-packet hostname -> `(v4, v6)` address cache used by
/// `browse()` and `Browser` so `A`/`AAAA` records arriving before an
/// `SRV` record still attach once the `SRV` arrives, and cache-flush
/// replacements honor RFC 6762 §10.2's 1-second burst window.
#[derive(Default)]
pub(crate) struct HostAddressCache {
    entries: std::collections::HashMap<String, CachedHostAddresses>,
}

impl HostAddressCache {
    /// Removes expired addresses and drops hosts with no remaining addresses.
    pub(crate) fn sweep_expired(&mut self, now: std::time::Instant) {
        self.entries.retain(|_, entry| {
            entry.v4.retain(|c| c.expires_at > now);
            entry.v6.retain(|c| c.expires_at > now);
            !entry.v4.is_empty() || !entry.v6.is_empty()
        });
    }

    fn evict_one_if_full(&mut self) {
        if self.entries.len() < MAX_HOST_CACHE {
            return;
        }
        let victim = self
            .entries
            .iter()
            .filter_map(|(host, entry)| {
                let earliest = entry
                    .v4
                    .iter()
                    .map(|c| c.expires_at)
                    .chain(entry.v6.iter().map(|c| c.expires_at))
                    .min()?;
                Some((host.clone(), earliest))
            })
            .min_by_key(|(_, earliest)| *earliest)
            .map(|(host, _)| host);
        if let Some(host) = victim {
            self.entries.remove(&host);
        }
    }
}

#[derive(Clone, Copy)]
struct CachedAddr<A> {
    addr: A,
    seen_at: std::time::Instant,
    expires_at: std::time::Instant,
}

#[derive(Default)]
struct CachedHostAddresses {
    v4: Vec<CachedAddr<Ipv4Addr>>,
    v6: Vec<CachedAddr<Ipv6Addr>>,
}

/// Each collected address paired with its own record's TTL and
/// RFC 6762 §10.2 cache-flush bit.
type AddressMap<A> = std::collections::HashMap<String, Vec<(A, u32, bool)>>;

/// RFC 2181 §8: TTL values with the most-significant bit set MUST be
/// treated as 0.
pub(crate) fn sanitize_ttl(ttl: u32) -> u32 {
    if ttl > 0x7FFF_FFFF { 0 } else { ttl }
}

/// Scans a parsed mDNS/DNS message's answer and additional sections for
/// DNS-SD records, folding them into `instances` (keyed by instance
/// name) — used by [`crate::browse`] to accumulate discoveries within
/// its timeout window, and by [`crate::browse::Browser`] to maintain a
/// live set. `instance_ttls` records each PTR/SRV/TXT record's own TTL
/// (RFC 6762 §10.1: 0 means "goodbye") keyed by instance name — any of
/// the three is evidence the instance is alive, so one seen only via a
/// bare SRV/TXT still gets tracked expiry, same as via PTR. A record
/// touching the same instance twice in one packet just overwrites the
/// TTL (always equal in a real response, so it doesn't matter which
/// "wins"). [`crate::browse`]'s one-shot use has a fixed timeout instead
/// and passes a scratch map it discards afterward. An instance
/// [`MAX_TRACKED_INSTANCES`] turned away is turned away from
/// `instance_ttls` too (see [`collect_records`]) — `Browser` feeds this
/// straight into its own persistent expiry/re-query maps, so leaving a
/// name in `instance_ttls` uncapped would let it grow those without
/// bound even while `instances` itself stayed capped. A/AAAA records are
/// handled separately by [`attach_addresses`]: an ordinary one attaches to
/// every instance sharing its `host`, while one with TTL 0 (RFC 6762
/// §10.1 goodbye) removes that specific address instead — independent of
/// whether the instance itself is being withdrawn via its PTR/SRV/TXT.
#[cfg(any(test, fuzzing))]
pub(crate) fn merge_records_into(
    instances: &mut std::collections::HashMap<String, ServiceInstance>,
    instance_ttls: &mut std::collections::HashMap<String, u32>,
    packet: &Packet,
) {
    merge_records_for_service(instances, instance_ttls, packet, None);
}

#[cfg(any(test, fuzzing))]
pub(crate) fn merge_records_for_service(
    instances: &mut std::collections::HashMap<String, ServiceInstance>,
    instance_ttls: &mut std::collections::HashMap<String, u32>,
    packet: &Packet,
    service_filter: Option<&str>,
) {
    merge_records_with_cache(
        instances,
        instance_ttls,
        None,
        None,
        None,
        packet,
        service_filter,
    );
}

pub(crate) fn merge_records_with_cache(
    instances: &mut std::collections::HashMap<String, ServiceInstance>,
    instance_ttls: &mut std::collections::HashMap<String, u32>,
    srv_ttls: Option<&mut std::collections::HashMap<String, u32>>,
    mut host_cache: Option<&mut HostAddressCache>,
    now: Option<std::time::Instant>,
    packet: &Packet,
    service_filter: Option<&str>,
) {
    let (addresses_v4, addresses_v6) =
        collect_records(instances, instance_ttls, srv_ttls, packet, service_filter);
    if let (Some(cache), Some(ts)) = (host_cache.as_deref_mut(), now) {
        update_host_cache(cache, &addresses_v4, &addresses_v6, ts);
    }
    attach_addresses(
        instances,
        &addresses_v4,
        &addresses_v6,
        host_cache.as_deref(),
    );
}

/// Fuzz-only entry point for `merge_records_into` and
/// `merge_records_for_service`, which `fuzz/`'s external `cargo fuzz`
/// build can't otherwise reach (`pub(crate)`, not `pub`).
#[cfg(fuzzing)]
#[doc(hidden)]
pub fn fuzz_merge_records_into(
    instances: &mut std::collections::HashMap<String, ServiceInstance>,
    instance_ttls: &mut std::collections::HashMap<String, u32>,
    packet: &Packet,
) {
    merge_records_into(instances, instance_ttls, packet);
}

/// Fuzz-only entry point for service-filtered record merging.
#[cfg(fuzzing)]
#[doc(hidden)]
pub fn fuzz_merge_records_for_service(
    instances: &mut std::collections::HashMap<String, ServiceInstance>,
    instance_ttls: &mut std::collections::HashMap<String, u32>,
    packet: &Packet,
    service_filter: &str,
) {
    merge_records_for_service(instances, instance_ttls, packet, Some(service_filter));
}

/// First pass over `packet`'s records: creates/updates instances from
/// PTR/SRV/TXT answers (capped at [`MAX_TRACKED_INSTANCES`]), and
/// collects A/AAAA addresses by hostname for [`attach_addresses`] — a
/// record's name may not match any instance's `host` yet if the linking
/// SRV hasn't been seen. `instance_ttls` only gets an entry when
/// [`touch_instance`] actually returns one — a name the cap turned away
/// records no TTL either, so it can't grow a caller's expiry tracking
/// (e.g. [`crate::browse::Browser`]'s) past the same cap.
fn record_instance_ttl(
    instance_ttls: &mut std::collections::HashMap<String, u32>,
    key: String,
    ttl: u32,
) {
    instance_ttls
        .entry(key)
        .and_modify(|existing| {
            if ttl == 0 || *existing == 0 {
                *existing = 0;
            } else {
                *existing = (*existing).min(ttl);
            }
        })
        .or_insert(ttl);
}

fn instance_matches_service(instance_name: &str, service_filter: Option<&str>) -> bool {
    let Some(svc) = service_filter else {
        return true;
    };
    let inst_norm = normalize_name(instance_name);
    let svc_norm = normalize_name(svc);
    inst_norm.len() > svc_norm.len() + 1
        && inst_norm.ends_with(&svc_norm)
        && inst_norm
            .as_bytes()
            .get(inst_norm.len() - svc_norm.len() - 1)
            == Some(&b'.')
}

fn collect_records(
    instances: &mut std::collections::HashMap<String, ServiceInstance>,
    instance_ttls: &mut std::collections::HashMap<String, u32>,
    mut srv_ttls: Option<&mut std::collections::HashMap<String, u32>>,
    packet: &Packet,
    service_filter: Option<&str>,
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
            name,
            data,
            ttl,
            multicast_unique,
            ..
        } = record;
        let ttl = sanitize_ttl(*ttl);
        match data {
            RData::PTR(ptr) => {
                if let Some(svc) = service_filter
                    && !names_equal(&name.to_string(), svc)
                {
                    continue;
                }
                let display_name = ptr.to_string();
                let key = normalize_name(&display_name);
                if ttl == 0 {
                    if instances.contains_key(&key) {
                        record_instance_ttl(instance_ttls, key, 0);
                    }
                } else if touch_instance(instances, key.clone(), display_name).is_some() {
                    record_instance_ttl(instance_ttls, key, ttl);
                }
            }
            RData::SRV(srv) => {
                let display_name = name.to_string();
                let key = normalize_name(&display_name);
                if !instances.contains_key(&key)
                    && !instance_matches_service(&display_name, service_filter)
                {
                    continue;
                }
                if ttl == 0 {
                    if instances.contains_key(&key) {
                        record_instance_ttl(instance_ttls, key.clone(), 0);
                        if let Some(st) = srv_ttls.as_deref_mut() {
                            record_instance_ttl(st, key, 0);
                        }
                    }
                } else if let Some(entry) = touch_instance(instances, key.clone(), display_name) {
                    let new_host = srv.target.to_string();
                    if entry
                        .host
                        .as_deref()
                        .is_some_and(|old| !names_equal(old, &new_host))
                    {
                        entry.addresses_v4.clear();
                        entry.addresses_v6.clear();
                    }
                    entry.host = Some(new_host);
                    entry.port = Some(srv.port);
                    record_instance_ttl(instance_ttls, key.clone(), ttl);
                    if let Some(st) = srv_ttls.as_deref_mut() {
                        record_instance_ttl(st, key, ttl);
                    }
                }
            }
            RData::TXT(txt) => {
                let display_name = name.to_string();
                let key = normalize_name(&display_name);
                if !instances.contains_key(&key)
                    && !instance_matches_service(&display_name, service_filter)
                {
                    continue;
                }
                if ttl == 0 {
                    if instances.contains_key(&key) {
                        record_instance_ttl(instance_ttls, key, 0);
                    }
                } else if let Some(entry) = touch_instance(instances, key.clone(), display_name) {
                    entry.txt = decode_txt(txt);
                    record_instance_ttl(instance_ttls, key, ttl);
                }
            }
            RData::A(a) => {
                addresses_v4
                    .entry(normalize_name(&name.to_string()))
                    .or_default()
                    .push((*a, ttl, *multicast_unique));
            }
            RData::AAAA(aaaa) => {
                addresses_v6
                    .entry(normalize_name(&name.to_string()))
                    .or_default()
                    .push((*aaaa, ttl, *multicast_unique));
            }
            _ => {}
        }
    }

    (addresses_v4, addresses_v6)
}

/// Looks up (or, if under [`MAX_TRACKED_INSTANCES`], creates)
/// `key`'s entry with `display_name`. Returns `None` only when the map is at
/// capacity and `key` isn't already tracked.
fn touch_instance(
    instances: &mut std::collections::HashMap<String, ServiceInstance>,
    key: String,
    display_name: String,
) -> Option<&mut ServiceInstance> {
    if !instances.contains_key(&key) && instances.len() >= MAX_TRACKED_INSTANCES {
        return None;
    }
    Some(
        instances
            .entry(key)
            .or_insert_with(|| ServiceInstance::empty(display_name)),
    )
}

const CACHE_FLUSH_GRACE: std::time::Duration = std::time::Duration::from_secs(1);

fn update_host_cache(
    cache: &mut HostAddressCache,
    addresses_v4: &AddressMap<Ipv4Addr>,
    addresses_v6: &AddressMap<Ipv6Addr>,
    now: std::time::Instant,
) {
    cache.sweep_expired(now);
    for (host, v4) in addresses_v4 {
        if !cache.entries.contains_key(host) {
            cache.evict_one_if_full();
        }
        let entry = cache.entries.entry(host.clone()).or_default();
        apply_cached_addresses(&mut entry.v4, v4, MAX_ADDRESSES_PER_INSTANCE, now);
    }
    for (host, v6) in addresses_v6 {
        if !cache.entries.contains_key(host) {
            cache.evict_one_if_full();
        }
        let entry = cache.entries.entry(host.clone()).or_default();
        apply_cached_addresses(&mut entry.v6, v6, MAX_ADDRESSES_PER_INSTANCE, now);
    }
    cache
        .entries
        .retain(|_, e| !e.v4.is_empty() || !e.v6.is_empty());
}

fn apply_cached_addresses<A: PartialEq + Copy>(
    existing: &mut Vec<CachedAddr<A>>,
    new: &[(A, u32, bool)],
    cap: usize,
    now: std::time::Instant,
) {
    let mut flushed = false;
    for &(addr, ttl, cache_flush) in new {
        if ttl == 0 {
            existing.retain(|c| c.addr != addr);
            continue;
        }
        if cache_flush && !flushed {
            // RFC 6762 §10.2: delete records received more than 1s earlier.
            existing.retain(|c| now.duration_since(c.seen_at) < CACHE_FLUSH_GRACE);
            flushed = true;
        }
        let Some(expires_at) = now.checked_add(std::time::Duration::from_secs(u64::from(ttl)))
        else {
            continue;
        };
        if let Some(entry) = existing.iter_mut().find(|c| c.addr == addr) {
            entry.seen_at = now;
            entry.expires_at = expires_at;
        } else if existing.len() < cap {
            existing.push(CachedAddr {
                addr,
                seen_at: now,
                expires_at,
            });
        }
    }
}

/// Second pass: applies each collected address (and any cached pre-SRV
/// addresses) to every instance whose `host` matches (case-insensitively).
fn attach_addresses(
    instances: &mut std::collections::HashMap<String, ServiceInstance>,
    addresses_v4: &AddressMap<Ipv4Addr>,
    addresses_v6: &AddressMap<Ipv6Addr>,
    host_cache: Option<&HostAddressCache>,
) {
    for instance in instances.values_mut() {
        let Some(host) = &instance.host else {
            continue;
        };
        let host_key = normalize_name(host);
        if let Some(cached) = host_cache.and_then(|c| c.entries.get(&host_key)) {
            instance.addresses_v4 = cached.v4.iter().map(|c| c.addr).collect();
            instance.addresses_v6 = cached.v6.iter().map(|c| c.addr).collect();
            continue;
        }
        if let Some(v4) = addresses_v4.get(&host_key) {
            apply_addresses(&mut instance.addresses_v4, v4, MAX_ADDRESSES_PER_INSTANCE);
        }
        if let Some(v6) = addresses_v6.get(&host_key) {
            apply_addresses(&mut instance.addresses_v6, v6, MAX_ADDRESSES_PER_INSTANCE);
        }
    }
}

/// Applies each `(address, ttl, _cache_flush)` entry in `new` to `existing`:
/// TTL 0 removes that address immediately (RFC 6762 §10.1 goodbye); any other
/// TTL appends it unless already present, up to `cap`.
fn apply_addresses<A: PartialEq + Copy>(existing: &mut Vec<A>, new: &[(A, u32, bool)], cap: usize) {
    for &(addr, ttl, _) in new {
        if ttl == 0 {
            existing.retain(|&a| a != addr);
            continue;
        }
        if existing.len() >= cap {
            continue;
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
    fn write_name_round_trips_through_net_dns() {
        let mut buf = Vec::new();
        write_name(&mut buf, "_ipp._tcp.local").unwrap();
        let name = net_dns::Name::parse(&buf, 0).unwrap();
        assert_eq!(name.to_string(), "_ipp._tcp.local");
    }

    #[test]
    fn name_compressor_points_at_an_exact_repeat() {
        let mut buf = Vec::new();
        let mut names = NameCompressor::new();
        names.write(&mut buf, "_ipp._tcp.local").unwrap();
        let first_len = buf.len();

        names.write(&mut buf, "_ipp._tcp.local").unwrap();

        // Nothing but a 2-byte pointer back to offset 0 for the repeat.
        assert_eq!(buf.len(), first_len + 2);
        let pointer_bytes: [u8; 2] = buf
            .get(first_len..first_len + 2)
            .and_then(|s| s.try_into().ok())
            .unwrap();
        assert_eq!(u16::from_be_bytes(pointer_bytes), 0xC000);
    }

    #[test]
    fn name_compressor_points_at_a_matching_suffix() {
        let mut buf = Vec::new();
        let mut names = NameCompressor::new();
        names.write(&mut buf, "_ipp._tcp.local").unwrap(); // recorded at offset 0
        let first_len = buf.len();

        names.write(&mut buf, "My Printer._ipp._tcp.local").unwrap();

        // Only the new "My Printer" label is literal; the rest is a pointer.
        let expected_new_bytes = 1 + "My Printer".len() + 2;
        assert_eq!(buf.len(), first_len + expected_new_bytes);
    }

    #[test]
    fn name_compressor_is_case_insensitive_when_matching_a_suffix() {
        let mut buf = Vec::new();
        let mut names = NameCompressor::new();
        names.write(&mut buf, "_IPP._TCP.local").unwrap();
        let first_len = buf.len();

        names.write(&mut buf, "My Printer._ipp._tcp.LOCAL").unwrap();

        let expected_new_bytes = 1 + "My Printer".len() + 2;
        assert_eq!(buf.len(), first_len + expected_new_bytes);
    }

    #[test]
    fn name_compressor_does_not_compress_across_separate_instances() {
        // Each message starts a fresh compressor (see the type's doc) — two
        // independent messages must not reference each other's offsets.
        let mut buf_a = Vec::new();
        NameCompressor::new()
            .write(&mut buf_a, "_ipp._tcp.local")
            .unwrap();

        let mut buf_b = Vec::new();
        NameCompressor::new()
            .write(&mut buf_b, "_ipp._tcp.local")
            .unwrap();

        assert_eq!(buf_a, buf_b, "a fresh compressor must not carry state over");
    }

    #[test]
    fn build_response_compresses_the_repeated_instance_name() {
        let record = sample_record();
        let uncompressed_name_bytes = {
            let mut buf = Vec::new();
            write_name(&mut buf, &record.full_instance_name()).unwrap();
            buf.len()
        };

        let response = build_response(&record, OTHER_TTL_SECS).unwrap();
        let packet = Packet::parse(&response).unwrap();
        assert_eq!(packet.answers.len(), 4); // PTR, SRV, TXT, A — still decodes correctly

        // SRV and TXT share the exact same NAME (full_instance_name); a
        // real encoder would spend `uncompressed_name_bytes` on each, but
        // compression makes the whole message shorter than writing every
        // name out in full would.
        let fully_uncompressed_len = {
            let mut buf = Vec::new();
            write_record(
                &mut buf,
                &mut NameCompressor::new(),
                &record.service_name(),
                12,
                false,
                OTHER_TTL_SECS,
                &ptr_rdata(&record.full_instance_name()).unwrap(),
            )
            .unwrap();
            write_record(
                &mut buf,
                &mut NameCompressor::new(),
                &record.full_instance_name(),
                33,
                true,
                HOST_TTL_SECS,
                &srv_rdata(&record).unwrap(),
            )
            .unwrap();
            write_record(
                &mut buf,
                &mut NameCompressor::new(),
                &record.full_instance_name(),
                16,
                true,
                OTHER_TTL_SECS,
                &encode_txt(&record.txt).unwrap(),
            )
            .unwrap();
            for addr in &record.addresses_v4 {
                write_record(
                    &mut buf,
                    &mut NameCompressor::new(),
                    &record.host,
                    1,
                    true,
                    HOST_TTL_SECS,
                    &addr.octets(),
                )
                .unwrap();
            }
            buf.len() + 12 // header
        };
        assert!(
            response.len() < fully_uncompressed_len,
            "compressed response ({} bytes) must be shorter than an uncompressed \
             equivalent ({fully_uncompressed_len} bytes)",
            response.len()
        );
        assert!(
            uncompressed_name_bytes > 2,
            "sanity: the instance name is longer than one pointer"
        );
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

        // Decode via net_dns's RData::parse, like a received packet would be.
        let record = net_dns::RData::parse(net_dns::Type::TXT, &encoded, 0, encoded.len()).unwrap();
        let net_dns::RData::TXT(txt) = record else {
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
        assert_eq!(question.qtype, net_dns::Type::PTR);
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
        assert_eq!(question.qtype, net_dns::Type::ANY);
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
        // Picked by rrtype (16, TXT), not position: sorting puts TXT ahead
        // of SRV (33), so `one` matches `both`'s sort-order prefix — this
        // exercises "one side runs out with no difference yet", not an
        // unrelated same-position mismatch.
        let one = vec![
            both.iter()
                .find(|p| p.rrtype == 16)
                .expect("proposed_records_for always includes a TXT record")
                .clone(),
        ];
        // §8.2.1: if one side runs out of records first with no difference found, the other wins.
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
        // PTR/SRV/TXT/A all round-trip; PTR has no counterpart in
        // `proposed_records_for`'s output but still reconstructs.
        assert_eq!(seen_rrtypes, vec![12, 33, 16, 1]);
    }

    #[test]
    fn build_response_round_trips_through_net_dns_and_merge() {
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
        let instance = instances
            .get(&normalize_name(&record.full_instance_name()))
            .unwrap();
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
            &mut NameCompressor::new(),
            &record.service_name(),
            12,
            false,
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
            ptr_ttls.get(&normalize_name(&record.full_instance_name())),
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
                &mut NameCompressor::new(),
                "_flood._tcp.local",
                12,
                false,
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
    fn merge_records_into_caps_instance_ttls_along_with_instances() {
        // A name the MAX_TRACKED_INSTANCES cap turns away must not still grow
        // instance_ttls — Browser::merge_into_state feeds that map straight
        // into its own persistent expiry/re-query maps, so an uncapped
        // instance_ttls would defeat the cap for those too (see
        // merge_records_into's and collect_records's docs).
        let mut answers = Vec::new();
        let mut answer_count: u16 = 0;
        for i in 0..(MAX_TRACKED_INSTANCES + 1) {
            let mut ptr_rdata = Vec::new();
            write_name(&mut ptr_rdata, &format!("instance-{i}._flood._tcp.local")).unwrap();
            write_record(
                &mut answers,
                &mut NameCompressor::new(),
                "_flood._tcp.local",
                12,
                false,
                OTHER_TTL_SECS,
                &ptr_rdata,
            )
            .unwrap();
            answer_count += 1;
        }
        let message = build_message(0, 0x8400, (0, &[]), (answer_count, &answers), (0, &[]));
        let packet = Packet::parse(&message).unwrap();

        let mut instances = std::collections::HashMap::new();
        let mut instance_ttls = std::collections::HashMap::new();
        merge_records_into(&mut instances, &mut instance_ttls, &packet);

        assert_eq!(instance_ttls.len(), MAX_TRACKED_INSTANCES);
    }

    #[test]
    fn merge_records_into_caps_addresses_per_instance() {
        let record = sample_record();
        let mut instances = std::collections::HashMap::new();

        // Establish the instance -> host link via an SRV record first.
        let mut srv_only = Vec::new();
        let mut srv_rdata = Vec::new();
        srv_rdata.extend_from_slice(&0u16.to_be_bytes());
        srv_rdata.extend_from_slice(&0u16.to_be_bytes());
        srv_rdata.extend_from_slice(&record.port.to_be_bytes());
        write_name(&mut srv_rdata, &record.host).unwrap();
        write_record(
            &mut srv_only,
            &mut NameCompressor::new(),
            &record.full_instance_name(),
            33,
            true,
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

        // More distinct A records than the cap, as if from separate packets within one timeout.
        for i in 0..(MAX_ADDRESSES_PER_INSTANCE + 5) {
            let mut a_only = Vec::new();
            let ip = Ipv4Addr::from(u32::from(Ipv4Addr::new(10, 0, 0, 0)) + i as u32);
            write_record(
                &mut a_only,
                &mut NameCompressor::new(),
                &record.host,
                1,
                true,
                HOST_TTL_SECS,
                &ip.octets(),
            )
            .unwrap();
            let message = build_message(0, 0x8400, (0, &[]), (1, &a_only), (0, &[]));
            merge_records_into(
                &mut instances,
                &mut std::collections::HashMap::new(),
                &Packet::parse(&message).unwrap(),
            );
        }

        let instance = instances
            .get(&normalize_name(&record.full_instance_name()))
            .unwrap();
        assert_eq!(instance.addresses_v4.len(), MAX_ADDRESSES_PER_INSTANCE);
    }

    /// Builds a message carrying a single A record for `host` at `ttl`
    /// (0 for an RFC 6762 §10.1 goodbye of that one address).
    fn a_record_message(host: &str, addr: Ipv4Addr, ttl: u32) -> Vec<u8> {
        let mut a_only = Vec::new();
        write_record(
            &mut a_only,
            &mut NameCompressor::new(),
            host,
            1, /* A */
            true,
            ttl,
            &addr.octets(),
        )
        .unwrap();
        build_message(0, 0x8400, (0, &[]), (1, &a_only), (0, &[]))
    }

    #[test]
    fn merge_records_into_removes_an_address_on_its_own_goodbye() {
        // RFC 6762 §10.1: a TTL-0 goodbye for one specific A record must
        // remove that address, independent of whether the owning
        // instance's PTR/SRV/TXT are being withdrawn at all — e.g. a host
        // whose IP changed, still fully alive and answering.
        let record = sample_record();
        let mut instances = std::collections::HashMap::new();

        let full = build_response(&record, OTHER_TTL_SECS).unwrap();
        merge_records_into(
            &mut instances,
            &mut std::collections::HashMap::new(),
            &Packet::parse(&full).unwrap(),
        );
        let addr = *record
            .addresses_v4
            .first()
            .expect("sample_record() always has one v4 address");
        assert_eq!(
            instances
                .get(&normalize_name(&record.full_instance_name()))
                .unwrap()
                .addresses_v4,
            vec![addr]
        );

        let goodbye = a_record_message(&record.host, addr, 0);
        merge_records_into(
            &mut instances,
            &mut std::collections::HashMap::new(),
            &Packet::parse(&goodbye).unwrap(),
        );

        let instance = instances
            .get(&normalize_name(&record.full_instance_name()))
            .expect("only the address was withdrawn, not the instance itself");
        assert!(
            instance.addresses_v4.is_empty(),
            "a goodbye for the address must remove it, not leave it stale or re-add it"
        );
        // Everything else about the instance is untouched by the address goodbye.
        assert_eq!(instance.host.as_deref(), Some(record.host.as_str()));
        assert_eq!(instance.port, Some(record.port));
    }

    #[test]
    fn merge_records_into_ignores_a_goodbye_for_an_address_never_seen() {
        // A TTL-0 record for an address this instance never had must not
        // add it — a goodbye withdraws data, it never introduces new data.
        let record = sample_record();
        let mut instances = std::collections::HashMap::new();

        let srv_and_txt = build_response(&record, OTHER_TTL_SECS).unwrap();
        let mut packet_bytes = srv_and_txt;
        // Reuse the full response to establish host, but first confirm
        // the never-seen address isn't already present.
        let never_seen = Ipv4Addr::new(203, 0, 113, 9);
        merge_records_into(
            &mut instances,
            &mut std::collections::HashMap::new(),
            &Packet::parse(&packet_bytes).unwrap(),
        );
        assert!(
            !instances
                .get(&normalize_name(&record.full_instance_name()))
                .unwrap()
                .addresses_v4
                .contains(&never_seen)
        );

        packet_bytes = a_record_message(&record.host, never_seen, 0);
        merge_records_into(
            &mut instances,
            &mut std::collections::HashMap::new(),
            &Packet::parse(&packet_bytes).unwrap(),
        );

        assert!(
            !instances
                .get(&normalize_name(&record.full_instance_name()))
                .unwrap()
                .addresses_v4
                .contains(&never_seen),
            "a goodbye must never add the address it withdraws"
        );
    }

    #[test]
    fn ptr_record_clears_cache_flush_bit_while_unique_records_set_it() {
        let record = sample_record();
        let response = build_response(&record, OTHER_TTL_SECS).unwrap();
        let packet = Packet::parse(&response).unwrap();
        assert!(
            !packet.answers.first().unwrap().multicast_unique,
            "PTR must not set cache-flush"
        );
        for answer in packet.answers.get(1..).unwrap() {
            assert!(answer.multicast_unique, "SRV/TXT/A must set cache-flush");
        }
    }

    #[test]
    fn merge_records_for_service_filters_unrelated_services_and_handles_case() {
        let mut record = sample_record();
        record.service_type = "_other._tcp".to_string();
        let other_resp = build_response(&record, OTHER_TTL_SECS).unwrap();
        let other_pkt = Packet::parse(&other_resp).unwrap();

        let mut instances = std::collections::HashMap::new();
        let mut ttls = std::collections::HashMap::new();
        merge_records_for_service(
            &mut instances,
            &mut ttls,
            &other_pkt,
            Some("_ipp._tcp.local"),
        );
        assert!(instances.is_empty());

        let mut target_record = sample_record();
        target_record.host = "MyHost.local".to_string();
        let target_resp = build_response(&target_record, OTHER_TTL_SECS).unwrap();
        let target_pkt = Packet::parse(&target_resp).unwrap();
        merge_records_for_service(
            &mut instances,
            &mut ttls,
            &target_pkt,
            Some("_IPP._TCP.LOCAL."),
        );
        assert_eq!(instances.len(), 1);
    }

    #[test]
    fn proposed_record_from_rdata_preserves_raw_txt_without_utf8_mangling() {
        let raw_txt = vec![5, b'=', b'b', b'a', b'd', 0xff];
        let mut ans = Vec::new();
        write_record(
            &mut ans,
            &mut NameCompressor::new(),
            "inst._http._tcp.local",
            16,
            true,
            OTHER_TTL_SECS,
            &raw_txt,
        )
        .unwrap();
        let msg = build_message(0, 0x8400, (0, &[]), (1, &ans), (0, &[]));
        let pkt = Packet::parse(&msg).unwrap();
        let proposed = proposed_record_from_rdata(pkt.answers.first().unwrap()).unwrap();
        assert_eq!(proposed.rdata, raw_txt);
    }

    #[test]
    fn a_response_with_an_unknown_record_type_is_still_merged() {
        // An HTTPS record (type 65, RFC 9460) next to the usual ones.
        let mut msg = build_response(&sample_record(), OTHER_TTL_SECS).unwrap();
        msg.get_mut(10..12).unwrap().copy_from_slice(&[0, 1]); // ARCOUNT
        write_record(
            &mut msg,
            &mut NameCompressor::new(),
            "myhost.local",
            65,
            true,
            HOST_TTL_SECS,
            &[0, 1, 0],
        )
        .unwrap();
        let pkt = Packet::parse(&msg).unwrap();
        let mut instances = std::collections::HashMap::new();
        merge_records_into(&mut instances, &mut std::collections::HashMap::new(), &pkt);
        assert_eq!(instances.len(), 1);
    }

    #[test]
    fn instance_name_with_dot_is_encoded_as_single_label_per_rfc6763() {
        let mut record = sample_record();
        record.instance_name = "Node v1.2".to_string();
        let resp = build_response(&record, OTHER_TTL_SECS).unwrap();
        let pkt = Packet::parse(&resp).unwrap();
        assert_eq!(pkt.answers.len(), 4);
        assert!(matches!(
            &pkt.answers.first().unwrap().data,
            RData::PTR(ptr) if ptr.to_string() == "Node v1.2._ipp._tcp.local"
        ));
    }

    #[test]
    fn decode_txt_skips_leading_equals_and_encode_txt_rejects_non_ascii_keys() {
        assert!(matches!(
            encode_txt(&[TxtEntry::flag("bad\x01key")]),
            Err(MdnsError::InvalidTxtKey(_))
        ));
        let mut ans = Vec::new();
        let raw_txt = vec![4, b'=', b'b', b'a', b'd', 3, b'o', b'k', b'=', 1, b'1'];
        // Write two TXT strings: "=bad" (4 bytes) and "ok=1" (4 bytes).
        let _ = raw_txt;
        let wire_txt = [4u8, b'=', b'b', b'a', b'd', 4, b'o', b'k', b'=', b'1'];
        write_record(
            &mut ans,
            &mut NameCompressor::new(),
            "inst._ipp._tcp.local",
            16,
            true,
            OTHER_TTL_SECS,
            &wire_txt,
        )
        .unwrap();
        let msg = build_message(0, 0x8400, (0, &[]), (1, &ans), (0, &[]));
        let pkt = Packet::parse(&msg).unwrap();
        let mut instances = std::collections::HashMap::new();
        let mut ttls = std::collections::HashMap::new();
        merge_records_into(&mut instances, &mut ttls, &pkt);
        let txt = &instances.get("inst._ipp._tcp.local").unwrap().txt;
        assert_eq!(txt, &[TxtEntry::new("ok", "1")]);
    }

    #[test]
    fn srv_host_change_clears_stale_ips_and_cache_flush_replaces_old_ips() {
        let mut rec = sample_record();
        rec.addresses_v4 = vec![Ipv4Addr::new(10, 0, 0, 1)];
        let b1 = build_response(&rec, OTHER_TTL_SECS).unwrap();
        let pkt1 = Packet::parse(&b1).unwrap();

        let t0 = std::time::Instant::now();
        let mut instances = std::collections::HashMap::new();
        let mut ttls = std::collections::HashMap::new();
        let mut cache = HostAddressCache::default();
        merge_records_with_cache(
            &mut instances,
            &mut ttls,
            None,
            Some(&mut cache),
            Some(t0),
            &pkt1,
            None,
        );
        let key = normalize_name(&rec.full_instance_name());
        assert_eq!(
            instances.get(&key).unwrap().addresses_v4,
            vec![Ipv4Addr::new(10, 0, 0, 1)]
        );

        // Cache-flush A record for same host >1s later replaces old IP.
        let mut flush_ans = Vec::new();
        write_record(
            &mut flush_ans,
            &mut NameCompressor::new(),
            &rec.host,
            1,
            true,
            HOST_TTL_SECS,
            &Ipv4Addr::new(10, 0, 0, 2).octets(),
        )
        .unwrap();
        let b2 = build_message(0, 0x8400, (0, &[]), (1, &flush_ans), (0, &[]));
        let pkt2 = Packet::parse(&b2).unwrap();
        merge_records_with_cache(
            &mut instances,
            &mut ttls,
            None,
            Some(&mut cache),
            Some(t0 + std::time::Duration::from_secs(2)),
            &pkt2,
            None,
        );
        assert_eq!(
            instances.get(&key).unwrap().addresses_v4,
            vec![Ipv4Addr::new(10, 0, 0, 2)]
        );

        // SRV changing host without new A clears old host's IP.
        rec.host = "other.local".to_string();
        rec.addresses_v4.clear();
        let b3 = build_response(&rec, OTHER_TTL_SECS).unwrap();
        let pkt3 = Packet::parse(&b3).unwrap();
        merge_records_with_cache(
            &mut instances,
            &mut ttls,
            None,
            Some(&mut cache),
            Some(t0 + std::time::Duration::from_secs(3)),
            &pkt3,
            None,
        );
        assert!(instances.get(&key).unwrap().addresses_v4.is_empty());
    }

    #[test]
    fn pre_srv_a_record_is_cached_and_attached_when_srv_arrives() {
        let rec = sample_record();
        let b_a = a_record_message(&rec.host, Ipv4Addr::new(192, 0, 2, 55), 120);
        let a_pkt = Packet::parse(&b_a).unwrap();

        let t0 = std::time::Instant::now();
        let mut instances = std::collections::HashMap::new();
        let mut ttls = std::collections::HashMap::new();
        let mut cache = HostAddressCache::default();
        merge_records_with_cache(
            &mut instances,
            &mut ttls,
            None,
            Some(&mut cache),
            Some(t0),
            &a_pkt,
            None,
        );

        let mut no_addr_rec = rec.clone();
        no_addr_rec.addresses_v4.clear();
        let b_srv = build_response(&no_addr_rec, OTHER_TTL_SECS).unwrap();
        let srv_pkt = Packet::parse(&b_srv).unwrap();
        merge_records_with_cache(
            &mut instances,
            &mut ttls,
            None,
            Some(&mut cache),
            Some(t0),
            &srv_pkt,
            None,
        );

        let key = normalize_name(&rec.full_instance_name());
        assert_eq!(
            instances.get(&key).unwrap().addresses_v4,
            vec![Ipv4Addr::new(192, 0, 2, 55)]
        );
    }

    #[test]
    fn legacy_response_echoes_id_questions_clears_cache_flush_and_caps_ttl() {
        let rec = sample_record();
        let q = build_query(&rec.service_name()).unwrap();
        let q_pkt = Packet::parse(&q).unwrap();
        let legacy = build_legacy_response(&rec, 0x1234, &q_pkt.questions, 4500).unwrap();
        let pkt = Packet::parse(&legacy).unwrap();
        assert_eq!(pkt.header.id, 0x1234);
        assert_eq!(pkt.questions.len(), 1);
        for ans in &pkt.answers {
            assert!(!ans.multicast_unique);
            assert!(ans.ttl <= 10);
        }
    }

    #[test]
    fn host_address_cache_expires_ttls_and_evicts_at_capacity() {
        let mut cache = HostAddressCache::default();
        let t0 = std::time::Instant::now();
        let mut v4 = AddressMap::new();
        v4.insert(
            "short.local".to_string(),
            vec![(Ipv4Addr::new(10, 0, 0, 1), 10, true)],
        );
        update_host_cache(&mut cache, &v4, &AddressMap::new(), t0);
        assert!(cache.entries.contains_key("short.local"));

        cache.sweep_expired(t0 + std::time::Duration::from_secs(11));
        assert!(!cache.entries.contains_key("short.local"));

        // Fill cache to MAX_HOST_CACHE and verify a new host evicts one and is admitted.
        for i in 0..MAX_HOST_CACHE {
            let mut map = AddressMap::new();
            map.insert(
                format!("host-{i}.local"),
                vec![(
                    Ipv4Addr::new(10, 1, (i / 256) as u8, (i % 256) as u8),
                    60 + i as u32,
                    true,
                )],
            );
            update_host_cache(&mut cache, &map, &AddressMap::new(), t0);
        }
        assert_eq!(cache.entries.len(), MAX_HOST_CACHE);

        let mut extra = AddressMap::new();
        extra.insert(
            "new-host.local".to_string(),
            vec![(Ipv4Addr::new(10, 9, 9, 9), 120, true)],
        );
        update_host_cache(&mut cache, &extra, &AddressMap::new(), t0);
        assert_eq!(cache.entries.len(), MAX_HOST_CACHE);
        assert!(cache.entries.contains_key("new-host.local"));
        assert!(!cache.entries.contains_key("host-0.local"));
    }
}
