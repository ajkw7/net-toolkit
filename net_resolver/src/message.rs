//! DNS wire-format (RFC 1035 / RFC 6891) query building and response parsing,
//! via `net_dns`.

use crate::dnssec::DnssecStatus;
use crate::error::ResolverError;
use net_dns::{Class, Packet, RData, ResourceRecord, ResponseCode, Type};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

/// Options controlling EDNS0 and DNSSEC query flags.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct QueryOptions {
    /// Emit an EDNS0 OPT pseudo-record with the `DO` (DNSSEC OK) bit set.
    pub dnssec_ok: bool,
    /// Set the header `CD` (Checking Disabled) bit.
    pub checking_disabled: bool,
    /// Set the header `AD` (Authentic Data) bit.
    pub request_ad: bool,
    /// Advertised EDNS0 UDP payload size (default 1232 per DNS Flag Day 2020).
    pub edns_udp_size: u16,
}

impl Default for QueryOptions {
    fn default() -> Self {
        Self {
            dnssec_ok: false,
            checking_disabled: false,
            request_ad: false,
            edns_udp_size: 1232,
        }
    }
}

/// Owned representation of a parsed DNS resource record's RDATA.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
#[allow(missing_docs)]
pub enum RecordData {
    A(Ipv4Addr),
    Aaaa(Ipv6Addr),
    Ns(String),
    Cname(String),
    Soa {
        mname: String,
        rname: String,
        serial: u32,
        refresh: u32,
        retry: u32,
        expire: u32,
        minimum: u32,
    },
    Ptr(String),
    Mx {
        preference: u16,
        exchange: String,
    },
    Srv {
        priority: u16,
        weight: u16,
        port: u16,
        target: String,
    },
    Txt(Vec<Vec<u8>>),
    Ds {
        key_tag: u16,
        algorithm: u8,
        digest_type: u8,
        digest: Vec<u8>,
    },
    Dnskey {
        flags: u16,
        protocol: u8,
        algorithm: u8,
        public_key: Vec<u8>,
    },
    Rrsig {
        type_covered: u16,
        algorithm: u8,
        labels: u8,
        orig_ttl: u32,
        sig_expiration: u32,
        sig_inception: u32,
        key_tag: u16,
        signer_name: String,
        signature: Vec<u8>,
    },
    Nsec {
        next_domain_name: String,
        type_bit_maps: Vec<u8>,
    },
    Nsec3 {
        hash_alg: u8,
        flags: u8,
        iterations: u16,
        salt: Vec<u8>,
        next_hashed_owner: Vec<u8>,
        type_bit_maps: Vec<u8>,
    },
    Svcb {
        priority: u16,
        target: String,
        params: Vec<(u16, Vec<u8>)>,
    },
    Https {
        priority: u16,
        target: String,
        params: Vec<(u16, Vec<u8>)>,
    },
    Unknown,
}

/// An owned DNS resource record with preserved raw RDATA (for DNSSEC).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DnsRecord {
    /// Owner domain name.
    pub name: String,
    /// Numeric record type (e.g. `1` = A, `28` = AAAA).
    pub rtype: u16,
    /// Numeric record class (`1` = IN).
    pub cls: u16,
    /// Remaining cache TTL in seconds.
    pub ttl: u32,
    /// Decoded record data.
    pub data: RecordData,
    /// Raw wire RDATA bytes as received. Names in it may be compressed.
    pub raw_rdata: Vec<u8>,
    /// The RDATA in the canonical form DNSSEC signs (RFC 4034 §6.2).
    pub canonical_rdata: Vec<u8>,
    /// The owner name in canonical wire format. Unlike `name`, it tells a
    /// dot inside a label from one between labels.
    pub owner_wire: Vec<u8>,
}

/// A parsed, owned DNS response preserving all sections and DNSSEC status.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DnsResponse {
    /// Queried domain name (normalized lowercase, no trailing dot).
    pub name: String,
    /// Queried numeric RR type.
    pub qtype: u16,
    /// Response code (`NO_ERROR` or `NXDOMAIN`).
    pub rcode: ResponseCode,
    /// Whether the responder set the `AA` bit.
    pub authoritative: bool,
    /// Whether the responder set the `AD` bit.
    pub authenticated_data: bool,
    /// Answer section records.
    pub answers: Vec<DnsRecord>,
    /// Authority section records.
    pub authority: Vec<DnsRecord>,
    /// Additional section records (excluding EDNS0 OPT).
    pub additional: Vec<DnsRecord>,
    /// Minimum TTL across answer records (`0` if no answers).
    pub min_ttl: u32,
    /// Local or upstream DNSSEC status.
    pub dnssec_status: DnssecStatus,
}

impl DnsResponse {
    /// Extracts `A` records matching `self.name`, following up to 8 CNAME hops
    /// with cycle detection.
    ///
    /// # Errors
    /// Returns [`ResolverError::DnsRcode`] on `NXDOMAIN`, or
    /// [`ResolverError::DnsMessage`] on a CNAME loop or hop limit.
    pub fn extract_a(&self) -> Result<Vec<Ipv4Addr>, ResolverError> {
        let target = self.final_name()?;
        Ok(self
            .answers
            .iter()
            .filter(|r| {
                r.cls == Class::IN.0 && r.name.trim_end_matches('.').eq_ignore_ascii_case(&target)
            })
            .filter_map(|r| match r.data {
                RecordData::A(ip) => Some(ip),
                _ => None,
            })
            .collect())
    }

    /// Extracts `AAAA` records matching `self.name`, following up to 8 CNAME
    /// hops with cycle detection.
    ///
    /// # Errors
    /// Returns [`ResolverError::DnsRcode`] on `NXDOMAIN`, or
    /// [`ResolverError::DnsMessage`] on a CNAME loop or hop limit.
    pub fn extract_aaaa(&self) -> Result<Vec<Ipv6Addr>, ResolverError> {
        let target = self.final_name()?;
        Ok(self
            .answers
            .iter()
            .filter(|r| {
                r.cls == Class::IN.0 && r.name.trim_end_matches('.').eq_ignore_ascii_case(&target)
            })
            .filter_map(|r| match r.data {
                RecordData::Aaaa(ip) => Some(ip),
                _ => None,
            })
            .collect())
    }

    /// Extracts both `A` and `AAAA` IP addresses matching `self.name`.
    ///
    /// # Errors
    /// Returns [`ResolverError::DnsRcode`] on `NXDOMAIN`, or
    /// [`ResolverError::DnsMessage`] on a CNAME loop or hop limit.
    pub fn extract_ips(&self) -> Result<Vec<IpAddr>, ResolverError> {
        let target = self.final_name()?;
        Ok(self
            .answers
            .iter()
            .filter(|r| {
                r.cls == Class::IN.0 && r.name.trim_end_matches('.').eq_ignore_ascii_case(&target)
            })
            .filter_map(|r| match r.data {
                RecordData::A(ip) => Some(IpAddr::V4(ip)),
                RecordData::Aaaa(ip) => Some(IpAddr::V6(ip)),
                _ => None,
            })
            .collect())
    }

    /// Extracts records of numeric type `qtype` matching `self.name`,
    /// following up to 8 CNAME hops (unless `qtype == Type::CNAME.0`).
    ///
    /// # Errors
    /// Returns [`ResolverError::DnsRcode`] on `NXDOMAIN`, or
    /// [`ResolverError::DnsMessage`] on a CNAME loop or hop limit.
    pub fn extract_typed(&self, qtype: u16) -> Result<Vec<&DnsRecord>, ResolverError> {
        let end = self.final_name()?;
        let target = if qtype == Type::CNAME.0 {
            self.name.trim_end_matches('.').to_ascii_lowercase()
        } else {
            end
        };
        Ok(self
            .answers
            .iter()
            .filter(|r| {
                r.cls == Class::IN.0
                    && r.rtype == qtype
                    && r.name.trim_end_matches('.').eq_ignore_ascii_case(&target)
            })
            .collect())
    }

    /// Whether there is a record of the type asked for, at the end of any
    /// CNAME chain. If not, the answer is negative even though the answer
    /// section may have records (RFC 2308 §2.1, §2.2).
    pub(crate) fn has_data(&self) -> bool {
        if self.rcode == ResponseCode::NXDOMAIN {
            return false;
        }
        if self.qtype == Type::ANY.0 {
            return !self.answers.is_empty();
        }
        self.extract_typed(self.qtype)
            .is_ok_and(|records| !records.is_empty())
    }

    /// The name the answer is for, after any CNAMEs, unless it doesn't exist.
    fn final_name(&self) -> Result<String, ResolverError> {
        if self.rcode == ResponseCode::NXDOMAIN {
            return Err(ResolverError::DnsRcode(self.rcode));
        }
        self.follow_cname_chain()
    }

    fn follow_cname_chain(&self) -> Result<String, ResolverError> {
        let mut current = self.name.trim_end_matches('.').to_ascii_lowercase();
        let mut visited = vec![current.clone()];

        for _ in 0..8 {
            let next = self.answers.iter().find_map(|ans| {
                if ans.cls == Class::IN.0
                    && ans
                        .name
                        .trim_end_matches('.')
                        .eq_ignore_ascii_case(&current)
                    && let RecordData::Cname(cname) = &ans.data
                {
                    Some(cname.trim_end_matches('.').to_ascii_lowercase())
                } else {
                    None
                }
            });
            let Some(n) = next else {
                return Ok(current);
            };
            if visited.iter().any(|v| v == &n) {
                return Err(ResolverError::DnsMessage("CNAME loop detected".to_string()));
            }
            visited.push(n.clone());
            current = n;
        }

        Err(ResolverError::DnsMessage(
            "CNAME chain exceeded hop limit".to_string(),
        ))
    }
}

/// Builds a standard recursive `A` query for `name`, tagged with `id`.
///
/// # Errors
/// Returns [`ResolverError::InvalidName`] if `name` isn't a valid DNS
/// name (RFC 1035 label rules).
pub fn build_query(name: &str, id: u16) -> Result<Vec<u8>, ResolverError> {
    build_query_with_options(name, id, Type::A.0, QueryOptions::default())
}

/// Builds a standard recursive query for `name` and numeric `qtype`, tagged
/// with `id` and configured by `opts` (appending an EDNS0 OPT RR when
/// `opts.dnssec_ok` is true). `"."` is the root.
///
/// # Errors
/// Returns [`ResolverError::InvalidName`] if `name` isn't a valid DNS
/// name (RFC 1035 label rules).
pub fn build_query_with_options(
    name: &str,
    id: u16,
    qtype: u16,
    opts: QueryOptions,
) -> Result<Vec<u8>, ResolverError> {
    const MAX_NAME_LEN: usize = 253;
    const MAX_LABEL_LEN: usize = 63;
    let is_root = name == ".";
    let name = name.strip_suffix('.').unwrap_or(name);
    if !is_root
        && (name.len() > MAX_NAME_LEN
            || name
                .split('.')
                .any(|label| label.is_empty() || label.len() > MAX_LABEL_LEN))
    {
        return Err(ResolverError::InvalidName(name.to_string()));
    }

    let mut flags: u16 = 0x0100; // RD=1
    if opts.request_ad {
        flags |= 0x0020; // AD=1
    }
    if opts.checking_disabled {
        flags |= 0x0010; // CD=1
    }
    let arcount: u16 = u16::from(opts.dnssec_ok);
    let extra = if opts.dnssec_ok { 11 } else { 0 };

    let mut buf = Vec::with_capacity(12 + name.len() + 2 + 4 + extra);
    buf.extend_from_slice(&id.to_be_bytes());
    buf.extend_from_slice(&flags.to_be_bytes());
    buf.extend_from_slice(&1u16.to_be_bytes()); // QDCOUNT=1
    buf.extend_from_slice(&0u16.to_be_bytes()); // ANCOUNT=0
    buf.extend_from_slice(&0u16.to_be_bytes()); // NSCOUNT=0
    buf.extend_from_slice(&arcount.to_be_bytes()); // ARCOUNT
    for label in name.split('.').filter(|label| !label.is_empty()) {
        let len =
            u8::try_from(label.len()).map_err(|_| ResolverError::InvalidName(name.to_string()))?;
        buf.push(len);
        buf.extend_from_slice(label.as_bytes());
    }
    buf.push(0); // root label
    buf.extend_from_slice(&qtype.to_be_bytes());
    buf.extend_from_slice(&Class::IN.0.to_be_bytes());

    if opts.dnssec_ok {
        // RFC 6891 §6.1.2 OPT pseudo-record with DO bit (0x8000) in TTL.
        buf.push(0); // NAME = root
        buf.extend_from_slice(&Type::OPT.0.to_be_bytes());
        buf.extend_from_slice(&opts.edns_udp_size.to_be_bytes());
        buf.extend_from_slice(&0x0000_8000u32.to_be_bytes()); // ext-rcode=0, ver=0, DO=1
        buf.extend_from_slice(&0u16.to_be_bytes()); // RDLENGTH=0
    }
    Ok(buf)
}

/// Parses a DNS response into an owned [`DnsResponse`].
///
/// `NXDOMAIN` is returned as `Ok(DnsResponse)` with
/// `rcode == ResponseCode::NXDOMAIN` so negative caching works cleanly.
/// Other error RCODEs (`SERVFAIL`, `REFUSED`, `FORMERR`, `NOTIMP`, etc.)
/// return [`ResolverError::DnsRcode`].
///
/// # Errors
/// Returns [`ResolverError::DnsMessage`] on malformed wire format, wrong ID,
/// QR=0, TC=1, or mismatched Question section; or [`ResolverError::DnsRcode`]
/// on non-`NOERROR`/non-`NXDOMAIN` response codes.
pub fn parse_dns_response(
    raw: &[u8],
    expected_id: u16,
    expected_name: &str,
    expected_qtype: u16,
) -> Result<DnsResponse, ResolverError> {
    let packet = Packet::parse(raw).map_err(|e| ResolverError::DnsMessage(e.to_string()))?;
    if packet.header.id != expected_id {
        return Err(ResolverError::DnsMessage(format!(
            "response ID {} does not match query ID {expected_id}",
            packet.header.id
        )));
    }
    if packet.header.query {
        return Err(ResolverError::DnsMessage(
            "message is a query, not a response".to_string(),
        ));
    }
    if packet.header.truncated {
        return Err(ResolverError::DnsMessage(
            "response is truncated (TC=1)".to_string(),
        ));
    }
    let rcode = packet.header.response_code;
    if let Some(edns) = packet.edns
        && edns.extended_rcode != 0
    {
        // RFC 6891 §6.1.3: these are the upper bits of a 12-bit code.
        let code = u16::from(edns.extended_rcode) << 4 | u16::from(rcode.0);
        return Err(u8::try_from(code).map_or_else(
            |_| ResolverError::DnsMessage(format!("server returned RCODE {code}")),
            |code| ResolverError::DnsRcode(ResponseCode(code)),
        ));
    }
    if rcode != ResponseCode::NO_ERROR && rcode != ResponseCode::NXDOMAIN {
        return Err(ResolverError::DnsRcode(rcode));
    }

    let expected_norm = expected_name.trim_end_matches('.').to_ascii_lowercase();
    if packet.questions.len() != 1 {
        return Err(ResolverError::DnsMessage(format!(
            "expected 1 question in response, got {}",
            packet.questions.len()
        )));
    }
    let Some(q) = packet.questions.first() else {
        return Err(ResolverError::DnsMessage(
            "missing question in response".to_string(),
        ));
    };
    let qname_norm = q
        .qname
        .to_string()
        .trim_end_matches('.')
        .to_ascii_lowercase();
    if qname_norm != expected_norm || q.qtype.0 != expected_qtype || q.qclass != Class::IN {
        return Err(ResolverError::DnsMessage(
            "response question does not match query".to_string(),
        ));
    }

    let convert = |rr| convert_record(rr, raw);
    let answers: Vec<DnsRecord> = packet.answers.iter().map(convert).collect();
    let authority: Vec<DnsRecord> = packet.nameservers.iter().map(convert).collect();
    let additional: Vec<DnsRecord> = packet.additional.iter().map(convert).collect();
    let min_ttl = answers.iter().map(|r| r.ttl).min().unwrap_or(0);

    Ok(DnsResponse {
        name: expected_norm,
        qtype: expected_qtype,
        rcode,
        authoritative: packet.header.authoritative,
        authenticated_data: packet.header.authentic_data,
        answers,
        authority,
        additional,
        min_ttl,
        dnssec_status: DnssecStatus::Unchecked,
    })
}

/// Parses a response to a query built with [`build_query`] for
/// `expected_name` and `id`, returning its `A` records.
///
/// # Errors
/// Returns [`ResolverError::DnsMessage`] on malformed packets, mismatches
/// or CNAME loops, or [`ResolverError::DnsRcode`] on non-`NOERROR` RCODEs.
pub fn parse_response(
    raw: &[u8],
    id: u16,
    expected_name: &str,
) -> Result<Vec<Ipv4Addr>, ResolverError> {
    parse_dns_response(raw, id, expected_name, Type::A.0)?.extract_a()
}

fn convert_record(rr: &ResourceRecord<'_>, message: &[u8]) -> DnsRecord {
    DnsRecord {
        name: rr.name.to_string(),
        rtype: rr.rtype.0,
        cls: rr.cls.0,
        ttl: rr.ttl,
        data: convert_rdata(rr.rtype, &rr.data),
        raw_rdata: rr.raw_rdata.to_vec(),
        // Without a canonical form no signature will match, as it should be.
        canonical_rdata: rr
            .canonical_rdata(message)
            .unwrap_or_else(|_| rr.raw_rdata.to_vec()),
        owner_wire: rr.name.canonical_wire(),
    }
}

fn convert_rdata(rtype: Type, data: &RData<'_>) -> RecordData {
    match data {
        RData::A(ip) => RecordData::A(*ip),
        RData::AAAA(ip) => RecordData::Aaaa(*ip),
        RData::Ns(n) => RecordData::Ns(n.to_string()),
        RData::CNAME(n) => RecordData::Cname(n.to_string()),
        RData::PTR(n) => RecordData::Ptr(n.to_string()),
        RData::Mx {
            preference,
            exchange,
        } => RecordData::Mx {
            preference: *preference,
            exchange: exchange.to_string(),
        },
        RData::SRV(srv) => RecordData::Srv {
            priority: srv.priority,
            weight: srv.weight,
            port: srv.port,
            target: srv.target.to_string(),
        },
        RData::TXT(txt) => RecordData::Txt(txt.iter().map(|s| s.to_vec()).collect()),
        RData::Soa { .. }
        | RData::Ds { .. }
        | RData::Dnskey { .. }
        | RData::Rrsig(_)
        | RData::Nsec { .. }
        | RData::Nsec3 { .. }
        | RData::Svcb(_) => convert_dnssec_or_svcb(rtype, data),
        _ => RecordData::Unknown,
    }
}

fn convert_dnssec_or_svcb(rtype: Type, data: &RData<'_>) -> RecordData {
    match data {
        RData::Soa {
            mname,
            rname,
            serial,
            refresh,
            retry,
            expire,
            minimum,
        } => RecordData::Soa {
            mname: mname.to_string(),
            rname: rname.to_string(),
            serial: *serial,
            refresh: *refresh,
            retry: *retry,
            expire: *expire,
            minimum: *minimum,
        },
        RData::Ds {
            key_tag,
            algorithm,
            digest_type,
            digest,
        } => RecordData::Ds {
            key_tag: *key_tag,
            algorithm: *algorithm,
            digest_type: *digest_type,
            digest: digest.to_vec(),
        },
        RData::Dnskey {
            flags,
            protocol,
            algorithm,
            public_key,
        } => RecordData::Dnskey {
            flags: *flags,
            protocol: *protocol,
            algorithm: *algorithm,
            public_key: public_key.to_vec(),
        },
        RData::Rrsig(sig) => RecordData::Rrsig {
            type_covered: sig.type_covered.0,
            algorithm: sig.algorithm,
            labels: sig.labels,
            orig_ttl: sig.orig_ttl,
            sig_expiration: sig.sig_expiration,
            sig_inception: sig.sig_inception,
            key_tag: sig.key_tag,
            signer_name: sig.signer_name.to_string(),
            signature: sig.signature.to_vec(),
        },
        RData::Nsec {
            next_domain_name,
            type_bit_maps,
        } => RecordData::Nsec {
            next_domain_name: next_domain_name.to_string(),
            type_bit_maps: type_bit_maps.to_vec(),
        },
        RData::Nsec3 {
            hash_alg,
            flags,
            iterations,
            salt,
            next_hashed_owner,
            type_bit_maps,
        } => RecordData::Nsec3 {
            hash_alg: *hash_alg,
            flags: *flags,
            iterations: *iterations,
            salt: salt.to_vec(),
            next_hashed_owner: next_hashed_owner.to_vec(),
            type_bit_maps: type_bit_maps.to_vec(),
        },
        RData::Svcb(svcb) => {
            let params = svcb
                .params
                .iter()
                .map(|p| (p.key, p.value.to_vec()))
                .collect();
            if rtype == Type::HTTPS {
                RecordData::Https {
                    priority: svcb.priority,
                    target: svcb.target.to_string(),
                    params,
                }
            } else {
                RecordData::Svcb {
                    priority: svcb.priority,
                    target: svcb.target.to_string(),
                    params,
                }
            }
        }
        _ => RecordData::Unknown,
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    /// Helper for building a minimal synthetic `A` response packet in tests.
    pub(crate) fn synthetic_a_response(name: &str, id: u16, ip: Ipv4Addr, ttl: u32) -> Vec<u8> {
        let mut r = build_query(name, id).unwrap();
        if let Some(byte) = r.get_mut(2) {
            *byte |= 0x80;
        }
        if let Some(pair) = r.get_mut(6..8) {
            pair.copy_from_slice(&1u16.to_be_bytes());
        }
        r.extend_from_slice(&[0xc0, 0x0c, 0x00, 0x01, 0x00, 0x01]);
        r.extend_from_slice(&ttl.to_be_bytes());
        r.extend_from_slice(&4u16.to_be_bytes());
        r.extend_from_slice(&ip.octets());
        r
    }

    /// Helper for building a minimal synthetic `AAAA` response packet in tests.
    pub(crate) fn synthetic_aaaa_response(name: &str, id: u16, ip: Ipv6Addr, ttl: u32) -> Vec<u8> {
        let mut r =
            build_query_with_options(name, id, Type::AAAA.0, QueryOptions::default()).unwrap();
        if let Some(byte) = r.get_mut(2) {
            *byte |= 0x80;
        }
        if let Some(pair) = r.get_mut(6..8) {
            pair.copy_from_slice(&1u16.to_be_bytes());
        }
        r.extend_from_slice(&[0xc0, 0x0c, 0x00, 28, 0x00, 0x01]);
        r.extend_from_slice(&ttl.to_be_bytes());
        r.extend_from_slice(&16u16.to_be_bytes());
        r.extend_from_slice(&ip.octets());
        r
    }

    #[test]
    fn build_query_matches_dns_parsers_own_known_answer_vector() {
        let query = build_query("example.com", 1573).unwrap();
        let expected: &[u8] = b"\x06%\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00\
                      \x07example\x03com\x00\x00\x01\x00\x01";
        assert_eq!(query, expected);
    }

    #[test]
    fn build_query_with_edns_sets_do_ad_and_cd_bits() {
        let q = build_query_with_options(
            "example.com",
            42,
            Type::AAAA.0,
            QueryOptions {
                dnssec_ok: true,
                checking_disabled: true,
                request_ad: true,
                edns_udp_size: 1232,
            },
        )
        .unwrap();
        let pkt = Packet::parse(&q).unwrap();
        assert!(pkt.header.authentic_data);
        assert!(pkt.header.checking_disabled);
        let edns = pkt.edns.unwrap();
        assert!(edns.dnssec_ok);
        assert_eq!(edns.udp_payload_size, 1232);
    }

    #[test]
    fn parse_dns_response_keeps_nxdomain_and_maps_servfail() {
        let nx = synthetic_response(7, 3);
        let resp = parse_dns_response(&nx, 7, "example.com", Type::A.0).unwrap();
        assert_eq!(resp.rcode, ResponseCode::NXDOMAIN);

        let sf = synthetic_response(7, 2);
        assert!(matches!(
            parse_dns_response(&sf, 7, "example.com", Type::A.0),
            Err(ResolverError::DnsRcode(ResponseCode::SERVFAIL))
        ));
    }

    #[test]
    fn extended_rcodes_are_errors() {
        for (extended, expected) in [(1u8, Some(16)), (0xFF, None)] {
            let mut r = synthetic_response(7, 0);
            *r.get_mut(11).unwrap() = 1;
            r.extend_from_slice(&[0, 0, 41, 4, 0xD0, extended, 0, 0, 0, 0, 0]);
            let err = parse_dns_response(&r, 7, "example.com", Type::A.0).unwrap_err();
            match expected {
                Some(code) => {
                    assert!(matches!(err, ResolverError::DnsRcode(ResponseCode(c)) if c == code));
                }
                None => assert!(matches!(err, ResolverError::DnsMessage(_))),
            }
        }
    }

    #[test]
    fn nxdomain_is_an_error_whatever_is_extracted() {
        let resp =
            parse_dns_response(&synthetic_response(7, 3), 7, "example.com", Type::A.0).unwrap();
        let nxdomain =
            |e| matches!(e, ResolverError::DnsRcode(code) if code == ResponseCode::NXDOMAIN);
        assert!(nxdomain(resp.extract_a().unwrap_err()));
        assert!(nxdomain(resp.extract_aaaa().unwrap_err()));
        assert!(nxdomain(resp.extract_ips().unwrap_err()));
        assert!(nxdomain(resp.extract_typed(1).unwrap_err()));
        let simple = parse_response(&synthetic_response(7, 3), 7, "example.com");
        assert!(nxdomain(simple.unwrap_err()));
    }

    #[test]
    fn the_root_can_be_asked_about_but_an_empty_name_cannot() {
        let query = build_query(".", 7).unwrap();
        assert_eq!(query.get(12..), Some(&[0, 0, 1, 0, 1][..]));
        assert!(build_query("", 7).is_err());
        assert!(build_query("..", 7).is_err());
    }

    #[test]
    fn parse_dns_response_extracts_aaaa_records() {
        let ip = Ipv6Addr::new(0x2606, 0x2800, 0x220, 1, 0x248, 0x1893, 0x25c8, 0x1946);
        let raw = synthetic_aaaa_response("example.com", 9, ip, 120);
        let resp = parse_dns_response(&raw, 9, "example.com", Type::AAAA.0).unwrap();
        assert_eq!(resp.extract_aaaa().unwrap(), vec![ip]);
        assert_eq!(resp.extract_ips().unwrap(), vec![IpAddr::V6(ip)]);
    }

    #[test]
    fn build_query_rejects_an_overlong_label() {
        let long_label = "a".repeat(64);
        let name = format!("{long_label}.com");
        assert!(matches!(
            build_query(&name, 1),
            Err(ResolverError::InvalidName(_))
        ));
    }

    #[test]
    fn build_query_accepts_a_63_byte_label_per_rfc1035() {
        let label = "a".repeat(63);
        let name = format!("{label}.com");
        let q = build_query(&name, 1).unwrap();
        assert!(Packet::parse(&q).is_ok());
    }

    fn name_of_len(len: usize) -> String {
        let mut labels = Vec::new();
        let mut remaining = len;
        for _ in 0..5 {
            if remaining == 0 {
                break;
            }
            if !labels.is_empty() {
                remaining -= 1;
            }
            let label_len = remaining.min(62);
            labels.push("a".repeat(label_len));
            remaining -= label_len;
        }
        assert_eq!(remaining, 0, "name_of_len({len}) needs more than 5 labels");
        labels.join(".")
    }

    #[test]
    fn build_query_accepts_253_and_rejects_254() {
        assert!(build_query(&name_of_len(253), 1).is_ok());
        assert!(matches!(
            build_query(&name_of_len(254), 1),
            Err(ResolverError::InvalidName(_))
        ));
    }

    #[test]
    fn parse_a_records_round_trips_a_synthetic_response() {
        let response =
            synthetic_a_response("example.com", 1573, Ipv4Addr::new(93, 184, 216, 34), 300);
        let addrs = parse_response(&response, 1573, "example.com").unwrap();
        assert_eq!(addrs, vec![Ipv4Addr::new(93, 184, 216, 34)]);
    }

    #[test]
    fn parse_response_ignores_records_of_unknown_types() {
        let mut r = synthetic_response(7, 0);
        if let Some(pair) = r.get_mut(6..8) {
            pair.copy_from_slice(&2u16.to_be_bytes());
        }
        r.extend_from_slice(&[0xc0, 0x0c, 0, 65, 0, 1, 0, 0, 0, 60, 0, 3, 0, 1, 0]);
        r.extend_from_slice(&[0xc0, 0x0c, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 192, 0, 2, 1]);
        assert_eq!(
            parse_response(&r, 7, "example.com").unwrap(),
            vec![Ipv4Addr::new(192, 0, 2, 1)]
        );
    }

    fn synthetic_response(id: u16, flags_byte3: u8) -> Vec<u8> {
        let mut r = build_query("example.com", id).unwrap();
        if let Some(b) = r.get_mut(2) {
            *b |= 0x80;
        }
        if let Some(b) = r.get_mut(3) {
            *b = (*b & 0xF0) | flags_byte3;
        }
        r
    }

    #[test]
    fn parse_response_rejects_mismatch_query_nxdomain_tc_garbage() {
        assert!(
            parse_response(&synthetic_response(7, 0), 7, "example.com")
                .unwrap()
                .is_empty()
        );
        assert!(parse_response(&synthetic_response(7, 0), 8, "example.com").is_err());
        assert!(parse_response(&build_query("example.com", 7).unwrap(), 7, "example.com").is_err());
        assert!(parse_response(&synthetic_response(7, 3), 7, "example.com").is_err());
        assert!(parse_response(b"not a dns message", 0, "example.com").is_err());

        let mut tc = synthetic_response(7, 0);
        if let Some(b) = tc.get_mut(2) {
            *b |= 0x02;
        }
        assert!(parse_response(&tc, 7, "example.com").is_err());
    }

    #[test]
    fn parse_response_rejects_two_hop_cname_cycle() {
        let mut r = synthetic_response(7, 0);
        if let Some(pair) = r.get_mut(6..8) {
            pair.copy_from_slice(&2u16.to_be_bytes());
        }
        r.extend_from_slice(&[
            0xc0, 0x0c, 0x00, 0x05, 0x00, 0x01, 0x00, 0x00, 0x00, 0x3c, 0x00, 0x07, 1, b'b', 3,
            b'c', b'o', b'm', 0,
        ]);
        r.extend_from_slice(&[
            1, b'b', 3, b'c', b'o', b'm', 0, 0x00, 0x05, 0x00, 0x01, 0x00, 0x00, 0x00, 0x3c, 0x00,
            0x02, 0xc0, 0x0c,
        ]);
        assert!(parse_response(&r, 7, "example.com").is_err());
    }
}
