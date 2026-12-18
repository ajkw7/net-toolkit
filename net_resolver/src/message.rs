//! DNS wire-format (RFC 1035) query building and response parsing, via
//! `dns_parser` — already a workspace dependency (`net_mdns`,
//! `net_sniffer`). `dns_parser::Builder` only supports the question
//! section (no resource records), which is exactly what a plain A/AAAA
//! query needs.

use crate::error::ResolverError;
use dns_parser::{Class, Packet, QueryClass, QueryType, RData, ResponseCode};
use std::net::Ipv4Addr;

/// Builds a standard recursive `A` query for `name`, tagged with `id`
/// (echoed back in the response, so a caller matching multiple
/// in-flight queries can tell them apart).
///
/// # Errors
/// Returns [`ResolverError::InvalidName`] if `name` isn't a valid DNS
/// name (RFC 1035 label rules).
pub fn build_query(name: &str, id: u16) -> Result<Vec<u8>, ResolverError> {
    // RFC 1035 §3.1/§2.3.4: wire-format name is at most 255 octets
    // (`name.len() + 2 <= 255` -> `name.len() <= 253`) and each label is
    // 1..=63 octets. Hand-encoding avoids `dns_parser::Builder`'s
    // `part.len() < 63` panic on legal 63-byte labels.
    const MAX_NAME_LEN: usize = 253;
    const MAX_LABEL_LEN: usize = 63;
    let name = name.strip_suffix('.').unwrap_or(name);
    if name.is_empty()
        || name.len() > MAX_NAME_LEN
        || name
            .split('.')
            .any(|label| label.is_empty() || label.len() > MAX_LABEL_LEN)
    {
        return Err(ResolverError::InvalidName(name.to_string()));
    }

    let mut buf = Vec::with_capacity(12 + name.len() + 2 + 4);
    buf.extend_from_slice(&id.to_be_bytes());
    buf.extend_from_slice(&0x0100u16.to_be_bytes()); // RD=1, standard query
    buf.extend_from_slice(&1u16.to_be_bytes()); // QDCOUNT=1
    buf.extend_from_slice(&[0u8; 6]); // ANCOUNT, NSCOUNT, ARCOUNT
    for label in name.split('.') {
        buf.push(label.len() as u8);
        buf.extend_from_slice(label.as_bytes());
    }
    buf.push(0); // root label
    buf.extend_from_slice(&(QueryType::A as u16).to_be_bytes());
    buf.extend_from_slice(&(QueryClass::IN as u16).to_be_bytes());
    Ok(buf)
}

/// Parses a response to a query built with [`build_query`] for
/// `expected_name` and `id`, rejecting anything that isn't a matching,
/// successful answer: wrong transaction ID, QR bit not set, TC=1,
/// non-`NOERROR` RCODE, mismatched Question section, or CNAME loops.
///
/// # Errors
/// Returns [`ResolverError::DnsMessage`] on any of the above, or if
/// `raw` isn't a well-formed DNS message.
pub fn parse_response(
    raw: &[u8],
    id: u16,
    expected_name: &str,
) -> Result<Vec<Ipv4Addr>, ResolverError> {
    let packet = Packet::parse(raw).map_err(|e| ResolverError::DnsMessage(e.to_string()))?;
    if packet.header.id != id {
        return Err(ResolverError::DnsMessage(format!(
            "response ID {} does not match query ID {id}",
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
    if packet.header.response_code != ResponseCode::NoError {
        return Err(ResolverError::DnsMessage(format!(
            "server returned {}",
            packet.header.response_code
        )));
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
    if qname_norm != expected_norm || q.qtype != QueryType::A || q.qclass != QueryClass::IN {
        return Err(ResolverError::DnsMessage(
            "response question does not match query".to_string(),
        ));
    }

    extract_a_records(&packet, &expected_norm)
}

fn extract_a_records(packet: &Packet, expected_norm: &str) -> Result<Vec<Ipv4Addr>, ResolverError> {
    let mut current = expected_norm.to_string();
    let mut visited = vec![current.clone()];
    let mut resolved = false;

    for _ in 0..8 {
        let next = packet.answers.iter().find_map(|ans| {
            if ans.cls == Class::IN
                && ans
                    .name
                    .to_string()
                    .trim_end_matches('.')
                    .eq_ignore_ascii_case(&current)
                && let RData::CNAME(cname) = &ans.data
            {
                Some(
                    cname
                        .0
                        .to_string()
                        .trim_end_matches('.')
                        .to_ascii_lowercase(),
                )
            } else {
                None
            }
        });
        let Some(n) = next else {
            resolved = true;
            break;
        };
        if visited.iter().any(|v| v == &n) {
            return Err(ResolverError::DnsMessage("CNAME loop detected".to_string()));
        }
        visited.push(n.clone());
        current = n;
    }

    if !resolved {
        return Err(ResolverError::DnsMessage(
            "CNAME chain exceeded hop limit".to_string(),
        ));
    }

    Ok(packet
        .answers
        .iter()
        .filter(|ans| {
            ans.cls == Class::IN
                && ans
                    .name
                    .to_string()
                    .trim_end_matches('.')
                    .eq_ignore_ascii_case(&current)
        })
        .filter_map(|answer| match answer.data {
            RData::A(addr) => Some(addr.0),
            _ => None,
        })
        .collect())
}

#[cfg(test)]
mod tests {
    use super::*;

    // dns-parser's own known-answer test (builder.rs's `build_query`
    // test, `dns-parser` 0.8.0) — confirms this module drives the
    // builder correctly, not just that it round-trips with itself.
    #[test]
    fn build_query_matches_dns_parsers_own_known_answer_vector() {
        let query = build_query("example.com", 1573).unwrap();
        let expected: &[u8] = b"\x06%\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00\
                      \x07example\x03com\x00\x00\x01\x00\x01";
        assert_eq!(query, expected);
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

    #[test]
    fn build_query_accepts_a_62_byte_label_the_underlying_builder_can_actually_handle() {
        let label = "a".repeat(62);
        let name = format!("{label}.com");
        assert!(build_query(&name, 1).is_ok());
    }

    /// Builds a syntactically valid dotted name (every label at most 62
    /// characters — see
    /// `build_query_rejects_a_63_byte_label_that_would_panic_the_underlying_builder`
    /// for why 62, not RFC 1035's nominal 63) of exactly `len` raw
    /// characters — bounded to at most 5 labels, since even at the
    /// 62-character label cap that already covers every length this
    /// module's tests need (up to 254).
    fn name_of_len(len: usize) -> String {
        let mut labels = Vec::new();
        let mut remaining = len;
        for _ in 0..5 {
            if remaining == 0 {
                break;
            }
            if !labels.is_empty() {
                remaining -= 1; // the '.' that will join this label on.
            }
            let label_len = remaining.min(62);
            labels.push("a".repeat(label_len));
            remaining -= label_len;
        }
        assert_eq!(remaining, 0, "name_of_len({len}) needs more than 5 labels");
        labels.join(".")
    }

    #[test]
    fn build_query_accepts_a_name_at_the_wire_safe_253_byte_limit() {
        // RFC 1035 §4.1.4: wire-format length is `name.len() + 2`
        // (one length-prefix byte per label replacing each separating
        // dot, plus a terminating zero byte), so a 253-character name
        // is the longest whose wire form still fits the 255-octet cap.
        let name = name_of_len(253);
        assert!(build_query(&name, 1).is_ok());
    }

    #[test]
    fn build_query_rejects_a_name_whose_wire_form_would_exceed_255_bytes() {
        // Regression test: a 254-character name wire-encodes to 256
        // octets — one byte over RFC 1035's 255-octet limit. A
        // raw-character-count check of `name.len() > 255` (the
        // previous, buggy bound) would wrongly accept this.
        let name = name_of_len(254);
        assert_eq!(name.len(), 254);
        assert!(matches!(
            build_query(&name, 1),
            Err(ResolverError::InvalidName(_))
        ));
    }

    #[test]
    fn parse_a_records_round_trips_a_synthetic_response() {
        // A real response for example.com's A query (id 1573), built
        // the same way a resolver's would be: our own query header
        // reused as the response header (with QR/ANCOUNT adjusted) plus
        // one A answer — round-trips through the real parser, not a
        // hand-decoded expectation.
        let mut response = build_query("example.com", 1573).unwrap();
        // Set the QR bit (byte 2, high bit) marking this a response.
        if let Some(byte) = response.get_mut(2) {
            *byte |= 0x80;
        }
        // ANCOUNT = 1 (bytes 6-7).
        if let Some(pair) = response.get_mut(6..8) {
            pair.copy_from_slice(&[0, 1]);
        }
        // One answer: name = pointer to the question's name (0xc0 0x0c),
        // type A, class IN, TTL, rdlength 4, address 93.184.216.34.
        response.extend_from_slice(&[
            0xc0, 0x0c, // name: pointer to offset 12
            0x00, 0x01, // type A
            0x00, 0x01, // class IN
            0x00, 0x00, 0x01, 0x2c, // TTL
            0x00, 0x04, // rdlength
            93, 184, 216, 34,
        ]);

        let addrs = parse_response(&response, 1573, "example.com").unwrap();
        assert_eq!(addrs, vec![Ipv4Addr::new(93, 184, 216, 34)]);
    }

    fn synthetic_response(id: u16, flags_byte3: u8) -> Vec<u8> {
        let mut r = build_query("example.com", id).unwrap();
        if let Some(b) = r.get_mut(2) {
            *b |= 0x80; // QR
        }
        if let Some(b) = r.get_mut(3) {
            *b = (*b & 0xF0) | flags_byte3; // RCODE
        }
        r
    }

    #[test]
    fn parse_response_accepts_a_matching_noerror_response() {
        let r = synthetic_response(7, 0);
        assert!(parse_response(&r, 7, "example.com").unwrap().is_empty());
    }

    #[test]
    fn parse_response_rejects_a_mismatched_id() {
        let r = synthetic_response(7, 0);
        assert!(parse_response(&r, 8, "example.com").is_err());
    }

    #[test]
    fn parse_response_rejects_an_echoed_query() {
        let q = build_query("example.com", 7).unwrap();
        assert!(parse_response(&q, 7, "example.com").is_err());
    }

    #[test]
    fn parse_response_rejects_nxdomain() {
        let r = synthetic_response(7, 3);
        assert!(parse_response(&r, 7, "example.com").is_err());
    }

    #[test]
    fn parse_response_rejects_garbage() {
        assert!(parse_response(b"not a dns message", 0, "example.com").is_err());
    }

    #[test]
    fn build_query_handles_trailing_dot_and_rejects_empty_labels() {
        let with_dot = build_query("example.com.", 1573).unwrap();
        let without_dot = build_query("example.com", 1573).unwrap();
        assert_eq!(with_dot, without_dot);
        assert!(Packet::parse(&with_dot).is_ok());

        for bad in [".", ".example.com", "a..b", "example.com.."] {
            assert!(matches!(
                build_query(bad, 1),
                Err(ResolverError::InvalidName(_))
            ));
        }
    }

    #[test]
    fn parse_response_rejects_truncated_response() {
        let mut r = synthetic_response(7, 0);
        if let Some(b) = r.get_mut(2) {
            *b |= 0x02; // TC bit
        }
        assert!(parse_response(&r, 7, "example.com").is_err());
    }

    #[test]
    fn parse_response_rejects_empty_or_mismatched_question() {
        let r = synthetic_response(7, 0);
        assert!(parse_response(&r, 7, "other.com").is_err());

        // Header with QDCOUNT=0.
        let mut no_q = vec![0u8; 12];
        if let Some(pair) = no_q.get_mut(0..2) {
            pair.copy_from_slice(&7u16.to_be_bytes());
        }
        if let Some(b) = no_q.get_mut(2) {
            *b = 0x80;
        }
        assert!(parse_response(&no_q, 7, "example.com").is_err());
    }

    #[test]
    fn parse_response_rejects_two_hop_cname_cycle() {
        let mut r = synthetic_response(7, 0);
        // ANCOUNT = 2
        if let Some(pair) = r.get_mut(6..8) {
            pair.copy_from_slice(&2u16.to_be_bytes());
        }
        // Answer 1: example.com -> CNAME b.com
        r.extend_from_slice(&[
            0xc0, 0x0c, 0x00, 0x05, 0x00, 0x01, 0x00, 0x00, 0x00, 0x3c, 0x00, 0x07, 1, b'b', 3,
            b'c', b'o', b'm', 0,
        ]);
        // Answer 2: b.com -> CNAME example.com
        r.extend_from_slice(&[
            1, b'b', 3, b'c', b'o', b'm', 0, 0x00, 0x05, 0x00, 0x01, 0x00, 0x00, 0x00, 0x3c, 0x00,
            0x02, 0xc0, 0x0c,
        ]);
        assert!(parse_response(&r, 7, "example.com").is_err());
    }
}
