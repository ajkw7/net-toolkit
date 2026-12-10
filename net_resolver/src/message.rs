//! DNS wire-format (RFC 1035) query building and response parsing, via
//! `dns_parser` — already a workspace dependency (`net_mdns`,
//! `net_sniffer`). `dns_parser::Builder` only supports the question
//! section (no resource records), which is exactly what a plain A/AAAA
//! query needs.

use crate::error::ResolverError;
use dns_parser::{Builder, Packet, QueryClass, QueryType, RData, ResponseCode};
use std::net::Ipv4Addr;

/// Builds a standard recursive `A` query for `name`, tagged with `id`
/// (echoed back in the response, so a caller matching multiple
/// in-flight queries can tell them apart).
///
/// # Errors
/// Returns [`ResolverError::InvalidName`] if `name` isn't a valid DNS
/// name (RFC 1035 label rules).
pub fn build_query(name: &str, id: u16) -> Result<Vec<u8>, ResolverError> {
    // RFC 1035 §3.1/§4.1.4: the wire-format name (length-prefixed
    // labels, no dots, plus a terminating zero-length octet) must not
    // exceed 255 octets. Converting a dotted `name` to that format
    // replaces each of its `n - 1` dots with a length-prefix byte for
    // each of its `n` labels and appends one more zero byte, so the
    // wire form is always exactly `name.len() + 2` bytes — the cap
    // here on `name.len()` itself must be 253, not 255, or a name at
    // 254/255 raw characters would silently build a 256/257-octet wire
    // name in violation of the RFC.
    const MAX_NAME_LEN: usize = 253;
    // RFC 1035 §2.3.4 caps a label at 63 octets, but the `dns_parser`
    // 0.8.0 `Builder` this function hands `name` to (`write_name`,
    // vendored, not something this crate can patch) asserts
    // `part.len() < 63` — i.e. it panics on a label of exactly 63
    // bytes, one short of what the RFC actually allows. This check
    // must match what the builder can safely accept (at most 62), not
    // the RFC's own nominal limit, or a 63-byte label — perfectly
    // legal DNS input — would sail past this validation and panic the
    // process instead of returning an `Err`.
    const MAX_LABEL_LEN: usize = 62;
    if name.is_empty()
        || name.len() > MAX_NAME_LEN
        || name.split('.').any(|label| label.len() > MAX_LABEL_LEN)
    {
        return Err(ResolverError::InvalidName(name.to_string()));
    }
    let mut builder = Builder::new_query(id, true);
    builder.add_question(name, false, QueryType::A, QueryClass::IN);
    // `Builder::build` only errs (`Err`) when the message is truncated
    // past 512 bytes — unreachable for a single-question A query, whose
    // whole message is at most ~280 bytes even at the 255-byte name cap
    // this function itself enforces above.
    Ok(builder.build().unwrap_or_else(|truncated| truncated))
}

/// Parses a response to a query built with [`build_query`] and `id`,
/// rejecting anything that isn't a matching, successful answer: wrong
/// transaction ID, the QR bit not set (i.e. a query echoed back), or a
/// non-`NOERROR` RCODE (e.g. `NXDOMAIN`, `SERVFAIL`) — which would
/// otherwise be indistinguishable from "no A records".
///
/// # Errors
/// Returns [`ResolverError::DnsMessage`] on any of the above, or if
/// `raw` isn't a well-formed DNS message.
pub fn parse_response(raw: &[u8], id: u16) -> Result<Vec<Ipv4Addr>, ResolverError> {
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
    if packet.header.response_code != ResponseCode::NoError {
        return Err(ResolverError::DnsMessage(format!(
            "server returned {}",
            packet.header.response_code
        )));
    }
    parse_a_records(raw)
}

/// Extracts every `A` record's address from a parsed DNS response.
///
/// # Errors
/// Returns [`ResolverError::DnsMessage`] if `raw` doesn't parse as a
/// well-formed DNS message (RFC 1035).
pub fn parse_a_records(raw: &[u8]) -> Result<Vec<Ipv4Addr>, ResolverError> {
    let packet = Packet::parse(raw).map_err(|e| ResolverError::DnsMessage(e.to_string()))?;
    Ok(packet
        .answers
        .iter()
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

    /// Regression test: `dns_parser` 0.8.0's `Builder::write_name`
    /// (vendored, called by [`build_query`]) asserts `part.len() < 63`
    /// — it panics on a label of exactly 63 bytes, even though RFC 1035
    /// §2.3.4 allows labels up to 63 bytes. A validation bound of
    /// `label.len() > 63` (rejecting only labels *over* 63) would let
    /// this perfectly RFC-legal name straight through into that panic
    /// instead of a graceful `Err`.
    #[test]
    fn build_query_rejects_a_63_byte_label_that_would_panic_the_underlying_builder() {
        let label = "a".repeat(63);
        let name = format!("{label}.com");
        assert!(matches!(
            build_query(&name, 1),
            Err(ResolverError::InvalidName(_))
        ));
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

        let addrs = parse_a_records(&response).unwrap();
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
        assert!(parse_response(&r, 7).unwrap().is_empty());
    }

    #[test]
    fn parse_response_rejects_a_mismatched_id() {
        let r = synthetic_response(7, 0);
        assert!(parse_response(&r, 8).is_err());
    }

    #[test]
    fn parse_response_rejects_an_echoed_query() {
        let q = build_query("example.com", 7).unwrap();
        assert!(parse_response(&q, 7).is_err());
    }

    #[test]
    fn parse_response_rejects_nxdomain() {
        let r = synthetic_response(7, 3);
        assert!(parse_response(&r, 7).is_err());
    }

    #[test]
    fn parse_a_records_rejects_garbage() {
        assert!(parse_a_records(b"not a dns message").is_err());
    }
}
