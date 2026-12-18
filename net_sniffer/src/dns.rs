use std::{net::IpAddr, sync::Arc};

use dns_parser::{Packet, QueryType, RData, ResourceRecord};

use crate::{
    cli::{Args, ProtocolFilter},
    colors,
    stats::Stats,
    util::sanitize_for_terminal,
};

/// Parses and logs a DNS payload; returns true if it was recognized as DNS.
pub fn handle_dns(
    src: IpAddr,
    dst: IpAddr,
    payload: &[u8],
    args: &Args,
    stats: &Arc<Stats>,
) -> bool {
    if !args.protocol_enabled(&ProtocolFilter::Dns) {
        return false;
    }

    if !args.host_allowed(src, dst) {
        return false;
    }

    let Some(packet) = parse_with_questions(payload) else {
        return false;
    };

    stats.dns();
    print_packet(&packet, src, dst, colors::dns("[DNS]"), false);

    true
}

/// Parses and logs an mDNS (RFC 6762) payload like [`handle_dns`] — mDNS
/// reuses the standard DNS wire format over multicast port 5353, so the
/// same parser applies unchanged. Unlike plain DNS, the cache-flush bit
/// (top bit of a resource record's class) and QU bit (top bit of a
/// question's class) carry real meaning here; `dns_parser` exposes both
/// ([`ResourceRecord::multicast_unique`], [`dns_parser::Question::prefer_unicast`])
/// and this just prints them. Returns true if recognized.
pub fn handle_mdns(
    src: IpAddr,
    dst: IpAddr,
    payload: &[u8],
    args: &Args,
    stats: &Arc<Stats>,
) -> bool {
    if !args.protocol_enabled(&ProtocolFilter::Mdns) {
        return false;
    }

    if !args.host_allowed(src, dst) {
        return false;
    }

    let Some(packet) = parse_mdns(payload) else {
        return false;
    };

    stats.mdns();
    print_packet(&packet, src, dst, colors::dns("[mDNS]"), true);

    true
}

/// Parses `payload` as mDNS (RFC 6762): unlike plain DNS, responses and
/// announcements routinely carry `QDCOUNT == 0` with records in the
/// Answer/Authority/Additional sections, so only completely empty
/// messages are rejected.
fn parse_mdns(payload: &[u8]) -> Option<Packet<'_>> {
    let packet = Packet::parse(payload).ok()?;

    if packet.questions.is_empty()
        && packet.answers.is_empty()
        && packet.nameservers.is_empty()
        && packet.additional.is_empty()
    {
        return None;
    }

    Some(packet)
}

/// Parses `payload` as DNS, rejecting messages with no questions —
/// nothing would be printed for one, so the caller should fall through
/// to its generic line instead of counting an invisible packet.
fn parse_with_questions(payload: &[u8]) -> Option<Packet<'_>> {
    let packet = Packet::parse(payload).ok()?;

    if packet.questions.is_empty() {
        return None;
    }

    Some(packet)
}

fn print_packet(packet: &Packet, src: IpAddr, dst: IpAddr, tag: String, mdns: bool) {
    let direction = if packet.header.query {
        "query"
    } else {
        "response"
    };
    let src_addr = colors::address(src);
    let dst_addr = colors::address(dst);

    for question in &packet.questions {
        let qu = if mdns && question.prefer_unicast {
            " (QU)"
        } else {
            ""
        };
        println!(
            "{tag} {direction} {src_addr} → {dst_addr} {} [{}]{qu}",
            sanitize_for_terminal(&question.qname.to_string()),
            query_type(question.qtype),
        );
    }

    // Cache-flush only carries meaning in mDNS (RFC 6762 §10.2); plain
    // DNS answers aren't printed today.
    if mdns {
        for record in packet
            .answers
            .iter()
            .chain(&packet.nameservers)
            .chain(&packet.additional)
        {
            print_record(record, src_addr.clone(), dst_addr.clone(), &tag);
        }
    }
}

fn print_record(record: &ResourceRecord, src: String, dst: String, tag: &str) {
    let cache_flush = if record.multicast_unique {
        " (cache-flush)"
    } else {
        ""
    };
    println!(
        "{tag} record {src} → {dst} {} [{}]{cache_flush}",
        sanitize_for_terminal(&record.name.to_string()),
        rdata_type(&record.data),
    );
}

fn rdata_type(data: &RData) -> &'static str {
    match data {
        RData::A(_) => "A",
        RData::AAAA(_) => "AAAA",
        RData::CNAME(_) => "CNAME",
        RData::MX(_) => "MX",
        RData::NS(_) => "NS",
        RData::PTR(_) => "PTR",
        RData::SOA(_) => "SOA",
        RData::SRV(_) => "SRV",
        RData::TXT(_) => "TXT",
        RData::Unknown(_) => "OTHER",
    }
}

fn query_type(q: QueryType) -> &'static str {
    match q {
        QueryType::A => "A",
        QueryType::AAAA => "AAAA",
        QueryType::MX => "MX",
        QueryType::NS => "NS",
        QueryType::PTR => "PTR",
        QueryType::TXT => "TXT",
        QueryType::SOA => "SOA",
        QueryType::CNAME => "CNAME",
        QueryType::SRV => "SRV",
        _ => "OTHER",
    }
}

#[cfg(test)]
mod tests {
    use std::net::{IpAddr, Ipv4Addr};

    use super::*;
    use crate::cli::Args;

    fn test_args(protocols: Vec<ProtocolFilter>) -> Args {
        Args {
            interface: None,
            host: None,
            port: None,
            max_packets: None,
            verbose: false,
            hex: false,
            hex_limit: 512,
            no_color: false,
            write: None,
            drop_privileges_to: None,
            protocols,
        }
    }

    fn addrs() -> (IpAddr, IpAddr) {
        (
            IpAddr::V4(Ipv4Addr::new(224, 0, 0, 251)),
            IpAddr::V4(Ipv4Addr::new(10, 0, 0, 5)),
        )
    }

    #[test]
    fn rdata_type_maps_a_record() {
        // An IN A response for example.com.
        let response: &[u8] = b"\x06%\x81\x80\x00\x01\x00\x01\x00\x00\x00\x00\
                     \x07example\x03com\x00\x00\x01\x00\x01\
                     \xc0\x0c\x00\x01\x00\x01\x00\x00\x04\xf8\
                     \x00\x04]\xb8\xd8\"";
        let packet = Packet::parse(response).unwrap();
        assert_eq!(rdata_type(&packet.answers.first().unwrap().data), "A");
    }

    #[test]
    fn handle_mdns_recognizes_a_response_with_the_cache_flush_bit_set() {
        // Same fixture, but with the top bit of the answer's class set —
        // the mDNS cache-flush bit (RFC 6762 §10.2).
        let response: &[u8] = b"\x06%\x81\x80\x00\x01\x00\x01\x00\x00\x00\x00\
                     \x07example\x03com\x00\x00\x01\x00\x01\
                     \xc0\x0c\x00\x01\x80\x01\x00\x00\x04\xf8\
                     \x00\x04]\xb8\xd8\"";
        let packet = Packet::parse(response).unwrap();
        assert!(packet.answers.first().unwrap().multicast_unique);

        let (src, dst) = addrs();
        let stats = Arc::new(Stats::new());
        let recognized = handle_mdns(
            src,
            dst,
            response,
            &test_args(vec![ProtocolFilter::Mdns]),
            &stats,
        );

        assert!(recognized);
    }

    #[test]
    fn handle_mdns_recognizes_a_query_with_the_qu_bit_set() {
        // A query for example.com with the QU (unicast-response-desired)
        // bit set — top bit of the question's class.
        let query: &[u8] = b"\x06%\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00\
                      \x07example\x03com\x00\x00\x01\x80\x01";
        let packet = Packet::parse(query).unwrap();
        assert!(packet.questions.first().unwrap().prefer_unicast);

        let (src, dst) = addrs();
        let stats = Arc::new(Stats::new());
        let recognized = handle_mdns(
            src,
            dst,
            query,
            &test_args(vec![ProtocolFilter::Mdns]),
            &stats,
        );

        assert!(recognized);
    }

    #[test]
    fn handle_mdns_recognizes_a_questionless_rfc6762_response() {
        // RFC 6762 §6: standard mDNS responses omit the Question section
        // (QDCOUNT == 0) and carry answers directly.
        let response: &[u8] = b"\x00\x00\x84\x00\x00\x00\x00\x01\x00\x00\x00\x00\
                                \x04host\x05local\x00\x00\x01\x80\x01\x00\x00\x00\x78\
                                \x00\x04\x0a\x00\x00\x05";
        let packet = Packet::parse(response).unwrap();
        assert!(packet.questions.is_empty());
        assert_eq!(packet.answers.len(), 1);

        let (src, dst) = addrs();
        let stats = Arc::new(Stats::new());
        let recognized = handle_mdns(
            src,
            dst,
            response,
            &test_args(vec![ProtocolFilter::Mdns]),
            &stats,
        );

        assert!(recognized);
    }
}
