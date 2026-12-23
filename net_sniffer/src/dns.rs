use std::{collections::HashMap, net::IpAddr};

use net_dns::{Packet, RData, ResourceRecord, Type};

use crate::{
    cli::{Args, ProtocolFilter},
    colors,
    context::SniffContext,
    dns_cache::{DnsCache, HttpsMetadata, extract_ech_public_name},
    util::sanitize_for_terminal,
};

/// Upper bound on CNAME chain hops followed when correlating answers to a query name.
const MAX_CNAME_DEPTH: usize = 8;

/// Parses and logs a DNS payload, populating `ctx.dns_cache` from answers
/// and additional records. Returns true if it was recognized as DNS.
pub fn handle_dns(
    src: IpAddr,
    dst: IpAddr,
    payload: &[u8],
    args: &Args,
    ctx: &SniffContext,
) -> bool {
    if !args.protocol_enabled(&ProtocolFilter::Dns) || !args.host_allowed(src, dst) {
        return false;
    }

    let Some(packet) = parse_with_questions(payload) else {
        return false;
    };

    ctx.stats.dns();
    populate_dns_cache(&packet, &ctx.dns_cache);
    print_packet(&packet, src, dst, colors::dns("[DNS]"), false);

    true
}

/// Parses and logs an mDNS (RFC 6762) payload like [`handle_dns`].
/// Returns true if recognized.
pub fn handle_mdns(
    src: IpAddr,
    dst: IpAddr,
    payload: &[u8],
    args: &Args,
    ctx: &SniffContext,
) -> bool {
    if !args.protocol_enabled(&ProtocolFilter::Mdns) || !args.host_allowed(src, dst) {
        return false;
    }

    let Some(packet) = parse_mdns(payload) else {
        return false;
    };

    ctx.stats.mdns();
    populate_dns_cache(&packet, &ctx.dns_cache);
    print_packet(&packet, src, dst, colors::dns("[mDNS]"), true);

    true
}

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

fn parse_with_questions(payload: &[u8]) -> Option<Packet<'_>> {
    let packet = Packet::parse(payload).ok()?;
    if packet.questions.is_empty() {
        return None;
    }
    Some(packet)
}

/// Indexes `A`, `AAAA`, `CNAME`, `SVCB`, and `HTTPS` records from answers and
/// additional sections into `dns_cache`, resolving CNAME chains back to the
/// original owner/queried hostname.
fn populate_dns_cache(packet: &Packet<'_>, dns_cache: &DnsCache) {
    let mut cname_parent: HashMap<String, String> = HashMap::new();
    let records = packet.answers.iter().chain(&packet.additional);
    for record in records {
        if let RData::CNAME(target) = &record.data {
            let owner = normalize(&record.name.to_string());
            let target_norm = normalize(&target.to_string());
            if !owner.is_empty() && !target_norm.is_empty() {
                cname_parent.insert(target_norm, owner);
            }
        }
    }

    for record in packet.answers.iter().chain(&packet.additional) {
        let owner = normalize(&record.name.to_string());
        let root_host = resolve_root_name(&owner, &cname_parent);
        match &record.data {
            RData::A(addr) => {
                dns_cache.insert_ip(IpAddr::V4(*addr), root_host, record.ttl);
            }
            RData::AAAA(addr) => {
                dns_cache.insert_ip(IpAddr::V6(*addr), root_host, record.ttl);
            }
            RData::Svcb(svcb) => {
                let mut meta = HttpsMetadata::default();
                for param in &svcb.params {
                    let alpn = param.alpn();
                    if !alpn.is_empty() {
                        meta.alpn = alpn.into_iter().map(str::to_string).collect();
                    }
                    if let Some(ech_bytes) = param.ech() {
                        meta.has_ech = true;
                        meta.ech_public_name = extract_ech_public_name(ech_bytes);
                    }
                    for v4 in param.ipv4_hints() {
                        dns_cache.insert_ip(IpAddr::V4(v4), root_host.clone(), record.ttl);
                    }
                    for v6 in param.ipv6_hints() {
                        dns_cache.insert_ip(IpAddr::V6(v6), root_host.clone(), record.ttl);
                    }
                }
                dns_cache.insert_https_metadata(root_host, meta, record.ttl);
            }
            _ => {}
        }
    }
}

fn resolve_root_name(name: &str, cname_parent: &HashMap<String, String>) -> String {
    let mut current = name.to_string();
    for _ in 0..MAX_CNAME_DEPTH {
        let Some(parent) = cname_parent.get(&current) else {
            break;
        };
        if parent == &current {
            break;
        }
        current = parent.clone();
    }
    current
}

fn normalize(name: &str) -> String {
    name.trim_end_matches('.').to_ascii_lowercase()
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

    if mdns {
        for record in packet
            .answers
            .iter()
            .chain(&packet.nameservers)
            .chain(&packet.additional)
        {
            print_record(record, &src_addr, &dst_addr, &tag, true);
        }
        return;
    }

    for record in packet.answers.iter().chain(&packet.additional) {
        if matches!(
            record.rtype,
            Type::A | Type::AAAA | Type::CNAME | Type::SVCB | Type::HTTPS
        ) {
            print_record(record, &src_addr, &dst_addr, &tag, false);
        }
    }
}

fn print_record(record: &ResourceRecord, src: &str, dst: &str, tag: &str, mdns: bool) {
    let cache_flush = if mdns && record.multicast_unique {
        " (cache-flush)"
    } else {
        ""
    };
    let detail = format_rdata(&record.data);
    println!(
        "{tag} answer {src} → {dst} {} [{}]{detail}{cache_flush}",
        sanitize_for_terminal(&record.name.to_string()),
        query_type(record.rtype),
    );
}

fn format_rdata(data: &RData<'_>) -> String {
    match data {
        RData::A(ip) => format!(" {ip}"),
        RData::AAAA(ip) => format!(" {ip}"),
        RData::CNAME(target) => format!(" -> {}", sanitize_for_terminal(&target.to_string())),
        RData::Svcb(svcb) => {
            let mut parts = Vec::new();
            for param in &svcb.params {
                let alpn = param.alpn();
                if !alpn.is_empty() {
                    parts.push(format!("alpn={}", sanitize_for_terminal(&alpn.join(","))));
                }
                if let Some(ech_bytes) = param.ech() {
                    if let Some(pub_name) = extract_ech_public_name(ech_bytes) {
                        parts.push(format!(
                            "ech=present(public_name={})",
                            sanitize_for_terminal(&pub_name)
                        ));
                    } else {
                        parts.push("ech=present".to_string());
                    }
                }
                let v4 = param.ipv4_hints();
                if !v4.is_empty() {
                    let s = v4
                        .iter()
                        .map(ToString::to_string)
                        .collect::<Vec<_>>()
                        .join(",");
                    parts.push(format!("ipv4hint={s}"));
                }
                let v6 = param.ipv6_hints();
                if !v6.is_empty() {
                    let s = v6
                        .iter()
                        .map(ToString::to_string)
                        .collect::<Vec<_>>()
                        .join(",");
                    parts.push(format!("ipv6hint={s}"));
                }
            }
            if parts.is_empty() {
                String::new()
            } else {
                format!(" {}", parts.join(" "))
            }
        }
        _ => String::new(),
    }
}

fn query_type(q: Type) -> &'static str {
    match q {
        Type::A => "A",
        Type::AAAA => "AAAA",
        Type::MX => "MX",
        Type::NS => "NS",
        Type::PTR => "PTR",
        Type::TXT => "TXT",
        Type::SOA => "SOA",
        Type::CNAME => "CNAME",
        Type::SRV => "SRV",
        Type::SVCB => "SVCB",
        Type::HTTPS => "HTTPS",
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
            IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8)),
            IpAddr::V4(Ipv4Addr::new(10, 0, 0, 5)),
        )
    }

    fn encode_name(name: &str) -> Vec<u8> {
        let mut out = Vec::new();
        for label in name.split('.').filter(|s| !s.is_empty()) {
            out.push(label.len() as u8);
            out.extend_from_slice(label.as_bytes());
        }
        out.push(0);
        out
    }

    #[test]
    fn query_type_maps_a_and_https_records() {
        assert_eq!(query_type(Type::A), "A");
        assert_eq!(query_type(Type::SVCB), "SVCB");
        assert_eq!(query_type(Type::HTTPS), "HTTPS");
    }

    #[test]
    fn handle_dns_populates_cache_from_cname_a_and_https_ech() {
        let mut pkt = vec![
            0x12, 0x34, 0x81, 0x80, 0x00, 0x01, 0x00, 0x03, 0x00, 0x00, 0x00, 0x00,
        ];
        // Question: www.example.com HTTPS IN
        pkt.extend_from_slice(&encode_name("www.example.com"));
        pkt.extend_from_slice(&Type::HTTPS.0.to_be_bytes());
        pkt.extend_from_slice(&1u16.to_be_bytes());

        // Answer 1: www.example.com CNAME cdn.example.net
        pkt.extend_from_slice(&encode_name("www.example.com"));
        pkt.extend_from_slice(&Type::CNAME.0.to_be_bytes());
        pkt.extend_from_slice(&1u16.to_be_bytes());
        pkt.extend_from_slice(&120u32.to_be_bytes());
        let cname = encode_name("cdn.example.net");
        pkt.extend_from_slice(&(cname.len() as u16).to_be_bytes());
        pkt.extend_from_slice(&cname);

        // Answer 2: cdn.example.net A 203.0.113.10
        pkt.extend_from_slice(&encode_name("cdn.example.net"));
        pkt.extend_from_slice(&Type::A.0.to_be_bytes());
        pkt.extend_from_slice(&1u16.to_be_bytes());
        pkt.extend_from_slice(&120u32.to_be_bytes());
        pkt.extend_from_slice(&4u16.to_be_bytes());
        pkt.extend_from_slice(&[203, 0, 113, 10]);

        // Answer 3: www.example.com HTTPS priority=1 target=. alpn=h3,h2 ech=... ipv4hint=203.0.113.11
        let mut ech_contents = vec![
            0x01, 0x00, 0x20, 0x00, 0x02, 0xaa, 0xbb, 0x00, 0x04, 0, 1, 0, 1, 64,
        ];
        let pub_name = b"ech.example.com";
        ech_contents.push(pub_name.len() as u8);
        ech_contents.extend_from_slice(pub_name);
        let mut ech_cfg = 0xfe0du16.to_be_bytes().to_vec();
        ech_cfg.extend_from_slice(&(ech_contents.len() as u16).to_be_bytes());
        ech_cfg.extend_from_slice(&ech_contents);
        let mut ech_list = (ech_cfg.len() as u16).to_be_bytes().to_vec();
        ech_list.extend_from_slice(&ech_cfg);

        let mut svcb_rdata = vec![0, 1, 0]; // priority=1, target="."
        svcb_rdata.extend_from_slice(&[0, 1, 0, 6, 2, b'h', b'3', 2, b'h', b'2']); // alpn
        svcb_rdata.extend_from_slice(&[0, 4, 0, 4, 203, 0, 113, 11]); // ipv4hint
        svcb_rdata.extend_from_slice(&5u16.to_be_bytes());
        svcb_rdata.extend_from_slice(&(ech_list.len() as u16).to_be_bytes());
        svcb_rdata.extend_from_slice(&ech_list);

        pkt.extend_from_slice(&encode_name("www.example.com"));
        pkt.extend_from_slice(&Type::HTTPS.0.to_be_bytes());
        pkt.extend_from_slice(&1u16.to_be_bytes());
        pkt.extend_from_slice(&120u32.to_be_bytes());
        pkt.extend_from_slice(&(svcb_rdata.len() as u16).to_be_bytes());
        pkt.extend_from_slice(&svcb_rdata);

        let (src, dst) = addrs();
        let ctx = SniffContext::new();
        assert!(handle_dns(
            src,
            dst,
            &pkt,
            &test_args(vec![ProtocolFilter::Dns]),
            &ctx
        ));

        // CNAME chain maps resolved A IP back to www.example.com
        assert_eq!(
            ctx.dns_cache
                .lookup_ip(IpAddr::V4(Ipv4Addr::new(203, 0, 113, 10))),
            Some("www.example.com".to_string())
        );
        // ipv4hint also maps back to www.example.com
        assert_eq!(
            ctx.dns_cache
                .lookup_ip(IpAddr::V4(Ipv4Addr::new(203, 0, 113, 11))),
            Some("www.example.com".to_string())
        );
        let meta = ctx
            .dns_cache
            .lookup_https_metadata("www.example.com")
            .unwrap();
        assert_eq!(meta.alpn, vec!["h3", "h2"]);
        assert!(meta.has_ech);
        assert_eq!(meta.ech_public_name.as_deref(), Some("ech.example.com"));
    }

    #[test]
    fn cached_names_expire_by_capture_time() {
        let ctx = SniffContext::new();
        let ip = IpAddr::V4(Ipv4Addr::new(203, 0, 113, 10));
        ctx.clock.set_capture_time(1_700_000_000, 0);
        ctx.dns_cache.insert_ip(ip, "old.example".to_string(), 60);
        ctx.clock.set_capture_time(1_700_000_059, 0);
        assert_eq!(ctx.dns_cache.lookup_ip(ip).as_deref(), Some("old.example"));
        ctx.clock.set_capture_time(1_700_000_060, 0);
        assert_eq!(ctx.dns_cache.lookup_ip(ip), None);
    }

    #[test]
    fn handle_mdns_recognizes_a_questionless_rfc6762_response() {
        let response: &[u8] = b"\x00\x00\x84\x00\x00\x00\x00\x01\x00\x00\x00\x00\
                                \x04host\x05local\x00\x00\x01\x80\x01\x00\x00\x00\x78\
                                \x00\x04\x0a\x00\x00\x05";
        let (src, dst) = addrs();
        let ctx = SniffContext::new();
        assert!(handle_mdns(
            src,
            dst,
            response,
            &test_args(vec![ProtocolFilter::Mdns]),
            &ctx
        ));
    }
}
