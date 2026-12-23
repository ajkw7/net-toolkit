//! Extracts TLS ClientHello and ServerHello metadata — SNI, ALPN, supported
//! versions, Encrypted Client Hello (ECH, RFC 9849 extension `0xfe0d`), and
//! FoxIO JA4 / JA4S fingerprints.
//!
//! Record-layer framing ([`parse_tls_record_handshake`]) is separate from
//! raw handshake parsing ([`parse_client_hello`] / [`parse_server_hello`])
//! so both TCP/TLS and reassembled QUIC `CRYPTO` streams share one parser.
//! Every field is read with checked (`.get()`) access and returns `None` on
//! truncated, oversized, or malformed wire bytes.

use std::net::IpAddr;

use sha2::{Digest, Sha256};

use crate::{
    cli::{Args, ProtocolFilter},
    colors,
    context::SniffContext,
    flow::{FlowKey, Protocol},
    util::{read_be_u16, sanitize_for_terminal},
};

const CONTENT_TYPE_HANDSHAKE: u8 = 0x16;
const HANDSHAKE_TYPE_CLIENT_HELLO: u8 = 0x01;
const HANDSHAKE_TYPE_SERVER_HELLO: u8 = 0x02;

const EXTENSION_SERVER_NAME: u16 = 0x0000;
const EXTENSION_SIGNATURE_ALGORITHMS: u16 = 0x000d;
const EXTENSION_ALPN: u16 = 0x0010;
const EXTENSION_SUPPORTED_VERSIONS: u16 = 0x002b;
const EXTENSION_ECH: u16 = 0xfe0d;

const SNI_NAME_TYPE_HOST_NAME: u8 = 0;

/// RFC 8446 §4.1.3 HelloRetryRequest sentinel value carried in ServerHello.random.
const HELLO_RETRY_REQUEST_RANDOM: [u8; 32] = [
    0xCF, 0x21, 0xAD, 0x74, 0xE5, 0x9A, 0x61, 0x11, 0xBE, 0x1D, 0x8C, 0x02, 0x1E, 0x65, 0xB8, 0x91,
    0xC2, 0xA2, 0x11, 0x16, 0x7A, 0xBB, 0x8C, 0x5E, 0x07, 0x9E, 0x09, 0xE2, 0xC8, 0xA8, 0x33, 0x9C,
];

/// RFC 9849 §5: length of `ECHHelloRetryRequest.confirmation`.
const ECH_HRR_CONFIRMATION_LEN: usize = 8;

/// Upper bound on extensions/cipher suites/ALPNs iterated per handshake message.
const MAX_TLS_LIST_ITEMS: usize = 512;

/// Parsed Encrypted Client Hello extension (`0xfe0d`, RFC 9849).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum EchInfo {
    /// `OuterClientHello` carrying an HPKE-encrypted inner ClientHello.
    Outer {
        /// HPKE KDF identifier.
        kdf_id: u16,
        /// HPKE AEAD identifier.
        aead_id: u16,
        /// ECH configuration identifier.
        config_id: u8,
        /// Length of the HPKE encapsulated key (`enc`) in bytes.
        enc_len: usize,
        /// Length of the encrypted payload in bytes.
        payload_len: usize,
    },
    /// `InnerClientHello` marker.
    Inner,
}

/// Metadata extracted from a TLS `ClientHello` handshake message.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ClientHelloInfo {
    /// Server Name Indication hostname (outer decoy SNI when `ech` is `Outer`).
    pub sni: Option<String>,
    /// Offered ALPN protocol identifiers in wire order.
    pub alpn: Vec<String>,
    /// Values from `supported_versions` (extension `0x002b`), GREASE filtered.
    pub supported_versions: Vec<u16>,
    /// Highest non-GREASE supported version, or `legacy_version` if absent.
    pub version: u16,
    /// Parsed ECH extension (`0xfe0d`), if present.
    pub ech: Option<EchInfo>,
    /// FoxIO JA4 client fingerprint (`a_b_c`).
    pub ja4: String,
}

/// Metadata extracted from a TLS `ServerHello` handshake message.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ServerHelloInfo {
    /// Selected TLS version (`supported_versions` if present, else `legacy_version`).
    pub version: u16,
    /// Selected cipher suite identifier.
    pub cipher_suite: u16,
    /// Selected ALPN protocol if present in `ServerHello` extensions.
    pub alpn: Option<String>,
    /// True if `random` matches the RFC 8446 `HelloRetryRequest` sentinel.
    pub is_hello_retry_request: bool,
    /// True if this is a `HelloRetryRequest` with an 8-byte ECH extension
    /// (`0xfe0d`): either the server's proof that it accepted ECH or random
    /// bytes, which only the client can tell apart (RFC 9849 §7.1, §7.2.1).
    /// Rejection's `retry_configs` are in the `EncryptedExtensions` message,
    /// which is never visible here.
    pub ech_hrr_confirmation: bool,
    /// FoxIO JA4S server fingerprint (`a_b_c`).
    pub ja4s: String,
}

/// Parses a TCP payload as a TLS ClientHello or ServerHello record, logs it,
/// updates counters, and annotates `ctx.flows`. Returns `true` if recognized.
pub fn handle_tls(
    src: IpAddr,
    dst: IpAddr,
    sport: u16,
    dport: u16,
    payload: &[u8],
    args: &Args,
    ctx: &SniffContext,
) -> bool {
    if !args.protocol_enabled(&ProtocolFilter::Tls)
        || !args.host_allowed(src, dst)
        || !args.port_allowed(sport, dport)
    {
        return false;
    }

    let Some(handshake) = parse_tls_record_handshake(payload) else {
        return false;
    };

    let flow_key = FlowKey::new(Protocol::Tcp, src, Some(sport), dst, Some(dport));
    if let Some(info) = parse_client_hello(handshake, 't') {
        ctx.stats.tls();
        let dns_name = ctx
            .dns_cache
            .lookup_ip(dst)
            .or_else(|| ctx.dns_cache.lookup_ip(src));
        log_client_hello(src, dst, sport, dport, &info, dns_name.as_deref(), ctx);
        annotate_client_hello(&ctx.flows, &flow_key, &info, dns_name);
        return true;
    }

    if let Some(info) = parse_server_hello(handshake, 't') {
        ctx.stats.tls();
        log_server_hello(src, dst, sport, dport, &info);
        ctx.flows.annotate(&flow_key, |meta| {
            meta.ja4s = Some(info.ja4s.clone());
            if info.alpn.is_some() {
                meta.alpn = info.alpn.clone();
            }
            if info.ech_hrr_confirmation {
                meta.ech_detected = true;
            }
        });
        return true;
    }

    false
}

/// Returns `true` if `payload` starts with a TLS Handshake record prefix
/// (`0x16 0x03 0x01..=0x03`).
pub fn is_tls_handshake_prefix(payload: &[u8]) -> bool {
    matches!(
        payload.get(..3),
        Some([CONTENT_TYPE_HANDSHAKE, 0x03, 0x01..=0x03])
    )
}

/// Extracts the handshake message body from a single TLS record.
/// Returns `None` for non-Handshake records or incomplete records.
pub fn parse_tls_record_handshake(payload: &[u8]) -> Option<&[u8]> {
    if *payload.first()? != CONTENT_TYPE_HANDSHAKE {
        return None;
    }
    let record_len = usize::from(read_be_u16(payload, 3)?);
    let end = 5usize.checked_add(record_len)?;
    payload.get(5..end)
}

/// Extracts the SNI hostname from a TLS ClientHello record (backwards-compatible wrapper).
pub fn parse_client_hello_sni(payload: &[u8]) -> Option<String> {
    let handshake = parse_tls_record_handshake(payload)?;
    parse_client_hello(handshake, 't')?.sni
}

/// Parses a raw TLS `ClientHello` handshake message (without the 5-byte record header).
/// `transport` is `'t'` for TCP/TLS or `'q'` for QUIC.
pub fn parse_client_hello(handshake: &[u8], transport: char) -> Option<ClientHelloInfo> {
    let body = handshake_body(handshake, HANDSHAKE_TYPE_CLIENT_HELLO)?;
    let legacy_version = read_be_u16(body, 0)?;
    let after_random = body.get(34..)?;

    let session_id_len = usize::from(*after_random.first()?);
    let after_sid = after_random.get(1usize.checked_add(session_id_len)?..)?;

    let ciphers_len = usize::from(read_be_u16(after_sid, 0)?);
    if !ciphers_len.is_multiple_of(2) {
        return None;
    }
    let ciphers_bytes = after_sid.get(2..2usize.checked_add(ciphers_len)?)?;
    let ciphers = parse_u16_list(ciphers_bytes);

    let after_ciphers = after_sid.get(2usize.checked_add(ciphers_len)?..)?;
    let comp_len = usize::from(*after_ciphers.first()?);
    let after_comp = after_ciphers.get(1usize.checked_add(comp_len)?..)?;

    let extensions_bytes = if after_comp.len() >= 2 {
        let ext_len = usize::from(read_be_u16(after_comp, 0)?);
        after_comp.get(2..2usize.checked_add(ext_len)?)?
    } else {
        &[]
    };

    let mut sni = None;
    let mut alpn = Vec::new();
    let mut supported_versions = Vec::new();
    let mut sig_algs = Vec::new();
    let mut ech = None;
    let mut ext_types = Vec::new();

    for (ext_type, ext_data) in iter_extensions(extensions_bytes) {
        if is_grease(ext_type) {
            continue;
        }
        ext_types.push(ext_type);
        match ext_type {
            EXTENSION_SERVER_NAME => {
                if sni.is_none() {
                    sni = parse_server_name_extension(ext_data);
                }
            }
            EXTENSION_ALPN => alpn = parse_alpn_extension(ext_data),
            EXTENSION_SUPPORTED_VERSIONS => {
                supported_versions = parse_supported_versions_client(ext_data);
            }
            EXTENSION_SIGNATURE_ALGORITHMS => {
                sig_algs = parse_signature_algorithms(ext_data);
            }
            EXTENSION_ECH => ech = parse_ech_extension(ext_data),
            _ => {}
        }
    }

    let version = supported_versions
        .iter()
        .copied()
        .max()
        .unwrap_or(legacy_version);
    let ja4 = compute_ja4(
        transport,
        version,
        ext_types.contains(&EXTENSION_SERVER_NAME),
        &ciphers,
        &ext_types,
        alpn.first().copied(),
        &sig_algs,
    );

    Some(ClientHelloInfo {
        sni,
        alpn: alpn.into_iter().map(alpn_to_string).collect(),
        supported_versions,
        version,
        ech,
        ja4,
    })
}

/// Parses a raw TLS `ServerHello` handshake message (without the 5-byte record header).
/// `transport` is `'t'` for TCP/TLS or `'q'` for QUIC.
pub fn parse_server_hello(handshake: &[u8], transport: char) -> Option<ServerHelloInfo> {
    let body = handshake_body(handshake, HANDSHAKE_TYPE_SERVER_HELLO)?;
    let legacy_version = read_be_u16(body, 0)?;
    let random = body.get(2..34)?;
    let is_hello_retry_request = random == HELLO_RETRY_REQUEST_RANDOM;

    let after_random = body.get(34..)?;
    let session_id_len = usize::from(*after_random.first()?);
    let after_sid = after_random.get(1usize.checked_add(session_id_len)?..)?;

    let cipher_suite = read_be_u16(after_sid, 0)?;
    // Skip 1-byte legacy_compression_method.
    let after_comp = after_sid.get(3..)?;

    let extensions_bytes = if after_comp.len() >= 2 {
        let ext_len = usize::from(read_be_u16(after_comp, 0)?);
        after_comp.get(2..2usize.checked_add(ext_len)?)?
    } else {
        &[]
    };

    let mut selected_version = None;
    let mut alpn = None;
    let mut ech_hrr_confirmation = false;
    let mut ext_types = Vec::new();

    for (ext_type, ext_data) in iter_extensions(extensions_bytes) {
        if is_grease(ext_type) {
            continue;
        }
        ext_types.push(ext_type);
        match ext_type {
            EXTENSION_SUPPORTED_VERSIONS => {
                selected_version = read_be_u16(ext_data, 0);
            }
            EXTENSION_ALPN => {
                alpn = parse_alpn_extension(ext_data).first().copied();
            }
            EXTENSION_ECH => {
                ech_hrr_confirmation =
                    is_hello_retry_request && ext_data.len() == ECH_HRR_CONFIRMATION_LEN;
            }
            _ => {}
        }
    }

    let version = selected_version.unwrap_or(legacy_version);
    let ja4s = compute_ja4s(transport, version, cipher_suite, &ext_types, alpn);

    Some(ServerHelloInfo {
        version,
        cipher_suite,
        alpn: alpn.map(alpn_to_string),
        is_hello_retry_request,
        ech_hrr_confirmation,
        ja4s,
    })
}

/// Whether a raw handshake message is a HelloRetryRequest: a ServerHello with
/// a fixed `random` (RFC 8446 §4.1.3).
pub(crate) fn is_hello_retry_request(handshake: &[u8]) -> bool {
    handshake_body(handshake, HANDSHAKE_TYPE_SERVER_HELLO)
        .is_some_and(|body| body.get(2..34) == Some(HELLO_RETRY_REQUEST_RANDOM.as_slice()))
}

fn handshake_body(handshake: &[u8], expected_type: u8) -> Option<&[u8]> {
    if *handshake.first()? != expected_type {
        return None;
    }
    let hs_len = (usize::from(*handshake.get(1)?) << 16)
        | (usize::from(*handshake.get(2)?) << 8)
        | usize::from(*handshake.get(3)?);
    let end = 4usize.checked_add(hs_len)?;
    handshake.get(4..end)
}

fn iter_extensions(mut extensions: &[u8]) -> Vec<(u16, &[u8])> {
    let mut out = Vec::new();
    for _ in 0..MAX_TLS_LIST_ITEMS {
        if extensions.len() < 4 {
            break;
        }
        let Some(ext_type) = read_be_u16(extensions, 0) else {
            break;
        };
        let Some(ext_len) = read_be_u16(extensions, 2).map(usize::from) else {
            break;
        };
        let Some(end) = 4usize.checked_add(ext_len) else {
            break;
        };
        let Some(ext_data) = extensions.get(4..end) else {
            break;
        };
        out.push((ext_type, ext_data));
        let Some(rest) = extensions.get(end..) else {
            break;
        };
        extensions = rest;
    }
    out
}

/// Reads a list of `u16`s, leaving out GREASE values.
fn parse_u16_list(bytes: &[u8]) -> Vec<u16> {
    let mut out = Vec::new();
    for &[hi, lo] in bytes.as_chunks::<2>().0.iter().take(MAX_TLS_LIST_ITEMS) {
        let val = u16::from_be_bytes([hi, lo]);
        if !is_grease(val) {
            out.push(val);
        }
    }
    out
}

fn parse_server_name_extension(data: &[u8]) -> Option<String> {
    let list_len = usize::from(read_be_u16(data, 0)?);
    let mut list = data.get(2..2usize.checked_add(list_len)?)?;

    for _ in 0..MAX_TLS_LIST_ITEMS {
        if list.len() < 3 {
            break;
        }
        let name_type = *list.first()?;
        let name_len = usize::from(read_be_u16(list, 1)?);
        let end = 3usize.checked_add(name_len)?;
        let name = list.get(3..end)?;

        if name_type == SNI_NAME_TYPE_HOST_NAME {
            return std::str::from_utf8(name).ok().map(str::to_string);
        }
        list = list.get(end..)?;
    }

    None
}

/// Returns the ALPN protocol names in wire order; they are opaque bytes, not
/// necessarily text.
fn parse_alpn_extension(data: &[u8]) -> Vec<&[u8]> {
    let Some(list_len) = read_be_u16(data, 0).map(usize::from) else {
        return Vec::new();
    };
    let Some(end) = 2usize.checked_add(list_len) else {
        return Vec::new();
    };
    let Some(mut list) = data.get(2..end) else {
        return Vec::new();
    };

    let mut out = Vec::new();
    for _ in 0..MAX_TLS_LIST_ITEMS {
        let Some((&len, rest)) = list.split_first() else {
            break;
        };
        let len = usize::from(len);
        let Some(proto) = rest.get(..len) else {
            break;
        };
        out.push(proto);
        let Some(next) = rest.get(len..) else {
            break;
        };
        list = next;
    }
    out
}

/// An ALPN name as text, or with `\xNN` escapes if it isn't UTF-8.
fn alpn_to_string(proto: &[u8]) -> String {
    std::str::from_utf8(proto).map_or_else(|_| proto.escape_ascii().to_string(), str::to_string)
}

fn parse_supported_versions_client(data: &[u8]) -> Vec<u16> {
    let Some(&list_len) = data.first() else {
        return Vec::new();
    };
    let Some(list) = data.get(1..1 + usize::from(list_len)) else {
        return Vec::new();
    };
    parse_u16_list(list)
}

fn parse_signature_algorithms(data: &[u8]) -> Vec<u16> {
    let Some(list_len) = read_be_u16(data, 0).map(usize::from) else {
        return Vec::new();
    };
    let Some(end) = 2usize.checked_add(list_len) else {
        return Vec::new();
    };
    let Some(list) = data.get(2..end) else {
        return Vec::new();
    };
    parse_u16_list(list)
}

/// Parses RFC 9849 `ECHClientHello` extension (`0xfe0d`).
fn parse_ech_extension(data: &[u8]) -> Option<EchInfo> {
    let ech_type = *data.first()?;
    match ech_type {
        0 => {
            // OuterClientHello:
            //   type(1) | kdf_id(2) | aead_id(2) | config_id(1) | enc(u16 len + bytes) | payload(u16 len + bytes)
            let kdf_id = read_be_u16(data, 1)?;
            let aead_id = read_be_u16(data, 3)?;
            let config_id = *data.get(5)?;
            let enc_len = usize::from(read_be_u16(data, 6)?);
            let payload_len_off = 8usize.checked_add(enc_len)?;
            let payload_len = usize::from(read_be_u16(data, payload_len_off)?);
            let payload_end = payload_len_off.checked_add(2)?.checked_add(payload_len)?;
            if payload_end > data.len() {
                return None;
            }
            Some(EchInfo::Outer {
                kdf_id,
                aead_id,
                config_id,
                enc_len,
                payload_len,
            })
        }
        1 => Some(EchInfo::Inner),
        _ => None,
    }
}

fn is_grease(val: u16) -> bool {
    (val & 0x0f0f) == 0x0a0a && (val >> 8) == (val & 0xff)
}

fn ja4_version(version: u16) -> &'static str {
    match version {
        0x0304 => "13",
        0x0303 => "12",
        0x0302 => "11",
        0x0301 => "10",
        0x0300 => "s3",
        0x0002 => "s2",
        _ => "00",
    }
}

/// The first and last characters of the first ALPN value, or of its hex form
/// if either is not an ASCII letter or digit.
fn ja4_alpn(alpn: Option<&[u8]>) -> String {
    let Some((&first, &last)) = alpn.and_then(|a| a.first().zip(a.last())) else {
        return "00".to_string();
    };
    if first.is_ascii_alphanumeric() && last.is_ascii_alphanumeric() {
        format!("{}{}", char::from(first), char::from(last))
    } else {
        format!("{:x}{:x}", first >> 4, last & 0x0f)
    }
}

fn sha256_12(input: &str) -> String {
    if input.is_empty() {
        return "000000000000".to_string();
    }
    let digest = Sha256::digest(input.as_bytes());
    let mut hex = String::with_capacity(12);
    for byte in digest.iter().take(6) {
        hex.push_str(&format!("{byte:02x}"));
    }
    hex
}

fn join_hex_u16(values: &[u16]) -> String {
    values
        .iter()
        .map(|v| format!("{v:04x}"))
        .collect::<Vec<_>>()
        .join(",")
}

fn compute_ja4(
    transport: char,
    version: u16,
    has_sni: bool,
    ciphers: &[u16],
    ext_types: &[u16],
    alpn: Option<&[u8]>,
    sig_algs: &[u16],
) -> String {
    let sni_char = if has_sni { 'd' } else { 'i' };
    let cipher_count = ciphers.len().min(99);
    let ext_count = ext_types.len().min(99);
    let alpn_code = ja4_alpn(alpn);
    let a = format!(
        "{transport}{}{sni_char}{cipher_count:02}{ext_count:02}{alpn_code}",
        ja4_version(version)
    );

    let mut sorted_ciphers = ciphers.to_vec();
    sorted_ciphers.sort_unstable();
    let b = sha256_12(&join_hex_u16(&sorted_ciphers));

    let mut sorted_exts: Vec<u16> = ext_types
        .iter()
        .copied()
        .filter(|&e| e != EXTENSION_SERVER_NAME && e != EXTENSION_ALPN)
        .collect();
    sorted_exts.sort_unstable();
    let mut c_input = join_hex_u16(&sorted_exts);
    if !sig_algs.is_empty() {
        c_input.push('_');
        c_input.push_str(&join_hex_u16(sig_algs));
    }
    let c = sha256_12(&c_input);

    format!("{a}_{b}_{c}")
}

fn compute_ja4s(
    transport: char,
    version: u16,
    cipher_suite: u16,
    ext_types: &[u16],
    alpn: Option<&[u8]>,
) -> String {
    let ext_count = ext_types.len().min(99);
    let alpn_code = ja4_alpn(alpn);
    let a = format!(
        "{transport}{}{ext_count:02}{alpn_code}",
        ja4_version(version)
    );
    let b = format!("{cipher_suite:04x}");
    let c = sha256_12(&join_hex_u16(ext_types));
    format!("{a}_{b}_{c}")
}

fn log_client_hello(
    src: IpAddr,
    dst: IpAddr,
    sport: u16,
    dport: u16,
    info: &ClientHelloInfo,
    dns_name: Option<&str>,
    ctx: &SniffContext,
) {
    let mut fields = Vec::new();
    match &info.ech {
        Some(EchInfo::Outer {
            kdf_id,
            aead_id,
            config_id,
            ..
        }) => {
            ctx.stats.ech();
            if let Some(sni) = &info.sni {
                fields.push(format!("outer_sni={}", sanitize_for_terminal(sni)));
            }
            fields.push(format!(
                "ech=outer(cfg={config_id},kdf={kdf_id:#06x},aead={aead_id:#06x})"
            ));
            if let Some(dns) = dns_name {
                fields.push(format!("dns={}", sanitize_for_terminal(dns)));
            }
        }
        Some(EchInfo::Inner) => {
            ctx.stats.ech();
            if let Some(sni) = &info.sni {
                fields.push(format!("sni={}", sanitize_for_terminal(sni)));
            }
            fields.push("ech=inner".to_string());
        }
        None => {
            if let Some(sni) = &info.sni {
                fields.push(format!("sni={}", sanitize_for_terminal(sni)));
            }
        }
    }
    if !info.alpn.is_empty() {
        fields.push(format!(
            "alpn={}",
            sanitize_for_terminal(&info.alpn.join(","))
        ));
    }
    fields.push(format!("ja4={}", info.ja4));

    println!(
        "{} {}:{} → {}:{} {}",
        colors::https("[TLS]"),
        colors::address(src),
        sport,
        colors::address(dst),
        dport,
        fields.join(" "),
    );
}

fn log_server_hello(src: IpAddr, dst: IpAddr, sport: u16, dport: u16, info: &ServerHelloInfo) {
    println!(
        "{} {}:{} → {}:{} {}",
        colors::https("[TLS]"),
        colors::address(src),
        sport,
        colors::address(dst),
        dport,
        server_hello_fields(info),
    );
}

/// What is logged about a ServerHello, over TCP or QUIC.
pub(crate) fn server_hello_fields(info: &ServerHelloInfo) -> String {
    let mut fields = vec![
        format!("server_hello ver={:#06x}", info.version),
        format!("cipher={:#06x}", info.cipher_suite),
    ];
    if info.is_hello_retry_request {
        fields.push("hrr=true".to_string());
    }
    if info.ech_hrr_confirmation {
        fields.push("ech_hrr_confirmation=true".to_string());
    }
    fields.push(format!("ja4s={}", info.ja4s));
    fields.join(" ")
}

/// Records `info` on the flow. A later ClientHello on the same addresses and
/// ports replaces everything the earlier one said, so that the flow never
/// describes a mix of two connections.
pub(crate) fn annotate_client_hello(
    flows: &crate::flow::FlowTable,
    key: &FlowKey,
    info: &ClientHelloInfo,
    dns_name: Option<String>,
) {
    let is_outer = matches!(info.ech, Some(EchInfo::Outer { .. }));
    let (sni, outer_sni) = if is_outer {
        (None, info.sni.clone())
    } else {
        (info.sni.clone(), None)
    };
    flows.annotate(key, |meta| {
        if meta.dns_name.is_none() {
            meta.dns_name = dns_name;
        }
        let ja4 = Some(info.ja4.clone());
        if meta.ja4 != ja4 || meta.sni != sni || meta.outer_sni != outer_sni {
            meta.ja4s = None; // from an earlier connection
        }
        meta.sni = sni;
        meta.outer_sni = outer_sni;
        meta.ech_detected = info.ech.is_some();
        meta.alpn = info.alpn.first().cloned();
        meta.ja4 = ja4;
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ext(ext_type: u16, data: &[u8]) -> Vec<u8> {
        let mut v = ext_type.to_be_bytes().to_vec();
        v.extend_from_slice(&(data.len() as u16).to_be_bytes());
        v.extend_from_slice(data);
        v
    }

    fn sni_ext(hostname: &str) -> Vec<u8> {
        let mut entry = vec![SNI_NAME_TYPE_HOST_NAME];
        entry.extend_from_slice(&(hostname.len() as u16).to_be_bytes());
        entry.extend_from_slice(hostname.as_bytes());
        let mut list = (entry.len() as u16).to_be_bytes().to_vec();
        list.extend_from_slice(&entry);
        ext(EXTENSION_SERVER_NAME, &list)
    }

    fn alpn_ext(protos: &[&str]) -> Vec<u8> {
        let mut list = Vec::new();
        for p in protos {
            list.push(p.len() as u8);
            list.extend_from_slice(p.as_bytes());
        }
        let mut data = (list.len() as u16).to_be_bytes().to_vec();
        data.extend_from_slice(&list);
        ext(EXTENSION_ALPN, &data)
    }

    fn supported_versions_ext(versions: &[u16]) -> Vec<u8> {
        let mut list = Vec::new();
        for v in versions {
            list.extend_from_slice(&v.to_be_bytes());
        }
        let mut data = vec![list.len() as u8];
        data.extend_from_slice(&list);
        ext(EXTENSION_SUPPORTED_VERSIONS, &data)
    }

    fn ech_outer_ext(config_id: u8, kdf: u16, aead: u16, enc: &[u8], payload: &[u8]) -> Vec<u8> {
        let mut data = vec![0u8]; // outer
        data.extend_from_slice(&kdf.to_be_bytes());
        data.extend_from_slice(&aead.to_be_bytes());
        data.push(config_id);
        data.extend_from_slice(&(enc.len() as u16).to_be_bytes());
        data.extend_from_slice(enc);
        data.extend_from_slice(&(payload.len() as u16).to_be_bytes());
        data.extend_from_slice(payload);
        ext(EXTENSION_ECH, &data)
    }

    fn wrap_handshake(hs_type: u8, body: &[u8]) -> Vec<u8> {
        let len = body.len();
        let mut hs = vec![hs_type, (len >> 16) as u8, (len >> 8) as u8, len as u8];
        hs.extend_from_slice(body);
        hs
    }

    fn wrap_record(hs: &[u8]) -> Vec<u8> {
        let mut rec = vec![CONTENT_TYPE_HANDSHAKE, 0x03, 0x01];
        rec.extend_from_slice(&(hs.len() as u16).to_be_bytes());
        rec.extend_from_slice(hs);
        rec
    }

    fn build_client_hello(ciphers: &[u16], exts: &[Vec<u8>]) -> Vec<u8> {
        let mut body = vec![0x03, 0x03]; // legacy_version TLS 1.2
        body.extend_from_slice(&[0u8; 32]); // random
        body.push(0); // session_id_len
        body.extend_from_slice(&((ciphers.len() * 2) as u16).to_be_bytes());
        for c in ciphers {
            body.extend_from_slice(&c.to_be_bytes());
        }
        body.push(1);
        body.push(0); // null compression
        let mut ext_buf = Vec::new();
        for e in exts {
            ext_buf.extend_from_slice(e);
        }
        body.extend_from_slice(&(ext_buf.len() as u16).to_be_bytes());
        body.extend_from_slice(&ext_buf);
        wrap_handshake(HANDSHAKE_TYPE_CLIENT_HELLO, &body)
    }

    #[test]
    fn extracts_the_sni_hostname_from_a_client_hello() {
        let hs = build_client_hello(&[0x1301], &[sni_ext("example.com")]);
        let record = wrap_record(&hs);
        assert_eq!(
            parse_client_hello_sni(&record),
            Some("example.com".to_string())
        );
    }

    #[test]
    fn parses_ech_outer_and_inner_and_computes_ja4() {
        let exts = vec![
            sni_ext("cloudflare-ech.com"),
            alpn_ext(&["h2", "http/1.1"]),
            supported_versions_ext(&[0x0a0a, 0x0304, 0x0303]),
            ech_outer_ext(7, 0x0001, 0x0001, &[0x11; 32], &[0x22; 64]),
        ];
        let hs = build_client_hello(&[0x1a1a, 0x1302, 0x1301], &exts);
        let info = parse_client_hello(&hs, 't').unwrap();

        assert_eq!(info.sni.as_deref(), Some("cloudflare-ech.com"));
        assert_eq!(info.alpn, vec!["h2", "http/1.1"]);
        assert_eq!(info.supported_versions, vec![0x0304, 0x0303]);
        assert_eq!(info.version, 0x0304);
        assert_eq!(
            info.ech,
            Some(EchInfo::Outer {
                kdf_id: 0x0001,
                aead_id: 0x0001,
                config_id: 7,
                enc_len: 32,
                payload_len: 64,
            })
        );
        // GREASE filtered: 2 ciphers, 4 extensions (SNI, ALPN, supported_versions, ECH)
        assert!(info.ja4.starts_with("t13d0204h2_"), "got {}", info.ja4);

        let inner_hs = build_client_hello(&[0x1301], &[ext(EXTENSION_ECH, &[1u8])]);
        let inner = parse_client_hello(&inner_hs, 'q').unwrap();
        assert_eq!(inner.ech, Some(EchInfo::Inner));
        assert!(inner.ja4.starts_with("q12i010100_"), "got {}", inner.ja4);
    }

    #[test]
    fn parses_server_hello_hrr_ech_confirmation_and_ja4s() {
        let mut body = vec![0x03, 0x03];
        body.extend_from_slice(&HELLO_RETRY_REQUEST_RANDOM);
        body.push(0); // session_id_len
        body.extend_from_slice(&0x1301u16.to_be_bytes());
        body.push(0); // compression
        let mut ext_buf = supported_versions_ext(&[]); // unused
        ext_buf.clear();
        ext_buf.extend_from_slice(&ext(EXTENSION_SUPPORTED_VERSIONS, &0x0304u16.to_be_bytes()));
        ext_buf.extend_from_slice(&ext(EXTENSION_ECH, &[0xaa; 8]));
        body.extend_from_slice(&(ext_buf.len() as u16).to_be_bytes());
        body.extend_from_slice(&ext_buf);

        let hs = wrap_handshake(HANDSHAKE_TYPE_SERVER_HELLO, &body);
        let info = parse_server_hello(&hs, 't').unwrap();
        assert_eq!(info.version, 0x0304);
        assert_eq!(info.cipher_suite, 0x1301);
        assert!(info.is_hello_retry_request);
        assert!(info.ech_hrr_confirmation);
        assert!(info.ja4s.starts_with("t130200_1301_"), "got {}", info.ja4s);
    }

    #[test]
    fn ech_in_an_ordinary_server_hello_is_not_an_hrr_confirmation() {
        let mut body = vec![0x03, 0x03];
        body.extend_from_slice(&[7; 32]); // random
        body.extend_from_slice(&[0, 0x13, 0x01, 0]); // session id, cipher, compression
        let ech = ext(EXTENSION_ECH, &[0xaa; 8]);
        body.extend_from_slice(&(ech.len() as u16).to_be_bytes());
        body.extend_from_slice(&ech);
        let hs = wrap_handshake(HANDSHAKE_TYPE_SERVER_HELLO, &body);
        let info = parse_server_hello(&hs, 't').unwrap();
        assert!(!info.is_hello_retry_request);
        assert!(!info.ech_hrr_confirmation);
    }

    fn raw_alpn_ext(protos: &[&[u8]]) -> Vec<u8> {
        let mut list = Vec::new();
        for p in protos {
            list.push(p.len() as u8);
            list.extend_from_slice(p);
        }
        let mut data = (list.len() as u16).to_be_bytes().to_vec();
        data.extend_from_slice(&list);
        ext(EXTENSION_ALPN, &data)
    }

    fn ja4_of(exts: &[Vec<u8>]) -> String {
        let hs = build_client_hello(&[0x1301], exts);
        parse_client_hello(&hs, 't').unwrap().ja4
    }

    /// The examples in "ALPN Extension Value" of FoxIO's JA4.md.
    #[test]
    fn ja4_alpn_matches_the_specification_examples() {
        let cases: &[(&[u8], &str)] = &[
            (b"h2", "h2"),
            (b"http/1.1", "h1"),
            (b"x", "xx"),
            (b"", "00"),
            (&[0xab], "ab"),
            (&[0x20], "20"),
            (&[0xab, 0xcd], "ad"),
            (&[0x20, 0x61], "21"),
            (&[0x30, 0xab], "3b"),
            (&[0x61, 0x20], "60"),
            (&[0x30, 0x31, 0xab, 0xcd], "3d"),
            (&[0x30, 0xab, 0xcd, 0x31], "01"),
        ];
        for (alpn, want) in cases {
            // "h2" second: a first value that isn't text must not be skipped.
            let ja4 = ja4_of(&[raw_alpn_ext(&[alpn, b"h2"])]);
            assert_eq!(ja4.get(8..10), Some(*want), "ALPN {alpn:02x?} in {ja4}");
        }
    }

    #[test]
    fn keeps_an_alpn_value_that_is_not_utf8_readable() {
        let hs = build_client_hello(&[0x1301], &[raw_alpn_ext(&[&[0x30, 0xab], b"h2"])]);
        let info = parse_client_hello(&hs, 't').unwrap();
        assert_eq!(info.alpn, vec!["0\\xab", "h2"]);
    }

    #[test]
    fn ja4_ignores_grease_in_the_signature_algorithms() {
        let plain = ext(EXTENSION_SIGNATURE_ALGORITHMS, &[0, 2, 4, 3]);
        let greased = ext(EXTENSION_SIGNATURE_ALGORITHMS, &[0, 4, 0x3a, 0x3a, 4, 3]);
        assert_eq!(ja4_of(&[plain]), ja4_of(&[greased]));
    }

    #[test]
    fn ja4_says_domain_for_any_server_name_extension() {
        assert!(ja4_of(&[ext(EXTENSION_SERVER_NAME, &[])]).starts_with("t12d"));
        assert!(ja4_of(&[]).starts_with("t12i"));
    }

    /// The worked example of FoxIO's JA4.md, with GREASE added.
    #[test]
    fn ja4_matches_the_specification_example() {
        let ciphers = [
            0x0a0a, 0x1301, 0x1302, 0x1303, 0xc02b, 0xc02f, 0xc02c, 0xc030, 0xcca9, 0xcca8, 0xc013,
            0xc014, 0x009c, 0x009d, 0x002f, 0x0035,
        ];
        let mut sig_algs = vec![0, 16];
        for alg in [
            0x0403u16, 0x0804, 0x0401, 0x0503, 0x0805, 0x0501, 0x0806, 0x0601,
        ] {
            sig_algs.extend_from_slice(&alg.to_be_bytes());
        }
        let exts: Vec<_> = [
            0x1a1a, 0x001b, 0x0000, 0x0033, 0x0010, 0x4469, 0x0017, 0x002d, 0x000d, 0x0005, 0x0023,
            0x0012, 0x002b, 0xff01, 0x000b, 0x000a, 0x0015,
        ]
        .into_iter()
        .map(|ext_type| match ext_type {
            EXTENSION_SERVER_NAME => sni_ext("example.com"),
            EXTENSION_ALPN => alpn_ext(&["h2"]),
            EXTENSION_SUPPORTED_VERSIONS => supported_versions_ext(&[0x2a2a, 0x0304, 0x0303]),
            EXTENSION_SIGNATURE_ALGORITHMS => ext(ext_type, &sig_algs),
            _ => ext(ext_type, &[]),
        })
        .collect();
        let hs = build_client_hello(&ciphers, &exts);
        assert_eq!(
            parse_client_hello(&hs, 't').unwrap().ja4,
            "t13d1516h2_8daaf6152771_e5627efa2ab1"
        );
    }

    #[test]
    fn returns_none_for_non_handshake_or_truncated_input() {
        let hs = build_client_hello(&[0x1301], &[sni_ext("example.com")]);
        let mut record = wrap_record(&hs);
        *record.first_mut().unwrap() = 0x17;
        assert_eq!(parse_client_hello_sni(&record), None);

        let full = wrap_record(&hs);
        for len in 0..full.len() {
            let _ = parse_client_hello_sni(full.get(..len).unwrap());
        }
    }
}
