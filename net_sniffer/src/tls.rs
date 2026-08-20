//! Extracts the SNI (Server Name Indication) hostname from a TLS
//! ClientHello. Scope is deliberately narrow — enough of the TLS
//! record/handshake layer to read one extension out of one message
//! type, not a TLS implementation: no certificate/key parsing, no
//! reassembly across TCP segments, nothing past the first
//! `server_name` extension found. Every field is read with checked
//! (`.get()`) access and the whole parse returns `None` rather than
//! panicking on truncated, oversized, or otherwise malformed input —
//! this runs directly on unauthenticated bytes off the wire.

use std::{net::IpAddr, sync::Arc};

use crate::{
    cli::{Args, ProtocolFilter},
    colors,
    stats::Stats,
    util::{read_be_u16, sanitize_for_terminal},
};

const CONTENT_TYPE_HANDSHAKE: u8 = 0x16;
const HANDSHAKE_TYPE_CLIENT_HELLO: u8 = 0x01;
const EXTENSION_SERVER_NAME: u16 = 0;
const SNI_NAME_TYPE_HOST_NAME: u8 = 0;

/// Parses a TCP payload as a TLS ClientHello and, if it carries an SNI
/// hostname, logs it. Returns `true` if the payload was recognized and
/// handled (matching [`crate::http::handle_http`]'s contract, so
/// callers can tell whether to also fall through to generic TCP logging).
pub fn handle_tls(
    src: IpAddr,
    dst: IpAddr,
    sport: u16,
    dport: u16,
    payload: &[u8],
    args: &Args,
    stats: &Arc<Stats>,
) -> bool {
    if !args.protocol_enabled(&ProtocolFilter::Tls) {
        return false;
    }

    if !args.host_allowed(src, dst) {
        return false;
    }

    if !args.port_allowed(sport, dport) {
        return false;
    }

    let Some(sni) = parse_client_hello_sni(payload) else {
        return false;
    };

    stats.tls();

    let sni = sanitize_for_terminal(&sni);
    println!(
        "{} {}:{} → {}:{} sni={sni}",
        colors::https("[TLS]"),
        colors::address(src),
        sport,
        colors::address(dst),
        dport,
    );

    true
}

/// Extracts the SNI hostname from a TLS ClientHello record, if
/// `payload` starts with one and it fits in this single buffer.
/// `None` for anything else: a non-Handshake record, a Handshake
/// that isn't a ClientHello, a ClientHello with no `server_name`
/// extension, or a record split across more than one TCP segment
/// (this crate doesn't reassemble TCP streams — see
/// [`crate::flow::FlowTable`]'s doc comment for why).
pub fn parse_client_hello_sni(payload: &[u8]) -> Option<String> {
    if *payload.first()? != CONTENT_TYPE_HANDSHAKE {
        return None;
    }

    let record_len = read_be_u16(payload, 3)? as usize;
    let record_body = payload.get(5..5 + record_len)?;

    if *record_body.first()? != HANDSHAKE_TYPE_CLIENT_HELLO {
        return None;
    }

    let hs_len_bytes = record_body.get(1..4)?;
    let hs_len = (usize::from(*hs_len_bytes.first()?) << 16)
        | (usize::from(*hs_len_bytes.get(1)?) << 8)
        | usize::from(*hs_len_bytes.get(2)?);
    let hello = record_body.get(4..4 + hs_len)?;

    let extensions = client_hello_extensions(hello)?;
    find_server_name_extension(extensions).and_then(parse_server_name_extension)
}

/// Skips `legacy_version` + `random` + `session_id` + `cipher_suites` +
/// `compression_methods` and returns the raw `extensions` block.
fn client_hello_extensions(hello: &[u8]) -> Option<&[u8]> {
    let after_random = hello.get(34..)?; // legacy_version(2) + random(32)

    let session_id_len = usize::from(*after_random.first()?);
    let after_session_id = after_random.get(1 + session_id_len..)?;

    let cipher_suites_len = read_be_u16(after_session_id, 0)? as usize;
    let after_ciphers = after_session_id.get(2 + cipher_suites_len..)?;

    let compression_len = usize::from(*after_ciphers.first()?);
    let after_compression = after_ciphers.get(1 + compression_len..)?;

    let ext_total_len = read_be_u16(after_compression, 0)? as usize;
    after_compression.get(2..2 + ext_total_len)
}

/// Walks a TLS extensions block (`type(2) | length(2) | data(length)`
/// entries) and returns the data of the first `server_name` extension.
fn find_server_name_extension(mut extensions: &[u8]) -> Option<&[u8]> {
    while extensions.len() >= 4 {
        let ext_type = read_be_u16(extensions, 0)?;
        let ext_len = read_be_u16(extensions, 2)? as usize;
        let ext_data = extensions.get(4..4 + ext_len)?;

        if ext_type == EXTENSION_SERVER_NAME {
            return Some(ext_data);
        }

        extensions = extensions.get(4 + ext_len..)?;
    }

    None
}

/// Parses a `server_name` extension's `ServerNameList` and returns the
/// first `host_name`-type entry.
fn parse_server_name_extension(data: &[u8]) -> Option<String> {
    let list_len = read_be_u16(data, 0)? as usize;
    let mut list = data.get(2..2 + list_len)?;

    while list.len() >= 3 {
        let name_type = *list.first()?;
        let name_len = read_be_u16(list, 1)? as usize;
        let name = list.get(3..3 + name_len)?;

        if name_type == SNI_NAME_TYPE_HOST_NAME {
            return std::str::from_utf8(name).ok().map(str::to_string);
        }

        list = list.get(3 + name_len..)?;
    }

    None
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Builds a minimal single-segment ClientHello record carrying one
    /// `server_name` extension for `hostname`.
    fn client_hello_with_sni(hostname: &str) -> Vec<u8> {
        let name_entry = {
            let mut v = vec![SNI_NAME_TYPE_HOST_NAME];
            v.extend_from_slice(&(hostname.len() as u16).to_be_bytes());
            v.extend_from_slice(hostname.as_bytes());
            v
        };
        let server_name_list = {
            let mut v = (name_entry.len() as u16).to_be_bytes().to_vec();
            v.extend_from_slice(&name_entry);
            v
        };
        let sni_extension = {
            let mut v = 0u16.to_be_bytes().to_vec(); // extension type = server_name
            v.extend_from_slice(&(server_name_list.len() as u16).to_be_bytes());
            v.extend_from_slice(&server_name_list);
            v
        };

        let mut hello = vec![0x03, 0x03]; // legacy_version
        hello.extend_from_slice(&[0u8; 32]); // random
        hello.push(0); // session_id_length = 0
        hello.extend_from_slice(&0u16.to_be_bytes()); // cipher_suites_length = 0
        hello.push(0); // compression_methods_length = 0
        hello.extend_from_slice(&(sni_extension.len() as u16).to_be_bytes());
        hello.extend_from_slice(&sni_extension);

        let mut handshake = vec![HANDSHAKE_TYPE_CLIENT_HELLO];
        let hs_len = hello.len();
        handshake.push((hs_len >> 16) as u8);
        handshake.push((hs_len >> 8) as u8);
        handshake.push(hs_len as u8);
        handshake.extend_from_slice(&hello);

        let mut record = vec![CONTENT_TYPE_HANDSHAKE, 0x03, 0x01]; // type, legacy record version
        record.extend_from_slice(&(handshake.len() as u16).to_be_bytes());
        record.extend_from_slice(&handshake);
        record
    }

    #[test]
    fn extracts_the_sni_hostname_from_a_client_hello() {
        let record = client_hello_with_sni("example.com");
        assert_eq!(
            parse_client_hello_sni(&record),
            Some("example.com".to_string())
        );
    }

    #[test]
    fn returns_none_for_a_non_handshake_record() {
        let mut record = client_hello_with_sni("example.com");
        *record.first_mut().unwrap() = 0x17; // application_data
        assert_eq!(parse_client_hello_sni(&record), None);
    }

    #[test]
    fn returns_none_for_a_client_hello_with_no_server_name_extension() {
        let mut hello = vec![0x03, 0x03];
        hello.extend_from_slice(&[0u8; 32]);
        hello.push(0);
        hello.extend_from_slice(&0u16.to_be_bytes());
        hello.push(0);
        hello.extend_from_slice(&0u16.to_be_bytes()); // extensions_length = 0

        let mut handshake = vec![HANDSHAKE_TYPE_CLIENT_HELLO];
        let hs_len = hello.len();
        handshake.push((hs_len >> 16) as u8);
        handshake.push((hs_len >> 8) as u8);
        handshake.push(hs_len as u8);
        handshake.extend_from_slice(&hello);

        let mut record = vec![CONTENT_TYPE_HANDSHAKE, 0x03, 0x01];
        record.extend_from_slice(&(handshake.len() as u16).to_be_bytes());
        record.extend_from_slice(&handshake);

        assert_eq!(parse_client_hello_sni(&record), None);
    }

    #[test]
    fn never_panics_on_arbitrary_short_or_truncated_input() {
        let full = client_hello_with_sni("example.com");
        for len in 0..full.len() {
            let _ = parse_client_hello_sni(full.get(..len).unwrap());
        }
        for byte in 0..=255u8 {
            let _ = parse_client_hello_sni(&[byte]);
        }
    }
}
