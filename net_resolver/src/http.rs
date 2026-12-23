//! Just enough hand-rolled HTTP/1.1 (RFC 9112) to POST a DNS message
//! and read one back (RFC 8484's own recommended method) — not a
//! general HTTP client. Every bound below is a real, documented cap
//! (not just "large enough in practice"), since this reads bytes from
//! a server this crate doesn't control.

use crate::error::ResolverError;
use std::io::{BufRead, Read, Write};

/// Longest single header line accepted, headers included.
const MAX_HEADER_LINE_LEN: u64 = 4096;
/// Most header lines read before giving up — bounds the header loop
/// even against a server that never sends a terminating blank line.
const MAX_HEADER_LINES: u32 = 100;
/// Largest response body accepted. A DNS message is capped at 65535
/// bytes by the same 2-byte length field RFC 1035 uses for TCP framing
/// (DoH doesn't reuse that framing, but there's no reason a real answer
/// would be larger).
pub(crate) const MAX_BODY_LEN: usize = 65_535;
/// Most chunks read in a chunked-encoding body — bounds that loop the
/// same way `MAX_HEADER_LINES` bounds the header one.
const MAX_CHUNKS: u32 = 1024;

/// Writes a minimal `POST` request carrying `body` as
/// `application/dns-message` (RFC 8484 §4.1) to `path` on `host`.
pub fn write_post_request(
    stream: &mut impl Write,
    host: &str,
    path: &str,
    body: &[u8],
) -> Result<(), ResolverError> {
    if !path.starts_with('/') || !path.bytes().all(|b| (0x21..=0x7E).contains(&b)) {
        return Err(ResolverError::Http(format!(
            "invalid request path {path:?}"
        )));
    }
    if host.is_empty() || !host.bytes().all(|b| (0x21..=0x7E).contains(&b)) {
        return Err(ResolverError::Http(format!("invalid Host header {host:?}")));
    }
    let host_header = if host.parse::<std::net::Ipv6Addr>().is_ok() {
        format!("[{host}]")
    } else {
        host.to_string()
    };

    write!(
        stream,
        "POST {path} HTTP/1.1\r\n\
         Host: {host_header}\r\n\
         Content-Type: application/dns-message\r\n\
         Accept: application/dns-message\r\n\
         Content-Length: {}\r\n\
         Connection: close\r\n\
         \r\n",
        body.len()
    )
    .map_err(ResolverError::TlsIo)?;
    stream.write_all(body).map_err(ResolverError::TlsIo)
}

/// Reads a response's status line and headers, then its body —
/// handling both `Content-Length` and `Transfer-Encoding: chunked`
/// (RFC 9112 §6), since a real DoH server may use either.
///
/// # Errors
/// Returns [`ResolverError::Http`] if the response isn't a well-formed,
/// `200`-status HTTP/1.1 response within this module's bounds, or
/// [`ResolverError::TlsIo`] if reading from `stream` fails.
pub fn read_response(stream: &mut impl BufRead) -> Result<Vec<u8>, ResolverError> {
    let status_line = read_line(stream)?;
    let status = parse_status_code(&status_line)?;
    if status != 200 {
        return Err(ResolverError::Http(format!(
            "server returned HTTP {status} (expected 200)"
        )));
    }

    let mut content_length: Option<usize> = None;
    let mut chunked = false;
    let mut saw_dns_content_type = false;
    let mut saw_blank_line = false;
    for _ in 0..MAX_HEADER_LINES {
        let line = read_line(stream)?;
        if line.is_empty() {
            saw_blank_line = true;
            break;
        }
        let Some((name, value)) = line.split_once(':') else {
            return Err(ResolverError::Http(format!(
                "malformed header line {line:?}"
            )));
        };
        if name.is_empty() || name.bytes().any(|b| b.is_ascii_whitespace()) {
            return Err(ResolverError::Http(format!(
                "invalid header field name {name:?}"
            )));
        }
        let value = value.trim();
        match name.to_ascii_lowercase().as_str() {
            "content-length" => {
                if value.is_empty() || !value.bytes().all(|b| b.is_ascii_digit()) {
                    return Err(ResolverError::Http(format!(
                        "invalid Content-Length {value:?}"
                    )));
                }
                let parsed: usize = value.parse().map_err(|_| {
                    ResolverError::Http(format!("invalid Content-Length {value:?}"))
                })?;
                // RFC 9112 §6.3: conflicting lengths must be rejected.
                if content_length.is_some_and(|prev| prev != parsed) {
                    return Err(ResolverError::Http(
                        "conflicting Content-Length headers".to_string(),
                    ));
                }
                content_length = Some(parsed);
            }
            "transfer-encoding" => {
                if chunked {
                    return Err(ResolverError::Http(
                        "duplicate Transfer-Encoding header".to_string(),
                    ));
                }
                if value.eq_ignore_ascii_case("chunked") {
                    chunked = true;
                } else {
                    return Err(ResolverError::Http(format!(
                        "unsupported Transfer-Encoding {value:?}"
                    )));
                }
            }
            "content-encoding" => {
                if !value.eq_ignore_ascii_case("identity") {
                    return Err(ResolverError::Http(format!(
                        "unsupported Content-Encoding {value:?}"
                    )));
                }
            }
            "content-type" => {
                let media_type = value.split(';').next().unwrap_or("").trim();
                if !media_type.eq_ignore_ascii_case("application/dns-message") {
                    return Err(ResolverError::Http(format!(
                        "unexpected Content-Type {value:?}"
                    )));
                }
                saw_dns_content_type = true;
            }
            _ => {}
        }
    }
    if !saw_blank_line {
        return Err(ResolverError::Http(
            "too many header lines before a blank line".to_string(),
        ));
    }
    if !saw_dns_content_type {
        return Err(ResolverError::Http(
            "missing Content-Type: application/dns-message".to_string(),
        ));
    }
    if chunked && content_length.is_some() {
        return Err(ResolverError::Http(
            "conflicting Transfer-Encoding and Content-Length headers".to_string(),
        ));
    }

    if chunked {
        read_chunked_body(stream)
    } else if let Some(len) = content_length {
        read_fixed_body(stream, len)
    } else {
        read_body_until_eof(stream)
    }
}

fn read_fixed_body(stream: &mut impl Read, len: usize) -> Result<Vec<u8>, ResolverError> {
    if len > MAX_BODY_LEN {
        return Err(ResolverError::Http(format!(
            "response body ({len} bytes) exceeds the {MAX_BODY_LEN}-byte limit"
        )));
    }
    let mut body = vec![0u8; len];
    stream.read_exact(&mut body).map_err(ResolverError::TlsIo)?;
    Ok(body)
}

fn read_body_until_eof(stream: &mut impl Read) -> Result<Vec<u8>, ResolverError> {
    let mut body = Vec::new();
    stream
        .take(u64::try_from(MAX_BODY_LEN).unwrap_or(u64::MAX) + 1)
        .read_to_end(&mut body)
        .map_err(ResolverError::TlsIo)?;
    if body.len() > MAX_BODY_LEN {
        return Err(ResolverError::Http(format!(
            "response body exceeds the {MAX_BODY_LEN}-byte limit"
        )));
    }
    Ok(body)
}

fn read_chunked_body(stream: &mut impl BufRead) -> Result<Vec<u8>, ResolverError> {
    let mut body = Vec::new();
    for _ in 0..MAX_CHUNKS {
        let size_line = read_line(stream)?;
        let size_hex = size_line.split(';').next().unwrap_or("").trim();
        if size_hex.is_empty() || !size_hex.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err(ResolverError::Http(format!(
                "invalid chunk size {size_line:?}"
            )));
        }
        let size = usize::from_str_radix(size_hex, 16)
            .map_err(|_| ResolverError::Http(format!("invalid chunk size {size_line:?}")))?;

        if size == 0 {
            // A final chunk may be followed by trailer headers; either
            // way, a blank line ends the message (RFC 9112 §7.1.3).
            for _ in 0..MAX_HEADER_LINES {
                if read_line(stream)?.is_empty() {
                    return Ok(body);
                }
            }
            return Err(ResolverError::Http(
                "too many trailer lines after the final chunk".to_string(),
            ));
        }

        if body.len().saturating_add(size) > MAX_BODY_LEN {
            return Err(ResolverError::Http(format!(
                "chunked response exceeds the {MAX_BODY_LEN}-byte limit"
            )));
        }
        let mut chunk = vec![0u8; size];
        stream
            .read_exact(&mut chunk)
            .map_err(ResolverError::TlsIo)?;
        body.extend_from_slice(&chunk);

        let mut crlf = [0u8; 2];
        stream.read_exact(&mut crlf).map_err(ResolverError::TlsIo)?;
        if crlf != *b"\r\n" {
            return Err(ResolverError::Http(
                "missing CRLF terminator after chunk data".to_string(),
            ));
        }
    }
    Err(ResolverError::Http("too many chunks".to_string()))
}

/// Reads one `\r\n`- or `\n`-terminated line, stripped of its
/// terminator, bounded by [`MAX_HEADER_LINE_LEN`] so a server that
/// never sends a newline can't grow this without bound.
fn read_line(stream: &mut impl BufRead) -> Result<String, ResolverError> {
    let mut buf = Vec::new();
    let n = stream
        .by_ref()
        .take(MAX_HEADER_LINE_LEN)
        .read_until(b'\n', &mut buf)
        .map_err(ResolverError::TlsIo)?;
    if n == 0 {
        return Err(ResolverError::Http(
            "connection closed before a complete header line".to_string(),
        ));
    }
    if buf.pop() != Some(b'\n') {
        return Err(ResolverError::Http(format!(
            "a header line exceeded {MAX_HEADER_LINE_LEN} bytes without a newline"
        )));
    }
    if buf.last() == Some(&b'\r') {
        buf.pop();
    }
    if buf.contains(&b'\r') {
        return Err(ResolverError::Http(
            "bare CR in HTTP header line".to_string(),
        ));
    }
    String::from_utf8(buf)
        .map_err(|_| ResolverError::Http("a header line was not valid UTF-8".to_string()))
}

fn parse_status_code(status_line: &str) -> Result<u16, ResolverError> {
    let mut parts = status_line.split_whitespace();
    let version = parts.next();
    let code = parts.next();
    if !matches!(version, Some("HTTP/1.0" | "HTTP/1.1")) {
        return Err(ResolverError::Http(format!(
            "malformed status line {status_line:?}"
        )));
    }
    let Some(code_str) = code else {
        return Err(ResolverError::Http(format!(
            "malformed status line {status_line:?}"
        )));
    };
    if code_str.len() != 3 || !code_str.bytes().all(|b| b.is_ascii_digit()) {
        return Err(ResolverError::Http(format!(
            "malformed status line {status_line:?}"
        )));
    }
    code_str
        .parse()
        .map_err(|_| ResolverError::Http(format!("malformed status line {status_line:?}")))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn read_response_parses_a_content_length_body() {
        let raw = b"HTTP/1.1 200 OK\r\nContent-Type: application/dns-message\r\nContent-Length: 5\r\n\r\nhello";
        let mut cursor: &[u8] = raw;
        assert_eq!(read_response(&mut cursor).unwrap(), b"hello");
    }

    #[test]
    fn read_response_parses_a_chunked_body() {
        let raw = b"HTTP/1.1 200 OK\r\nContent-Type: application/dns-message\r\nTransfer-Encoding: chunked\r\n\r\n2\r\nhe\r\n3\r\nllo\r\n0\r\n\r\n";
        let mut cursor: &[u8] = raw;
        assert_eq!(read_response(&mut cursor).unwrap(), b"hello");
    }

    #[test]
    fn read_response_rejects_a_non_200_status() {
        let raw = b"HTTP/1.1 404 Not Found\r\n\r\n";
        let mut cursor: &[u8] = raw;
        assert!(matches!(
            read_response(&mut cursor),
            Err(ResolverError::Http(_))
        ));
    }

    #[test]
    fn read_response_falls_back_to_reading_until_eof() {
        let raw = b"HTTP/1.1 200 OK\r\nContent-Type: application/dns-message\r\nConnection: close\r\n\r\nhello";
        let mut cursor: &[u8] = raw;
        assert_eq!(read_response(&mut cursor).unwrap(), b"hello");
    }

    #[test]
    fn read_response_rejects_a_content_length_over_the_limit() {
        let raw = b"HTTP/1.1 200 OK\r\nContent-Length: 999999\r\n\r\n";
        let mut cursor: &[u8] = raw;
        assert!(matches!(
            read_response(&mut cursor),
            Err(ResolverError::Http(_))
        ));
    }

    #[test]
    fn read_response_rejects_an_unparseable_content_length() {
        let raw = b"HTTP/1.1 200 OK\r\nContent-Length: abc\r\n\r\nhello";
        let mut cursor: &[u8] = raw;
        assert!(matches!(
            read_response(&mut cursor),
            Err(ResolverError::Http(_))
        ));
    }

    #[test]
    fn read_response_rejects_conflicting_content_lengths() {
        let raw = b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\nContent-Length: 6\r\n\r\nhello!";
        let mut cursor: &[u8] = raw;
        assert!(matches!(
            read_response(&mut cursor),
            Err(ResolverError::Http(_))
        ));
    }

    #[test]
    fn write_post_request_includes_the_body_and_content_length() {
        let mut out = Vec::new();
        write_post_request(&mut out, "example.com", "/dns-query", b"abc").unwrap();
        let text = String::from_utf8(out).unwrap();
        assert!(text.starts_with("POST /dns-query HTTP/1.1\r\n"));
        assert!(text.contains("Host: example.com\r\n"));
        assert!(text.contains("Content-Length: 3\r\n"));
        assert!(text.ends_with("abc"));
    }

    #[test]
    fn write_post_request_rejects_crlf_injection_and_brackets_ipv6_host() {
        let mut out = Vec::new();
        assert!(write_post_request(&mut out, "example.com", "/dns\r\nX-Bad: 1", b"").is_err());
        assert!(write_post_request(&mut out, "example.com", "dns-query", b"").is_err());

        write_post_request(&mut out, "2606:4700:4700::1111", "/dns-query", b"abc").unwrap();
        let text = String::from_utf8(out).unwrap();
        assert!(text.contains("Host: [2606:4700:4700::1111]\r\n"));
    }

    #[test]
    fn read_response_rejects_malformed_framing_and_plus_lengths() {
        let plus_len = b"HTTP/1.1 200 OK\r\nContent-Length: +5\r\n\r\nhello";
        assert!(read_response(&mut plus_len.as_slice()).is_err());

        let bad_chunk_crlf =
            b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n2\r\nheXX0\r\n\r\n";
        assert!(read_response(&mut bad_chunk_crlf.as_slice()).is_err());

        let unsupported_te = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: gzip, chunked\r\n\r\n";
        assert!(read_response(&mut unsupported_te.as_slice()).is_err());

        let bad_status = b"GARBAGE +200 OK\r\n\r\n";
        assert!(read_response(&mut bad_status.as_slice()).is_err());
    }

    #[test]
    fn write_post_request_rejects_empty_spaces_and_does_not_bracket_host_port() {
        let mut out = Vec::new();
        assert!(write_post_request(&mut out, "", "/dns-query", b"").is_err());
        assert!(write_post_request(&mut out, "bad host", "/dns-query", b"").is_err());

        write_post_request(&mut out, "example.com:8443", "/dns-query", b"").unwrap();
        let text = String::from_utf8(out).unwrap();
        assert!(text.contains("Host: example.com:8443\r\n"));
    }

    #[test]
    fn read_response_rejects_bad_content_type_encoding_duplicate_te_and_bare_cr() {
        let wrong_ct =
            b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: 2\r\n\r\nok";
        assert!(read_response(&mut wrong_ct.as_slice()).is_err());

        let missing_ct = b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok";
        assert!(read_response(&mut missing_ct.as_slice()).is_err());

        let gzip_ce = b"HTTP/1.1 200 OK\r\nContent-Type: application/dns-message\r\nContent-Encoding: gzip\r\nContent-Length: 2\r\n\r\nok";
        assert!(read_response(&mut gzip_ce.as_slice()).is_err());

        let dup_te = b"HTTP/1.1 200 OK\r\nContent-Type: application/dns-message\r\nTransfer-Encoding: chunked\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n";
        assert!(read_response(&mut dup_te.as_slice()).is_err());

        let space_name = b"HTTP/1.1 200 OK\r\nContent-Type : application/dns-message\r\nContent-Length: 2\r\n\r\nok";
        assert!(read_response(&mut space_name.as_slice()).is_err());

        let bare_cr = b"HTTP/1.1 200 OK\r\nContent-Type: application/dns-message\rX-Bad: 1\r\nContent-Length: 2\r\n\r\nok";
        assert!(read_response(&mut bare_cr.as_slice()).is_err());
    }
}
