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
const MAX_BODY_LEN: usize = 65_535;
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
    write!(
        stream,
        "POST {path} HTTP/1.1\r\n\
         Host: {host}\r\n\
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
    let mut saw_blank_line = false;
    for _ in 0..MAX_HEADER_LINES {
        let line = read_line(stream)?;
        if line.is_empty() {
            saw_blank_line = true;
            break;
        }
        if let Some((name, value)) = line.split_once(':') {
            let value = value.trim();
            match name.trim().to_ascii_lowercase().as_str() {
                "content-length" => {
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
                "transfer-encoding" if value.eq_ignore_ascii_case("chunked") => chunked = true,
                _ => {}
            }
        }
    }
    if !saw_blank_line {
        return Err(ResolverError::Http(
            "too many header lines before a blank line".to_string(),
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
    if buf.last() != Some(&b'\n') {
        return Err(ResolverError::Http(format!(
            "a header line exceeded {MAX_HEADER_LINE_LEN} bytes without a newline"
        )));
    }
    while matches!(buf.last(), Some(b'\n' | b'\r')) {
        buf.pop();
    }
    String::from_utf8(buf)
        .map_err(|_| ResolverError::Http("a header line was not valid UTF-8".to_string()))
}

fn parse_status_code(status_line: &str) -> Result<u16, ResolverError> {
    status_line
        .split_whitespace()
        .nth(1)
        .and_then(|code| code.parse().ok())
        .ok_or_else(|| ResolverError::Http(format!("malformed status line {status_line:?}")))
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
        let raw = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n2\r\nhe\r\n3\r\nllo\r\n0\r\n\r\n";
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
        let raw = b"HTTP/1.1 200 OK\r\nConnection: close\r\n\r\nhello";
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
}
