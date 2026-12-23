//! DNS-over-HTTPS over HTTP/3 (RFC 8484 / RFC 9114) via `quinn` and `h3`.

use crate::error::ResolverError;
use crate::http::MAX_BODY_LEN;
use crate::quic::{self, Limited};
use crate::runtime;
use crate::tls::{self, RootCertPolicy};
use bytes::{Buf, Bytes};
use quinn::VarInt;
use std::net::{IpAddr, Ipv6Addr};
use std::time::{Duration, Instant};

/// The IANA-assigned port for HTTP/3 DoH.
#[allow(dead_code)]
pub const PORT: u16 = 443;
/// The ALPN protocol identifier for HTTP/3 (RFC 9114 §3.1).
pub const ALPN: &[u8] = b"h3";
/// Closes a connection without an error (RFC 9114 §8.1).
const H3_NO_ERROR: VarInt = VarInt::from_u32(0x100);

/// Performs a DoH `POST` over HTTP/3 (QUIC + TLS 1.3).
///
/// # Errors
/// Returns [`ResolverError::TlsSetup`], [`ResolverError::Connect`],
/// [`ResolverError::Quic`], or [`ResolverError::Http`] on failure.
pub(crate) fn post_dns_message(
    server: &str,
    bootstrap: Option<IpAddr>,
    port: u16,
    path: &str,
    body: &[u8],
    policy: &RootCertPolicy,
    timeout: Duration,
) -> Result<Vec<u8>, ResolverError> {
    if !path.starts_with('/') || !path.bytes().all(|b| (0x21..=0x7E).contains(&b)) {
        return Err(ResolverError::Http(format!(
            "invalid request path {path:?}"
        )));
    }
    if server.is_empty() || !server.bytes().all(|b| (0x21..=0x7E).contains(&b)) {
        return Err(ResolverError::Http(format!("invalid authority {server:?}")));
    }

    let tls_cfg = tls::build_client_config(policy, &[ALPN])?;
    let deadline = Instant::now().checked_add(timeout);

    runtime::block_on(async move {
        tokio::time::timeout(timeout, async {
            let conn = quic::connect(tls_cfg, server, bootstrap, port).await?;
            let result = post_async(conn.clone(), server, path, body, deadline).await;
            // Closing takes several round trips; quinn does it in the background.
            conn.close(H3_NO_ERROR, b"");
            result
        })
        .await
        .map_err(|_| ResolverError::Quic(format!("HTTP/3 query to {server}:{port} timed out")))?
    })
}

async fn post_async(
    conn: quinn::Connection,
    server: &str,
    path: &str,
    body: &[u8],
    deadline: Option<Instant>,
) -> Result<Vec<u8>, ResolverError> {
    let transport = Limited::new(h3_quinn::Connection::new(conn), deadline);
    let (mut driver, mut send_request) = h3::client::new(transport)
        .await
        .map_err(|e| ResolverError::Quic(format!("HTTP/3 handshake failed: {e}")))?;

    // Ends when the connection is closed.
    tokio::spawn(async move {
        let _ = std::future::poll_fn(|cx| driver.poll_close(cx)).await;
    });

    let authority = if server.parse::<Ipv6Addr>().is_ok() {
        format!("[{server}]")
    } else {
        server.to_string()
    };
    let uri = format!("https://{authority}{path}");
    let req = ::http::Request::builder()
        .method(::http::Method::POST)
        .uri(uri)
        .header(::http::header::CONTENT_TYPE, "application/dns-message")
        .header(::http::header::ACCEPT, "application/dns-message")
        // Optional in HTTP/3, but Cloudflare rejects a POST without it.
        .header(::http::header::CONTENT_LENGTH, body.len())
        .body(())
        .map_err(|e| ResolverError::Http(format!("failed to build HTTP/3 request: {e}")))?;

    let mut stream = send_request
        .send_request(req)
        .await
        .map_err(|e| ResolverError::Quic(format!("HTTP/3 send_request failed: {e}")))?;
    stream
        .send_data(Bytes::copy_from_slice(body))
        .await
        .map_err(|e| ResolverError::Quic(format!("HTTP/3 send_data failed: {e}")))?;
    stream
        .finish()
        .await
        .map_err(|e| ResolverError::Quic(format!("HTTP/3 finish failed: {e}")))?;

    let response = stream
        .recv_response()
        .await
        .map_err(|e| ResolverError::Quic(format!("HTTP/3 recv_response failed: {e}")))?;
    validate_headers(response.status(), response.headers())?;

    let mut out = Vec::new();
    while let Some(mut chunk) = stream
        .recv_data()
        .await
        .map_err(|e| ResolverError::Quic(format!("HTTP/3 body read failed: {e}")))?
    {
        let remaining = chunk.remaining();
        if out.len().saturating_add(remaining) > MAX_BODY_LEN {
            return Err(ResolverError::Http(format!(
                "HTTP/3 response exceeds {MAX_BODY_LEN}-byte limit"
            )));
        }
        out.extend_from_slice(&chunk.copy_to_bytes(remaining));
    }

    Ok(out)
}

fn validate_headers(
    status: ::http::StatusCode,
    headers: &::http::HeaderMap,
) -> Result<(), ResolverError> {
    if status != ::http::StatusCode::OK {
        return Err(ResolverError::Http(format!(
            "server returned HTTP {} (expected 200)",
            status.as_u16()
        )));
    }
    let ct = headers
        .get(::http::header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .ok_or_else(|| {
            ResolverError::Http("missing Content-Type: application/dns-message".to_string())
        })?;
    let media_type = ct.split(';').next().unwrap_or("").trim();
    if !media_type.eq_ignore_ascii_case("application/dns-message") {
        return Err(ResolverError::Http(format!(
            "unexpected Content-Type {ct:?}"
        )));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::message;
    use std::net::Ipv4Addr;

    fn post(port: u16, timeout: Duration) -> Result<Vec<u8>, ResolverError> {
        let query = message::build_query("example.com", 0).unwrap();
        post_dns_message(
            "resolver.test",
            Some(IpAddr::V4(Ipv4Addr::LOCALHOST)),
            port,
            "/dns-query",
            &query,
            &tls::tests::test_root_policy(),
            timeout,
        )
    }

    #[test]
    fn http3_doh_loopback_round_trip() {
        let port = quic::tests::spawn_server(ALPN, |conn| async move {
            let mut h3_conn = h3::server::Connection::new(h3_quinn::Connection::new(conn))
                .await
                .unwrap();
            let resolver = h3_conn.accept().await.unwrap().unwrap();
            let (req, mut stream) = resolver.resolve_request().await.unwrap();
            let mut query = Vec::new();
            while let Some(mut chunk) = stream.recv_data().await.unwrap() {
                query.extend_from_slice(&chunk.copy_to_bytes(chunk.remaining()));
            }
            assert!(net_dns::Packet::parse(&query).is_ok());
            // Cloudflare answers 4xx without a Content-Length.
            let length = req.headers().get("content-length");
            let sent = length.and_then(|v| v.to_str().ok()?.parse().ok());
            let status = if sent == Some(query.len()) { 200 } else { 400 };

            let dns_resp = message::tests::synthetic_a_response(
                "example.com",
                0,
                Ipv4Addr::new(203, 0, 113, 9),
                180,
            );
            let resp = ::http::Response::builder()
                .status(status)
                .header("content-type", "application/dns-message")
                .body(())
                .unwrap();
            stream.send_response(resp).await.unwrap();
            stream.send_data(Bytes::from(dns_resp)).await.unwrap();
            stream.finish().await.unwrap();
            let _ = h3_conn.accept().await;
        });
        let raw = post(port, Duration::from_secs(10)).unwrap();
        let addrs = message::parse_response(&raw, 0, "example.com").unwrap();
        assert_eq!(addrs, vec![Ipv4Addr::new(203, 0, 113, 9)]);
    }

    /// Sends `start` on the response stream (or a control stream), then
    /// zeros for as long as the client takes them.
    fn spawn_flood(on_control_stream: bool, start: &'static [u8]) -> u16 {
        quic::tests::spawn_server(ALPN, move |conn| async move {
            let mut control = conn.open_uni().await.unwrap();
            let (mut response, _recv) = conn.accept_bi().await.unwrap();
            let target = if on_control_stream {
                &mut control
            } else {
                control.write_all(&[0, 4, 0]).await.unwrap(); // empty SETTINGS
                &mut response
            };
            target.write_all(start).await.unwrap();
            while target.write_all(&[0; 16 * 1024]).await.is_ok() {}
        })
    }

    #[test]
    fn an_endless_frame_ends_the_request() {
        // A length of 2^28, encoded in 8 bytes (RFC 9000 §16).
        const HEADERS: &[u8] = &[1, 0xC0, 0, 0, 0, 0x10, 0, 0, 0];
        const UNKNOWN: &[u8] = &[0x21, 0xC0, 0, 0, 0, 0x10, 0, 0, 0];
        const SETTINGS: &[u8] = &[0, 4, 0xC0, 0, 0, 0, 0x10, 0, 0, 0];
        for (control, start) in [(false, HEADERS), (false, UNKNOWN), (true, SETTINGS)] {
            let port = spawn_flood(control, start);
            let (tx, rx) = std::sync::mpsc::channel();
            std::thread::spawn(move || tx.send(post(port, Duration::from_secs(3))));
            let result = rx.recv_timeout(Duration::from_secs(10));
            assert!(result.expect("the request must end by itself").is_err());
        }
    }
}
