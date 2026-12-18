use std::{net::IpAddr, str, sync::Arc};

use crate::{
    cli::{Args, ProtocolFilter},
    colors,
    stats::Stats,
    util::sanitize_for_terminal,
};

/// Parses a plaintext HTTP payload; returns true if it appears to be HTTP.
pub fn handle_http(
    src: IpAddr,
    dst: IpAddr,
    sport: u16,
    dport: u16,
    payload: &[u8],
    args: &Args,
    stats: &Arc<Stats>,
) -> bool {
    if !args.protocol_enabled(&ProtocolFilter::Http) {
        return false;
    }

    if !args.host_allowed(src, dst) {
        return false;
    }

    if !args.port_allowed(sport, dport) {
        return false;
    }

    const MAX_LINE_BYTES: usize = 1024;
    let first_bytes = payload.split(|&b| b == b'\n').next().unwrap_or(&[]);
    let first_bytes = first_bytes
        .get(..first_bytes.len().min(MAX_LINE_BYTES))
        .unwrap_or(first_bytes);
    let first_raw = match str::from_utf8(first_bytes) {
        Ok(line) => line.trim_end(),
        Err(_) => return false,
    };
    if first_raw.is_empty() {
        return false;
    }
    let first = sanitize_for_terminal(first_raw);

    if is_request(&first) {
        stats.http();

        println!(
            "{} {}:{} → {}:{} {first}",
            colors::http("[HTTP]"),
            colors::address(src),
            sport,
            colors::address(dst),
            dport,
        );

        return true;
    }

    if first.starts_with("HTTP/") {
        stats.http();

        let tag = response_color(&first);

        println!(
            "{tag} {}:{} → {}:{} {first}",
            colors::address(src),
            sport,
            colors::address(dst),
            dport,
        );

        return true;
    }

    false
}

fn is_request(line: &str) -> bool {
    const METHODS: &[&str] = &[
        "GET ", "POST ", "PUT ", "DELETE ", "PATCH ", "HEAD ", "OPTIONS ", "TRACE ", "CONNECT ",
    ];

    METHODS.iter().any(|m| line.starts_with(m)) && line.contains(" HTTP/")
}

fn response_color(line: &str) -> String {
    let code = line.split_whitespace().nth(1).unwrap_or("");

    match code.chars().next() {
        Some('2') => colors::success("[HTTP]"),
        Some('3') => colors::info("[HTTP]"),
        Some('4') => colors::warning("[HTTP]"),
        Some('5') => colors::error("[HTTP]"),
        _ => colors::http("[HTTP]"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn is_request_requires_http_version_marker() {
        assert!(is_request("GET /index.html HTTP/1.1"));
        assert!(!is_request("POST something in a body without http"));
    }
}
