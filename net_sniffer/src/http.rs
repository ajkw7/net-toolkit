use std::{net::IpAddr, str, sync::Arc};

use crate::{
    cli::{Args, ProtocolFilter},
    colors,
    stats::Stats,
    util::sanitize_for_terminal,
};

/// Parse a plaintext HTTP payload
/// Returns true if the payload appears to be valid HTTP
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

    let text = match str::from_utf8(payload) {
        Ok(t) => t,
        Err(_) => return false,
    };

    let first = match text.lines().next() {
        Some(line) => line.trim_end(),
        None => return false,
    };
    let first = sanitize_for_terminal(first);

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

    METHODS.iter().any(|m| line.starts_with(m))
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
