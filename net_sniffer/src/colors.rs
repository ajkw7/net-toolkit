use colored::{ColoredString, Colorize};
use std::fmt::Display;
use std::sync::atomic::{AtomicBool, Ordering};

static COLORS_ENABLED: AtomicBool = AtomicBool::new(true);

/// Disable ANSI colors globally
/// Called once from:
///     --no-color
pub fn disable() {
    COLORS_ENABLED.store(false, Ordering::Relaxed);
}

pub fn address(text: impl Display) -> String {
    apply(text.to_string(), |s| s.bright_white())
}

#[inline]
pub fn enabled() -> bool {
    COLORS_ENABLED.load(Ordering::Relaxed)
}

#[inline]
fn apply<F>(text: impl AsRef<str>, f: F) -> String
where
    F: FnOnce(&str) -> ColoredString,
{
    let s = text.as_ref();

    if enabled() {
        f(s).to_string()
    } else {
        s.to_string()
    }
}

pub fn tcp(text: impl AsRef<str>) -> String {
    apply(text, |s| s.yellow())
}

pub fn udp(text: impl AsRef<str>) -> String {
    apply(text, |s| s.white())
}

pub fn icmp(text: impl AsRef<str>) -> String {
    apply(text, |s| s.yellow().bold())
}

pub fn icmpv6(text: impl AsRef<str>) -> String {
    apply(text, |s| s.bright_yellow().bold())
}

pub fn arp(text: impl AsRef<str>) -> String {
    apply(text, |s| s.magenta().bold())
}

pub fn dns(text: impl AsRef<str>) -> String {
    apply(text, |s| s.bright_magenta().bold())
}

pub fn dhcp(text: impl AsRef<str>) -> String {
    apply(text, |s| s.blue().bold())
}

pub fn quic(text: impl AsRef<str>) -> String {
    apply(text, |s| s.bright_green().bold())
}

pub fn http(text: impl AsRef<str>) -> String {
    apply(text, |s| s.bright_cyan().bold())
}

/// Colors a `[TCP]`-style tag for traffic on the HTTPS port.
pub fn https(text: impl AsRef<str>) -> String {
    apply(text, |s| s.green().bold())
}

/// Colors a `[TCP]`-style tag for traffic on the SSH port.
pub fn ssh(text: impl AsRef<str>) -> String {
    apply(text, |s| s.yellow().bold())
}

pub fn error(text: impl AsRef<str>) -> String {
    apply(text, |s| s.red().bold())
}

pub fn success(text: impl AsRef<str>) -> String {
    apply(text, |s| s.green().bold())
}

pub fn warning(text: impl AsRef<str>) -> String {
    apply(text, |s| s.yellow().bold())
}

pub fn info(text: impl AsRef<str>) -> String {
    apply(text, |s| s.cyan())
}

pub fn title(text: impl AsRef<str>) -> String {
    apply(text, |s| s.bright_white().bold())
}
