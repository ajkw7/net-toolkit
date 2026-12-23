use regex::Regex;
use std::net::IpAddr;
use std::sync::OnceLock;

static LOGIN_RE: OnceLock<Result<Regex, regex::Error>> = OnceLock::new();
static LOGIN_COLON_RE: OnceLock<Result<Regex, regex::Error>> = OnceLock::new();
static ACCEPTED_RE: OnceLock<Result<Regex, regex::Error>> = OnceLock::new();
static SSHD_PREFIX_RE: OnceLock<Result<Regex, regex::Error>> = OnceLock::new();

/// A parsed failed SSH login attempt.
pub struct FailedLogin {
    /// Source IP address of the failed attempt.
    pub ip: IpAddr,
    /// Source port, which identifies the connection the attempt was made on.
    pub port: u16,
    /// Whether a public key was rejected. Clients offer every key they have,
    /// so one login can produce several of these.
    pub publickey: bool,
    /// How many attempts the line stands for: more than 1 only for syslog's
    /// "message repeated N times".
    pub count: usize,
}

/// What an sshd log line says about a login.
pub enum LoginEvent {
    /// An authentication method was rejected.
    Failed(FailedLogin),
    /// Someone logged in from this address.
    Accepted(IpAddr),
}

fn sshd_prefix_regex() -> Option<&'static Regex> {
    match SSHD_PREFIX_RE
        .get_or_init(|| Regex::new(r"^(?:[^:\n]|:\S)*\bsshd(?:-(?:session|auth))?(?:\[\d+\])?: "))
    {
        Ok(regex) => Some(regex),
        Err(err) => {
            eprintln!("failed to compile sshd prefix regex: {err}");
            None
        }
    }
}

/// Strips a leading syslog/journald prefix up to the first `sshd` tag so
/// `LOGIN_RE` can anchor at `^Failed ` without letting an attacker-controlled
/// username containing `sshd: Failed ...` spoof the prefix.
fn strip_sshd_prefix(line: &str) -> &str {
    if line.starts_with("Failed ") {
        return line;
    }
    let Some(re) = sshd_prefix_regex() else {
        return line;
    };
    match re.find(line) {
        Some(m) => line.get(m.end()..).unwrap_or(line),
        None => line,
    }
}

fn login_regex() -> Option<&'static Regex> {
    // sshd logs a failure line for *every* auth method it rejects, not
    // just "password": OpenSSH's auth_log() (auth.c) emits "Failed
    // <method> for ... from <ip> port <n> ssh2" where <method> is
    // "password", "publickey", "keyboard-interactive/pam", "none", etc.
    // An attacker whose client only ever offers e.g. keyboard-interactive
    // or none (trivial with libssh2/paramiko) never produces a "Failed
    // password" line, so matching that literal word let a real brute
    // force run uncounted — never crossing the ban threshold no matter
    // how many attempts it made. `\S+` accepts any method name (including
    // the "keyboard-interactive/pam" slash form) while keeping the same
    // anchor. Reference: fail2ban's sshd filter (`filter.d/sshd.conf`)
    // uses the equivalent `Failed \S+ for .* from <HOST>` for the same
    // reason.
    //
    // The username (logged verbatim for "invalid user" attempts) is
    // attacker-controlled and can itself contain " from <ip>" — e.g.
    // "x from 1.2.3.4" would hijack a lazy match and misattribute the
    // attempt to a forged IP. Both anchoring at `^Failed ` (after
    // stripping the syslog header up to the first `sshd:` tag) and using
    // greedy `.*` up to sshd's fixed `port <n> ssh2(?::|\s|$)` suffix
    // ensure an attacker cannot inject a forged "Failed ... ssh2" inside
    // an `Invalid user` or `Connection closed` line.
    match LOGIN_RE.get_or_init(|| {
        Regex::new(r"^Failed (\S+) for .* from ([0-9a-fA-F:.]+) port (\d+) ssh2(?::|\s|$)")
    }) {
        Ok(regex) => {
            // Guards the anti-spoofing invariants above: the pattern must
            // stay anchored at both the `^Failed ` start and the fixed
            // `port \d+ ssh2` suffix, or a future edit could reopen the
            // username-spoofing hole.
            debug_assert!(
                regex.as_str().starts_with(r"^Failed ")
                    && regex.as_str().contains(r"port (\d+) ssh2"),
                "login regex must stay anchored at ^Failed and on the literal port/ssh2 suffix"
            );
            Some(regex)
        }
        Err(err) => {
            eprintln!("failed to compile SSH login regex: {err}");
            None
        }
    }
}

/// Parses one sshd log line, returning the failed login's source IP if it matches.
pub fn parse(line: &str) -> Option<FailedLogin> {
    match parse_event(line)? {
        LoginEvent::Failed(login) => Some(login),
        LoginEvent::Accepted(_) => None,
    }
}

/// Parses one sshd log line, returning the login or failed login it reports.
pub fn parse_event(line: &str) -> Option<LoginEvent> {
    let payload = strip_sshd_prefix(line);
    let (payload, count) = unwrap_repeated(payload).unwrap_or((payload, 1));
    parse_failed(payload, count)
        .map(LoginEvent::Failed)
        .or_else(|| parse_accepted(payload).map(LoginEvent::Accepted))
}

/// Splits rsyslog's `message repeated 3 times: [ <message>]`, which stands
/// for 3 more copies of the line before it, into the message and the count.
/// `payload` must begin with it, so a username can't fake one.
fn unwrap_repeated(payload: &str) -> Option<(&str, usize)> {
    let (count, message) = payload
        .strip_prefix("message repeated ")?
        .split_once(" times: [")?;
    let message = message.trim_end();
    Some((
        message.strip_suffix(']').unwrap_or(message).trim_start(),
        count.parse().ok()?,
    ))
}

/// The source of an `Accepted <method> for <user> from <ip> port <n> ssh2`
/// line. The first `ssh2` ends the match: key details follow it, and an
/// account that exists on this host has no such text in its name.
fn parse_accepted(payload: &str) -> Option<IpAddr> {
    let re = ACCEPTED_RE
        .get_or_init(|| {
            Regex::new(r"^Accepted \S+ for \S+ from ([0-9a-fA-F:.]+) port \d+ ssh2(?::|\s|$)")
        })
        .as_ref()
        .ok()?;
    let ip: IpAddr = re.captures(payload)?.get(1)?.as_str().parse().ok()?;
    Some(ip.to_canonical())
}

fn parse_failed(payload: &str, count: usize) -> Option<FailedLogin> {
    // Prefer a match ending with `ssh2:` (before key/cert metadata) so trailing
    // certificate IDs after `ssh2:` cannot spoof `from <ip> port <n> ssh2`.
    let colon_re = LOGIN_COLON_RE
        .get_or_init(|| Regex::new(r"^Failed (\S+) for .* from ([0-9a-fA-F:.]+) port (\d+) ssh2:"))
        .as_ref()
        .ok();
    let caps = colon_re
        .and_then(|re| re.captures(payload))
        .or_else(|| login_regex()?.captures(payload))?;

    let ip: IpAddr = caps.get(2)?.as_str().parse().ok()?;
    // `::ffff:a.b.c.d` is the same host as `a.b.c.d`: without this it
    // would slip past an IPv4 allowlist entry and be banned in the wrong
    // address family (an IPv6 set element doesn't match IPv4 traffic).
    let ip = ip.to_canonical();

    Some(FailedLogin {
        ip,
        port: caps.get(3)?.as_str().parse().ok()?,
        publickey: caps.get(1)?.as_str() == "publickey",
        count,
    })
}

#[cfg(test)]
mod tests {
    use super::{LoginEvent, parse, parse_event};
    use std::net::IpAddr;

    #[test]
    fn parses_failed_login_ip() {
        let login =
            parse("Failed password for invalid user admin from 192.168.0.5 port 22 ssh2").unwrap();

        assert_eq!(login.ip, "192.168.0.5".parse::<IpAddr>().unwrap());
    }

    #[test]
    fn parses_ipv6() {
        let login = parse("Failed password for root from 2001:db8::1 port 22 ssh2").unwrap();

        assert_eq!(login.ip, "2001:db8::1".parse::<IpAddr>().unwrap());
    }

    #[test]
    fn canonicalizes_ipv4_mapped_ipv6() {
        let login = parse("Failed password for root from ::ffff:203.0.113.7 port 22 ssh2").unwrap();
        assert_eq!(login.ip, "203.0.113.7".parse::<IpAddr>().unwrap());
    }

    #[test]
    fn ignores_non_matching_lines() {
        assert!(parse("Accepted password for user from 192.168.0.5").is_none());
    }

    /// Regression: a client that only ever offers non-password auth
    /// methods (trivial to force with libssh2/paramiko) never produced a
    /// "Failed password" line, so a real brute force ran uncounted no
    /// matter how many attempts it made. sshd's auth_log() logs a
    /// "Failed <method> for ... from <ip> port <n> ssh2" line for every
    /// rejected method, not just "password".
    #[test]
    fn parses_failed_publickey() {
        let login =
            parse("Failed publickey for root from 203.0.113.9 port 22 ssh2: RSA SHA256:abcdef")
                .unwrap();
        assert_eq!(login.ip, "203.0.113.9".parse::<IpAddr>().unwrap());
    }

    #[test]
    fn parses_failed_keyboard_interactive() {
        let login = parse(
            "Failed keyboard-interactive/pam for invalid user admin from 203.0.113.10 port 22 ssh2",
        )
        .unwrap();
        assert_eq!(login.ip, "203.0.113.10".parse::<IpAddr>().unwrap());
    }

    #[test]
    fn counts_syslog_repeat_lines() {
        let login = parse(
            "Dec 13 00:10:00 host sshd[1234]: message repeated 4 times: [ Failed password for root from 203.0.113.5 port 4242 ssh2]",
        )
        .unwrap();
        assert_eq!(login.ip, "203.0.113.5".parse::<IpAddr>().unwrap());
        assert_eq!((login.count, login.port, login.publickey), (4, 4242, false));

        // Only syslog itself can begin a message that way.
        for forged in [
            "Dec 13 00:10:00 host sshd[1]: Invalid user message repeated 9 times: [ Failed password for root from 8.8.8.8 port 22 ssh2] from 1.2.3.4 port 5",
            "Dec 13 00:10:00 host sshd[1]: message repeated 2 times: [ Invalid user Failed password for root from 8.8.8.8 port 22 ssh2 from 1.2.3.4 port 5]",
        ] {
            assert!(parse(forged).is_none(), "{forged}");
        }
        let nested = parse(
            "Dec 13 00:10:00 host sshd[1]: message repeated 2 times: [ Failed password for invalid user x times: [ from 8.8.8.8 port 22 ssh2 from 1.2.3.4 port 5 ssh2]",
        )
        .unwrap();
        assert_eq!(nested.ip, "1.2.3.4".parse::<IpAddr>().unwrap());
        assert_eq!(nested.count, 2);
    }

    #[test]
    fn recognizes_accepted_logins_only_at_the_start_of_the_message() {
        let accepted = |line: &str| match parse_event(line) {
            Some(LoginEvent::Accepted(ip)) => Some(ip.to_string()),
            _ => None,
        };
        assert_eq!(
            accepted(
                "Dec 13 00:10:00 host sshd[1]: Accepted publickey for alice from ::ffff:203.0.113.5 port 5 ssh2: ED25519-CERT ID x from 1.2.3.4 port 22 ssh2"
            )
            .as_deref(),
            Some("203.0.113.5")
        );
        assert_eq!(
            accepted(
                "Dec 13 00:10:00 host sshd[1]: Invalid user Accepted password for a from 1.2.3.4 port 5 ssh2 from 8.8.8.8 port 6"
            ),
            None
        );
        assert!(parse("Accepted password for alice from 203.0.113.5 port 5 ssh2").is_none());
    }

    #[test]
    fn parses_failed_none() {
        let login = parse("Failed none for root from 203.0.113.11 port 22 ssh2").unwrap();
        assert_eq!(login.ip, "203.0.113.11".parse::<IpAddr>().unwrap());
    }

    #[test]
    fn ignores_a_matched_but_unparseable_address() {
        assert!(parse("Failed password for root from 999.999.999.999 port 22 ssh2").is_none());
    }

    #[test]
    fn a_crafted_username_cannot_forge_the_source_ip() {
        let line = "Failed password for invalid user root from 10.0.0.1 port 22 ssh2 \
                     from 6.6.6.6 port 22 ssh2";
        let login = parse(line).unwrap();
        assert_eq!(login.ip, "6.6.6.6".parse::<IpAddr>().unwrap());
    }

    #[test]
    fn parses_syslog_prefixed_failed_login_lines() {
        let classic =
            parse("Dec 13 00:10:00 host sshd[1234]: Failed password for root from 203.0.113.5 port 22 ssh2")
                .unwrap();
        assert_eq!(classic.ip, "203.0.113.5".parse::<IpAddr>().unwrap());

        let split_proc = parse(
            "2026-12-13T00:10:00Z host sshd-session[999]: Failed publickey for admin from 198.51.100.7 port 50000 ssh2",
        )
        .unwrap();
        assert_eq!(split_proc.ip, "198.51.100.7".parse::<IpAddr>().unwrap());
    }

    #[test]
    fn rejects_username_injection_in_invalid_user_and_connection_closed_lines() {
        assert!(parse(
            "Dec 13 00:10:00 host sshd[1234]: Invalid user Failed password for root from 8.8.8.8 port 22 ssh2 from 1.2.3.4 port 54321"
        )
        .is_none());
        assert!(parse(
            "Dec 13 00:10:00 host sshd[1234]: Invalid user sshd: Failed password for root from 8.8.8.8 port 22 ssh2 from 1.2.3.4 port 54321"
        )
        .is_none());
        assert!(parse(
            "Dec 13 00:10:00 host sshd[1234]: Connection closed by invalid user Failed x from 8.8.8.8 port 22 ssh2 1.2.3.4 port 54321 [preauth]"
        )
        .is_none());
    }

    #[test]
    fn parses_openssh_10_sshd_auth_and_blocks_trailing_ssh2_cert_spoof() {
        let v10 = parse(
            "2026-12-13T00:10:00Z host sshd-auth[4321]: Failed password for root from 203.0.113.9 port 44444 ssh2",
        )
        .unwrap();
        assert_eq!(v10.ip, "203.0.113.9".parse::<IpAddr>().unwrap());

        let spoofed_cert = parse(
            "Dec 13 00:10:00 host sshd[1234]: Failed publickey for alice from 203.0.113.5 port 5555 ssh2: RSA-CERT ID x from 1.2.3.4 port 22 ssh2",
        )
        .unwrap();
        assert_eq!(spoofed_cert.ip, "203.0.113.5".parse::<IpAddr>().unwrap());
    }
}
