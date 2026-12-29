use regex::Regex;
use std::net::IpAddr;
use std::sync::OnceLock;

static FAILED_RE: OnceLock<Result<Regex, regex::Error>> = OnceLock::new();
static SOURCE_RE: OnceLock<Result<Regex, regex::Error>> = OnceLock::new();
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
/// `FAILED_RE` can anchor at `^Failed ` without letting an attacker-controlled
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

fn failed_regex() -> Option<&'static Regex> {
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
    // reason. Anchoring at `^Failed ` (after stripping the syslog header up
    // to the first `sshd:` tag) keeps an attacker from injecting a forged
    // "Failed ... ssh2" inside an `Invalid user` or `Connection closed` line.
    match FAILED_RE.get_or_init(|| Regex::new(r"^Failed (\S+) for (invalid user )?")) {
        Ok(regex) => Some(regex),
        Err(err) => {
            eprintln!("failed to compile SSH login regex: {err}");
            None
        }
    }
}

/// Matches what sshd writes after the user name. Nothing but `: ` and the key
/// details can follow its `ssh2`.
fn source_regex() -> Option<&'static Regex> {
    match SOURCE_RE.get_or_init(|| Regex::new(r" from ([0-9a-fA-F:.]+) port (\d+) ssh2(?::|\s*$)"))
    {
        Ok(regex) => Some(regex),
        Err(err) => {
            eprintln!("failed to compile SSH source address regex: {err}");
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

/// The line is `Failed <method> for [invalid user ]<user> from <ip> port <n>
/// ssh2[: <key details>]`, and a client can write a second source address into
/// either variable part: the name of a user that doesn't exist, or the ID of a
/// certificate it made itself. sshd cuts a name at `:`, so the first match of
/// `SOURCE_RE` is the real one. That is only relied on for accounts that exist,
/// whose names the client can't choose; any other line with two addresses is
/// not attributed to anyone, rather than risk banning a bystander.
fn parse_failed(payload: &str, count: usize) -> Option<FailedLogin> {
    let failed = failed_regex()?.captures(payload)?;
    // An empty name leaves two spaces, the second of which begins the match.
    let user_onwards = payload.get(failed.get(0)?.end()..)?;
    let mut sources = source_regex()?.captures_iter(user_onwards);
    let source = sources.next()?;
    if failed.get(2).is_some() && sources.next().is_some() {
        return None;
    }

    let ip: IpAddr = source.get(1)?.as_str().parse().ok()?;
    // `::ffff:a.b.c.d` is the same host as `a.b.c.d`: without this it
    // would slip past an IPv4 allowlist entry and be banned in the wrong
    // address family (an IPv6 set element doesn't match IPv4 traffic).
    let ip = ip.to_canonical();

    Some(FailedLogin {
        ip,
        port: source.get(2)?.as_str().parse().ok()?,
        publickey: failed.get(1)?.as_str() == "publickey",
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

    #[test]
    fn key_details_cannot_forge_the_source_ip() {
        for (line, ip) in [
            (
                "Failed publickey for root from 198.51.100.66 port 5555 ssh2: ED25519-CERT ID x from 203.0.113.7 port 22 ssh2: y (serial 0) CA ED25519 SHA256:abc",
                "198.51.100.66",
            ),
            (
                "Failed publickey for root from 198.51.100.66 port 5555 ssh2: ED25519-CERT ID x from 203.0.113.7 port 22 ssh2",
                "198.51.100.66",
            ),
            (
                "Failed publickey for root from 2001:db8::66 port 5555 ssh2: ED25519-CERT ID x from 2001:db8::7 port 22 ssh2: y (serial 0) CA ED25519 SHA256:abc",
                "2001:db8::66",
            ),
            (
                "Failed publickey for EXAMPLE\\jane doe from 198.51.100.66 port 5555 ssh2: ED25519-CERT ID x from 203.0.113.7 port 22 ssh2: y (serial 0) CA ED25519 SHA256:abc",
                "198.51.100.66",
            ),
        ] {
            let login = parse(line).unwrap();
            assert_eq!(login.ip, ip.parse::<IpAddr>().unwrap(), "{line}");
            assert_eq!((login.port, login.publickey), (5555, true), "{line}");
        }
    }

    #[test]
    fn an_ambiguous_source_of_an_invalid_user_is_not_attributed() {
        for line in [
            "Failed password for invalid user x from 203.0.113.7 port 1 ssh2: y from 198.51.100.66 port 5555 ssh2",
            "Failed password for invalid user x from 2001:db8::7 port 1 ssh2: y from 2001:db8::66 port 5555 ssh2",
            "Failed publickey for invalid user x from 198.51.100.66 port 5555 ssh2: ED25519-CERT ID x from 203.0.113.7 port 22 ssh2: y (serial 0) CA ED25519 SHA256:abc",
        ] {
            assert!(parse(line).is_none(), "{line}");
        }
    }

    #[test]
    fn names_that_only_resemble_a_source_do_not_hide_an_invalid_user() {
        for line in [
            "Failed password for invalid user x from 203.0.113.7 from 198.51.100.66 port 5555 ssh2",
            "Failed password for invalid user x from 203.0.113.7 port 1 ssh2 from 198.51.100.66 port 5555 ssh2",
            "Failed password for invalid user  from 198.51.100.66 port 5555 ssh2",
            "Failed publickey for invalid user x from 198.51.100.66 port 5555 ssh2: RSA SHA256:abc",
        ] {
            let login = parse(line).unwrap();
            assert_eq!(
                login.ip,
                "198.51.100.66".parse::<IpAddr>().unwrap(),
                "{line}"
            );
            assert_eq!(login.port, 5555, "{line}");
        }
    }
}
