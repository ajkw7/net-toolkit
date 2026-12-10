use regex::Regex;
use std::net::IpAddr;
use std::sync::OnceLock;

static LOGIN_RE: OnceLock<Result<Regex, regex::Error>> = OnceLock::new();

/// A parsed failed SSH login attempt.
pub struct FailedLogin {
    /// Source IP address of the failed attempt.
    pub ip: IpAddr,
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
    // attempt to a forged IP. The greedy `.*` anchored on sshd's fixed
    // " port <n> ssh2" suffix forces the match to the rightmost, real
    // "from <ip>" regardless of username content.
    match LOGIN_RE
        .get_or_init(|| Regex::new(r"Failed \S+(?: for .*)? from ([0-9a-fA-F:.]+) port \d+ ssh2"))
    {
        Ok(regex) => {
            // Guards the anti-spoofing invariant above: the pattern must
            // stay anchored on the fixed suffix, or a future edit could
            // reopen the username-spoofing hole.
            debug_assert!(
                regex.as_str().ends_with(r"port \d+ ssh2"),
                "login regex must stay anchored on the literal port/ssh2 suffix"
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
    let caps = login_regex()?.captures(line)?;

    let ip: IpAddr = caps.get(1)?.as_str().parse().ok()?;
    // `::ffff:a.b.c.d` is the same host as `a.b.c.d`: without this it
    // would slip past an IPv4 allowlist entry and be banned in the wrong
    // address family (an IPv6 set element doesn't match IPv4 traffic).
    let ip = ip.to_canonical();

    Some(FailedLogin { ip })
}

#[cfg(test)]
mod tests {
    use super::parse;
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
}
