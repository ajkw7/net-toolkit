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
    // The username (logged verbatim for "invalid user" attempts) is
    // attacker-controlled and can itself contain " from <ip>" — e.g.
    // "x from 1.2.3.4" would hijack a lazy match and misattribute the
    // attempt to a forged IP. The greedy `.*` anchored on sshd's fixed
    // " port <n> ssh2" suffix forces the match to the rightmost, real
    // "from <ip>" regardless of username content.
    match LOGIN_RE.get_or_init(|| {
        Regex::new(r"Failed password(?: for .*)? from ([0-9a-fA-F:.]+) port \d+ ssh2")
    }) {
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

    let ip = caps.get(1)?.as_str().parse().ok()?;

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
    fn ignores_non_matching_lines() {
        assert!(parse("Accepted password for user from 192.168.0.5").is_none());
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
