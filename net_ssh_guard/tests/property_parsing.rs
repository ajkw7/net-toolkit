//! `parse` runs on sshd auth log lines, which carry an attacker-controlled
//! username. It must survive arbitrary input without panicking, and must
//! keep attributing an attempt to its real source IP no matter what a
//! crafted username contains — see parser.rs's `login_regex` doc comment.

use net_ssh_guard::parser::parse;
use proptest::prelude::*;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

fn ip_addr() -> impl Strategy<Value = IpAddr> {
    prop_oneof![
        any::<[u8; 4]>().prop_map(|o| IpAddr::V4(Ipv4Addr::from(o))),
        any::<[u8; 16]>().prop_map(|o| IpAddr::V6(Ipv6Addr::from(o))),
    ]
}

proptest! {
    #[test]
    fn parse_never_panics(line in ".*") {
        let _ = parse(&line);
    }

    #[test]
    fn a_crafted_username_never_forges_the_source_ip(
        username in "[^\n]{0,64}",
        ip in ip_addr(),
        port in any::<u16>(),
    ) {
        let line = format!("Failed password for invalid user {username} from {ip} port {port} ssh2");
        let login = parse(&line).expect("well-formed line must parse");
        prop_assert_eq!(login.ip, ip);
    }

    /// Every auth method sshd can reject must be counted, not just
    /// "password" — see parser.rs's `login_regex` doc comment.
    #[test]
    fn any_rejected_auth_method_is_still_counted(
        method in prop_oneof![
            Just("password"),
            Just("publickey"),
            Just("keyboard-interactive/pam"),
            Just("none"),
            Just("gssapi-with-mic"),
        ],
        ip in ip_addr(),
        port in any::<u16>(),
    ) {
        let line = format!("Failed {method} for root from {ip} port {port} ssh2");
        let login = parse(&line).expect("well-formed line must parse");
        prop_assert_eq!(login.ip, ip);
    }

    #[test]
    fn injected_invalid_user_lines_never_ban_arbitrary_ips(
        injected in "[^\n]{0,64}",
        real_ip in ip_addr(),
        port in any::<u16>(),
    ) {
        let invalid_user = format!(
            "Dec 13 00:10:00 host sshd[1234]: Invalid user {injected} from {real_ip} port {port}"
        );
        prop_assert!(parse(&invalid_user).is_none());

        let conn_closed = format!(
            "Dec 13 00:10:00 host sshd[1234]: Connection closed by invalid user {injected} {real_ip} port {port} [preauth]"
        );
        prop_assert!(parse(&conn_closed).is_none());
    }
}
