//! Runs the `net_scanner` program. Scans loopback only.

use std::net::TcpListener;
use std::process::{Command, Output};

fn net_scanner(args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_net_scanner"))
        .args(args)
        .output()
        .expect("running net_scanner")
}

#[test]
fn port_scan_tells_open_from_closed_ports() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let open = listener.local_addr().unwrap().port().to_string();
    let closed = {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        listener.local_addr().unwrap().port().to_string()
    };

    let output = net_scanner(&["port", "127.0.0.1", &open, &closed]);
    assert_eq!(output.status.code(), Some(0));
    assert_eq!(
        String::from_utf8_lossy(&output.stdout),
        format!("{open}\topen\n{closed}\tnot open\n")
    );
}

#[test]
fn port_scan_ipv6_loopback_tells_open_from_closed_ports() {
    let Ok(listener) = TcpListener::bind("[::1]:0") else {
        // Skip gracefully if the OS has IPv6 disabled.
        return;
    };
    let open_addr = listener.local_addr().unwrap();
    if std::net::TcpStream::connect_timeout(&open_addr, std::time::Duration::from_millis(200))
        .is_err()
    {
        // Skip gracefully if the environment forbids IPv6 loopback connects.
        return;
    }
    let open = open_addr.port().to_string();
    let closed = {
        let tmp = TcpListener::bind("[::1]:0").unwrap();
        tmp.local_addr().unwrap().port().to_string()
    };

    let output = net_scanner(&["port", "::1", &open, &closed]);
    assert_eq!(output.status.code(), Some(0));
    assert_eq!(
        String::from_utf8_lossy(&output.stdout),
        format!("{open}\topen\n{closed}\tnot open\n")
    );
}

#[test]
fn a_sweep_over_the_library_limit_fails_before_sending_anything() {
    let output = net_scanner(&["ping", "127.0.0.0/8"]);
    assert_eq!(output.status.code(), Some(1));
    assert!(output.stdout.is_empty());
    assert!(String::from_utf8_lossy(&output.stderr).starts_with("error: too many targets"));
}

#[test]
fn an_oversized_ipv6_sweep_fails_before_iterating() {
    let output = net_scanner(&["ping", "fd00::/64"]);
    assert_eq!(output.status.code(), Some(1));
    assert!(output.stdout.is_empty());
    assert!(String::from_utf8_lossy(&output.stderr).starts_with("error: too many targets"));
}

#[test]
fn invalid_arguments_exit_with_2() {
    for args in [
        &[][..],
        &["port", "127.0.0.1"],
        &["port", "127.0.0.1", "70000"],
        &["port", "localhost", "22"],
        &["port", "127.0.0.1", "22", "--timeout-ms", "0"],
        &["ping", "127.0.0.1/33"],
    ] {
        let output = net_scanner(args);
        assert_eq!(output.status.code(), Some(2), "{args:?}");
        assert!(!output.stderr.is_empty(), "{args:?}");
    }
}

#[test]
fn help_lists_the_scan_modes() {
    let output = net_scanner(&["--help"]);
    assert_eq!(output.status.code(), Some(0));
    let help = String::from_utf8_lossy(&output.stdout);
    for mode in ["arp", "ndp", "ping", "port"] {
        assert!(help.contains(mode), "{help}");
    }
}
