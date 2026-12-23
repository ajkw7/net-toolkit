//! Runs the `net_ssh_guard` program with a `PATH` on which there is no real
//! `nft`, so that no test can see or change this machine's firewall.

use std::path::Path;
use std::process::{Command, Output};

const CONFIG: &str = r#"
log_file = "auth.log"

[nft]
family = "inet"
table = "filter"
set = "ssh_blacklist"
set_v6 = "ssh_blacklist_v6"
"#;

/// Runs the program with `dir` as its working directory and only `PATH`.
fn net_ssh_guard(dir: &Path, args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_net_ssh_guard"))
        .args(args)
        .current_dir(dir)
        .env("PATH", dir)
        .output()
        .expect("running net_ssh_guard")
}

#[test]
fn a_missing_config_or_nft_exits_with_1() {
    let dir = tempfile::tempdir().unwrap();
    let output = net_ssh_guard(dir.path(), &["list"]);
    assert_eq!(output.status.code(), Some(1));
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(stderr.starts_with("error: reading config file config.toml"));

    std::fs::write(dir.path().join("other.toml"), CONFIG).unwrap();
    for command in [&["list"][..], &["unban", "192.0.2.1"]] {
        let output = net_ssh_guard(dir.path(), &[command, &["-c", "other.toml"]].concat());
        assert_eq!(output.status.code(), Some(1));
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(stderr.contains("spawning nft"), "{stderr}");
    }
}

#[test]
fn invalid_arguments_exit_with_2() {
    let dir = tempfile::tempdir().unwrap();
    for args in [&[][..], &["unban"], &["unban", "example.com"], &["lift"]] {
        let output = net_ssh_guard(dir.path(), args);
        assert_eq!(output.status.code(), Some(2), "{args:?}");
    }
    let help = net_ssh_guard(dir.path(), &["--help"]);
    assert_eq!(help.status.code(), Some(0));
    assert!(String::from_utf8_lossy(&help.stdout).contains("unban"));
}

/// Stands in for `nft` with a script that keeps the banned IPv4 addresses in
/// the file `banned`.
#[cfg(unix)]
#[test]
fn list_and_unban_use_the_configured_sets() {
    use std::os::unix::fs::PermissionsExt;

    let dir = tempfile::tempdir().unwrap();
    std::fs::write(dir.path().join("config.toml"), CONFIG).unwrap();
    let nft = dir.path().join("nft");
    std::fs::write(
        &nft,
        r#"#!/bin/sh
case "$*" in
"-j list set inet filter ssh_blacklist")
    if [ -e unbanned ]; then
        echo '{"nftables": [{"set": {}}]}'
    else
        echo '{"nftables": [{"set": {"elem": [{"elem": {"val": "192.0.2.1", "timeout": 60, "expires": 30}}]}}]}'
    fi ;;
"-j list set inet filter ssh_blacklist_v6")
    echo '{"nftables": [{"set": {"elem": [{"prefix": {"addr": "2001:db8::", "len": 64}}]}}]}' ;;
"delete element inet filter ssh_blacklist { 192.0.2.1 }")
    : > unbanned ;;
*)
    echo "unexpected: $*" >&2
    exit 1 ;;
esac
"#,
    )
    .unwrap();
    std::fs::set_permissions(&nft, std::fs::Permissions::from_mode(0o755)).unwrap();
    let stdout = |args: &[&str]| {
        let output = net_ssh_guard(dir.path(), args);
        assert_eq!(output.status.code(), Some(0), "{output:?}");
        String::from_utf8(output.stdout).unwrap()
    };

    let v6 = "2001:db8::/64\tdoes not expire\n";
    assert_eq!(
        stdout(&["list"]),
        format!("192.0.2.1\texpires in 30s\n{v6}")
    );
    assert_eq!(stdout(&["unban", "192.0.2.0/24"]), "unbanned 192.0.2.1\n");
    assert_eq!(stdout(&["list"]), v6);
    assert_eq!(stdout(&["unban", "192.0.2.0/24"]), "");
}
