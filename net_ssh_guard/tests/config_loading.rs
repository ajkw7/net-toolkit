//! Exercises `Config::load` end-to-end through real TOML files, unlike
//! `config.rs`'s unit tests (which build a `Config` in-memory and call
//! `validate()` directly) — this is the only layer that also covers TOML
//! parsing and `#[serde(deny_unknown_fields)]`.

use net_ssh_guard::config::Config;
use std::io::Write;

fn write_config(contents: &str) -> tempfile::NamedTempFile {
    let mut file = tempfile::NamedTempFile::new().expect("create temp config file");
    file.write_all(contents.as_bytes())
        .expect("write temp config file");
    file
}

const MINIMAL_VALID: &str = r#"
log_file = "/var/log/auth.log"
nft_family = "inet"
nft_table = "filter"
nft_set = "ssh_blacklist"
"#;

#[test]
fn a_minimal_valid_config_loads_with_sane_defaults() {
    let file = write_config(MINIMAL_VALID);

    let config = Config::load(file.path().to_str().unwrap()).expect("valid config should load");

    assert_eq!(config.log_file, "/var/log/auth.log");
    assert!(config.threshold > 0, "threshold must not default to 0");
    assert!(
        config.window_seconds > 0,
        "window_seconds must not default to 0"
    );
}

#[test]
fn nested_ssh_and_nft_sections_are_merged_into_the_flat_fields() {
    let file = write_config(
        r#"
log_file = "/var/log/auth.log"

[ssh]
threshold = 7
window = 120
timeout = "24h"

[nft]
family = "inet"
table = "filter"
set = "ssh_blacklist"
"#,
    );

    let config = Config::load(file.path().to_str().unwrap()).expect("nested config should load");

    assert_eq!(config.threshold, 7);
    assert_eq!(config.window_seconds, 120);
    assert_eq!(config.nft_family, "inet");
    assert_eq!(config.ban_seconds, 24 * 60 * 60);
}

#[test]
fn an_unknown_top_level_key_is_rejected_instead_of_silently_ignored() {
    let file = write_config(&format!("{MINIMAL_VALID}\ntypo_field = true\n"));

    let result = Config::load(file.path().to_str().unwrap());

    assert!(
        result.is_err(),
        "a typo'd config key should fail to load, not be silently dropped"
    );
}

#[test]
fn an_unparseable_ssh_timeout_is_rejected_instead_of_meaning_bans_never_expire() {
    let file = write_config(&format!(
        "{MINIMAL_VALID}\n[ssh]\ntimeout = \"not-a-duration\"\n"
    ));

    let result = Config::load(file.path().to_str().unwrap());

    assert!(
        result.is_err(),
        "an unparseable ssh.timeout must fail to load, not silently fall back to no expiry"
    );
}

#[test]
fn a_zero_ipv4_mask_is_rejected_instead_of_matching_the_entire_internet() {
    let file = write_config(&format!("{MINIMAL_VALID}\nipv4_mask = 0\n"));

    let result = Config::load(file.path().to_str().unwrap());

    assert!(result.is_err());
}

#[test]
fn ipv6_is_banned_by_64_unless_configured_otherwise() {
    let mask = |extra: &str| {
        let file = write_config(&format!("{MINIMAL_VALID}\n{extra}\n"));
        Config::load(file.path().to_str().unwrap()).map(|config| config.ipv6_mask)
    };
    assert_eq!(mask("").unwrap(), 64);
    assert_eq!(mask("ipv6_mask = 128").unwrap(), 128);
    // Loaded before the default changed from 128, so it still must.
    assert_eq!(mask("subnet_mask_v6 = 96").unwrap(), 96);
    assert!(mask("subnet_mask_v6 = 96\nipv6_mask = 64").is_err());
}

#[test]
fn a_missing_file_produces_an_error_not_a_panic() {
    let result = Config::load("this/path/does/not/exist.toml");

    assert!(result.is_err());
}
