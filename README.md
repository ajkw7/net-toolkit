# net_toolkit

Workspace of Rust networking library crates plus one Python helper process (`rns_bridge`). Real protocol implementations; see each crate's README for scope.

Requires Rust `1.97` MSRV and Python `3.10+` (for `rns_bridge`). Linux system dependencies:

```sh
sudo apt-get install -y clang libelf-dev zlib1g-dev libpcsclite-dev libdbus-1-dev pkg-config libudev-dev
```

```sh
cargo build --workspace
pip install -r rns_bridge/requirements.txt
cargo test --workspace
cargo clippy --workspace --all-targets -- -D warnings
cargo fmt --all -- --check
RUSTDOCFLAGS="-D warnings" cargo doc --workspace --no-deps
```

Windows live capture (`net_sniffer`) and ARP scan (`net_scanner`) require `--features npcap`; `net_ssh_guard` eBPF/XDP requires Linux. Parsers include `cargo-fuzz` targets under `fuzz/`.

Packages: [`net_mdns`](net_mdns), [`net_sniffer`](net_sniffer), [`net_ssh_guard`](net_ssh_guard), [`net_traceroute`](net_traceroute), [`net_wireguard`](net_wireguard), [`net_wireless`](net_wireless), [`net_rf_mapper`](net_rf_mapper), [`net_resolver`](net_resolver), [`net_rns_file_transfer`](net_rns_file_transfer), [`net_scanner`](net_scanner), [`rns_bridge`](rns_bridge).

Apache-2.0 ([LICENSE](LICENSE), [NOTICE](NOTICE)), except `net_ssh_guard/ebpf/ssh_monitor.bpf.c` (GPL-2.0-only for Linux kernel eBPF). See [SECURITY.md](SECURITY.md), [CONTRIBUTING.md](CONTRIBUTING.md), [CHANGELOG.md](CHANGELOG.md).
