# net_toolkit

A workspace of independent, focused networking tools in Rust, each usable
as a library crate. Nothing here simulates hardware or protocol behavior
it doesn't actually implement — see each crate's README for what's real
versus a documented extension point.

| Crate | What it does |
| --- | --- |
| [`net_mdns`](net_mdns) | mDNS (RFC 6762) / DNS-SD (RFC 6763) service discovery — browse for services and advertise your own over real multicast. |
| [`net_sniffer`](net_sniffer) | Cross-platform packet sniffer: protocol dissection (Ethernet, ARP, IPv4/IPv6, TCP, UDP, ICMP/ICMPv6, DNS, mDNS, DHCP, HTTP, TLS, QUIC), flow tracking, `.pcap` export. |
| [`net_ssh_guard`](net_ssh_guard) | SSH brute-force guard — tails an sshd auth log and bans offending IPs via nftables or, on Linux, eBPF/XDP, with GeoIP-aware and subnet-escalation policy. |
| [`net_traceroute`](net_traceroute) | IPv4 ICMP traceroute — sends real Echo Requests with increasing TTL and reports each hop's Time Exceeded/Echo Reply. |
| [`net_wireguard`](net_wireguard) | A WireGuard-compatible VPN tunnel — real Noise_IKpsk2 handshake, AEAD transport, and a cross-platform TUN device. |
| [`net_wireless`](net_wireless) | Protocol logic and host-driver bindings for a dozen wireless modes: BLE, LoRaWAN, 6LoWPAN, Zigbee/EZSP, Thread, NFC, cellular, and more. |
| [`net_rf_mapper`](net_rf_mapper) | Renders RF signal-strength readings as a live 3D voxel map (`wgpu` + `winit`). |
| [`net_resolver`](net_resolver) | A DNS-over-HTTPS (RFC 8484) and DNS-over-TLS (RFC 7858) resolver client. |
| [`net_rns_file_transfer`](net_rns_file_transfer) | A Reticulum (RNS) file transfer client library, driving the RNS Python library over a JSON bridge subprocess. |
| [`net_scanner`](net_scanner) | Active network scanning — ARP sweep, ICMP ping sweep, TCP connect-scan — for LAN host/service discovery. |
| [`rns_bridge`](rns_bridge) | The Python sidecar `net_rns_file_transfer` drives — RNS has no Rust implementation, so this wraps upstream RNS's Link/Resource API as a stdio JSON protocol. |

## Prerequisites

On a machine with nothing installed yet, you need:

- **Rust**, via [rustup](https://rustup.rs) — MSRV is `1.97` (see [MSRV](#msrv)
  below).
- **Python 3.9+** — only needed for `net_rns_file_transfer`'s bridge sidecar
  (`rns_bridge/`); the rest of the workspace is pure Rust.
- **On Linux only**, system packages for `pcsc` (NFC), `btleplug`'s D-Bus/
  udev backend (BLE), and `net_ssh_guard`'s eBPF/XDP build:

  ```sh
  sudo apt-get install -y clang libelf-dev zlib1g-dev libpcsclite-dev libdbus-1-dev pkg-config libudev-dev
  ```

  (Debian/Ubuntu package names shown; use your distro's equivalents.)
  macOS and Windows need no extra system packages — `pcsc` and BLE use the
  OS's native frameworks, and the eBPF/XDP path is compiled out entirely
  outside Linux.

## Building

```sh
cargo build --workspace
```

Some crates are platform-gated where there's no cross-platform equivalent to
stub around — `net_sniffer`'s live capture backend defaults to
`cfg(not(target_os = "windows"))` (Windows can opt in via its `npcap`
feature), and `net_ssh_guard`'s eBPF/XDP enforcement is
`cfg(target_os = "linux")`. Everything still builds and its
platform-independent modules still test elsewhere; see each crate's README
for specifics.

`net_rns_file_transfer` additionally needs the Python sidecar:

```sh
pip install -r rns_bridge/requirements.txt
```

`scripts/build.sh` and `scripts/install.sh` do both of the above for you
(Rust build + sidecar `pip install`) in one step, and fail with a clear
message if `cargo` or `python3` isn't on `PATH`. They're bash, so on Windows
run them from Git Bash or WSL — or just run `cargo build --workspace` and
the `pip install` line above directly, which work in any shell.

## Testing

```sh
cargo test --workspace
cargo clippy --workspace --all-targets -- -D warnings
cargo fmt --all -- --check
RUSTDOCFLAGS="-D warnings" cargo doc --workspace --no-deps
```

The last one isn't optional: a broken rustdoc intra-doc link (pointing at
something private/renamed/removed) doesn't fail `build`/`clippy`/`test`/
`fmt`, only `cargo doc`. `scripts/ci.sh` runs all four, matching CI's
`linux` job.

`net_wireless`, `net_sniffer`, `net_rns_file_transfer`, `net_wireguard`,
`net_mdns`, `net_resolver`, `net_scanner`, and `net_traceroute` also
ship `cargo-fuzz` targets under their own `fuzz/`, covering every parser
in the workspace that runs directly on untrusted network bytes; see each
crate's `fuzz/README.md` for running them by hand, or
[`fuzz-wf.yml`](.github/workflows/fuzz-wf.yml) (`workflow_dispatch`) to
run them all for real wall-clock time in CI.

## MSRV

The workspace floor is the toolchain it's actually built and tested with
(`rustc --version`), currently `1.97` — see `rust-version` in the root
`Cargo.toml`. Lower may work but isn't tested.

## License

The `net_toolkit License 1.0` (MIT-based, with a commercial-attribution
clause) — see [LICENSE](LICENSE). `net_ssh_guard`'s eBPF program
(`net_ssh_guard/ebpf/ssh_monitor.bpf.c`) is GPL-2.0-only instead, as the
Linux kernel requires for eBPF programs; see the exception noted at the
bottom of [LICENSE](LICENSE).

## Security

See [SECURITY.md](SECURITY.md) for each tool's threat model, hardening
knobs, and how to report a vulnerability.

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md).
