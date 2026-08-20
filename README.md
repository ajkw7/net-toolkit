# net_toolkit

A workspace of independent, focused networking tools in Rust, each usable as
a standalone binary and (where it has a `src/lib.rs`) as a library crate.
Nothing here simulates hardware or protocol behavior it doesn't actually
implement — see each crate's README for what's real versus a documented
extension point.

| Crate | What it does |
|---|---|
| [`net_sniffer`](net_sniffer) | Cross-platform packet sniffer: protocol dissection (Ethernet, ARP, IPv4/IPv6, TCP, UDP, ICMP/ICMPv6, DNS, HTTP), flow tracking, `.pcap` export. |
| [`net_ssh_guard`](net_ssh_guard) | SSH brute-force guard — tails an sshd auth log and bans offending IPs via nftables or, on Linux, eBPF/XDP, with GeoIP-aware and subnet-escalation policy. |
| [`net_wireless`](net_wireless) | Protocol logic and host-driver bindings for a dozen wireless modes: BLE, LoRaWAN, 6LoWPAN, Zigbee/EZSP, Thread, NFC, cellular, and more. |
| [`net_rf_mapper`](net_rf_mapper) | Renders RF signal-strength readings as a live 3D voxel map (`wgpu` + `winit`). |
| [`net_rns_file_transfer`](net_rns_file_transfer) | A Reticulum (RNS) file transfer client (`netft`), driving the RNS Python library over a JSON bridge subprocess. |
| [`rns_bridge`](rns_bridge) | The Python sidecar `net_rns_file_transfer` drives — RNS has no Rust implementation, so this wraps upstream RNS's Link/Resource API as a stdio JSON protocol. |

## Building

```sh
cargo build --workspace
```

Some crates are platform-gated where there's no cross-platform equivalent to
stub around — `net_sniffer`'s live capture backend and `net_ssh_guard`'s
eBPF/XDP enforcement are both `cfg(not(target_os = "windows"))` /
`cfg(target_os = "linux")` respectively. Everything still builds and its
platform-independent modules still test elsewhere; see each crate's README
for specifics.

`net_rns_file_transfer` additionally needs the Python sidecar:

```sh
pip install -r rns_bridge/requirements.txt
```

## Testing

```sh
cargo test --workspace
cargo clippy --workspace --all-targets -- -D warnings
cargo fmt --all -- --check
```

`net_wireless` also ships `cargo-fuzz` targets under `net_wireless/fuzz/`;
see that crate's README for running them.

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
