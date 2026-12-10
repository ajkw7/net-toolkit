# Changelog

All notable changes to this workspace are documented here. Format follows
[Keep a Changelog](https://keepachangelog.com/en/1.0.0/); each crate is
versioned independently (all currently `0.1.0`) per
[Semantic Versioning](https://semver.org/).

## [Unreleased]

### Workspace

- `net_wireguard`, `net_mdns`, `net_resolver`, `net_scanner`, and
  `net_traceroute` now ship `cargo-fuzz` targets covering every parser
  that runs directly on untrusted network bytes, closing the gap with
  `net_wireless`/`net_sniffer`/`net_rns_file_transfer`'s existing
  coverage — wired into `ci.yml`'s `fuzz-build` job and `fuzz-wf.yml`'s
  scheduled/manual run.
- Fixed `net_rns_file_transfer/fuzz/target/` (hundreds of local build
  artifacts) having been accidentally committed — that `fuzz/` never got
  the `.gitignore` the other two fuzz directories have. Untracked, not
  deleted from disk.

- CI now runs on push/pull request (previously manual-only), with
  concurrency cancellation and read-only token permissions.
- `.gitattributes` forces LF for `*.sh`/`*.py` (scripts were CRLF in
  working trees, which breaks bash); `SECURITY.md` no longer claims there
  is no CI.

### net_resolver

- Responses are now validated against the query: transaction ID must
  match, the QR bit must be set, and a non-`NOERROR` RCODE (e.g.
  `NXDOMAIN`, `SERVFAIL`) is an error instead of an empty answer. DoH
  uses ID 0 (RFC 8484 §4.1); DoT uses a random per-query ID.
- HTTP: an unparseable or conflicting `Content-Length` is rejected
  rather than silently falling back to read-until-EOF.

### net_wireguard

- Cookie Replies are now decrypted against the `mac1` of the Initiation
  they answer (whitepaper §5.4.7); the all-zero AAD used before meant a
  real peer's reply could never authenticate.
- An unanswered Initiation is retried after `REKEY_TIMEOUT` (5 s). Before,
  one lost packet left the peer with a permanent "pending" handshake and
  no further attempts; the timed-out session index is also released.
- Event-loop poll interval 200 ms → 10 ms: outbound TUN packets were
  delayed by up to 200 ms while the loop was blocked on the UDP read.

### net_scanner

- ICMP sweep: a duplicate Echo Reply no longer overwrites the first RTT;
  more than 65,536 targets (more than a 16-bit sequence number can
  distinguish, which silently misattributed replies) now returns
  `ScanError::TooManyTargets`.
- TCP connect-scan probes ports in concurrent batches of 64 instead of one
  at a time, so filtered ports no longer cost a full timeout each.

### net_mdns

- Responder matches query names case-insensitively (RFC 6762 §16).

### net_ssh_guard

- Failed-login source IPs are canonicalized (`::ffff:a.b.c.d` → IPv4) so
  they can't slip past an IPv4 allowlist entry.

### rns_bridge

- **Security:** the peer-supplied `file_id` was joined into the staging
  path (and later `rmtree`d) unvalidated, allowing path traversal
  (`../..`) on the receiving side. It is now restricted to a plain token,
  and `chunk_count` is bounded (`1..=2^20`) in `file_offer`/`file_check`.

### net_sniffer

- Packet sniffer with protocol dissection (Ethernet, ARP, IPv4/IPv6
  with fragment handling, TCP, UDP, ICMP/ICMPv6, DNS, HTTP), flow
  tracking, and `.pcap` export. Live capture is
  `cfg(not(target_os = "windows"))` only; the crate still builds and
  its platform-independent modules still test on Windows.

### net_ssh_guard

- SSH brute-force guard: tails an sshd auth log, applies threshold /
  allowlist / subnet-escalation / GeoIP policy, and enforces bans
  through nftables or, on Linux, an eBPF/XDP backend.

### net_rf_mapper

- Renders a sparse 3D grid of RF signal-strength readings as a
  colored voxel cube (`wgpu` + `winit`), with JSON and CSV
  persistence for voxel maps and a `Sensor` extension point for live
  hardware.

### net_wireless

- Protocol logic and host-driver bindings for a dozen wireless modes:
  BLE, LoRaWAN, 6LoWPAN, Zigbee/EZSP, Thread/Spinel, NFC, cellular AT
  commands, and more — see the crate's README for the full list and
  what's real vs. a documented extension point per mode.

### net_rns_file_transfer

- Reticulum (RNS) file transfer client (`netft`), driving the RNS
  Python library over a line-delimited JSON bridge subprocess
  (`rns_bridge/`), since RNS has no Rust implementation.
