# Security

Threat model, hardening knobs, and vulnerability reporting for `net_toolkit`. Every tool parses or reacts to untrusted input (raw wire packets, `sshd` logs, remote peer files); crashes, hangs, unbounded memory growth, or wrong security decisions on malformed input are treated as security bugs.

## Reporting a Vulnerability

Open a GitHub issue, or contact the maintainer directly if the issue should stay private until fixed. Include the affected tool, triggering input/config, and observed vs. expected behavior.

## `net_ssh_guard`

**Threat model**: parses attacker-influenced `sshd` log lines (usernames are attacker-controlled and logged verbatim) and bans source IPs/subnets via `nftables` and optional in-kernel XDP. Under-blocking lets attackers through; over-blocking locks out admins.

- **`allowlist`** (`config.toml`): hosts/networks never banned individually or by subnet escalation; add management IPs before enabling `subnet_threshold`.
- **`subnet_threshold` / `subnet_mask` / `subnet_mask_v6`**: bans an entire subnet after enough distinct offenders (off by default; bans covering an allowlisted address are skipped and logged).
- **`[xdp]` section**: optional in-kernel SYN-flood auto-ban alongside `nftables` (off by default, `syn_threshold = 0`; requires Linux + root/`CAP_BPF`).
- **`ssh.timeout`**: auto-expires bans to bound false-positive duration.
- **`--dry-run`**: logs ban/unban decisions without modifying `nftables`/eBPF.

## `net_sniffer`

**Threat model**: dissects attacker-controlled raw packets off a live interface and requires root/`CAP_NET_RAW` to open the capture socket.

- **`--drop-privileges-to <user>`** (Unix only): drops privileges immediately after opening the capture socket, before parsing untrusted packet bytes (errors on Windows rather than silently no-oping).
- **Flow table (`-v`)**: capped at a fixed entry count plus idle-timeout eviction so spoofed-source floods cannot grow memory without bound (existing flows still update).
- **VLAN unwrapping**: 802.1Q/802.1ad (including QinQ) tags are unwrapped before dispatch so tagged traffic is inspected/filtered/counted like untagged traffic.

## `net_rns_file_transfer` / `rns_bridge`

**Threat model**: `net_rns_file_transfer` transfers files over Reticulum (RNS) via `rns_bridge`. RNS provides address unforgeability but **not sender authorization** — any peer knowing your destination hash can open a Link and offer a file.

- **Accept policy**: `Receiver` requires an explicit `accept_policy` callback per transfer (callers should confirm or validate before accepting) and strips terminal/ANSI/BiDi escape sequences from peer-supplied filenames via `sanitize_for_terminal`.
- **Peer `file_id` and `chunk_count` validation**: `rns_bridge` restricts `file_id` in `file_offer`/`file_check` to a plain token (blocking `../..` traversal into `.partial/` staging, which is later `rmtree`d) and bounds `chunk_count` to `1..=2^20`.
- **`NETFT_MAX_RESOURCE_SIZE`** (bytes, default 2 GiB): hard cap on advertised transfer size enforced before accept policy (`RNS.Resource` buffers in memory).
- **`NETFT_MAX_CONCURRENT_LINKS`** (default 32): hard cap on concurrent incoming links.
- **Fail-closed accept**: if Rust does not reply within `RESOURCE_ACCEPT_TIMEOUT` (10 s), the transfer is rejected.
- **Identity key permissions**: `NETFT_IDENTITY_PATH` (default `~/.netft/identity`) is created `0600` on POSIX (existing looser files must be `chmod 600` manually).

## `net_rf_mapper`

Visualizes local sensor/CSV data (not a privileged/network service). `FileTailSensor` falls back to its last good reading on transient torn reads, and camera/input state resets cleanly on focus loss.

## `net_wireless`

**Threat model**: codecs (`sixlowpan`, `lorawan`) operate on caller-supplied bytes, while serial/OS drivers hand raw payloads back to callers.

- **LoRaWAN**: `lorawan::parse_join_request`/`parse_data_message` verify the MIC before trusting or decrypting frame contents.
- **6LoWPAN**: decompression and `Reassembler::feed` bound every read against declared datagram size and input slice length.
- **BLE / NFC**: delegated to host OS stacks (`btleplug` / `pcsc`); only `nfc::read_uid` parses UID/status bytes.
- **Serial drivers** (`cellular`, `satellite`, `spinel`, `ezsp`, `hci`): bound reads against declared/observed lengths (`AtCommand` line loop, `hdlc::read_frame`, HCI length-prefixed events) to prevent unbounded allocation.
- **Radio traits**: `Ieee802154Radio`, `LoraRadio`, `ThreadNode`, `ZigbeeNode`, and `ClassicBluetooth` default to `Null*` implementations returning "unavailable"; real driver implementations inherit the untrusted-air threat model.

## `net_wireguard`

**Threat model**: processes unauthenticated UDP datagrams (`HandshakeInit`, `HandshakeResponse`, `CookieReply`, `TransportData`) before peer identity is established.

- **`mac1` & anti-replay**: handshake messages verify `mac1` in constant time before AEAD decryption, and peers reject Initiation TAI64N timestamps not strictly newer than the last accepted one.
- **Transport replay & expiry**: a 1024-bit sliding bitmap rejects replayed counters only after ChaCha20-Poly1305 AEAD verification; sessions expire at `REJECT_AFTER_MESSAGES` / `REJECT_AFTER_TIME` and zeroize `TransportKeys` on drop.
- **Source validation**: decrypted TUN payloads are checked against the sending peer's `AllowedIPs` before injection.

## `net_resolver`

**Threat model**: sends DNS queries over DoT/DoH and parses untrusted server responses.

- **TLS**: uses `rustls` with `webpki-roots` certificate verification; DoH pins `http/1.1` ALPN.
- **Bounded parsing**: HTTP headers are capped by line length and line count, bodies by `MAX_BODY_LEN` (64 KiB), and chunked bodies by `MAX_CHUNKS`; conflicting/unparseable `Content-Length` headers are rejected. DNS responses must match query ID, carry the QR bit, and have `NOERROR` RCODE.

## `net_mdns`

**Threat model**: listens on multicast UDP `224.0.0.251:5353` and parses unauthenticated LAN packets.

- **Bounded parsing & rate limits**: compression-pointer loops and overlong labels/records are rejected by `dns_parser` and `record` bounds checks; `Responder` applies RFC 6762 §6 jitter/1 s multicast rate-limiting and §7.1 known-answer suppression.

## `net_scanner`

**Threat model**: sends active LAN probes (ARP, ICMP Echo, TCP connect) and parses raw L2/L3 replies.

- **Matching & bounds**: ICMP sweeps match PID, sequence index, and source IP (`MAX_TARGETS = 65536`); ARP replies filter by target IP and pace in 64-frame batches; TCP connect scans bound concurrency to 64 threads.

## `net_traceroute`

**Threat model**: sends TTL-limited ICMP Echo Requests on a raw socket and parses raw ICMP replies.

- **Reply validation**: Echo Replies require matching ID, sequence, and target source IP; Time Exceeded and Destination Unreachable errors must embed an Echo Request with matching ID and sequence.

## Workspace Notes

- CI (`.github/workflows/ci.yml`) runs `fmt`, `clippy`, `test`, `doc`, MSRV, `cargo deny`, Python checks, and a fuzz-build on demand (`workflow_dispatch`); `fuzz-wf.yml` runs fuzz targets on demand; `scripts/ci.sh` mirrors the Linux job locally.
- `net_ssh_guard` eBPF, `net_sniffer` live capture (without `npcap` on Windows), and `net_wireless::wifi_halow` compile to explicit "unsupported on this platform" stubs outside their supported OSes.
