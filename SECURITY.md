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

## `net_rns_file_transfer`

**Threat model**: `net_rns_file_transfer` transfers files over Reticulum (RNS), which it implements itself, so it parses raw packets from any peer. RNS provides address unforgeability but **not sender authorization** — any peer knowing your destination hash can open a Link and offer a file.

- **Accept policy**: `Receiver` requires an explicit `accept_policy` callback per transfer (callers should confirm or validate before accepting) and strips terminal/ANSI/BiDi escape sequences from peer-supplied filenames via `sanitize_for_terminal`.
- **Peer `file_id` and `chunk_count` validation**: `file_id` in a `file_offer` is restricted to a plain token (blocking `../..` traversal into `.partial/` staging, whose directories are later deleted) and `chunk_count` is bounded to `1..=2^20`.
- **`NETFT_MAX_RESOURCE_SIZE`** (bytes, default 2 GiB): larger files are rejected before the accept policy is asked. Chunks are buffered in memory one at a time per transfer, so offers with chunks larger than `NETFT_CHUNK_SIZE` are rejected too.
- **`NETFT_MAX_CONCURRENT_LINKS`** (default 32): hard cap on concurrent incoming links.
- **Fail-closed accept**: if the accept policy does not answer within `TransferConfig::accept_timeout` (10 s), the transfer is rejected.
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

**Threat model**: sends DNS queries over DoH (HTTP/1.1, HTTP/2, HTTP/3), DoT, and DoQ, and parses untrusted server responses. TLS authenticates the resolver, not the DNS data: without DNSSEC validation, the resolver is trusted to answer honestly.

- **TLS**: `rustls` verifies certificates against the operating system's root certificates by default; `RootCertPolicy` selects others (the bundled Mozilla roots need the `webpki-roots` feature). HTTP/2 may fall back to HTTP/1.1, inside the same verified TLS connection.
- **DNSSEC**: off by default. `DnssecMode::Validate` checks signatures and denial proofs from the IANA root keys down and fails closed on anything not proven either way; provably unsigned zones are returned as `Insecure`, so callers that need authenticity must check for `Secure`. `DnssecMode::AdFlagOnly` only repeats the upstream's claim. `ValidationLimits` caps queries (64), signature and digest checks (128), and time (20 s).
- **Bounded parsing**: HTTP/1.1 headers are capped by line length and line count and HTTP/2 headers by total size (16 KiB); bodies by `MAX_BODY_LEN` (64 KiB) in every HTTP version, and chunked bodies by `MAX_CHUNKS`; a QUIC server may send at most 256 KiB per connection. Conflicting/unparseable `Content-Length` headers are rejected. DNS responses must match query ID, carry the QR bit, not be truncated, and have `NOERROR` or `NXDOMAIN` RCODE.

## `net_mdns`

**Threat model**: listens on multicast UDP `224.0.0.251:5353` and parses unauthenticated LAN packets.

- **Bounded parsing & rate limits**: compression-pointer loops and overlong labels/records are rejected by `net_dns` and `record` bounds checks; `Responder` applies RFC 6762 §6 jitter/1 s multicast rate-limiting and §7.1 known-answer suppression.

## `net_scanner`

**Threat model**: sends active LAN probes (ARP, NDP, ICMP/ICMPv6 Echo, TCP connect) and parses raw L2/L3 replies. ARP and NDP are unauthenticated, so any host on the link can claim any address.

- **Matching & bounds**: ICMP/ICMPv6 sweeps match the scan's identifier, sequence index, and source IP; `ff02::1` discovery cannot check the source and accepts any reply with its ID. NDP requires hop limit 255 (sent from this link) and a valid checksum, and reads at most 16 options. ARP and NDP replies count only for addresses that were asked for, and both sweeps pace in 64-frame batches. ARP, NDP, and ICMP sweeps take at most 65,536 targets; TCP connect scans bound concurrency to 64 threads.

## `net_traceroute`

**Threat model**: sends TTL-limited ICMP Echo, UDP, or TCP SYN probes over IPv4 and IPv6 and parses raw ICMP, ICMPv6, and TCP replies. A router can forge any hop, so results are diagnostic, not proof of a path.

- **Reply validation**: Echo Replies require matching ID, sequence, and target source IP; TCP replies matching ports, sequence number, and target source IP. Time Exceeded and Destination Unreachable errors must embed a probe to the target with matching ID and sequence (ICMP), ports and checksum or payload (UDP), or ports and sequence number (TCP). Where the OS sends the SYN (`connect()` on Windows and as the Unix fallback), its sequence number is unknown and only the ports are matched.

## Workspace Notes

- CI (`.github/workflows/ci.yml`) runs `fmt`, `clippy`, `test`, `doc`, MSRV, `cargo deny`, and a fuzz-build on demand (`workflow_dispatch`); `fuzz-wf.yml` runs fuzz targets on demand; `scripts/ci.sh` mirrors the Linux job locally.
- `net_ssh_guard` eBPF, `net_sniffer` live capture (without `npcap` on Windows), and `net_wireless::wifi_halow` compile to explicit "unsupported on this platform" stubs outside their supported OSes.
