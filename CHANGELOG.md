# Changelog

All notable changes to this workspace are documented here. Format follows [Keep a Changelog](https://keepachangelog.com/en/1.0.0/); each crate is versioned independently (all currently `0.1.0`) per [Semantic Versioning](https://semver.org/).

## [Unreleased]

### Workspace

- `net_wireguard`, `net_mdns`, `net_resolver`, `net_scanner`, and `net_traceroute` now ship `cargo-fuzz` targets covering every parser on untrusted network bytes (matching `net_wireless`, `net_sniffer`, and `net_rns_file_transfer`), wired into `ci.yml`'s `fuzz-build` job and `fuzz-wf.yml`.
- Untracked accidentally committed build artifacts under `net_rns_file_transfer/fuzz/target/`.
- CI (`ci.yml`) runs via `workflow_dispatch`, with concurrency cancellation and read-only token permissions; `fuzz-wf.yml` uses `FUZZ_SECONDS` validated as a positive integer; `release.yml` aligns action versions and packages workspace `--examples`.
- `.gitattributes` forces LF for `*.sh`/`*.py`; `scripts/*.sh` now use `#!/usr/bin/env bash` shebangs, LF line endings, `--examples`/cargo-metadata example discovery (filtering fingerprinted `<name>-<hash>` duplicates), and exclude Python caches and `rns_bridge/tests` when packaging. `scripts/install.sh` escapes wrapper arguments with `printf '%q'`, `scripts/build.sh` rejects unknown arguments, and `SECURITY.md`/`CONTRIBUTING.md`/`README.md`/`deny.toml` reflect the library-only workspace, `workflow_dispatch` CI, Python 3.10+ (`pyproject.toml`), and root-level Python check commands.
- Fixed `net_resolver/fuzz/Cargo.toml` missing `dns-parser` dependency, upgraded `net_wireless` 6LoWPAN fuzz targets for multi-fragment and stateful/L2 coverage, and added `CARGO_MANIFEST_DIR` fallback for `net_rf_mapper/examples/viewer.rs`.

### net_ssh_guard

- Canonicalizes IPv4-mapped IPv6 addresses (`::ffff:a.b.c.d` -> IPv4) in failed-login source IPs and `allowlist` entries, and caps per-IP attempt tracking at 100,000 distinct addresses to bound memory under IPv6 floods while still banning tracked offenders.
- Anchored `LOGIN_RE` and stripped `sshd`/`sshd-auth` prefixes before certificate metadata to prevent username log-injection; replaced starvation-prone watcher ticks with deadline-based ticks; validated nftables identifiers (`set_v6` routing, with `set_v6 = "ssh_blacklist_v6"` in `config.toml` matching `README.md`), subnet masks, and non-zero timeouts/ports.
- Added `dry_run` / empty-interface XDP skip, `MultipleHandlers` tolerance, 1s housekeeping/XDP throttling, `file_identity` fast-path log rotation checks, bounded cooldown attempt counts, narrower-ban eviction before subnet escalation, monotonic XDP autoban staleness checks, concurrent stderr draining, and 2-tag VLAN unwrapping + `__sync_fetch_and_add` in `ebpf/ssh_monitor.bpf.c`.

### net_rf_mapper

- Propagated renderer exit errors, guarded unfocused/non-finite camera inputs, scaled orbit/target steps and `LookAt` overflow guards at large coordinates, used relative `znear`/`zfar` separation, rejected non-finite CSV/sensor dBm values, stripped UTF-8 BOMs, bounded JSON reads via `.take(MAX_JSON_BYTES + 1)` and a streaming `MAX_VOXELS` deserializer, and used single-open `FileTailSensor` mapping `NotFound` to `Unavailable` plus all `iw dev` interfaces on Linux.
- Preferred sRGB surface formats with sRGB-to-linear conversion in `voxel.wgsl`, checked `MULTISAMPLE_X4` before enabling 4x MSAA, clamped instance buffers to `max_buffer_size`, reconfigured on `Suboptimal` surfaces, freed egui textures after `queue.submit()`, guarded cursor hiding on grab success, and used `checked_add` for sensor poll intervals.

### net_wireless

- **6LoWPAN**: Fixed RFC 6282 IPHC/NHC field ordering, `TF=00`/`01`/`10` ECN/DSCP layout, Pad1/PadN restoration, UDP length bounds, `encode_unicast` `len < 64` guard, stateless `01`/`10` modes, 7-byte NHC Fragment (`EID_FRAGMENT = 2`), `P=1,T=1` multicast prefix bounds, and `Reassembler::feed` pre-eviction validation.
- **L2CAP / ERTM**: Included the 4-byte L2CAP basic header in ERTM FCS, echoed `remote_cid` as SCID in Configuration Responses, matched `CID_DYN_START`/`scid` on Connection Responses, drained stashed inboxes in `recv_ertm` and `recv_any`, enforced `F=1` on `SREJ` acks and `req_seq` bounds, verified `SAR_END` lengths and mid-SDU guards, honored `CONF_OPT_FCS` and symmetric ERTM MTU/config negotiation, and handled duplicate RRs/capacity guards.
- **RFCOMM**: Parsed CFC credit octets before `info` on `dlci != 0` with CFC enabled, encoded RPN DLCI/parity bits properly, clamped negotiated DLC MTU to L2CAP `peer_mtu`, decremented TX credits on send, handled `FRAME_DM`/inbox/session U-frame dispatch across `open_channel`/`accept_channel`/`close_channel`/`close`, and validated peer PN DLCI/MTU values.
- **ASHv2 / HDLC / Spinel / EZSP / HCI / EnOcean / Satellite**: Lowered `MAX_WINDOW_SIZE` to 7, guarded `apply_cumulative_ack` and `send_batch` rollback, accepted `nRdy=1` ACK/NAK, rejected non-empty control payloads, handled `Frame::Error` as `CommandFailed`, added CRC-16/X.25 `stuff_spinel`/`unstuff_spinel` and `0x80` header-nibble validation, added EZSP v8+ 5-byte extended headers and callback filtering, validated 12-bit HCI handles and `EVENT_COMMAND_STATUS`, added EnOcean zero-length rejection and false-sync pushback buffer, and handled `ATE1` echo before `+SBDRT:` in `satellite`.
- **Wi-Fi HaLow**: Parses fractional MHz frequencies (e.g., `902.5 MHz`).

### rns_bridge & net_rns_file_transfer

- **rns_bridge**: Added PEP 562 lazy imports, `config.py` bounds validation, hardened `sanitize_filename` (Windows-invalid/BiDi/control stripping, trailing-dot/space reserved-name checks, 200-byte UTF-8 cap), `try_finalize` size/path-containment checks + `OSError` staging preservation, `bool`/NaN/duplicate-chunk/overlapping-offer rejection (`_pending_offers` reservation), removed stray `_expecting_chunks` check from `cmd_resource_send`, per-`(link_id, file_id)` `file_check`, bounded chunk size checks, link callback status-race guards, timer cleanup on link close, RNS stderr log routing, `OrderedDict` LRU completion tracking, and `0o600` atomic identity creation.
- **net_rns_file_transfer**: Stripped Unicode BiDi controls in `sanitize_for_terminal`, bounded stdout line reads, added `reader_dead` fail-fast + abnormal-exit child kill, distinguished `Disconnected` vs `Timeout`, returned `FtError::BadDestinationHash` on invalid hex, validated UTF-8 paths before mutating `Sender` state, capped `Receiver::active` at `MAX_ACTIVE_RECEIVES`, and fixed `Session::reconnect` shutdown/pending-event clearing and `attach_sender`/`attach_receiver` event replay.

### net_resolver

- Hand-encodes DNS queries supporting 63-byte labels and validates responses against expected QNAME/QTYPE/QCLASS, `Class::IN`, 2+-hop CNAME cycles, transaction ID, QR bit, and `NOERROR` RCODE.
- Enforces overall `checked_add` deadlines in `DeadlineTcpStream` and strict HTTP/1.1 framing in DoH (validated `Host`, single `\r\n`, `Content-Type: application/dns-message`, rejecting duplicate TE / non-identity `Content-Encoding` / malformed `Content-Length`).

### net_wireguard

- Cookie Replies decrypt against the `mac1` of the Initiation they answer (whitepaper §5.4.7) instead of all-zero AAD, consuming `last_init_mac1` only after AEAD tag verification (`store_cookie`) so forged Cookie Replies cannot DoS handshakes; unanswered Initiations retry after `REKEY_TIMEOUT` (5 s) and release timed-out session indices.
- Added longest-prefix inbound `AllowedIPs` source verification, 16-byte plaintext padding, `ReplayWindow` `saturating_sub`, `black_box` constant-time MAC compare, clean TUN shutdown ordering, post-handshake keepalives, macOS `"utun"` default, and 10 ms poll interval.

### net_mdns

- `Responder` matches query names case-insensitively (RFC 6762 §16), suppresses known answers (RFC 6762 §7.1), gates `Drop` goodbyes on `announced`, handles simultaneous probe tie-breaking/legacy unicast §6.7/QU rate limits/type-scoped questions, applies RFC 6762 §6 jitter/1 s multicast rate-limiting, and logs transient reply errors.
- Added `full_instance_labels` for dotted instance names, printable ASCII TXT validation, `=val` TXT skipping, `HostAddressCache` with TTL expiration, earliest-expiry eviction at `MAX_HOST_CACHE`, and 1 s `cache_flush` grace, socket `EINTR`/Windows `10040`/`10054` retries, bounded receive slices, and `MIN_REQUERY_INTERVAL` throttling.

### net_traceroute

- Rejects stray/spoofed ICMP Echo Replies whose source address does not match the traced target, verifies ICMPv4 checksums, checks `is_fragmenting_payload()`, handles macOS host-order `ip_off`, and uses `checked_add` for deadlines.

### net_scanner

- ICMP sweep maintains a 1:1 `targets`/`sent_at` index invariant, drains replies in batches, verifies ICMPv4 checksums, handles macOS host-order `ip_off`, and returns `ScanError::TooManyTargets` above 65,536 targets.
- TCP connect-scan bounds ports to `MAX_PORTS = 65_536` in concurrent batches of 64; ARP scan uses a 256 KiB buffer, verifies `target_ipv4`/`target_mac` and non-zero MACs, selects subnet-matching interfaces, and paces 64-frame batches.

### net_sniffer

- Packet dissector (Ethernet, ARP, IPv4/IPv6 with fragmentation, TCP, UDP, ICMP/ICMPv6, DNS, mDNS, DHCP, HTTP, TLS, QUIC), flow tracker, and `.pcap`/`.pcapng` reader/writer.
- `handle_mdns` dissects questionless (`QDCOUNT == 0`) RFC 6762 mDNS responses/announcements; `PcapReader`/`PcapNgReader` validate snaplen/headers; `quic` validates short-header `min_len`, Retry SCID exclusion, `recover_migrated_dcid`, and `checked_add` on `token_len`; `arp`/`tcp`/`udp`/`http` align stats/hex-dump/bounds and tolerate `MultipleHandlers`.
