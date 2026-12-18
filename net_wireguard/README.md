# net_wireguard

Library-only IPv4 WireGuard-compatible VPN tunnel (`Device`, `cli::Args` for single-peer setup): `Noise_IKpsk2` handshake, ChaCha20-Poly1305 AEAD transport with replay protection, and cross-platform TUN device via `tun-rs` (`/dev/net/tun` on Linux, `utun` on macOS, `wintun.dll` on Windows). Enforces workspace `unsafe_code = "forbid"`.

## Design and Verification

- Verified against the WireGuard whitepaper (Donenfeld, NDSS 2017) §5.4 and cross-checked byte-for-byte against Cloudflare's `boringtun` (`INITIAL_CHAIN_KEY`/`INITIAL_CHAIN_HASH`, `Kdf1`/`Kdf2`/`Kdf3` HMAC-BLAKE2s chain, and full two-peer Diffie-Hellman key convergence).
- **Custom HMAC-BLAKE2s**: composed directly from `blake2s`'s `Digest` implementation because `hmac`/`hkdf` crates require `EagerHash`, which is incompatible with BLAKE2s's lookahead block buffering.

## Limits

- **Single active session per peer**: rekeying replaces the current session immediately instead of keeping the previous session briefly for in-flight packets.
- **Timers**: enforces `REJECT_AFTER_MESSAGES` and `REJECT_AFTER_TIME` and rekeys opportunistically past `REKEY_AFTER_TIME`, but does not run §6 retry-with-backoff or passive keepalive timers (`REKEY_AFTER_MESSAGES`, `REKEY_ATTEMPT_TIME`, `REKEY_TIMEOUT`, `KEEPALIVE_TIMEOUT` are defined but unused).
- **`mac2` cookies**: cookie generation/parsing is implemented, but load-triggered rate limiting to demand `mac2` is not wired (handshakes are always processed directly).
- **Other**: random per-handshake session indices, IPv4 only, no `wg-quick` config parser (call `Device::add_peer` directly for multiple peers).

## Testing

```sh
cargo test -p net_wireguard
```

Runs the offline unit test suite (wire formats, KDF/HMAC, AEAD/cookies, two-peer handshake, replay window, session expiry, and §5.4.2 initiation timestamp anti-replay). Live `Device::run` requires root/Administrator (and `wintun.dll` on Windows). See [fuzz/README.md](fuzz/README.md) for `cargo-fuzz` targets.
