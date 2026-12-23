# net_wireguard

Library-only dual-stack WireGuard-compatible VPN tunnel (`Device`, `cli::Args` for single-peer setup): `Noise_IKpsk2` handshake, ChaCha20-Poly1305 AEAD transport with replay protection, current/previous session overlap during rekey, §6 retry and keepalive timers, and load-triggered cookie enforcement. Includes a parser for `wg-quick` interface/peer settings. Uses a cross-platform TUN device via `tun-rs` (`/dev/net/tun` on Linux, `utun` on macOS, `wintun.dll` on Windows). As in other WireGuard implementations, a peer is contacted only when there is traffic for it or `PersistentKeepalive` is set; packets wait for the handshake. Enforces workspace `unsafe_code = "forbid"`.

## Design and verification

- Verified against the WireGuard whitepaper (Donenfeld, NDSS 2017) §5.4 and cross-checked byte-for-byte against Cloudflare's `boringtun` (`INITIAL_CHAIN_KEY`/`INITIAL_CHAIN_HASH`, `Kdf1`/`Kdf2`/`Kdf3` HMAC-BLAKE2s chain, and full two-peer Diffie-Hellman key convergence).
- **Custom HMAC-BLAKE2s**: composed directly from `blake2s`'s `Digest` implementation because `hmac`/`hkdf` crates require `EagerHash`, which is incompatible with BLAKE2s's lookahead block buffering.

## Testing

```sh
cargo test -p net_wireguard
```

Runs the offline unit test suite (wire formats, KDF/HMAC, AEAD/cookies, two-peer handshake, rekey/session overlap, retries/keepalives, IPv4/IPv6 packet routing, and §5.4.2 initiation timestamp anti-replay). `wg-quick` hooks and DNS endpoint resolution are not implemented. Live `Device::run` requires root/Administrator (and `wintun.dll` on Windows). See [fuzz/README.md](fuzz/README.md) for `cargo-fuzz` targets.
