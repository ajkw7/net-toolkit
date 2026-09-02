# net_wireguard

A WireGuard-compatible VPN tunnel: a real Noise_IKpsk2 handshake, real
ChaCha20-Poly1305 AEAD transport with replay protection, and a real
cross-platform TUN device (`tun-rs`: Linux `/dev/net/tun`, macOS `utun`,
Windows `wintun.dll`) — this crate carries actual IP traffic, it doesn't
simulate a tunnel.

This crate ships as a library only — no `net_wireguard` binary is built
from this repo. `cli::Args` is the `clap` shape an embedding binary
would parse, for the common single-peer case.

## Verification

Implemented and verified against the WireGuard whitepaper (Donenfeld,
NDSS 2017) §5.4's exact wire formats and KDF chain, cross-checked
step-by-step against Cloudflare's `boringtun` (`noise/handshake.rs`,
`noise/session.rs`, `noise/timers.rs`):

- `constants::INITIAL_CHAIN_KEY`/`INITIAL_CHAIN_HASH` match `boringtun`'s
  own precomputed constants byte-for-byte — independently re-derived
  from the whitepaper's own `Construction`/`Identifier` strings, not
  copied from `boringtun` and trusted blindly (see `constants`'s test).
- A full simulated handshake between two `Peer`s derives matching,
  correctly cross-assigned (send/recv swapped) transport keys — real
  Diffie-Hellman on both sides converging, not two calls into the same
  code path (see `peer`'s test).
- The HMAC-BLAKE2s chain (`Kdf1`/`Kdf2`/`Kdf3`) is checked against the
  whitepaper's formula computed by hand, byte for byte.

## Design notes

- **HMAC-BLAKE2s is hand-composed, not from the `hmac`/`hkdf` crates.**
  Those require an `EagerHash`-bound digest; BLAKE2s's own block
  buffering is structurally "Lazy" (one block of lookahead needed to
  flag the final block) — a real incompatibility between these crate
  versions, confirmed by the compiler. HMAC (RFC 2104) is simple and
  precisely specified enough that composing it directly from BLAKE2s's
  own `Digest` impl is function composition, not a new primitive.
- **No TUN crate `unsafe`.** `tun-rs`'s plain "create a new interface"
  path (what this crate uses) needs no `unsafe` — its only `unsafe fn`
  is an opt-in `from_fd` this crate never calls — so the workspace's
  `unsafe_code = "forbid"` holds without any exception here.

## Known gaps

This is a real, working implementation of a meaningful subset of the
protocol — not the whitepaper in full:

- **One session per peer, not "current + previous."** A rekey replaces
  the live session outright. A full implementation keeps the outgoing
  session alive briefly alongside the new one so packets encrypted
  under it that are still in flight aren't dropped during the handover.
- **Opportunistic rekeying only** (past `REKEY_AFTER_TIME`), not
  whitepaper §6's full retry-with-backoff/keepalive timer state
  machine. No passive keepalives are sent. `REJECT_AFTER_MESSAGES` and
  `REJECT_AFTER_TIME` — the hard session-expiry limits — are enforced;
  `REKEY_AFTER_MESSAGES`, `REKEY_ATTEMPT_TIME`, `REKEY_TIMEOUT`, and
  `KEEPALIVE_TIMEOUT` are correctly-valued but unused constants.
- **`mac1` is always verified; `mac2`/cookie enforcement isn't.** The
  cookie mechanism itself (computing, encrypting, sending, receiving)
  is fully implemented and tested — what's missing is the load-triggered
  rate limiter that decides *when* a responder should demand `mac2`
  instead of processing a handshake directly. This device always
  processes handshakes directly.
- **Session indices are sequential, not random.** Real WireGuard uses
  random indices so an off-path attacker can't easily guess/collide
  one; this is defense-in-depth, not a cryptographic requirement (an
  attacker who guesses an index still can't decrypt or inject valid
  transport data without the session's actual keys).
- **IPv4 only.**
- **No config-file parsing.** `cli::Args` covers one peer; a real
  multi-peer deployment would parse its own format (e.g.
  `wg-quick`-compatible) and call `Device::add_peer` per peer directly.

## Testing

```sh
cargo test -p net_wireguard
```

38 tests, all offline — no privilege, no real network, no TUN device
needed. Coverage spans wire-format round-trips, the KDF/HMAC chain
checked by hand, AEAD/cookie round-trips, a full two-sided handshake
(the strongest single check — independent Diffie-Hellman on both sides
must converge), replay-window edge cases (duplicate, reorder, a gap
larger than the window), session expiry, and the handshake
Initiation's own timestamp-based anti-replay check (whitepaper §5.4.2,
distinct from the transport-data replay window above).

Actually creating a TUN device and forwarding real packets needs root
(Unix) or Administrator (Windows) — and on Windows, `wintun.dll`
present alongside the binary — so `Device::run` itself isn't exercised
by `cargo test`, the same limitation `net_traceroute`/`net_scanner`
document for their own raw-socket paths.
