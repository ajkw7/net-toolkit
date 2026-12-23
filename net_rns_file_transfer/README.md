# net_rns_file_transfer

A pure-Rust Reticulum (RNS) chunked, resumable file transfer library. No Python subprocess or external Reticulum runtime is required.

## Compatibility

Speaks the protocol of the reference implementation, `rns` 1.6 (including the proof-of-work stamps that version demands), and was tested against `rns` 1.6.2 in both directions over TCP, through a transport node, and over `AutoInterface`.

The file transfer protocol on top is the one of the former Python `rns_bridge`. That bridge refused its own chunks, because it counted their metadata against the chunk size limit, so it cannot receive files, neither from itself nor from this crate.

Not supported:

- Interfaces protected by an access code (`network_name` / `passphrase`), and interface types other than `AutoInterface`, `TCPClientInterface`, `TCPServerInterface`, and `UDPInterface`. They are skipped with a log message.
- Attaching to a running `rnsd` or other shared instance. To use one, connect to it with a `TCPClientInterface`.
- Requesting or answering path requests: a peer has to announce itself before it can be reached.
- Relaying packets for others.
- Compressing what is sent; compressed data is accepted.

The first `announce` ever made with an identity is sent once its stamp has been computed, which takes about a second on a desktop computer and longer on a small one. The stamp is then kept in `<identity file>.stamp`.

## Architecture

- `src/rns/`: Reticulum wire protocol
  - `crypto.rs`: `Identity` (`x25519_secret(32) || ed25519_seed(32)`, zeroized on drop, `0o600` on POSIX), Ed25519, X25519, HKDF-SHA256, and `Token` (AES-CBC + PKCS7 + constant-time HMAC-SHA256 verification).
  - `packet.rs`: `HEADER_1` / `HEADER_2` packets and their hashes.
  - `stamp.rs`: Proof of work for announces and link requests.
  - `announce.rs`: Signed `ANNOUNCE` payloads and a bounded cache of known peers and the paths to them.
  - `link.rs`: Encrypted `Link` handshake, keepalives, closing, sender identification, and `REQUEST`/`RESPONSE` framing.
  - `resource.rs`: Transfer of data larger than a packet as state machines without I/O: windowed part requests, hashmap updates, retransmission, timeouts, delivery proofs, split resources, and bounded bzip2 decompression.
  - `interface.rs`: HDLC/KISS framing plus `MemoryInterface`, TCP client and server, UDP, and the combination of several interfaces.
  - `auto.rs`: `AutoInterface`, which finds peers on the local network by IPv6 multicast.
  - `config_file.rs`: Reads the `[interfaces]` section of the Reticulum config file. Without a config file, uses an `AutoInterface`.
- `src/chunked_transfer.rs`: Content-addressed (`SHA-256`) chunk staging, atomic temp-file renames, filename sanitization, abandoned partial sweeping, collision-free delivery, and deduplication.
- `src/node.rs`, `src/node/`: `RnsNode`, which runs the above over an interface: `links.rs` (announces, links, requests), `resources.rs` (moving resources), `transfer.rs` (the file transfer protocol), and `state.rs`.
- `src/bridge_client.rs`, `src/session.rs`, `src/sender.rs`, `src/receiver.rs`: High-level synchronous session API (`Session::start(config)` / `Session::start_default()`).

## Configuration

`TransferConfig::from_env()` reads:

- `NETFT_RECEIVE_DIR`: Output directory for received files (default `~/.netft/received`).
- `NETFT_IDENTITY_PATH`: Path to raw 64-byte identity file (default `~/.netft/identity`).
- `NETFT_RNS_CONFIG_DIR`: Reticulum config directory (default `~/.reticulum`).
- `NETFT_CHUNK_SIZE`: Bytes per chunk resource (default `1048575`). A receiver refuses files offered in larger chunks than its own.
- `NETFT_MAX_RESOURCE_SIZE`: Max accepted file size in bytes (default `2 GiB`).
- `NETFT_MAX_CONCURRENT_LINKS`: Max simultaneous incoming links (default `32`).
- `NETFT_IDENTIFY_SENDER`: Set to `1` to prove sender identity via `LINKIDENTIFY` before offering files.
- `NETFT_PARTIAL_MAX_AGE`: Seconds before abandoned `.partial/` transfers are swept (default `604800`; `0` disables).

## Verification

```text
cargo clippy -p net_rns_file_transfer --all-targets -- -D warnings
cargo test -p net_rns_file_transfer
RUSTFLAGS="--cfg fuzzing" cargo check -p net_rns_file_transfer
```
