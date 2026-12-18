# net_rns_file_transfer

Library-only Reticulum (RNS) file-transfer client (`net_file_transfer`: `Session`, `Sender`, `Receiver`), driving the `rns_bridge` Python helper over stdin/stdout JSON lines.

## Protocol

Line-delimited JSON over stdin/stdout:

- **Request** (Rust -> Python): `{"id": 1, "cmd": "link.open", "dest_hash": "..."}`. Commands: `ping`, `link.open`, `resource.send`, `resource.accept`, `resource.reject`, `announce`.
- **Response** (Python -> Rust): `{"type": "response", "id": 1, "ok": true, "result": {...}}`.
- **Event** (Python -> Rust): `{"type": "event", "event": "resource.progress", "resource_id": "...", "progress": 0.42}`. Events: `ready`, `announce.received`, `link.established`, `link.closed`, `resource.incoming`, `resource.progress`, `resource.concluded`.

`resource.incoming`'s `file_name` carries the sender's basename from `file_offer` (`rns_bridge/chunked_transfer.py`; `Option<String>` in Rust). Declining via `resource.reject` rejects at the RNS layer before any bytes are written.

## Usage

```sh
pip install -r rns_bridge/requirements.txt
```

```rust,no_run
// Receiver
let mut session = net_file_transfer::Session::start(net_dir)?;
session.attach_receiver(net_file_transfer::Receiver::new(accept_policy))?;
session.run(false, running)?;

// Sender (after receiver prints its destination hash)
let mut session = net_file_transfer::Session::start(net_dir)?;
let mut sender = net_file_transfer::Sender::new();
sender.send(session.bridge_mut(), dest_hash, file_path)?;
session.attach_sender(sender)?;
session.run(true, running)?;
```

- `Session::run_with_reconnect`: opt-in auto-respawn if the bridge process exits (recovers the connection; in-flight transfers must be restarted by the caller).
- `BridgeClient::call_async` + `PendingCall::try_wait`: non-blocking alternative to `call`.

## Testing

```sh
cargo test -p net_rns_file_transfer
```

See [fuzz/README.md](fuzz/README.md) for `cargo-fuzz` testing of the JSON parser.
