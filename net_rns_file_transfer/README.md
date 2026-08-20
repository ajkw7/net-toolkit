# net_rns_file_transfer

A Reticulum (RNS) file transfer client library (crate name
`net_file_transfer`). Ships as a library only — no CLI binary is built
from this repo; a caller embeds `Session`/`Sender`/`Receiver` directly.

## Protocol

Every line on stdin/stdout between this crate and `rns_bridge` is one
JSON object.

**Request** (Rust → Python): `{"id": 1, "cmd": "link.open", "dest_hash": "..."}`

**Response** (Python → Rust): `{"type": "response", "id": 1, "ok": true, "result": {...}}`

**Event** (Python → Rust, unprompted): `{"type": "event", "event": "resource.progress", "resource_id": "...", "progress": 0.42}`

Commands: `ping`, `link.open`, `resource.send`, `resource.accept`,
`resource.reject`, `announce`.
Events: `ready`, `announce.received`, `link.established`, `link.closed`,
`resource.incoming`, `resource.progress`, `resource.concluded`.

`resource.incoming`'s `file_name` carries the sender's real filename
(basename only), declared upfront in a `file_offer` request — see
`rns_bridge/chunked_transfer.py`'s module doc. It's `Option<String>` on
the Rust side only as a hedge against a peer bridge that omits it.

## Running

```bash
pip install -r rns_bridge/requirements.txt
```

```rust,no_run
// receiver
let mut session = net_file_transfer::Session::start(net_dir)?;
session.attach_receiver(net_file_transfer::Receiver::new(accept_policy))?;
session.run(false, running)?;

// sender (after the receiver prints its destination hash)
let mut session = net_file_transfer::Session::start(net_dir)?;
let mut sender = net_file_transfer::Sender::new();
sender.send(session.bridge_mut(), dest_hash, file_path)?;
session.attach_sender(sender)?;
session.run(true, running)?;
```

`Session::run_with_reconnect` respawns the bridge subprocess instead of
returning an error if it dies mid-transfer (opt-in — see its doc
comment for why it isn't `run`'s default). `BridgeClient::call_async`
sends a request without blocking, for a caller juggling several
requests from one thread via `PendingCall::try_wait`; `call` is the
blocking `call_async(..).wait(timeout)` shorthand.

## Testing

```sh
cargo test -p net_rns_file_transfer
```

See `fuzz/README.md` for the `cargo-fuzz` target on the JSON wire parser.

## Design notes

- A declined transfer (`resource.reject`) is rejected at the RNS layer
  before any bytes are written, not just hidden from the caller's own
  reporting.
- `Session::run_with_reconnect` respawns the bridge on an unexpected
  exit, but the transfer in flight at that moment is still lost — the
  old Link/Resource only existed inside the dead process (RNS has no
  cross-process handoff for either). A caller has to restart that one
  transfer by hand; only the connection itself recovers automatically.
