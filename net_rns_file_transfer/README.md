# net-file-transfer

## Files

**Rust (`netFileTransfer/src/`)** — `lib.rs` is the public API surface;
everything under `bin/netft/` is CLI-only and not compiled when this
crate is used as a library dependency.

## Protocol

Every line on stdin/stdout is one JSON object.

**Request** (Rust → Python): `{"id": 1, "cmd": "link.open", "dest_hash": "..."}`

**Response** (Python → Rust): `{"type": "response", "id": 1, "ok": true, "result": {...}}`

**Event** (Python → Rust, unprompted): `{"type": "event", "event": "resource.progress", "resource_id": "...", "progress": 0.42}`

Commands: `ping`, `link.open`, `resource.send`, `resource.accept`,
`resource.reject`, `announce`.
Events: `ready`, `announce.received`, `link.established`, `link.closed`,
`resource.incoming`, `resource.progress`, `resource.concluded`.

`resource.incoming`'s `file_name` is `null`, not a string: RNS only
hands the bridge a `ResourceAdvertisement` (transfer size and hashes)
at the point a peer offers a resource, not the sender's filename — see
`rns_bridge/resource.py`'s `listen_for_incoming` doc comment. The real
name (if the sender attached one, which `send_file` does via RNS's
`metadata` mechanism) only becomes known once `resource.concluded`
reports the path the file was actually written under.

## Running

```bash
pip install -r rns_bridge/requirements.txt

# terminal 1
cd netFileTransfer && cargo run --bin netft -- receive

# terminal 2 (after receiver prints its destination hash)
cd netFileTransfer && cargo run --bin netft -- send <dest_hash> ./somefile.txt

# multiple files (and/or directories, expanded recursively), sent
# sequentially over one reused link:
cd netFileTransfer && cargo run --bin netft -- send <dest_hash> ./a.txt ./b.txt ./some_dir
```

## Known gaps

- `bridge.py` implements `resource.accept`/`resource.reject`, and
  `receiver.rs::handle_incoming` calls one of them for every
  `resource.incoming` event, so a declined transfer is rejected at the
  RNS layer before any bytes are written — not just hidden from the
  CLI's own reporting.
- `BridgeClient::call` polls with `recv_timeout` rather than a true
  async wait; fine for a CLI tool, not ideal if reused in a long-lived
  service with many concurrent transfers.
- If the bridge process dies mid-transfer, `Session::run`/`Session::start`
  surface that as an error (rather than hanging or busy-spinning), but
  there's still no automatic reconnect/retry — the in-flight transfer
  has to be restarted by hand.
