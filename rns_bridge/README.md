# rns_bridge

The Python sidecar `net_rns_file_transfer` drives. RNS (Reticulum) has no
Rust implementation, so this wraps upstream RNS's `Link`/`Resource` API as
a line-delimited JSON protocol over stdin/stdout — see
[`net_rns_file_transfer`'s README](../net_rns_file_transfer/README.md) for
the protocol schema itself.

## Files

- `bridge.py` — entrypoint (`python3 -m rns_bridge.bridge`), the stdin
  request loop and stdout response/event writer.
- `link.py` / `resource.py` — `RNS.Link` and `RNS.Resource` lifecycle
  handling.
- `chunked_transfer.py` — hashing, on-disk chunk staging, and reassembly
  for resumable file sends — see its own module doc for the full
  sender/receiver protocol this builds on top of `RNS.Resource`.
- `announce.py` — destination announce handling.
- `config.py` — environment-variable configuration (identity path, receive
  directory, size/concurrency limits, chunk size).

## Running

```bash
pip install -r requirements.txt
python3 -m rns_bridge.bridge
```

Normally launched as a subprocess by `net_rns_file_transfer`'s
`bridge_client.rs`, not run standalone.

## Testing

```bash
pip install -e ".[dev]"
ruff check .
mypy .
pytest -q
```
