# rns_bridge

Python helper process driven by `net_rns_file_transfer` over stdin/stdout JSON lines, wrapping the upstream Python `RNS` `Link` and `Resource` APIs. See [net_rns_file_transfer/README.md](../net_rns_file_transfer/README.md) for the wire protocol.

## Quick Start

Run from the repository root so `rns_bridge.bridge` is importable (normally spawned by `net_rns_file_transfer/src/bridge_client.rs`):

```sh
pip install -r rns_bridge/requirements.txt
python3 -m rns_bridge.bridge
```

## Layout

- `bridge.py` — entrypoint (`python3 -m rns_bridge.bridge`) handling the stdin request loop and stdout response/event stream.
- `link.py`, `resource.py` — `RNS.Link` and `RNS.Resource` lifecycle management.
- `chunked_transfer.py` — file hashing, on-disk chunk staging, and reassembly for resumable transfers.
- `announce.py` — destination announce handling.
- `config.py` — environment-variable configuration (identity path, receive directory, size/concurrency limits, chunk size).

## Testing

```sh
pip install -e "rns_bridge[dev]"
ruff check rns_bridge
mypy --config-file rns_bridge/pyproject.toml rns_bridge
pytest rns_bridge -q
```
