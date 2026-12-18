# Contributing

## Before You Start

- **File an issue first** for anything beyond a small fix (typos, clippy nits, or doc corrections can go straight to a PR).
- **Do not fake capability.** Crates draw a hard line between real protocol logic/drivers and documented extension points (see `net_wireless/README.md` and `net_rf_mapper/README.md`). Stubs that pretend to succeed (e.g., a `NullSensor`-style default returning fake readings) will not be merged.

## Conventions

- **Docs**: every `lib.rs` and `main.rs` has `//!` module docs naming its entry points (`[`Name`]` intra-doc links); public items have `///` docs; library crates build with `#![warn(missing_docs)]`.
- **Errors**: library crates return typed `thiserror` enums on public APIs (binaries may use `anyhow`).
- **Tests**: unit tests live in `#[cfg(test)] mod tests` next to the code; `tests/` holds cross-module or wire-format integration tests.
- **No `unsafe`**: `unsafe_code = "forbid"` applies workspace-wide (raise an issue before proposing any exception).
- **Platform gates**: OS-specific paths (`net_sniffer` capture backend, `net_ssh_guard` eBPF/XDP) are `#[cfg(...)]`-gated with a comment explaining why there is no cross-platform equivalent.

## Verification

```sh
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
```

- If dependencies changed, also run `cargo deny check` (enforces `deny.toml`).
- If `rns_bridge/` changed:

```sh
ruff check rns_bridge
mypy --config-file rns_bridge/pyproject.toml rns_bridge
python -m pytest rns_bridge/tests
```

## Security

Every tool parses or reacts to untrusted input (raw packets, `sshd` logs, remote peer files). Read [SECURITY.md](SECURITY.md) before touching untrusted-input parsers; new parsers over untrusted bytes require a `cargo-fuzz` target (see `net_wireless/fuzz/`) or a clear justification.

## Commits and PRs

- Keep commits scoped to one crate or concern where practical.
- Update the affected crate's section in [CHANGELOG.md](CHANGELOG.md) under `[Unreleased]` for user-visible changes.
- Add doc comments and, where appropriate, a doctest or `examples/` entry for new public APIs.
