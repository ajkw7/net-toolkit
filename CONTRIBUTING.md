# Contributing

## Before you start

- **File an issue first** for anything beyond a small fix — a typo, a
  clippy nit, or a doc correction can just be a PR.
- **Don't fake capability.** Several crates draw a hard line between "real
  protocol logic / real driver" and "documented extension point" — see
  `net_wireless`'s and `net_rf_mapper`'s READMEs. A PR that makes a stub
  *look* functional (e.g. a `NullSensor`-style default that pretends to
  succeed) will be asked to change, not merged as-is.

## Workspace conventions

These aren't guesses — they're what's already true across every crate, and
new code is expected to match:

- **Module-level doc comments** (`//! ...`) at the top of every `lib.rs`
  and `main.rs`, naming what the module does and pointing at entry points
  (`[`Name`]` intra-doc links). Public items get `///` docs; every lib
  crate builds with `#![warn(missing_docs)]`.
- **Typed errors, not `anyhow`, on public APIs.** Binaries use `anyhow`
  freely; library crates return crate-specific `thiserror` enums so
  consumers aren't forced to depend on `anyhow` themselves.
- **Tests live next to the code** (`#[cfg(test)] mod tests` per file) for
  single-module invariants; `tests/` holds cross-module or wire-format
  integration tests. Prefer this split over one giant `tests/` tree.
- **`unsafe_code = "forbid"`** workspace-wide. If you think you need
  `unsafe`, raise it in the issue first, not the PR.
- **Platform gates are explicit and honest.** If something only works on
  one OS (`net_sniffer`'s capture backend, `net_ssh_guard`'s eBPF/XDP
  path), it's `#[cfg(...)]`-gated with a comment explaining why there's no
  cross-platform equivalent — not silently broken elsewhere.

## Before opening a PR

```sh
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
```

If you touched dependencies, also run `cargo deny check` (see
`deny.toml`) — it enforces the license allowlist and flags yanked/banned
crates.

If you touched `rns_bridge/` (the Python sidecar):

```sh
cd rns_bridge
ruff check .
mypy .
pytest
```

## Security-relevant changes

Every tool here parses or reacts to untrusted input by design (raw
packets, sshd log lines, files from a remote peer). If your change
touches parsing of attacker-controlled input, read
[SECURITY.md](SECURITY.md) first — "malformed input causes a crash, a
hang, unbounded memory growth, or a wrong security decision" is a real
bug here, not a low-priority one. New parsers over untrusted bytes need
either a fuzz target (see `net_wireless/fuzz/` for the pattern) or a
strong argument for why one isn't.

## Commit / PR expectations

- Keep commits scoped to one crate/concern where practical — this is a
  multi-crate workspace and reviewers will thank you.
- Update the relevant crate's section of the root
  [CHANGELOG.md](CHANGELOG.md) under `[Unreleased]` for user-visible
  changes.
- New public API needs doc comments and, ideally, a doctest or an example
  under `examples/` if the crate has one.
