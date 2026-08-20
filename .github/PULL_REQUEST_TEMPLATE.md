# Pull Request

## What this does

## Crate(s) touched

## Checklist

- [ ] `cargo fmt --all -- --check`
- [ ] `cargo clippy --workspace --all-targets -- -D warnings`
- [ ] `cargo test --workspace`
- [ ] `cargo deny check` (if dependencies changed)
- [ ] `ruff check . && mypy . && pytest` in `rns_bridge/` (if touched)
- [ ] New/changed public API has doc comments
- [ ] New parsing over untrusted input has a fuzz target, or this PR
      explains why one isn't needed (see [SECURITY.md](../SECURITY.md))
- [ ] Root [CHANGELOG.md](../CHANGELOG.md) updated under `[Unreleased]`
      for the affected crate(s)

## Notes for reviewers
