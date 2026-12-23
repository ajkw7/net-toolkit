#!/usr/bin/env bash
# Runs everything the `linux` job in `.github/workflows/ci.yml` runs,
# locally. Keep the two in sync — this script is meant to be liftable
# into that workflow unchanged.
#
# Usage: ./scripts/ci.sh

set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")/.."   # -> net/

echo "==> cargo fmt --check"
cargo fmt --all -- --check

echo "==> cargo build --workspace --all-targets"
cargo build --workspace --all-targets

echo "==> cargo clippy --workspace --all-targets -D warnings"
cargo clippy --workspace --all-targets -- -D warnings

echo "==> cargo test --workspace"
cargo test --workspace

# Loads net_ssh_guard's XDP program into the running kernel, so it needs
# root. Only the test program runs under sudo, not cargo.
if [ "$(uname -s)" = Linux ]; then
    echo "==> net_ssh_guard XDP tests in the kernel (as root)"
    as_root=(sudo)
    [ "$(id -u)" -eq 0 ] && as_root=(env)
    cargo --config "target.'cfg(target_os = \"linux\")'.runner = '${as_root[*]}'" \
        test -p net_ssh_guard --test xdp_kernel -- --ignored
else
    echo "==> SKIPPED: net_ssh_guard XDP tests need Linux"
fi

# Not covered by build/clippy/test/fmt: a rustdoc intra-doc link
# (`` [`item`] ``) pointing at something private/renamed/removed only
# surfaces here.
echo "==> cargo doc --workspace --no-deps"
RUSTDOCFLAGS="-D warnings" cargo doc --workspace --no-deps

echo "==> all checks passed"
