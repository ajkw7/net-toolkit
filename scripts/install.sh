#!/usr/bin/env bash
# Installs to ~/.local/share/net-tools/{bin,rns_bridge}, and drops a
# thin wrapper per example binary into ~/.local/bin.
#
# Usage: ./scripts/install.sh

set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")/.."   # -> net/

PREFIX="${NET_TOOLS_PREFIX:-$HOME/.local/share/net-tools}"
BIN_DIR="${HOME}/.local/bin"

if ! command -v cargo &>/dev/null; then
    echo "error: cargo not found on PATH — install Rust via https://rustup.rs" >&2
    exit 1
fi
if ! command -v python3 &>/dev/null; then
    echo "error: python3 not found on PATH — needed for the rns_bridge sidecar" >&2
    exit 1
fi

echo "==> building release examples"
cargo build --workspace --examples --release

echo "==> installing to $PREFIX"
mkdir -p "$PREFIX/bin" "$BIN_DIR"
rm -rf "$PREFIX/rns_bridge"   # cp -r into an existing dir nests instead of replacing
cp -r rns_bridge "$PREFIX/rns_bridge"
rm -rf "$PREFIX/rns_bridge/__pycache__" "$PREFIX/rns_bridge"/.mypy_cache "$PREFIX/rns_bridge"/.pytest_cache "$PREFIX/rns_bridge"/.ruff_cache "$PREFIX/rns_bridge/tests/__pycache__"
python3 -m pip install -q -r "$PREFIX/rns_bridge/requirements.txt"

for bin in target/release/examples/*; do
    [[ -f "$bin" && -x "$bin" && "$bin" != *.so && "$bin" != *.dylib ]] || continue
    name="$(basename "$bin")"
    [[ "$name" =~ -[0-9a-f]{16}(\.exe)?$ ]] && continue
    cp "$bin" "$PREFIX/bin/$name"

    wrapper="$BIN_DIR/$name"
    printf '#!/usr/bin/env bash\nexec %q "$@"\n' "$PREFIX/bin/$name" > "$wrapper"
    chmod +x "$wrapper"
    echo "  installed $name -> $wrapper"
done

echo "==> done. Make sure $BIN_DIR is on your PATH."
