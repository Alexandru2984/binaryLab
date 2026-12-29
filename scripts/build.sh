#!/usr/bin/env bash
set -euo pipefail
root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
export PATH="$root/.toolchain/blood:$root/.toolchain/lld/usr/lib/llvm-21/bin:$PATH"
export BLOOD_CACHE_DIR="${BLOOD_CACHE_DIR:-${XDG_CACHE_HOME:-$HOME/.cache}/binarylab-blood}"
if ! blood version | grep -q '^blood 0\.0\.23 '; then
    echo "BinaryLab requires Blood 0.0.23." >&2
    exit 1
fi
command -v wasm-ld >/dev/null || { echo "wasm-ld is required." >&2; exit 1; }
mkdir -p "$root/dist"
(
    cd "$root/engine"
    blood build binarylab --target wasm32-unknown-unknown --emit cdylib --release --opt 3 -o "$root/dist/binarylab.wasm"
)
cargo build --manifest-path "$root/native/Cargo.toml" --locked --release --target wasm32-unknown-unknown --target-dir "$root/native/target"
cp "$root/native/target/wasm32-unknown-unknown/release/binarylab_native.wasm" "$root/dist/native-code.wasm"
cp "$root/native/THIRD_PARTY_LICENSES.txt" "$root/dist/native-licenses.txt"
for asset in "$root"/web/*; do
    if [[ -f "$asset" ]]; then cp "$asset" "$root/dist/"; fi
done
