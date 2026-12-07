#!/bin/sh
# Builds the browser verifier into wasm/pkg and reports its size.
# Needs: rustup target add wasm32-unknown-unknown; cargo install wasm-pack
set -e
cd "$(dirname "$0")"
# Strip local paths (cargo home, checkout folder) from panic locations, so the bundle holds no machine
# details and two checkouts build the same bytes.
ROOT="$(cd .. && pwd)"
CARGO_HOME_DIR="${CARGO_HOME:-$HOME/.cargo}"
export RUSTFLAGS="${RUSTFLAGS:-} --remap-path-prefix=$CARGO_HOME_DIR=/cargo --remap-path-prefix=$ROOT=/stark-reserves"
wasm-pack build --profile wasm --target web --out-dir pkg --out-name stark_reserves_wasm
rm -f pkg/.gitignore
W=pkg/stark_reserves_wasm_bg.wasm
echo "wasm: $(wc -c < $W | tr -d ' ') bytes, gzip -9: $(gzip -9 -c $W | wc -c | tr -d ' ') bytes"
