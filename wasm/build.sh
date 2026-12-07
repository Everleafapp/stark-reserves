#!/bin/sh
# Builds the browser verifier into wasm/pkg and reports its size.
# Needs: rustup target add wasm32-unknown-unknown; cargo install wasm-pack
set -e
cd "$(dirname "$0")"
wasm-pack build --profile wasm --target web --out-dir pkg --out-name stark_reserves_wasm
rm -f pkg/.gitignore
W=pkg/stark_reserves_wasm_bg.wasm
echo "wasm: $(wc -c < $W | tr -d ' ') bytes, gzip -9: $(gzip -9 -c $W | wc -c | tr -d ' ') bytes"
