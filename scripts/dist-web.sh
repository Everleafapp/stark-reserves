#!/bin/sh
# Rebuilds dist-web/: the browser verifier bundle plus the sample proofs, for websites.
# Needs: cargo, wasm-pack, the wasm32-unknown-unknown target.
set -e
cd "$(dirname "$0")/.."
cargo build --release -p stark-reserves
./target/release/stark-reserves sample --out-dir examples
./wasm/build.sh
mkdir -p dist-web
cp wasm/pkg/stark_reserves_wasm.js wasm/pkg/stark_reserves_wasm_bg.wasm \
   wasm/pkg/stark_reserves_wasm.d.ts wasm/pkg/stark_reserves_wasm_bg.wasm.d.ts dist-web/
cp examples/*.sample.*.json dist-web/
( cd dist-web && shasum -a 256 stark_reserves_wasm_bg.wasm *.json > SHA256SUMS )
echo "dist-web ready"
