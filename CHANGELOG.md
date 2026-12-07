# Changelog

## Unreleased

First public version.

- `reserves`: LEAF spoke supply ≤ Solana hub custody, up to 120 spokes, 128-bit field, with the chain-reading
  statement builder (EVM `totalSupply()` at a block, Solana custody balance at a finalized slot).
- `card-float`: Rescue-Prime Merkle tree of salted card balances; STARK that every leaf is opened once, every
  balance is in range and the sum is no more than the float wallet's balance; per-user inclusion files.
- `vault-totals`: the same tree with chain slots; STARK that each chain's published total equals the sum of its
  vault leaves (up to 16 chains).
- CLI prover and verifier, WASM verifier for browsers (`verify`, `checkInclusion`), `verify.html` demo.
- Sample proofs (SAMPLE data) in `examples/` and a ready-to-serve bundle in `dist-web/`.
- Measured prove/verify times and proof sizes in the README.
- RESEARCH.md: zero-knowledge mode and a Cairo / S-two version verifiable on Starknet.
