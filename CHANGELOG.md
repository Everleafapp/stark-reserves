# Changelog

## Unreleased

- `builder/vaults-input.mjs`: builds `vaults.json` from public chain state (vaults from the factory's
  `VaultCreated` logs, ERC-20 or native balances read at one fixed block, rounded down to 6 decimals).
  Only an example config ships; real snapshots are not committed.
- Statement anchoring: vault-totals `chains[]` and the card `float` take an optional `block_hash` (reserves spokes
  already had one); malformed hashes are refused. The statement hash, and so the proof, covers it.
- `builder/check-anchors.mjs`: re-reads each anchored block from its chain and reports matches and mismatches.

## 0.2.0 (2026-12-07)

### Security

- **The verifier now gates on proven security, not conjectured security.** The figure published with 0.1.0
  (111 bits) was Winterfell's conjectured estimate; the conjecture family it rests on (FRI proximity gaps up to
  capacity) was disproved in 2025 (ePrint 2025/2046, 2025/2010; also 2026/782). 0.1.0 proofs had 63 proven bits.
- Proof parameters raised from 32 to 64 FRI queries; `reserves` now uses the quadratic extension of its 128-bit
  field. Every proof now has 110–111 proven bits; the verifiers refuse version-2 proofs below 100 proven bits.
- proof.json format version 2: `security.proven_bits` is the gating number (with `proven_ldr_bits` and
  `proven_udr_bits`); `conjectured_bits` stays as information only.
- Version-1 proofs are refused by default; `--allow-legacy-v1` (CLI) and `verifyLegacy()` (WASM) check one as it
  was made and say it is below the floor.
- Proofs are about twice as large (reserves 36 KB, card float depth 12 219 KB) and proving takes about 1.3–1.6× as
  long; measured numbers in the README. Sample proofs and `dist-web/` rebuilt.

### Build

- `wasm/build.sh` remaps the cargo and checkout paths. The 0.1.0 bundle carried the build machine's file paths in
  its panic messages; the 0.2.0 bundle carries none, and two checkouts build the same bytes.
- Clippy is clean with `-D warnings` and runs in the CI file.

## 0.1.0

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
