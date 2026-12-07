# stark-reserves

STARK proofs that Everleaf's books add up, checkable in a browser tab:

| Proof | Statement | What stays hidden |
|---|---|---|
| `reserves` | LEAF supply on every spoke chain, added up, is no more than the LEAF held in the hub custody account on Solana | nothing: all amounts are public |
| `card-float` | the Leaf Card float wallet holds at least the sum of every user's card balance | each user's balance, and the total |
| `vault-totals` | per chain, the published Leaf Vault total is exactly the sum of the vault balances in a committed tree | which vault holds what (vault balances are public on-chain anyway) |

For `card-float` and `vault-totals` every user (or vault owner) gets a small inclusion file and can check that
their own balance is one of the leaves the proof adds up.

Built on [Winterfell](https://github.com/facebook/winterfell) 0.13.1 (MIT), a Rust STARK prover and verifier.
Hash-based and transparent: no trusted setup, no elliptic curves, no pairings.

> **Beta, not audited.** The circuits (AIRs) were written and tested by us; no third party has reviewed them.
> Verification happens off-chain (CLI or browser); nothing is verified on-chain yet. LEAF is not launched and the
> Leaf Card float proof goes live with the card: **every proof in this repository is SAMPLE data**, marked
> `"sample": true` inside the statement.

## Why STARKs

| | this repo | pairing SNARKs (Groth16, KZG/PLONK) |
|---|---|---|
| Setup | none: all randomness comes from hashing (Fiat-Shamir) | trusted setup ceremony |
| Security rests on | collision resistance of hash functions (BLAKE3, Rescue-Prime) | elliptic-curve discrete log / pairings |
| Quantum computers | no known attack beyond generic speedups on hashing | broken by Shor's algorithm |
| Proof size | 36–220 KB | ≈ 200 bytes – 1 KB |

Hash-based proofs are believed to resist known quantum attacks; nobody can prove a future attack impossible.

## Security level

Proofs made by this version (proof.json format version 2) use 64 FRI queries, blowup 8, 16 grinding bits and
BLAKE3-256 for the proof's own commitments:

* **111 bits proven security** for every sample proof (110 at the largest tree, depth 14). This is Winterfell's
  round-by-round soundness bound in the list-decoding regime (ePrint 2024/1553, Theorem 2), which rests on proven
  proximity results up to the Johnson bound. It is recomputed from the parameters inside the proof bytes, and the
  verifiers reject any version-2 proof below **100 proven bits**.
* **Why not the conjectured figure.** Version 0.1.0 used 32 queries and was gated on Winterfell's *conjectured*
  estimate (111 bits, ethSTARK ePrint 2021/582, Conjecture 1); its proven level was 63 bits. Conjectured figures
  of this kind assume FRI proximity gaps hold up to list-decoding capacity. That assumption was shown false in
  late 2025 and 2026:
  * Crites and Stewart, *On Reed–Solomon Proximity Gaps Conjectures*, ePrint 2025/2046 (Nov 2025);
  * Diamond and Gruen, *On the Distribution of the Distances of Random Words*, ePrint 2025/2010 (Oct 2025);
  * Krachun, Kazanin and Haböck, *Failure of proximity gaps close to capacity*, ePrint 2026/782 (Apr 2026).

  None of them gives an attack on these proofs, but a figure that rests on a disproved conjecture is not a
  security claim. The conjectured estimate is still written into each proof as `conjectured_bits`, for
  information only (it is capped at 128 bits by the hash).
* The proven level comes at a cost: proofs are about twice as large and take about 1.3–1.6× as long to prove as in
  0.1.0 (measured below).
* Fields: `reserves` uses a 128-bit prime field with a quadratic extension (256-bit challenges; without the
  extension the proven bound stops at about 92 bits); `card-float` and `vault-totals` use the 64-bit Goldilocks
  field with a cubic extension (192-bit challenges). The balance trees hash with Rescue-Prime (Rp64_256), so the
  same hash can be checked inside the STARK.
* Version-1 proofs are refused by default. `stark-reserves verify --allow-legacy-v1` (or `verifyLegacy()` in the
  browser) checks one as it was made, and the answer says it is below the 100 proven-bit floor.

## What is proven, exactly

### Reserves (`kind: "reserves"`)

With all amounts in 18 decimals (spokes rounded up, hub rounded down): `spoke_1 + … + spoke_k <= hub`, for up to
120 spokes. Amounts, chain ids, token addresses, block numbers and the Solana slot are public and are part of the
statement; the proof is bound to the statement's hash.

The numbers are public, so anyone can also just add them up. The proof gives the Reserves page a uniform,
checkable artefact per snapshot. **It does not prove that the numbers are what the chains say**: re-read the
chains at the stated blocks and slot (`builder/` does the reads).

### Card float (`kind: "card-float"`)

The operator puts every card user's balance in a leaf
`Rescue(tag 2 | id(4), 0, balance, salt(2))` of a Merkle tree with 2^depth leaves (leaf 0 is reserved and holds
0). The statement publishes the root, the depth, and the float wallet's balance at a stated block. The STARK
proves, for that root:

* every leaf is opened exactly once, in index order (the path bits must spell the block number);
* every balance is in `[0, 2^42)` units of 10^-6 (no negative balance can cancel a real one);
* the sum of all balances is ≤ the float balance.

Each user gets `inclusion.json` (their id, balance, salt, index and the sibling hashes up the tree) and checks it
against the published root: `stark-reserves inclusion check` or `checkInclusion()` in the browser. If the
operator left a user out or lowered their balance, that user's check fails.

What it does **not** prove: that the float wallet's balance is what the chain says (re-read it at the stated
block), that the tree holds every card account (each user has to check their own leaf, as with any Merkle proof
of liabilities), or that the balances match the card issuer's books.

### Vault totals (`kind: "vault-totals"`)

Same tree, with leaf `Rescue(tag 3 | id(4), chain slot, balance, salt(2))`, one leaf per vault and up to 16
chain slots. The statement publishes, per chain, the asset, the block and the total. The STARK proves each
published total is exactly the sum of the leaves on that chain slot, each leaf counted once, every balance in
range. Vault owners check their leaf the same way. Vault balances are public on-chain; the tree is there so the
published totals are tied to a fixed list that each owner can check.

### What is zero-knowledge, and what is not

Winterfell has no zero-knowledge mode (it does not randomise the trace), so these proofs are **not formally
zero-knowledge**. Precisely:

* **Hidden by commitments**: individual balances, user and vault ids, the number of real accounts (beyond the
  power-of-two tree size), and, for `card-float`, the total. A leaf is a hash of the balance with a 128-bit random
  salt; a path reveals only sibling hashes.
* **Revealed**: the root, the tree depth, the float balance or the per-chain totals, and the statement.
* **Leaked by the proof itself**: the proof opens the trace's low-degree extension at 64 query points and at
  two out-of-domain points. Each opening is a linear combination of a whole trace column (all balances, salts and
  hash states), not a single value, and there are far fewer equations than unknowns, but no theorem says nothing
  can be learned. Treat the card proof as "balances not published", not "balances provably secret".

A zero-knowledge version needs trace randomisation (salted columns and a masked composition polynomial). That,
and the Cairo / S-two route, are in [RESEARCH.md](RESEARCH.md).

## Use

```sh
cargo build --release
B=target/release/stark-reserves

# reserves
node builder/reserves-statement.mjs --config builder/chains.example.json --sample --out statement.json
$B reserves prove  --input statement.json --out proof.json

# card float (balances.json and tree.private.json stay with the operator)
$B card tree       --balances balances.json --out tree.private.json
$B card statement  --tree tree.private.json --float float.json --out statement.json
$B card prove      --tree tree.private.json --statement statement.json --out proof.json
$B inclusion make  --tree tree.private.json --id <user id> --out inclusion.json    # one per user

# vault totals (vaults.json from public chain state: factory logs + balances at one block)
node builder/vaults-input.mjs --config builder/vaults.example.json --out vaults.json
$B vaults tree      --vaults vaults.json --out tree.private.json
$B vaults statement --tree tree.private.json --out statement.json
$B vaults prove     --tree tree.private.json --statement statement.json --out proof.json

# anyone
$B verify          --proof proof.json [--statement statement.json]
$B inclusion check --proof proof.json --inclusion inclusion.json
node builder/check-anchors.mjs --proof proof.json --rpc base=<URL>     # block hashes still on the chain?

$B sample --out-dir examples        # regenerates the three sample proofs
```

Salts come from the operating system's random source. Every format is in [FORMAT.md](FORMAT.md).

### Real vault totals and anchored statements

`builder/vaults-input.mjs` turns public chain state into `vaults.json`: per chain it fixes one block (number and
hash), lists the vaults from the factory's `VaultCreated` logs, and reads each vault's balance of the chain's asset at
that block (rounded down to 6 decimals; the raw amount is kept beside it). Vault balances are public, so anyone can
redo the reads. The repository ships only `vaults.example.json` (placeholder addresses); real snapshots and their
proofs are published with the website, not committed here.

Every EVM read in a statement now carries the block hash next to the block number (`spokes[].block_hash`,
`chains[].block_hash`, `float.block_hash`). The statement hash covers it and the proof is bound to the statement
hash, so a proof names one exact chain state and cannot be moved to another block or a reorged one.
`builder/check-anchors.mjs` asks each chain for the block at that number and compares hashes. The Solana hub read in
`reserves` is anchored by its finalized slot only (Solana RPC cannot read an account at a past slot).

### In the browser

```sh
./wasm/build.sh            # needs wasm-pack and the wasm32-unknown-unknown target
python3 -m http.server     # then open http://localhost:8000/wasm/verify.html
```

```js
import init, { verify, checkInclusion } from "./stark_reserves_wasm.js";
await init();
const r = verify(proofJsonText, "");            // "" = the statement inside the proof
// { ok, reason, kind, statement_hash, security_bits (= proven_bits), proven_bits, conjectured_bits,
//   format_version, legacy, sample }
const i = checkInclusion(proofJsonText, inclusionJsonText);
// { ok, reason, index, value }
```

`dist-web/` holds a built bundle and the sample proofs, ready to serve (`scripts/dist-web.sh` rebuilds it). The
WASM file is 600 KB (225 KB gzipped).

## Measured

Intel Core i9-9980HK (8 cores, 2019 MacBook Pro), release build, `cargo run --release --example bench -- 12`,
2026-12-07, version 0.2.0 (64 queries):

| proof | input | trace | prove | verify (native) | proof bytes |
|---|---|---|---|---|---|
| reserves | 1 spoke | 4×128 | 0.011 s | 1.8 ms | 36,172 |
| reserves | 10 spokes | 4×128 | 0.011 s | 2.0 ms | 37,876 |
| card-float | 15 users (depth 4) | 38×1,024 | 0.03 s | 2.2 ms | 85,635 |
| card-float | 63 users (depth 6) | 38×4,096 | 0.09 s | 2.6 ms | 113,627 |
| card-float | 255 users (depth 8) | 38×32,768 | 0.54 s | 4.8 ms | 156,170 |
| card-float | 1,023 users (depth 10) | 38×131,072 | 2.40 s | 4.8 ms | 180,742 |
| card-float | 4,095 users (depth 12) | 38×524,288 | 9.86 s | 6.0 ms | 219,043 |
| vault-totals | 42 vaults, 10 chains (depth 6) | 56×4,096 | 0.11 s | 6.0 ms | 124,543 |
| vault-totals | 110 vaults, 10 chains (depth 7) | 56×8,192 | 0.26 s | 3.8 ms | 136,108 |

For comparison, 0.1.0 (32 queries, 63 proven bits) measured on the same machine: reserves 17,542 bytes,
card float depth 12 in 7.31 s and 117,236 bytes.

In WASM (Node 24, same machine, `node wasm/test/bench.mjs`): reserves 6.7 ms, card float (255 users) 13.6 ms,
vault totals 10.5 ms per verify. The tree AIR allows depth up to 14 (16,383 accounts); proving time grows about
4× per two levels.

## Tests

```sh
cargo test                                        # AIRs, cheating provers, binding, constraint coverage
node --test wasm/test/verify.test.mjs             # WASM verifier (build it first)
node --test builder/test/builder.test.mjs builder/test/vaults.test.mjs   # chain reads against fake RPCs
```

Among them: a prover that skips the checks and tries to prove short reserves, a short float, a "negative"
balance that cancels a real one, a skipped leaf, a vault moved to another chain or a total off by one unit
produces bytes that fail verification; a valid proof fails against any changed statement; and in the tree AIR,
changing any single constrained cell of a valid trace violates at least one constraint.

## Layout

```
crates/core     AIRs, provers, verifiers, formats, trees (library: stark-reserves-core)
crates/cli      stark-reserves command-line tool, benchmark
wasm            browser verifier (wasm-bindgen), verify.html demo, Node tests
builder         statement builders (reserves, vault totals) and the block-hash anchor check
examples        sample proofs and inclusion files (SAMPLE data)
dist-web        built browser bundle + sample proofs, for websites
ci              CI workflow (copy to .github/workflows/ to enable)
```

## License

MIT. See [LICENSE](LICENSE).
