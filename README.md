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
| Proof size | 17–120 KB | ≈ 200 bytes – 1 KB |

Hash-based proofs are believed to resist known quantum attacks; nobody can prove a future attack impossible.

## Security level

All proofs use 32 FRI queries, blowup 8, 16 grinding bits and BLAKE3-256 for the proof's own commitments:

* **111 bits conjectured security** (Winterfell's estimate under the standard FRI conjecture, ethSTARK eprint
  2021/582). The verifiers reject anything below **100 bits**.
* **63 bits proven security** (Winterfell's list-decoding-regime bound). Reaching 100 proven bits needs about
  2.5× the queries and proof size; we follow common practice and target the conjectured level.
* Fields: `reserves` uses a 128-bit prime field; `card-float` and `vault-totals` use the 64-bit Goldilocks field
  with a cubic extension (192-bit challenges). The balance trees hash with Rescue-Prime (Rp64_256), so the same
  hash can be checked inside the STARK.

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
* **Leaked by the proof itself**: the proof opens the trace's low-degree extension at 32 query points and at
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

# vault totals
$B vaults tree      --vaults vaults.json --out tree.private.json
$B vaults statement --tree tree.private.json --out statement.json
$B vaults prove     --tree tree.private.json --statement statement.json --out proof.json

# anyone
$B verify          --proof proof.json [--statement statement.json]
$B inclusion check --proof proof.json --inclusion inclusion.json

$B sample --out-dir examples        # regenerates the three sample proofs
```

Salts come from the operating system's random source. Every format is in [FORMAT.md](FORMAT.md).

### In the browser

```sh
./wasm/build.sh            # needs wasm-pack and the wasm32-unknown-unknown target
python3 -m http.server     # then open http://localhost:8000/wasm/verify.html
```

```js
import init, { verify, checkInclusion } from "./stark_reserves_wasm.js";
await init();
const r = verify(proofJsonText, "");            // "" = the statement inside the proof
// { ok, reason, kind, statement_hash, security_bits, sample }
const i = checkInclusion(proofJsonText, inclusionJsonText);
// { ok, reason, index, value }
```

`dist-web/` holds a built bundle and the sample proofs, ready to serve (`scripts/dist-web.sh` rebuilds it). The
WASM file is 600 KB (225 KB gzipped).

## Measured

Intel Core i9-9980HK (8 cores, 2019 MacBook Pro), release build, `cargo run --release --example bench -- 12`,
2026-12-07:

| proof | input | trace | prove | verify (native) | proof bytes |
|---|---|---|---|---|---|
| reserves | 1 spoke | 4×128 | 0.007 s | 0.9 ms | 17,542 |
| reserves | 10 spokes | 4×128 | 0.007 s | 0.9 ms | 18,315 |
| card-float | 15 users (depth 4) | 38×1,024 | 0.02 s | 0.9 ms | 50,233 |
| card-float | 63 users (depth 6) | 38×4,096 | 0.06 s | 1.1 ms | 63,325 |
| card-float | 255 users (depth 8) | 38×32,768 | 0.41 s | 1.5 ms | 86,760 |
| card-float | 1,023 users (depth 10) | 38×131,072 | 1.75 s | 1.9 ms | 99,602 |
| card-float | 4,095 users (depth 12) | 38×524,288 | 7.31 s | 4.6 ms | 117,236 |
| vault-totals | 42 vaults, 10 chains (depth 6) | 56×4,096 | 0.11 s | 1.7 ms | 69,531 |
| vault-totals | 110 vaults, 10 chains (depth 7) | 56×8,192 | 0.19 s | 1.7 ms | 75,203 |

In WASM (Node 24, same machine, `node wasm/test/bench.mjs`): reserves 2.4 ms, card float (255 users) 5.3 ms,
vault totals 3.9 ms per verify. The tree AIR allows depth up to 14 (16,383 accounts); proving time grows about
4× per two levels.

## Tests

```sh
cargo test                                        # AIRs, cheating provers, binding, constraint coverage
node --test wasm/test/verify.test.mjs             # WASM verifier (build it first)
node --test builder/test/builder.test.mjs         # chain reads against a fake RPC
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
builder         reserves statement builder (EVM + Solana RPC reads)
examples        sample proofs and inclusion files (SAMPLE data)
dist-web        built browser bundle + sample proofs, for websites
ci              CI workflow (copy to .github/workflows/ to enable)
```

## License

MIT. See [LICENSE](LICENSE).
