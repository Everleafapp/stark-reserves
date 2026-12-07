# Research: phase 2

Two things the Winterfell proofs in this repository do not do yet: hide the trace (zero-knowledge), and get
checked on a chain. This note is research, not a plan with dates. Nothing here is deployed.

## 1. A Cairo version proven with S-two

### Why

Starknet verifies STARKs natively: its own blocks are proven with StarkWare's provers, and Cairo is the
language those provers run. If the card float and vault totals statements were Cairo programs, the same proof
could be checked:

* in a browser or CLI, like today, and
* on Starknet, by a verifier contract, so that any other contract (a lending market, a card issuer's settlement
  contract) can rely on "the float covers the cards at block B" without trusting our website.

Winterfell proofs cannot be checked on Starknet directly: a Cairo verifier for Winterfell's exact parameters
(Goldilocks field, Rescue-Prime, BLAKE3 commitments) does not exist, and writing one is a large audit surface.
Moving the statement into Cairo uses verifiers StarkWare already maintains instead.

### What we tried (2026-12-07)

[`research/cairo-card-float`](research/cairo-card-float) is the card float statement as a Cairo executable:
leaves `Poseidon(2, id, balance, salt)` over the Stark field, inner nodes `Poseidon(1, left, right)`, every balance
range-checked below 2^42, the sum checked against the float, and `[root, float]` as the program output. With
256 SAMPLE leaves, Scarb 2.22.0:

```sh
cd research/cairo-card-float
python3 gen-args.py 256 > args.json
scarb execute --arguments-file args.json --print-program-output --print-resource-usage
scarb prove --execute --arguments-file args.json      # S-two prover
scarb verify --proof-file target/execute/card_float/execution1/proof/proof.json
```

Measured on the same Intel i9-9980HK as the README table (one run each):

| | Winterfell (this repo, depth 8) | Cairo + S-two (prototype, 256 leaves) |
|---|---|---|
| execution | — | 71,125 Cairo steps, 1,278 Poseidon and 4,094 range-check builtin calls |
| prove | 0.41 s | 18.3 s wall, 16 GB peak memory |
| proof file | 86,760 bytes (binary, base64 in JSON) | 13.3 MB `proof.json` (1.9 MB gzipped) |
| verify | 1.5 ms native, 5.3 ms WASM | 0.49 s for `scarb verify`, process start included |

So the Cairo route works today with stock tooling, at a much higher proving cost for this size. The proof file is
JSON with default parameters; we have not tuned the prover's parameters, tried the binary proof encoding or
measured the size of a proof wrapped for an on-chain verifier.

### Open questions before building it

1. **On-chain verification path.** Which verifier contract on Starknet accepts S-two proofs of a Cairo program
   with our output, what it costs in L2 gas, and whether it needs a bootloader / recursive step first. To be
   measured on Sepolia before any claim.
2. **What is public.** We have not checked which parts of the program's input (balances, salts) appear in the
   proof's public data for each execution target (standalone vs bootloader). The statement needs the inputs to be
   private witness and only `[root, float]` public.
3. **Zero-knowledge.** Whether the S-two prover as shipped in Scarb hides the witness (a zero-knowledge mode) or
   not. Without it, a Cairo proof leaks no less than the Winterfell one.
4. **Hash.** Poseidon over the Stark field is the cheap hash in Cairo; the Winterfell trees use Rescue-Prime over
   Goldilocks. Running both means two roots per snapshot, or moving the published tree to Poseidon.
5. **Float reading.** A proof on Starknet could read the float wallet's balance itself if the float lived on
   Starknet, or via a storage proof of another chain's state. That would close the "the numbers are what the
   chain says" gap the README lists, and is the more valuable half of the work.

## 2. Zero-knowledge for the Winterfell proofs

Winterfell 0.13.1 has no zero-knowledge mode: the trace is not randomised, so the openings at the query points
and the out-of-domain frame are linear combinations of real trace values. To make the card float proof
zero-knowledge in the usual sense:

* add random rows (or random columns) to the trace so that the low-degree extension at the opened points is
  uniformly distributed (the "salted trace" technique);
* mask the composition polynomial with a random low-degree polynomial;
* salt the Merkle leaves of the trace commitment.

These are standard (see the ethSTARK documentation, eprint 2021/582, and the zk-STARK literature), but they
change the prover internals and need their own review. Until then the README's wording stands: balances are not
published and are hidden behind salted hashes, but the proof is not formally zero-knowledge.

## 3. Smaller things

* **Proving the reads.** Today the reserves numbers are public and re-read by anyone. Storage proofs (EVM
  `totalSupply` slot at a block hash) inside the STARK would remove that step for the EVM side.
* **Incremental snapshots.** Proving a new card float every day re-proves the whole tree. A tree that only proves
  the changed leaves against the previous root would cut that to the changed accounts.
* **Larger trees.** The tree AIR allows depth 14 (16,383 accounts). Past that, two leaves per block, or a
  dedicated Merkle AIR with a lookup argument, would avoid the 2× padding the block layout costs at some depths.
