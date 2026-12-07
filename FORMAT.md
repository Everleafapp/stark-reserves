# proof.json format (version 2)

Every proof is one JSON file. The same format is used for every kind of proof
(`reserves`, `card-float`, `vault-totals`). Examples: [`examples/`](examples/).

```jsonc
{
  "format": "everleaf-stark-proof",        // always this string
  "version": 2,                             // format version (1 = legacy, see below)
  "kind": "reserves",                       // "reserves" | "card-float" | "vault-totals"
  "scheme": "STARK (Winterfell 0.13.1: FRI + DEEP-ALI, Fiat-Shamir), no trusted setup",
  "field": "f128: p = 2^128 - 45*2^40 + 1, quadratic extension",   // tree proofs: Goldilocks, cubic extension
  "hash": "BLAKE3-256",                     // Merkle commitments + Fiat-Shamir
  "security": {
    "proven_bits": 111,                     // max(proven_ldr_bits, proven_udr_bits): the gating number
    "proven_ldr_bits": 111,                 // list-decoding regime (Johnson bound), ePrint 2024/1553 Thm 2
    "proven_udr_bits": 68,                  // unique-decoding regime, ePrint 2024/1553 Thm 3
    "conjectured_bits": 128,                // information only (ethSTARK Conjecture 1, capped by the hash)
    "queries": 64, "blowup": 8, "grinding_bits": 16,
    "fri_folding": 8, "fri_remainder_max_degree": 31
  },
  "statement_hash": "0bb7…8561",            // hex BLAKE3-256 of the canonical statement JSON
  "statement": { … },                       // embedded copy of the statement (see below)
  "public_inputs": { … },                   // informational only, never trusted by a verifier
  "proof": "base64…",                       // Winterfell proof bytes, standard base64 with padding
  "proof_bytes": 37876,                     // length of the decoded proof bytes
  "trace": { "width": 4, "length": 128 },
  "created_at": "2026-12-05T12:00:00Z",
  "prover": "stark-reserves 0.2.0"
}
```

`security`, `public_inputs`, `trace`, `scheme`, `field` and `hash` are descriptive. A verifier
re-derives everything it relies on from the **statement** and the **proof bytes**: the
proven security level is recomputed from the parameters inside the proof bytes, and proofs below
**100 bits proven security** are rejected.

### Version 1 (legacy)

Made by 0.1.0: the same layout without `proven_ldr_bits` / `proven_udr_bits`, 32 queries, `reserves` without a
field extension, and `proven_bits` = 63. Version 1 was gated on conjectured security (100 bits), a figure that
rests on the FRI proximity-gap conjecture disproved in 2025 (ePrint 2025/2046, 2025/2010). Verifiers refuse
version-1 files unless legacy verification is asked for explicitly; the answer then says the proof is below the
100 proven-bit floor.

## Statement hash

`statement_hash = BLAKE3-256(canonical(statement))`, lowercase hex.

`canonical` = JSON with every object's keys sorted (byte order), no whitespace, strings
escaped as `serde_json` / `JSON.stringify` do. Numbers must be integers (statements carry
large amounts as decimal strings, so no float ever appears). Any change to the statement,
including fields the arithmetic does not use (block numbers, addresses, the agent label),
changes the hash, and the hash is part of the STARK's public inputs (it seeds Fiat-Shamir),
so a proof cannot be moved to another statement.

## Reserves statement (`kind: "reserves"`)

```jsonc
{
  "kind": "reserves",
  "version": 1,
  "token": "LEAF",
  "normalized_decimals": 18,               // always 18
  "hub": {
    "chain": "solana",
    "cluster": "mainnet-beta",             // optional
    "mint": "<base58 mint>",
    "custody": "<base58 custody token account>",
    "slot": 400123456,                     // RPC context slot of the read (finalized)
    "decimals": 6,
    "amount_raw": "250000000000000"        // balance in smallest units, decimal string
  },
  "spokes": [                              // 1..120 entries
    {
      "chain": "base",
      "chain_id": 8453,
      "token": "0x…",
      "block": 30123456,                   // totalSupply() was read at this block
      "block_hash": "0x…",                 // optional
      "decimals": 18,
      "total_supply_raw": "1234…"          // smallest units, decimal string
    }
  ],
  "observed_at": "2026-12-05T12:00:00Z",
  "sample": false,                         // true for made-up data
  "note": "…"                              // optional
}
```

What the proof says: with every amount converted to 18 decimals (spokes rounded **up**, hub
rounded **down** if a token ever had more than 18 decimals), `sum(spokes) <= hub`. Every
amount must be below 2^100 in 18-decimal units (about 1.27 × 10^12 whole tokens).

Public inputs (in this order, as field elements of the 128-bit field): the statement hash as
4 little-endian u64 words, the number of spokes, the hub amount, each spoke amount.

The amounts are public. Anyone can add them up; the STARK attests the arithmetic and binds it
to one statement. Whether the numbers are what the chains say is checked by re-reading the
chains at the given blocks/slot (see `builder/`).

## Balance trees (`card-float`, `vault-totals`)

### Hash and digests

Rescue-Prime Rp64_256 over Goldilocks (p = 2^64 − 2^32 + 1), one permutation of a 12-element state:
capacity = `[tag, 0, 0, 0]`, rate = 8 input elements, digest = state[4..8] after the permutation.

| tag | use | rate |
|---|---|---|
| 1 | inner node | left digest (4), right digest (4) |
| 2 | card leaf | id (4), 0, balance, salt (2) |
| 3 | vault leaf | id (4), chain slot, balance, salt (2) |

* A digest is written as 64 hex chars: 4 little-endian u64 words.
* `id` = BLAKE3-256(`"everleaf-tree-id-v1:" || domain || ":" || id string`), cut into four little-endian 7-byte
  words. `domain` is `card` or `vault`. A vault's id string is `"<chain>:<lowercase address>"`.
* `salt` = 2 field elements, 32 hex chars (2 little-endian u64 words, each < p), uniformly random per leaf.
* Balances are integers in units of 10^-6 (`unit_decimals: 6`), each < 2^42 (4,398,046.511104).
* The tree is a full binary tree of 2^depth leaves, depth 1..14. Leaf 0 is reserved: no id, balance 0. Unused
  leaves are padding: no id, balance 0, random salt. The path of leaf i lists sibling digests from the leaf
  level up; bit l of i says whether the running digest is the right (1) or left (0) child at level l.

### Card float statement (`kind: "card-float"`)

```jsonc
{
  "kind": "card-float",
  "version": 1,
  "currency": "USD",
  "unit_decimals": 6,                      // always 6
  "float": {                               // the wallet that funds the cards
    "chain": "base", "chain_id": 8453,
    "token": "0x…",                        // the stablecoin
    "wallet": "0x…",
    "block": 39000000,                     // balance read at this block
    "decimals": 6,
    "amount_raw": "199156968750"           // smallest units, decimal string
  },
  "tree": { "root": "4f6b…11f9", "depth": 8 },
  "observed_at": "2026-12-07T12:00:00Z",
  "sample": true,
  "note": "…"                              // optional
}
```

Proven: the sum of all leaf balances ≤ `float.amount_raw` converted to 6 decimals (rounded down). The float in
units must be < 2^56. No total is published.

### Vault totals statement (`kind: "vault-totals"`)

```jsonc
{
  "kind": "vault-totals",
  "version": 1,
  "unit_decimals": 6,
  "chains": [                              // chain slot = position in this list, 1..16 entries
    { "chain": "base", "chain_id": 8453, "asset": "USDC", "token": "0x…", "block": 1984487,
      "block_hash": "0x…",                 // optional: hash of `block` (0x + 64 hex), see "Anchoring"
      "total_units": "1248535000" }        // sum of the vault balances on this chain, 6 decimals
  ],
  "tree": { "root": "b602…0a3a", "depth": 6 },
  "observed_at": "2026-12-07T12:00:00Z",
  "sample": true
}
```

Proven: for every slot c, the sum of the balances of the leaves with chain slot c equals `chains[c].total_units`.

### Anchoring

`spokes[].block_hash` (reserves), `chains[].block_hash` (vault totals) and `float.block_hash` (card float) are
optional and, when present, must be `0x` followed by 64 hex digits. They are part of the statement, so the statement
hash, and with it the proof, is bound to that exact block. `builder/check-anchors.mjs` re-reads the hashes from the
chains. Statements without them still verify; they are only anchored by block number.

### Public inputs of the tree AIR

Goldilocks elements, in order: the statement hash as 5 little-endian 7-byte words, the leaf tag, the depth, the
number of chain slots, the 4 root words, the bound (card: the float in units; vault: 2^56 − 1), the number of
totals, then each total.

### Inclusion file (given to one user)

```jsonc
{
  "format": "everleaf-inclusion",
  "version": 1,
  "kind": "card-float",                    // or "vault-totals"
  "root": "4f6b…11f9",                     // must equal the statement's tree.root
  "depth": 8,
  "index": 42,                             // leaf index, 1 .. 2^depth - 1
  "id": "sample-user-0042",                // the user's account id (vault: "<chain>:<address>")
  "slot": 0,                               // chain slot (vault totals), 0 for cards
  "chain": "base",                         // vault totals only, informational
  "value_units": "923790000",              // the balance in the leaf, 6 decimals
  "salt": "45d6…7e60",
  "path": ["3e87…96a0", "…"]               // depth sibling digests, leaf level first
}
```

The check: hash the leaf, climb the path with the bits of `index`, compare with the statement's root. A user
who finds their own balance in a valid proof's tree knows it was counted.

### Tree file (private, `*.private.json`)

The operator's record of every leaf. Never publish it: it holds every balance and salt.

```jsonc
{
  "format": "everleaf-balance-tree", "version": 1, "kind": "card-float", "depth": 8, "root": "…",
  "chains": [],                            // vault totals: the chain list, in slot order
  "leaves": [ { "index": 0, "id": null, "slot": 0, "value_units": "0", "salt": "…" }, … ]
}
```

### Prover inputs

`balances.json` (card float):

```json
{ "version": 1, "currency": "USD", "users": [ { "id": "user-1", "balance": "12.34" } ] }
```

`vaults.json` (vault totals):

```json
{ "version": 1,
  "chains": [ { "chain": "base", "chain_id": 8453, "asset": "USDC", "token": "0x…", "block": 1, "block_hash": "0x…" } ],
  "vaults": [ { "chain": "base", "id": "0x…", "balance": "250", "raw": "250000000", "decimals": 6 } ] }
```

`builder/vaults-input.mjs` writes this file from chain reads; `raw` and `decimals` (the unrounded balance) are
informational and ignored by the CLI.

`float.json`: the `float` object of the card statement.
