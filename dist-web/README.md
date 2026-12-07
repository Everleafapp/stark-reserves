# dist-web

A ready-to-serve copy of the browser verifier and the sample proofs. Rebuild with `scripts/dist-web.sh`.

| File | What |
|---|---|
| `stark_reserves_wasm.js` | ES module (wasm-bindgen, `--target web`) |
| `stark_reserves_wasm_bg.wasm` | the verifier, 600 KB (225 KB gzipped); serve as `application/wasm` |
| `*.d.ts` | TypeScript declarations |
| `reserves.sample.proof.json` | LEAF reserves, 10 spoke chains (SAMPLE data) |
| `card-float.sample.proof.json` | Leaf Card float, 180 users in a depth-8 tree (SAMPLE data) |
| `card-float.sample.inclusion.json` | one sample user's inclusion file (`sample-user-0042`) |
| `vault-totals.sample.proof.json` | Leaf Vault totals on 10 chains (SAMPLE data) |
| `vault-totals.sample.inclusion.json` | one sample vault's inclusion file |
| `SHA256SUMS` | checksums of the above |

```js
import init, { verify, verifyLegacy, checkInclusion, version } from "/proofs/stark_reserves_wasm.js";
await init();                                   // or init("/proofs/stark_reserves_wasm_bg.wasm")

const proof = await fetch("/proofs/card-float.sample.proof.json").then((r) => r.text());
const r = verify(proof, "");                    // "" = use the statement inside the proof
// r = { ok: boolean, reason: string, kind: "reserves" | "card-float" | "vault-totals",
//       statement_hash: string, security_bits: number, proven_bits: number,
//       conjectured_bits: number, format_version: 2, legacy: false, sample: boolean }
// security_bits == proven_bits: proven security recomputed from the proof bytes (>= 100).
// conjectured_bits is informational only; do not display it as the security level.
// Version-1 proofs (made before 0.2.0) are refused by verify(); verifyLegacy() checks them as made.

const inc = await fetch("/proofs/card-float.sample.inclusion.json").then((r) => r.text());
const i = checkInclusion(proof, inc);
// i = { ok: boolean, reason: string, index?: number, value?: string }   value in whole units, e.g. "923.79"
```

`verify` never throws; bad input gives `{ ok: false, reason }`. Every sample statement has `"sample": true` and a
`note`; show "Sample data" next to any number taken from it.

Numbers to display (all inside `proof.statement`):

* reserves: `hub.amount_raw` (decimals `hub.decimals`), `spokes[].total_supply_raw` (18 decimals), `observed_at`.
* card float: `float.amount_raw` (decimals `float.decimals`), `float.block`, `tree.root`; no total is published.
* vault totals: `chains[].chain`, `chains[].asset`, `chains[].total_units` (6 decimals), `chains[].block`.
