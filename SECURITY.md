# Security

Please report vulnerabilities to **leaf@everleaf-app.xyz**. Do not open a public issue for a vulnerability.

## Status

**Beta, not audited.** The AIRs, the trace builders and the formats were written and tested by us (cheating-prover
tests, statement binding, single-cell constraint coverage); no third party has reviewed them. All published proofs
are sample data.

## What a valid proof means, and what it does not

- A valid `reserves` proof shows the arithmetic `sum(spokes) <= hub` for the numbers in its statement. It does not
  show those numbers are what the chains hold: re-read the chains at the stated blocks and slot.
- A valid `card-float` proof shows that the leaves of one committed tree, each in range and each counted once, add
  up to no more than the stated float. It does not show the tree contains every card account: **each user must
  check their own inclusion file**. A user whose leaf is missing or too low has evidence of a false statement.
- A valid `vault-totals` proof shows each published total is the exact sum of one committed list of vault
  balances. It does not show the list matches the chain; vault balances are public, so anyone can re-read them.
- The proofs are **not formally zero-knowledge** (Winterfell has no ZK mode); see the README.
- The verifiers reject version-2 proofs below **100 bits of proven security** (Winterfell's list-decoding bound,
  recomputed from the proof bytes); current proofs have 110–111. Conjectured figures are not used as a gate: the
  proximity-gap conjecture behind them was disproved (ePrint 2025/2046, 2025/2010, 2026/782; see the README).
  Version-1 proofs (63 proven bits) are refused unless the caller asks for legacy verification.

## Operator duties

- Keep `*.private.json` tree files secret: they hold every balance and salt.
- Use fresh random salts for every snapshot. Re-using a salt with a changed balance lets anyone who saw an old
  inclusion file test guesses about the new balance.
- Deliver each inclusion file only to its owner, over an authenticated channel.

## Scope

In scope: `crates/core` and `wasm/src`. The CLI, builder, scripts and sample data are tooling.
