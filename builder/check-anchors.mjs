#!/usr/bin/env node
// Re-reads the block hashes a statement is anchored to and says whether the chains agree.
//
//   node builder/check-anchors.mjs --proof proof.json [--rpc base=https://... --rpc bnb=https://...]
//   node builder/check-anchors.mjs --statement statement.json
//
// Every EVM read in a statement names a block number and, since 0.2.0, the hash of that block: reserves
// `spokes[]`, vault totals `chains[]`, the card `float`. The statement hash covers those hashes, and the proof is
// bound to the statement hash, so a valid proof names one exact chain state. This tool asks each chain for the
// block at that number and compares hashes (and the chain id). A mismatch means the snapshot was not taken on the
// canonical chain (a reorg, a wrong RPC, or an invented block). Verify the proof itself with `stark-reserves verify`.
//
// RPC URLs: --rpc chain=URL, or an env var RPC_<CHAIN> (upper case, '-' -> '_'). Read-only calls only.
// No dependencies: Node 18+ (global fetch).

import { readFileSync } from "node:fs";
import { rpc } from "./reserves-statement.mjs";

export function parseArgs(argv) {
  const a = { rpc: {} };
  for (let i = 0; i < argv.length; i++) {
    const k = argv[i];
    if (k === "--proof") a.proof = argv[++i];
    else if (k === "--statement") a.statement = argv[++i];
    else if (k === "--rpc") {
      const [chain, ...url] = String(argv[++i]).split("=");
      if (!chain || url.length === 0) throw new Error("--rpc takes chain=URL");
      a.rpc[chain] = url.join("=");
    } else throw new Error(`unknown argument ${k}`);
  }
  if (!a.proof === !a.statement) throw new Error("give exactly one of --proof or --statement");
  return a;
}

/** Every anchored (or anchorable) EVM read in a statement. */
export function anchorsOf(st) {
  const out = [];
  const push = (where, e) => out.push({ where, chain: e.chain, chain_id: e.chain_id, block: e.block, block_hash: e.block_hash ?? null });
  if (st.kind === "reserves") (st.spokes ?? []).forEach((s, i) => push(`spokes[${i}]`, s));
  else if (st.kind === "vault-totals") (st.chains ?? []).forEach((c, i) => push(`chains[${i}]`, c));
  else if (st.kind === "card-float" && st.float) push("float", st.float);
  else throw new Error(`unknown statement kind '${st.kind}'`);
  return out;
}

export async function checkAnchors(st, rpcs = {}) {
  const results = [];
  for (const a of anchorsOf(st)) {
    const r = { ...a };
    if (!a.block_hash) {
      r.status = "not anchored";
      results.push(r);
      continue;
    }
    const url = rpcs[a.chain] || process.env[`RPC_${String(a.chain).toUpperCase().replace(/-/g, "_")}`];
    if (!url) {
      r.status = "no RPC given";
      results.push(r);
      continue;
    }
    try {
      const id = Number(BigInt(await rpc(url, "eth_chainId", [])));
      if (id !== a.chain_id) {
        r.status = `wrong chain: RPC says ${id}`;
      } else {
        const b = await rpc(url, "eth_getBlockByNumber", ["0x" + BigInt(a.block).toString(16), false]);
        if (!b) r.status = "block not found";
        else if (String(b.hash).toLowerCase() === String(a.block_hash).toLowerCase()) r.status = "matches";
        else {
          r.status = "MISMATCH";
          r.chain_block_hash = b.hash;
        }
      }
    } catch (e) {
      r.status = `error: ${e.message}`;
    }
    results.push(r);
  }
  const mismatch = results.some((r) => r.status === "MISMATCH" || r.status.startsWith("wrong chain") || r.status === "block not found");
  const all = results.length > 0 && results.every((r) => r.status === "matches");
  return { ok: !mismatch, all_matched: all, results };
}

if (import.meta.url === `file://${process.argv[1]}`) {
  try {
    const a = parseArgs(process.argv.slice(2));
    const doc = JSON.parse(readFileSync(a.proof || a.statement, "utf8"));
    const st = doc.format === "everleaf-stark-proof" ? doc.statement : doc;
    const rep = await checkAnchors(st, a.rpc);
    console.log(JSON.stringify(rep, null, 2));
    process.exit(rep.ok ? 0 : 1);
  } catch (e) {
    console.error(`error: ${e.message}`);
    process.exit(2);
  }
}
