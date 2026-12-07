#!/usr/bin/env node
// Builds a reserves statement (input for `stark-reserves reserves prove`) from chain RPCs.
//
//   node builder/reserves-statement.mjs --config builder/chains.example.json --out statement.json
//   node builder/reserves-statement.mjs --config builder/chains.example.json --sample --out statement.json
//
// Reads, per spoke chain (EVM): eth_chainId (must match config), the block (a number or the
// "finalized" tag, resolved to a number + hash), then totalSupply() and decimals() of the token
// AT THAT BLOCK. Hub (Solana): getTokenAccountBalance of the custody token account at
// "finalized" commitment; the RPC's context slot is recorded (Solana RPC cannot read a past
// slot, so the slot is "the finalized slot the balance was read at").
//
// RPC URLs come from the config; an env var RPC_<CHAIN> (upper case, '-' -> '_') overrides one.
// No dependencies: Node 18+ (global fetch).

import { readFileSync, writeFileSync } from "node:fs";

const SEL_TOTAL_SUPPLY = "0x18160ddd";
const SEL_DECIMALS = "0x313ce567";

export function parseArgs(argv) {
  const a = { sample: false };
  for (let i = 0; i < argv.length; i++) {
    const k = argv[i];
    if (k === "--sample") a.sample = true;
    else if (k === "--config") a.config = argv[++i];
    else if (k === "--out") a.out = argv[++i];
    else if (k === "--seed") a.seed = Number(argv[++i]);
    else throw new Error(`unknown argument ${k}`);
  }
  if (!a.config) throw new Error("--config is required");
  return a;
}

function rpcUrl(chain, fallback) {
  const env = process.env[`RPC_${chain.toUpperCase().replace(/-/g, "_")}`];
  return env || fallback;
}

let rpcId = 1;
export async function rpc(url, method, params) {
  const res = await fetch(url, {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify({ jsonrpc: "2.0", id: rpcId++, method, params }),
  });
  if (!res.ok) throw new Error(`${method} @ ${new URL(url).host}: HTTP ${res.status}`);
  const j = await res.json();
  if (j.error) throw new Error(`${method} @ ${new URL(url).host}: ${j.error.message || JSON.stringify(j.error)}`);
  return j.result;
}

const hexToBig = (h) => (h === "0x" || !h ? 0n : BigInt(h));

export async function readSpoke(s) {
  const url = rpcUrl(s.chain, s.rpc);
  if (!url) throw new Error(`no RPC for ${s.chain}`);
  const chainId = Number(hexToBig(await rpc(url, "eth_chainId", [])));
  if (chainId !== s.chain_id) throw new Error(`${s.chain}: RPC says chain id ${chainId}, config says ${s.chain_id}`);
  const tag = s.block === undefined ? "finalized" : typeof s.block === "number" ? "0x" + s.block.toString(16) : s.block;
  const blk = await rpc(url, "eth_getBlockByNumber", [tag, false]);
  if (!blk) throw new Error(`${s.chain}: block ${s.block} not found`);
  const at = blk.number;
  const supply = hexToBig(await rpc(url, "eth_call", [{ to: s.token, data: SEL_TOTAL_SUPPLY }, at]));
  const decimals = Number(hexToBig(await rpc(url, "eth_call", [{ to: s.token, data: SEL_DECIMALS }, at])));
  return {
    chain: s.chain,
    chain_id: s.chain_id,
    token: s.token,
    block: Number(hexToBig(at)),
    block_hash: blk.hash,
    decimals,
    total_supply_raw: supply.toString(),
  };
}

export async function readHub(h) {
  const url = rpcUrl(h.chain, h.rpc);
  if (!url) throw new Error("no RPC for the hub");
  const info = await rpc(url, "getAccountInfo", [h.custody, { encoding: "jsonParsed", commitment: "finalized" }]);
  const parsed = info?.value?.data?.parsed;
  if (!parsed || parsed.type !== "account") throw new Error("hub custody is not a token account");
  if (parsed.info.mint !== h.mint) throw new Error(`custody holds mint ${parsed.info.mint}, config says ${h.mint}`);
  const bal = await rpc(url, "getTokenAccountBalance", [h.custody, { commitment: "finalized" }]);
  return {
    chain: h.chain,
    cluster: h.cluster || "mainnet-beta",
    mint: h.mint,
    custody: h.custody,
    slot: bal.context.slot,
    decimals: bal.value.decimals,
    amount_raw: bal.value.amount,
  };
}

// Deterministic made-up numbers (LEAF is not launched). Spokes total 99.9 % of the hub.
export function sampleStatement(cfg, seed = 1) {
  let x = BigInt(seed) * 0x9e3779b97f4a7c15n | 1n;
  const rnd = (n) => {
    x ^= x >> 12n; x ^= (x << 25n) & 0xffffffffffffffffn; x ^= x >> 27n;
    return Number(((x * 0x2545f4914f6cdd1dn) & 0xffffffffffffffffn) % BigInt(n));
  };
  const hubTokens = 250_000_000n;
  const hubRaw = hubTokens * 10n ** 6n;
  let remaining = (hubTokens * 999n / 1000n) * 10n ** 18n;
  const spokes = cfg.spokes.map((s, i) => {
    const left = BigInt(cfg.spokes.length - i);
    let amt = i === cfg.spokes.length - 1 ? remaining : (remaining / left) * BigInt(750 + rnd(250)) / 1000n;
    amt = (amt / 10n ** 10n) * 10n ** 10n;
    remaining -= amt;
    return {
      chain: s.chain, chain_id: s.chain_id, token: s.token,
      block: 30_000_000 + rnd(1_000_000), decimals: 18, total_supply_raw: amt.toString(),
    };
  });
  return {
    kind: "reserves", version: 1, token: cfg.token || "LEAF", normalized_decimals: 18,
    hub: {
      chain: cfg.hub.chain, cluster: cfg.hub.cluster || "mainnet-beta", mint: cfg.hub.mint,
      custody: cfg.hub.custody, slot: 400_000_000 + rnd(1_000_000), decimals: 6, amount_raw: hubRaw.toString(),
    },
    spokes,
    observed_at: new Date().toISOString().replace(/\.\d+Z$/, "Z"),
    sample: true,
    note: "SAMPLE DATA: made-up numbers for testing the proof pipeline.",
  };
}

export async function buildStatement(cfg, { sample = false, seed = 1 } = {}) {
  if (sample) return sampleStatement(cfg, seed);
  // read spokes first, hub last: a transfer in flight between the reads can make the
  // reserves look short (spoke burned after its read, hub unlocked before its read) but
  // never better than they are
  const spokes = [];
  for (const s of cfg.spokes) spokes.push(await readSpoke(s));
  const hub = await readHub(cfg.hub);
  return {
    kind: "reserves", version: 1, token: cfg.token || "LEAF", normalized_decimals: 18,
    hub, spokes,
    observed_at: new Date().toISOString().replace(/\.\d+Z$/, "Z"),
    sample: false,
  };
}

if (import.meta.url === `file://${process.argv[1]}`) {
  try {
    const a = parseArgs(process.argv.slice(2));
    const cfg = JSON.parse(readFileSync(a.config, "utf8"));
    const st = await buildStatement(cfg, a);
    const text = JSON.stringify(st, null, 2) + "\n";
    if (a.out) writeFileSync(a.out, text);
    else process.stdout.write(text);
    console.error(`statement: hub + ${st.spokes.length} spokes${st.sample ? " (SAMPLE)" : ""}${a.out ? " -> " + a.out : ""}`);
  } catch (e) {
    console.error(`error: ${e.message}`);
    process.exit(1);
  }
}
