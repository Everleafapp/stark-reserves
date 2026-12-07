#!/usr/bin/env node
// Builds vaults.json (input for `stark-reserves vaults tree`) from public chain state.
//
//   node builder/vaults-input.mjs --config builder/vaults.example.json --out vaults.json
//
// Per chain (EVM): checks eth_chainId, fixes one block (a number or the "finalized" tag, resolved to a number AND
// its hash), lists the vaults, then reads every vault's balance of the chain's asset AT THAT BLOCK.
//
// Vaults come from the factory's VaultCreated(address indexed vault, bytes32 indexed firstRoot, bytes32 salt) logs
// between `from_block` (the factory's deployment block) and the fixed block, read in chunks of `log_chunk` blocks.
// A config can also list `vaults` explicitly (for a factory without logs or for tests); both lists are merged.
//
// Balances: `token: "native"` uses eth_getBalance, otherwise ERC-20 balanceOf. They are converted to the
// 6-decimal units the tree uses, rounded DOWN (a vault total is never overstated). Each chain records the block
// number and the block hash, so the statement (and the proof bound to it) names one exact chain state; anyone can
// re-read it with builder/check-anchors.mjs.
//
// Everything read here is public. The output is the operator's input file: real outputs are published with the
// proofs on the website, not committed to this repository.
//
// RPC URLs come from the config; an env var RPC_<CHAIN> (upper case, '-' -> '_') overrides one.
// No dependencies: Node 18+ (global fetch).

import { readFileSync, writeFileSync } from "node:fs";
import { rpc } from "./reserves-statement.mjs";

/** keccak256("VaultCreated(address,bytes32,bytes32)") */
export const VAULT_CREATED_TOPIC = "0x5e666f2402919ff43c0839c67e05a1541b0f4d4eac0bda55a6bda1a90dc30238";
const SEL_BALANCE_OF = "0x70a08231";
const SEL_DECIMALS = "0x313ce567";
export const UNIT_DECIMALS = 6;

export function parseArgs(argv) {
  const a = {};
  for (let i = 0; i < argv.length; i++) {
    const k = argv[i];
    if (k === "--config") a.config = argv[++i];
    else if (k === "--out") a.out = argv[++i];
    else throw new Error(`unknown argument ${k}`);
  }
  if (!a.config) throw new Error("--config is required");
  return a;
}

const rpcUrl = (chain, fallback) => process.env[`RPC_${chain.toUpperCase().replace(/-/g, "_")}`] || fallback;
const hexToBig = (h) => (h === "0x" || !h ? 0n : BigInt(h));
const toHex = (n) => "0x" + BigInt(n).toString(16);
const isAddress = (a) => /^0x[0-9a-fA-F]{40}$/.test(a);

/** Raw integer amount with `decimals` -> decimal string with at most 6 decimals, rounded down. */
export function toUnitsString(raw, decimals) {
  const r = BigInt(raw);
  if (r < 0n) throw new Error("negative balance");
  const units = decimals >= UNIT_DECIMALS ? r / 10n ** BigInt(decimals - UNIT_DECIMALS) : r * 10n ** BigInt(UNIT_DECIMALS - decimals);
  const whole = units / 10n ** BigInt(UNIT_DECIMALS);
  const frac = (units % 10n ** BigInt(UNIT_DECIMALS)).toString().padStart(UNIT_DECIMALS, "0").replace(/0+$/, "");
  return frac ? `${whole}.${frac}` : whole.toString();
}

/** Vault addresses from the factory's VaultCreated logs in [from, to], in `chunk`-block windows. */
export async function vaultsFromLogs(url, factory, from, to, chunk = 10_000) {
  const out = [];
  for (let lo = from; lo <= to; lo += chunk) {
    const hi = Math.min(to, lo + chunk - 1);
    const logs = await rpc(url, "eth_getLogs", [{ address: factory, fromBlock: toHex(lo), toBlock: toHex(hi), topics: [VAULT_CREATED_TOPIC] }]);
    for (const l of logs) {
      if (!l.topics || l.topics.length < 2) continue;
      if (l.removed) continue;
      out.push("0x" + l.topics[1].slice(-40));
    }
  }
  return out;
}

export async function readChain(c) {
  const url = rpcUrl(c.chain, c.rpc);
  if (!url) throw new Error(`no RPC for ${c.chain}`);
  const chainId = Number(hexToBig(await rpc(url, "eth_chainId", [])));
  if (chainId !== c.chain_id) throw new Error(`${c.chain}: RPC says chain id ${chainId}, config says ${c.chain_id}`);
  const tag = c.block === undefined ? "finalized" : typeof c.block === "number" ? toHex(c.block) : c.block;
  const blk = await rpc(url, "eth_getBlockByNumber", [tag, false]);
  if (!blk || !blk.hash) throw new Error(`${c.chain}: block ${c.block} not found`);
  const at = blk.number;
  const block = Number(hexToBig(at));

  const found = new Set();
  if (c.factory) {
    if (!isAddress(c.factory)) throw new Error(`${c.chain}: factory is not an address`);
    if (typeof c.from_block !== "number") throw new Error(`${c.chain}: from_block (the factory's deployment block) is required`);
    for (const v of await vaultsFromLogs(url, c.factory, c.from_block, block, c.log_chunk ?? 10_000)) found.add(v.toLowerCase());
  }
  for (const v of c.vaults ?? []) {
    if (!isAddress(v)) throw new Error(`${c.chain}: ${v} is not an address`);
    found.add(v.toLowerCase());
  }

  let decimals;
  if (c.token === "native") decimals = c.decimals ?? 18;
  else {
    if (!isAddress(c.token)) throw new Error(`${c.chain}: token must be an address or "native"`);
    decimals = Number(hexToBig(await rpc(url, "eth_call", [{ to: c.token, data: SEL_DECIMALS }, at])));
  }

  const vaults = [];
  for (const v of [...found].sort()) {
    const raw =
      c.token === "native"
        ? hexToBig(await rpc(url, "eth_getBalance", [v, at]))
        : hexToBig(await rpc(url, "eth_call", [{ to: c.token, data: SEL_BALANCE_OF + v.slice(2).padStart(64, "0") }, at]));
    vaults.push({ chain: c.chain, id: v, balance: toUnitsString(raw, decimals), raw: raw.toString() });
  }
  return {
    chain: { chain: c.chain, chain_id: c.chain_id, asset: c.asset, token: c.token, block, block_hash: blk.hash },
    decimals,
    vaults,
  };
}

/** The vaults.json the CLI reads. `raw` (the balance before rounding) is kept beside each vault for audits. */
export async function buildVaultsInput(cfg) {
  if (!Array.isArray(cfg.chains) || cfg.chains.length === 0) throw new Error("config needs chains");
  if (cfg.chains.length > 16) throw new Error("at most 16 chains");
  const chains = [];
  const vaults = [];
  for (const c of cfg.chains) {
    const r = await readChain(c);
    chains.push(r.chain);
    for (const v of r.vaults) vaults.push({ chain: v.chain, id: v.id, balance: v.balance, raw: v.raw, decimals: r.decimals });
  }
  return { version: 1, chains, vaults };
}

if (import.meta.url === `file://${process.argv[1]}`) {
  try {
    const a = parseArgs(process.argv.slice(2));
    const cfg = JSON.parse(readFileSync(a.config, "utf8"));
    const out = await buildVaultsInput(cfg);
    const text = JSON.stringify(out, null, 2) + "\n";
    if (a.out) writeFileSync(a.out, text);
    else process.stdout.write(text);
    console.error(`vaults: ${out.vaults.length} on ${out.chains.length} chains${a.out ? " -> " + a.out : ""}`);
  } catch (e) {
    console.error(`error: ${e.message}`);
    process.exit(1);
  }
}
