// node --test builder/test/vaults.test.mjs
import { test } from "node:test";
import assert from "node:assert/strict";
import { createServer } from "node:http";
import { buildVaultsInput, toUnitsString, VAULT_CREATED_TOPIC } from "../vaults-input.mjs";
import { anchorsOf, checkAnchors } from "../check-anchors.mjs";

const A = "0x" + "11".repeat(20);
const B = "0x" + "22".repeat(20);
const C = "0x" + "33".repeat(20);
const FACTORY = "0x" + "fa".repeat(20);
const USDC = "0x" + "cc".repeat(20);
const HASH = (n) => "0x" + n.toString(16).padStart(64, "0");

// Fake EVM RPC: two vaults from factory logs (one in each 10-block window), balances that depend on the block.
function fakeEvm(log, chainId = 8453) {
  return createServer((req, res) => {
    let body = "";
    req.on("data", (c) => (body += c));
    req.on("end", () => {
      const { id, method, params } = JSON.parse(body);
      log.push([method, params]);
      let result;
      if (method === "eth_chainId") result = "0x" + chainId.toString(16);
      else if (method === "eth_getBlockByNumber") {
        const n = params[0] === "finalized" ? 25 : Number(BigInt(params[0]));
        result = { number: "0x" + n.toString(16), hash: HASH(n) };
      } else if (method === "eth_getLogs") {
        const lo = Number(BigInt(params[0].fromBlock));
        assert.equal(params[0].topics[0], VAULT_CREATED_TOPIC);
        assert.equal(params[0].address, FACTORY);
        result = [];
        if (lo === 0) result.push({ topics: [VAULT_CREATED_TOPIC, "0x" + "0".repeat(24) + A.slice(2), HASH(1)] });
        if (lo === 10) result.push({ topics: [VAULT_CREATED_TOPIC, "0x" + "0".repeat(24) + B.slice(2), HASH(2)] });
        if (lo === 20) result.push({ topics: [VAULT_CREATED_TOPIC, "0x" + "0".repeat(24) + C.slice(2), HASH(3)], removed: true });
      } else if (method === "eth_call") {
        const data = params[0].data;
        if (data === "0x313ce567") result = "0x12"; // 18 decimals
        else {
          const who = "0x" + data.slice(-40);
          // 1.2345678 tokens for A, 250 for B
          result = "0x" + (who === A ? 1_234_567_800_000_000_000n : 250n * 10n ** 18n).toString(16);
        }
      } else if (method === "eth_getBalance") result = "0x" + (3n * 10n ** 17n).toString(16);
      res.setHeader("content-type", "application/json");
      res.end(JSON.stringify({ jsonrpc: "2.0", id, result }));
    });
  });
}

async function withServer(srv, fn) {
  srv.listen(0);
  await new Promise((r) => srv.once("listening", r));
  try {
    return await fn(`http://127.0.0.1:${srv.address().port}`);
  } finally {
    srv.close();
  }
}

test("units are rounded down to 6 decimals", () => {
  assert.equal(toUnitsString(1_234_567_800_000_000_000n, 18), "1.234567");
  assert.equal(toUnitsString(250n * 10n ** 18n, 18), "250");
  assert.equal(toUnitsString(5n, 2), "0.05");
  assert.equal(toUnitsString(999_999n, 18), "0");
  assert.throws(() => toUnitsString(-1n, 6));
});

test("vaults come from factory logs, balances are read at the fixed block, and the block hash is recorded", async () => {
  const log = [];
  await withServer(fakeEvm(log), async (url) => {
    const out = await buildVaultsInput({
      chains: [{ chain: "base", chain_id: 8453, rpc: url, asset: "USDC", token: USDC, factory: FACTORY, from_block: 0, log_chunk: 10, block: "finalized" }],
    });
    assert.deepEqual(out.chains, [{ chain: "base", chain_id: 8453, asset: "USDC", token: USDC, block: 25, block_hash: HASH(25) }]);
    assert.deepEqual(
      out.vaults.map((v) => [v.id, v.balance]),
      [[A, "1.234567"], [B, "250"]],
    );
    // three log windows: 0-9, 10-19, 20-25; the removed log is ignored
    assert.deepEqual(log.filter(([m]) => m === "eth_getLogs").map(([, p]) => [p[0].fromBlock, p[0].toBlock]), [["0x0", "0x9"], ["0xa", "0x13"], ["0x14", "0x19"]]);
    // every balance read is at block 25, never "latest"
    for (const [m, p] of log) if (m === "eth_call") assert.equal(p[1], "0x19");
  });
});

test("native balances and an explicit vault list", async () => {
  await withServer(fakeEvm([], 56), async (url) => {
    const out = await buildVaultsInput({ chains: [{ chain: "bnb", chain_id: 56, rpc: url, asset: "BNB", token: "native", vaults: [C], block: 12 }] });
    assert.equal(out.chains[0].block, 12);
    assert.equal(out.chains[0].block_hash, HASH(12));
    assert.deepEqual(out.vaults.map((v) => [v.id, v.balance]), [[C, "0.3"]]);
  });
});

test("a wrong chain id or a missing from_block is refused", async () => {
  await withServer(fakeEvm([], 1), async (url) => {
    await assert.rejects(buildVaultsInput({ chains: [{ chain: "base", chain_id: 8453, rpc: url, asset: "USDC", token: USDC, vaults: [A] }] }), /chain id/);
  });
  await withServer(fakeEvm([]), async (url) => {
    await assert.rejects(buildVaultsInput({ chains: [{ chain: "base", chain_id: 8453, rpc: url, asset: "USDC", token: USDC, factory: FACTORY }] }), /from_block/);
  });
});

test("check-anchors: matches, mismatches, unanchored and wrong chain", async () => {
  await withServer(fakeEvm([]), async (url) => {
    const st = {
      kind: "vault-totals",
      chains: [
        { chain: "base", chain_id: 8453, block: 25, block_hash: HASH(25) },
        { chain: "base", chain_id: 8453, block: 24, block_hash: HASH(99) },
        { chain: "base", chain_id: 8453, block: 23 },
      ],
    };
    assert.equal(anchorsOf(st).length, 3);
    const r = await checkAnchors(st, { base: url });
    assert.deepEqual(r.results.map((x) => x.status), ["matches", "MISMATCH", "not anchored"]);
    assert.equal(r.results[1].chain_block_hash, HASH(24));
    assert.equal(r.ok, false);
    const good = await checkAnchors({ kind: "vault-totals", chains: [st.chains[0]] }, { base: url });
    assert.equal(good.ok, true);
    assert.equal(good.all_matched, true);
    const wrong = await checkAnchors({ kind: "reserves", spokes: [{ chain: "base", chain_id: 1, block: 25, block_hash: HASH(25) }] }, { base: url });
    assert.match(wrong.results[0].status, /wrong chain/);
    assert.equal(wrong.ok, false);
  });
});
