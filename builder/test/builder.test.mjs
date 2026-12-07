// node --test builder/test/builder.test.mjs
import { test } from "node:test";
import assert from "node:assert/strict";
import { createServer } from "node:http";
import { buildStatement, sampleStatement } from "../reserves-statement.mjs";

const cfg = (port) => ({
  token: "LEAF",
  hub: { chain: "solana", rpc: `http://127.0.0.1:${port}/sol`, mint: "Mint111", custody: "Cust111" },
  spokes: [
    { chain: "base", chain_id: 8453, rpc: `http://127.0.0.1:${port}/base`, token: "0xaaaa", block: "finalized" },
    { chain: "bnb", chain_id: 56, rpc: `http://127.0.0.1:${port}/bnb`, token: "0xbbbb", block: 123 },
  ],
});

// Fake JSON-RPC: records the block each eth_call was made at.
function fakeRpc(calls) {
  return createServer((req, res) => {
    let body = "";
    req.on("data", (c) => (body += c));
    req.on("end", () => {
      const { id, method, params } = JSON.parse(body);
      const path = req.url;
      let result;
      if (method === "eth_chainId") result = path === "/base" ? "0x2105" : "0x38";
      else if (method === "eth_getBlockByNumber")
        result = { number: params[0] === "finalized" ? "0x1000" : params[0], hash: "0x" + "ab".repeat(32) };
      else if (method === "eth_call") {
        calls.push([path, params[0].data, params[1]]);
        result = params[0].data === "0x18160ddd" ? "0x" + (5n * 10n ** 24n).toString(16) : "0x12";
      } else if (method === "getAccountInfo")
        result = { value: { data: { parsed: { type: "account", info: { mint: "Mint111" } } } } };
      else if (method === "getTokenAccountBalance")
        result = { context: { slot: 777 }, value: { amount: "20000000000000", decimals: 6 } };
      res.setHeader("content-type", "application/json");
      res.end(JSON.stringify({ jsonrpc: "2.0", id, result }));
    });
  });
}

test("reads supplies at a fixed block and the hub balance with its slot", async () => {
  const calls = [];
  const srv = fakeRpc(calls).listen(0);
  await new Promise((r) => srv.once("listening", r));
  try {
    const st = await buildStatement(cfg(srv.address().port));
    assert.equal(st.sample, false);
    assert.equal(st.hub.slot, 777);
    assert.equal(st.hub.amount_raw, "20000000000000");
    assert.deepEqual(st.spokes.map((s) => s.block), [4096, 123]);
    assert.equal(st.spokes[0].total_supply_raw, (5n * 10n ** 24n).toString());
    assert.equal(st.spokes[0].decimals, 18);
    // every eth_call pinned to the resolved block, never "latest"
    assert.deepEqual(calls.map((c) => c[2]), ["0x1000", "0x1000", "0x7b", "0x7b"]);
  } finally {
    srv.close();
  }
});

test("wrong chain id is refused", async () => {
  const srv = fakeRpc([]).listen(0);
  await new Promise((r) => srv.once("listening", r));
  try {
    const c = cfg(srv.address().port);
    c.spokes[0].chain_id = 1;
    await assert.rejects(buildStatement(c), /chain id/);
  } finally {
    srv.close();
  }
});

test("sample mode needs no network and stays under the hub", () => {
  const st = sampleStatement(cfg(1), 3);
  assert.equal(st.sample, true);
  const hub = BigInt(st.hub.amount_raw) * 10n ** 12n;
  const total = st.spokes.reduce((a, s) => a + BigInt(s.total_supply_raw), 0n);
  assert.ok(total <= hub);
});
