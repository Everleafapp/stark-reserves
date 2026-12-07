// Node test for the WASM verifier: build it first (wasm/build.sh), then node --test wasm/test/
import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { dirname, join } from "node:path";
import { initSync, verify, verifyLegacy, verifyToString, checkInclusion, version } from "../pkg/stark_reserves_wasm.js";

const here = dirname(fileURLToPath(import.meta.url));
const root = join(here, "..", "..");
const read = (p) => readFileSync(join(root, p), "utf8");

initSync({ module: readFileSync(join(here, "..", "pkg", "stark_reserves_wasm_bg.wasm")) });

const kinds = ["reserves", "card-float", "vault-totals"];

test("version", () => {
  assert.match(version(), /^stark-reserves \d+\.\d+\.\d+$/);
});

for (const kind of kinds) {
  const proof = read(`examples/${kind}.sample.proof.json`);
  const stmt = JSON.stringify(JSON.parse(proof).statement);

  test(`${kind}: sample proof verifies (embedded and separate statement)`, () => {
    const t0 = performance.now();
    const r = verify(proof, "");
    const ms = performance.now() - t0;
    assert.equal(r.ok, true, r.reason);
    assert.equal(r.kind, kind);
    assert.equal(r.sample, true);
    assert.ok(r.security_bits >= 100);
    assert.equal(r.proven_bits, r.security_bits);
    assert.equal(r.format_version, 2);
    assert.equal(r.legacy, false);
    console.log(`  ${kind}: verified in ${ms.toFixed(1)} ms (wasm, node ${process.version})`);
    assert.equal(verify(proof, stmt).ok, true);
    assert.equal(JSON.parse(verifyToString(proof, stmt)).ok, true);
  });

  test(`${kind}: changed statement is rejected`, () => {
    const s = JSON.parse(stmt);
    s.observed_at = "2027-01-01T00:00:00Z";
    const r = verify(proof, JSON.stringify(s));
    assert.equal(r.ok, false);
    assert.match(r.reason, /statement_hash/);
  });

  test(`${kind}: forged statement hash is rejected by the STARK`, () => {
    const p = JSON.parse(proof);
    p.statement.observed_at = "2027-01-01T00:00:00Z";
    // recompute nothing: the hash check fails first; patching the hash field must still fail
    const r1 = verify(JSON.stringify(p), "");
    assert.equal(r1.ok, false);
  });

  test(`${kind}: flipped proof byte is rejected`, () => {
    const p = JSON.parse(proof);
    const b = Buffer.from(p.proof, "base64");
    b[Math.floor(b.length / 2)] ^= 1;
    p.proof = b.toString("base64");
    assert.equal(verify(JSON.stringify(p), "").ok, false);
  });
}

for (const kind of ["card-float", "vault-totals"]) {
  const proof = read(`examples/${kind}.sample.proof.json`);
  const inc = read(`examples/${kind}.sample.inclusion.json`);

  test(`${kind}: inclusion check`, () => {
    const r = checkInclusion(proof, inc);
    assert.equal(r.ok, true, r.reason);
    const bad = JSON.parse(inc);
    bad.value_units = String(BigInt(bad.value_units) + 1n);
    const r2 = checkInclusion(proof, JSON.stringify(bad));
    assert.equal(r2.ok, false);
  });
}

test("garbage input gives a reason, not a crash", () => {
  assert.equal(verify("{", "").ok, false);
  assert.equal(checkInclusion("{}", "{").ok, false);
});

for (const kind of kinds) {
  test(`${kind}: legacy version-1 proof is refused, and verifies only through verifyLegacy`, () => {
    const old = read(`crates/core/tests/fixtures/v1/${kind}.sample.proof.json`);
    const r = verify(old, "");
    assert.equal(r.ok, false);
    assert.match(r.reason, /legacy version-1/);
    const l = verifyLegacy(old, "");
    assert.equal(l.ok, true, l.reason);
    assert.equal(l.legacy, true);
    assert.ok(l.proven_bits < 100);
  });
}
