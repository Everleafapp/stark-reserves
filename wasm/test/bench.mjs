// node wasm/test/bench.mjs <dir-with-*.proof.json>: average WASM verify time per proof file
import { readFileSync, readdirSync } from "node:fs";
import { join, dirname } from "node:path";
import { fileURLToPath } from "node:url";
import { initSync, verify } from "../pkg/stark_reserves_wasm.js";
const here = dirname(fileURLToPath(import.meta.url));
initSync({ module: readFileSync(join(here, "..", "pkg", "stark_reserves_wasm_bg.wasm")) });
const dir = process.argv[2] ?? join(here, "..", "..", "examples");
for (const f of readdirSync(dir).filter((f) => f.endsWith(".proof.json")).sort()) {
  const p = readFileSync(join(dir, f), "utf8");
  verify(p, "");
  const runs = 10;
  const t0 = performance.now();
  for (let i = 0; i < runs; i++) if (!verify(p, "").ok) throw new Error(f);
  console.log(`${f}: ${((performance.now() - t0) / runs).toFixed(1)} ms per verify (wasm, node ${process.version})`);
}
