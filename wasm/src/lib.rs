//! Browser / Node verifier for stark-reserves proofs.
//!
//! ```js
//! import init, { verify, checkInclusion } from "./pkg/stark_reserves_wasm.js";
//! await init();
//! const r = verify(proofJsonText, "");            // "" = use the statement embedded in the proof
//! // r = { ok, reason, kind, statement_hash, security_bits, sample }
//! const i = checkInclusion(proofJsonText, inclusionJsonText);
//! // i = { ok, reason, index, value }
//! ```

use wasm_bindgen::prelude::*;

/// Verifies a proof.json (text) against a statement (text, or "" for the embedded statement).
/// Returns `{ ok, reason, kind?, statement_hash?, security_bits?, sample? }`.
#[wasm_bindgen]
pub fn verify(proof_json: &str, statement_json: &str) -> JsValue {
    let rep = stark_reserves_core::verify_json(proof_json, Some(statement_json));
    json_parse(&serde_json::to_string(&rep).unwrap_or_else(|_| internal_error()))
}

/// Same as `verify` but returns the result as a JSON string.
#[wasm_bindgen(js_name = verifyToString)]
pub fn verify_to_string(proof_json: &str, statement_json: &str) -> String {
    let rep = stark_reserves_core::verify_json(proof_json, Some(statement_json));
    serde_json::to_string(&rep).unwrap_or_else(|_| internal_error())
}

/// Checks a user's inclusion file (card-float or vault-totals) against a proof.json or a bare
/// statement. Returns `{ ok, reason, index?, value? }`. Verify the proof as well.
#[wasm_bindgen(js_name = checkInclusion)]
pub fn check_inclusion(proof_or_statement_json: &str, inclusion_json: &str) -> JsValue {
    let rep = stark_reserves_core::check_inclusion_json(proof_or_statement_json, inclusion_json);
    json_parse(&serde_json::to_string(&rep).unwrap_or_else(|_| internal_error()))
}

/// Version of the verifier, e.g. "stark-reserves 0.1.0".
#[wasm_bindgen]
pub fn version() -> String {
    stark_reserves_core::format::PROVER_NAME.to_string()
}

fn internal_error() -> String {
    r#"{"ok":false,"reason":"internal error serialising the result"}"#.to_string()
}

#[wasm_bindgen]
extern "C" {
    #[wasm_bindgen(js_namespace = JSON, js_name = parse)]
    fn json_parse(s: &str) -> JsValue;
}
