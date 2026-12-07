//! stark-reserves: STARK proofs that Everleaf's books add up.
//!
//! * `reserves`: LEAF supply on the spoke chains, added up, is no more than the LEAF held in
//!   the hub custody account on Solana.
//! * `card-float`: the Leaf Card float wallet covers the sum of every user's card balance; the
//!   per-user balances stay hidden in a salted Merkle tree, and each user can check their own leaf.
//! * `vault-totals`: per chain, the published total equals the sum of the vault balances in a
//!   committed tree; each vault owner can check their vault is counted.
//!
//! Proofs are Winterfell STARKs (FRI-based, hash-only, no trusted setup). See README.md.

pub mod common;
pub mod format;
pub mod rescue;
pub mod reserves;
pub mod sample;
pub mod tree;

use base64::{engine::general_purpose::STANDARD as B64, Engine};
use serde::Serialize;
use serde_json::Value;
use winter_air::{proof::Proof, FieldExtension};
use winter_crypto::{hashers::Blake3_256, DefaultRandomCoin, MerkleTree};
use winter_math::fields::{f128, f64};
use winter_verifier::AcceptableOptions;

use common::{statement_hash, MIN_CONJECTURED_SECURITY};
use format::{ProofFile, FORMAT_NAME, FORMAT_VERSION};
#[cfg(feature = "prover")]
use format::{Security, TraceShape, PROVER_NAME};

pub const SCHEME: &str = "STARK (Winterfell 0.13.1: FRI + DEEP-ALI, Fiat-Shamir), no trusted setup";
pub const HASH: &str = "BLAKE3-256";
pub const FIELD_RESERVES: &str = "f128: p = 2^128 - 45*2^40 + 1, no extension";
pub const FIELD_TREE: &str = "f64 (Goldilocks): p = 2^64 - 2^32 + 1, cubic extension";

type H128 = Blake3_256<f128::BaseElement>;
type H64 = Blake3_256<f64::BaseElement>;

#[cfg(feature = "prover")]
fn security_of<H: winter_crypto::Hasher>(proof: &Proof) -> Security {
    let o = proof.options();
    Security {
        conjectured_bits: proof.conjectured_security::<H>().bits(),
        proven_bits: proof.proven_security::<H>().ldr_bits(),
        queries: o.num_queries(),
        blowup: o.blowup_factor(),
        grinding_bits: o.grinding_factor(),
        fri_folding: o.to_fri_options().folding_factor(),
        fri_remainder_max_degree: o.to_fri_options().remainder_max_degree(),
    }
}

// ------------------------------------------------------------------------------------------
// Proving
// ------------------------------------------------------------------------------------------

#[cfg(feature = "prover")]
pub fn prove_reserves(statement: &Value) -> Result<ProofFile, String> {
    let s = reserves::parse_statement(statement)?;
    let vals = reserves::values(&s)?;
    if vals.total() > vals.hub {
        return Err(format!(
            "reserves short: spokes total {} > hub {} (18 decimals); no proof can be made",
            vals.total(),
            vals.hub
        ));
    }
    prove_reserves_unchecked(statement)
}

/// Proves reserves without the "sum <= hub" pre-check. Only for tests.
#[cfg(feature = "prover")]
#[doc(hidden)]
pub fn prove_reserves_unchecked(statement: &Value) -> Result<ProofFile, String> {
    use winter_prover::Prover;
    let s = reserves::parse_statement(statement)?;
    let vals = reserves::values(&s)?;
    let h = statement_hash(statement)?;
    let pi = reserves::public_inputs(h, &vals);
    let trace = reserves::prover::build_trace(vals.hub, &vals.spokes);
    let prover =
        reserves::prover::ReservesProver::new(common::proof_options(FieldExtension::None), pi);
    let proof = prover.prove(trace).map_err(|e| format!("prover error: {e}"))?;
    Ok(wrap::<H128>(
        "reserves",
        FIELD_RESERVES,
        proof,
        statement,
        h,
        reserves::public_inputs_json(&vals),
    ))
}

/// Proves a card-float or vault-totals statement from the operator's private tree file.
/// Refuses if the tree does not match the statement or the sums do not hold.
#[cfg(feature = "prover")]
pub fn prove_tree(tf: &tree::TreeFile, statement: &Value) -> Result<ProofFile, String> {
    tf.check()?;
    let pi = tree::public_inputs([0; 32], statement)?;
    if tf.kind != statement["kind"].as_str().unwrap_or("") {
        return Err("tree kind does not match the statement".into());
    }
    if rescue::digest_hex(&pi.root) != tf.root || pi.depth != tf.depth {
        return Err("tree root or depth does not match the statement".into());
    }
    let totals = tf.totals()?;
    let sum: u64 = totals.iter().sum();
    if sum > pi.bound {
        return Err(format!(
            "balances total {} > float {}: the float does not cover the cards; no proof can be made",
            tree::format_units(sum),
            tree::format_units(pi.bound)
        ));
    }
    if !pi.totals.is_empty() && pi.totals != totals {
        return Err("stated totals differ from the sums of the tree".into());
    }
    prove_tree_unchecked(&tf.leaves()?, statement)
}

/// Proves from raw leaves without any check. Only for tests that show a cheating prover fails.
#[cfg(feature = "prover")]
#[doc(hidden)]
pub fn prove_tree_unchecked(leaves: &[rescue::Leaf], statement: &Value) -> Result<ProofFile, String> {
    use winter_prover::Prover;
    let h = statement_hash(statement)?;
    let pi = tree::public_inputs(h, statement)?;
    let trace = tree::prover::build_trace(leaves, &pi);
    let pub_json = tree::public_json(&pi);
    let kind = statement["kind"].as_str().unwrap_or("").to_string();
    let prover = tree::prover::TreeProver::new(common::proof_options(FieldExtension::Cubic), pi);
    let proof = prover.prove(trace).map_err(|e| format!("prover error: {e}"))?;
    Ok(wrap::<H64>(&kind, FIELD_TREE, proof, statement, h, pub_json))
}

#[cfg(feature = "prover")]
fn wrap<H: winter_crypto::Hasher>(
    kind: &str,
    field: &str,
    proof: Proof,
    statement: &Value,
    h: [u8; 32],
    public_inputs: Value,
) -> ProofFile {
    let bytes = proof.to_bytes();
    let ti = proof.trace_info();
    ProofFile {
        format: FORMAT_NAME.into(),
        version: FORMAT_VERSION,
        kind: kind.into(),
        scheme: SCHEME.into(),
        field: field.into(),
        hash: HASH.into(),
        security: security_of::<H>(&proof),
        statement_hash: hex::encode(h),
        statement: statement.clone(),
        public_inputs,
        proof_bytes: bytes.len(),
        proof: B64.encode(&bytes),
        trace: TraceShape { width: ti.main_trace_width(), length: ti.length() },
        created_at: common::now_iso(),
        prover: PROVER_NAME.into(),
    }
}

// ------------------------------------------------------------------------------------------
// Verifying
// ------------------------------------------------------------------------------------------

#[derive(Clone, Debug, Serialize)]
pub struct VerifyReport {
    pub ok: bool,
    pub reason: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub kind: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub statement_hash: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub security_bits: Option<u32>,
    /// true when the statement says its numbers are sample data.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub sample: Option<bool>,
}

impl VerifyReport {
    fn fail(reason: impl Into<String>) -> Self {
        VerifyReport {
            ok: false,
            reason: reason.into(),
            kind: None,
            statement_hash: None,
            security_bits: None,
            sample: None,
        }
    }
}

/// Verifies a proof.json. `statement_json`: the statement to check against; if None or empty,
/// the statement embedded in the proof file is used (its hash is still checked).
pub fn verify_json(proof_json: &str, statement_json: Option<&str>) -> VerifyReport {
    let pf: ProofFile = match serde_json::from_str(proof_json) {
        Ok(p) => p,
        Err(e) => return VerifyReport::fail(format!("proof.json is not valid: {e}")),
    };
    let statement: Value = match statement_json.map(str::trim).filter(|s| !s.is_empty()) {
        Some(s) => match serde_json::from_str(s) {
            Ok(v) => v,
            Err(e) => return VerifyReport::fail(format!("statement is not valid JSON: {e}")),
        },
        None => pf.statement.clone(),
    };
    verify_file(&pf, &statement)
}

pub fn verify_file(pf: &ProofFile, statement: &Value) -> VerifyReport {
    let mut rep = match verify_inner(pf, statement, true) {
        Ok(bits) => VerifyReport {
            ok: true,
            reason: match pf.kind.as_str() {
                "reserves" => "valid: spoke supplies sum to no more than the hub custody balance".into(),
                tree::KIND_CARD => {
                    "valid: the float wallet covers the sum of all card balances in the committed tree".into()
                }
                _ => "valid: each chain's total is the exact sum of the vault balances in the committed tree".into(),
            },
            kind: None,
            statement_hash: None,
            security_bits: Some(bits),
            sample: None,
        },
        Err(e) => VerifyReport::fail(e),
    };
    rep.kind = Some(pf.kind.clone());
    rep.statement_hash = statement_hash(statement).ok().map(hex::encode);
    rep.sample = statement.get("sample").and_then(Value::as_bool);
    rep
}

/// Runs only the STARK check, skipping the plain-integer pre-check of the reserves numbers.
#[doc(hidden)]
pub fn verify_stark_only(pf: &ProofFile, statement: &Value) -> Result<u32, String> {
    verify_inner(pf, statement, false)
}

fn verify_inner(pf: &ProofFile, statement: &Value, precheck: bool) -> Result<u32, String> {
    if pf.format != FORMAT_NAME {
        return Err(format!("unknown format '{}'", pf.format));
    }
    if pf.version != FORMAT_VERSION {
        return Err(format!("unsupported format version {}", pf.version));
    }
    let skind = statement.get("kind").and_then(Value::as_str).unwrap_or("");
    if skind != pf.kind {
        return Err(format!("proof is '{}' but the statement is '{skind}'", pf.kind));
    }
    let h = statement_hash(statement)?;
    if hex::encode(h) != pf.statement_hash.to_lowercase() {
        return Err("statement does not match the proof's statement_hash".into());
    }
    let bytes = B64.decode(pf.proof.trim()).map_err(|_| "proof is not valid base64")?;
    let proof = Proof::from_bytes(&bytes).map_err(|e| format!("proof bytes are malformed: {e}"))?;
    let min = AcceptableOptions::MinConjecturedSecurity(MIN_CONJECTURED_SECURITY);
    match pf.kind.as_str() {
        "reserves" => {
            let s = reserves::parse_statement(statement)?;
            let vals = reserves::values(&s)?;
            if precheck && vals.total() > vals.hub {
                return Err(format!(
                    "statement shows spokes total {} > hub {}: reserves short",
                    vals.total(),
                    vals.hub
                ));
            }
            if proof.trace_info().length() != reserves::air::TRACE_LEN {
                return Err("unexpected trace length".into());
            }
            let bits = proof.conjectured_security::<H128>().bits();
            let pi = reserves::public_inputs(h, &vals);
            winter_verifier::verify::<
                reserves::air::ReservesAir,
                H128,
                DefaultRandomCoin<H128>,
                MerkleTree<H128>,
            >(proof, pi, &min)
            .map_err(|e| format!("STARK verification failed: {e}"))?;
            Ok(bits)
        }
        tree::KIND_CARD | tree::KIND_VAULT => {
            let pi = tree::public_inputs(h, statement)?;
            if proof.trace_info().length() != tree::air::trace_len(pi.depth)
                || proof.trace_info().main_trace_width() != tree::air::width(pi.slots)
            {
                return Err("proof trace shape does not match the statement's tree".into());
            }
            if proof.options().field_extension() != FieldExtension::Cubic {
                return Err("tree proofs must use the cubic field extension".into());
            }
            let bits = proof.conjectured_security::<H64>().bits();
            winter_verifier::verify::<tree::air::TreeAir, H64, DefaultRandomCoin<H64>, MerkleTree<H64>>(
                proof, pi, &min,
            )
            .map_err(|e| format!("STARK verification failed: {e}"))?;
            Ok(bits)
        }
        k => Err(format!("unknown proof kind '{k}'")),
    }
}

/// Checks a user's inclusion file against a proof file (or a bare statement). Verify the
/// proof as well: this only shows the leaf is in the tree the statement names.
pub fn check_inclusion_json(proof_or_statement_json: &str, inclusion_json: &str) -> tree::InclusionReport {
    let fail = |r: String| tree::InclusionReport { ok: false, reason: r, index: None, value: None };
    let v: Value = match serde_json::from_str(proof_or_statement_json) {
        Ok(v) => v,
        Err(e) => return fail(format!("proof or statement is not valid JSON: {e}")),
    };
    let statement = if v.get("format").and_then(Value::as_str) == Some(FORMAT_NAME) {
        v["statement"].clone()
    } else {
        v
    };
    let inc: tree::Inclusion = match serde_json::from_str(inclusion_json) {
        Ok(i) => i,
        Err(e) => return fail(format!("inclusion file is not valid: {e}")),
    };
    match tree::check_inclusion(&inc, &statement) {
        Ok(()) => tree::InclusionReport {
            ok: true,
            reason: "your leaf is in the committed tree".into(),
            index: Some(inc.index),
            value: inc.value_units.parse().ok().map(tree::format_units),
        },
        Err(e) => fail(e),
    }
}
