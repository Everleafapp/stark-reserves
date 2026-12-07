//! `proof.json`: the file format every proof is published in. See FORMAT.md.

use serde::{Deserialize, Serialize};
use serde_json::Value;

pub const FORMAT_NAME: &str = "everleaf-stark-proof";
pub const FORMAT_VERSION: u32 = 1;
pub const PROVER_NAME: &str = concat!("stark-reserves ", env!("CARGO_PKG_VERSION"));

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
pub struct Security {
    /// Conjectured security in bits, computed by Winterfell from the proof's own parameters.
    pub conjectured_bits: u32,
    /// Proven security (list-decoding regime) in bits, as computed by Winterfell.
    pub proven_bits: u32,
    pub queries: usize,
    pub blowup: usize,
    pub grinding_bits: u32,
    pub fri_folding: usize,
    pub fri_remainder_max_degree: usize,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ProofFile {
    /// Always "everleaf-stark-proof".
    pub format: String,
    /// Format version, currently 1.
    pub version: u32,
    /// "reserves", "card-float" or "vault-totals".
    pub kind: String,
    /// Human-readable proof system description.
    pub scheme: String,
    /// Base field and extension used by the STARK.
    pub field: String,
    /// Hash used for Merkle commitments and Fiat-Shamir.
    pub hash: String,
    pub security: Security,
    /// Lowercase hex BLAKE3-256 of the canonical statement JSON.
    pub statement_hash: String,
    /// The statement the proof is about (embedded copy). A verifier may also be handed the
    /// statement separately; it must hash to `statement_hash`.
    pub statement: Value,
    /// Informational copy of the public inputs. Verifiers re-derive the real public inputs
    /// from the statement and never trust this field.
    pub public_inputs: Value,
    /// Winterfell proof bytes, standard base64 (with padding).
    pub proof: String,
    pub proof_bytes: usize,
    pub trace: TraceShape,
    pub created_at: String,
    pub prover: String,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
pub struct TraceShape {
    pub width: usize,
    pub length: usize,
}
