//! `proof.json`: the file format every proof is published in. See FORMAT.md.

use serde::{Deserialize, Serialize};
use serde_json::Value;

pub const FORMAT_NAME: &str = "everleaf-stark-proof";
pub const FORMAT_VERSION: u32 = 2;
/// The previous format version: 32 queries, gated on conjectured security. Verified only on request.
pub const LEGACY_FORMAT_VERSION: u32 = 1;
pub const PROVER_NAME: &str = concat!("stark-reserves ", env!("CARGO_PKG_VERSION"));

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
pub struct Security {
    /// Proven security in bits: the larger of Winterfell's list-decoding and unique-decoding
    /// bounds for the proof's own parameters. This is the number the verifier gates on (>= 100).
    pub proven_bits: u32,
    /// Proven security in the list-decoding regime (Johnson bound), in bits.
    #[serde(default)]
    pub proven_ldr_bits: u32,
    /// Proven security in the unique-decoding regime, in bits.
    #[serde(default)]
    pub proven_udr_bits: u32,
    /// Informational only: Winterfell's estimate under the ethSTARK conjecture (ePrint 2021/582,
    /// Conjecture 1). Capped at the hash's 128-bit collision resistance. Not a security claim:
    /// the "up to capacity" proximity-gap conjecture behind such figures was disproved in 2025.
    pub conjectured_bits: u32,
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
    /// Format version, currently 2 (1 = legacy, 32 queries).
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
