//! Shared pieces: proof parameters, statement hashing, small helpers.

use serde_json::Value;
use winter_air::{BatchingMethod, FieldExtension, ProofOptions};

/// The verifier refuses any version-2 proof whose **proven** security is below this many bits.
///
/// Proven security is Winterfell's round-by-round soundness bound from proven theorems
/// (ePrint 2024/1553, Theorems 2 and 3, which rest on the Johnson-bound proximity results).
/// It does not rely on the "up to capacity" FRI proximity-gap conjecture, which was disproved
/// in 2025 (ePrint 2025/2010, 2025/2046; see also 2026/782).
pub const MIN_PROVEN_SECURITY: u32 = 100;

/// Version-1 proofs (32 queries) were gated on conjectured security. They are only accepted
/// when the caller asks for legacy verification, and then against this conjectured floor.
pub const LEGACY_MIN_CONJECTURED_SECURITY: u32 = 100;

/// Number of FRI queries. With blowup 8, each query adds about 1.5 bits of proven security in
/// the list-decoding regime (sqrt(rate) per query), so 64 queries plus grinding give about
/// 110 proven bits. Version 1 used 32 queries (63 proven bits).
pub const NUM_QUERIES: usize = 64;
/// Low-degree extension blowup. Must be >= the constraint degree bound (7 for the
/// tree AIR, which contains Rescue S-boxes of degree 7).
pub const BLOWUP: usize = 8;
/// Proof-of-work bits the prover must grind before queries are drawn.
pub const GRINDING_BITS: u32 = 16;
pub const FRI_FOLDING: usize = 8;
pub const FRI_REMAINDER_MAX_DEGREE: usize = 31;

/// Proof options used for every proof this crate produces.
pub fn proof_options(ext: FieldExtension) -> ProofOptions {
    ProofOptions::new(
        NUM_QUERIES,
        BLOWUP,
        GRINDING_BITS,
        ext,
        FRI_FOLDING,
        FRI_REMAINDER_MAX_DEGREE,
        BatchingMethod::Linear,
        BatchingMethod::Linear,
    )
}

/// Canonical form of a statement: JSON with object keys sorted, no whitespace.
/// Only integers, strings, booleans, null, arrays and objects are allowed
/// (no floating-point numbers, so every implementation serialises the same bytes).
pub fn canonical_json(v: &Value) -> Result<String, String> {
    check_no_floats(v)?;
    // serde_json's default Map is a BTreeMap, so keys come out sorted.
    let sorted: Value = sort_value(v);
    serde_json::to_string(&sorted).map_err(|e| e.to_string())
}

fn sort_value(v: &Value) -> Value {
    match v {
        Value::Object(m) => {
            let mut out = serde_json::Map::new();
            let mut keys: Vec<&String> = m.keys().collect();
            keys.sort();
            for k in keys {
                out.insert(k.clone(), sort_value(&m[k]));
            }
            Value::Object(out)
        }
        Value::Array(a) => Value::Array(a.iter().map(sort_value).collect()),
        other => other.clone(),
    }
}

fn check_no_floats(v: &Value) -> Result<(), String> {
    match v {
        Value::Number(n) if !(n.is_u64() || n.is_i64()) => Err(format!(
            "statement contains a non-integer number ({n}); use a string"
        )),
        Value::Array(a) => a.iter().try_for_each(check_no_floats),
        Value::Object(m) => m.values().try_for_each(check_no_floats),
        _ => Ok(()),
    }
}

/// BLAKE3-256 of the canonical statement JSON.
pub fn statement_hash(v: &Value) -> Result<[u8; 32], String> {
    let c = canonical_json(v)?;
    Ok(*blake3::hash(c.as_bytes()).as_bytes())
}

/// 32 bytes -> 4 little-endian u64 words (each fits the 128-bit field).
pub fn hash_to_u64x4(h: &[u8; 32]) -> [u64; 4] {
    let mut out = [0u64; 4];
    for (i, o) in out.iter_mut().enumerate() {
        *o = u64::from_le_bytes(h[i * 8..i * 8 + 8].try_into().unwrap());
    }
    out
}

/// 32 bytes -> 5 little-endian 7-byte words (each < 2^56, so it fits the 64-bit field).
pub fn hash_to_u56x5(h: &[u8; 32]) -> [u64; 5] {
    let mut out = [0u64; 5];
    for (i, o) in out.iter_mut().enumerate() {
        let start = i * 7;
        let end = (start + 7).min(32);
        let mut buf = [0u8; 8];
        buf[..end - start].copy_from_slice(&h[start..end]);
        *o = u64::from_le_bytes(buf);
    }
    out
}

pub fn now_iso() -> String {
    #[cfg(feature = "std")]
    {
        let secs = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);
        unix_to_iso(secs)
    }
    #[cfg(not(feature = "std"))]
    {
        String::from("1970-01-01T00:00:00Z")
    }
}

/// Unix seconds -> "YYYY-MM-DDTHH:MM:SSZ" (UTC, proleptic Gregorian).
pub fn unix_to_iso(secs: u64) -> String {
    let days = (secs / 86_400) as i64;
    let rem = secs % 86_400;
    // civil_from_days (Howard Hinnant)
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = if m <= 2 { y + 1 } else { y };
    format!(
        "{:04}-{:02}-{:02}T{:02}:{:02}:{:02}Z",
        y,
        m,
        d,
        rem / 3600,
        (rem % 3600) / 60,
        rem % 60
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn canonical_sorts_and_rejects_floats() {
        let v: Value = serde_json::from_str(r#"{"b":1,"a":{"d":"x","c":[2,1]}}"#).unwrap();
        assert_eq!(
            canonical_json(&v).unwrap(),
            r#"{"a":{"c":[2,1],"d":"x"},"b":1}"#
        );
        let f: Value = serde_json::from_str(r#"{"a":1.5}"#).unwrap();
        assert!(canonical_json(&f).is_err());
    }
    #[test]
    fn iso() {
        assert_eq!(unix_to_iso(0), "1970-01-01T00:00:00Z");
        assert_eq!(unix_to_iso(1_764_892_800), "2025-12-05T00:00:00Z");
    }
}
