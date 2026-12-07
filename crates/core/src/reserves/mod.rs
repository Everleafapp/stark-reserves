//! Proof of reserves: sum of LEAF supplies on the spoke chains <= LEAF held by the hub custody.

pub mod air;
#[cfg(feature = "prover")]
pub mod prover;

use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

use air::{ReservesPublicInputs, MAX_SPOKES, RANGE_BITS};

/// All amounts are compared in this many decimals.
pub const NORMALIZED_DECIMALS: u32 = 18;

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Hub {
    /// e.g. "solana"
    pub chain: String,
    /// e.g. "mainnet-beta"
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cluster: Option<String>,
    /// Token mint (base58 on Solana).
    pub mint: String,
    /// The custody token account that holds locked tokens.
    pub custody: String,
    /// Slot the balance was read at (the RPC's context slot).
    pub slot: u64,
    pub decimals: u32,
    /// Raw balance in the token's smallest unit, decimal string.
    pub amount_raw: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Spoke {
    /// e.g. "base"
    pub chain: String,
    /// EVM chain id.
    pub chain_id: u64,
    /// Token contract address.
    pub token: String,
    /// Block number `totalSupply()` was read at.
    pub block: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub block_hash: Option<String>,
    pub decimals: u32,
    /// Raw `totalSupply()` in the token's smallest unit, decimal string.
    pub total_supply_raw: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ReservesStatement {
    /// Always "reserves".
    pub kind: String,
    pub version: u32,
    /// Token symbol, e.g. "LEAF".
    pub token: String,
    /// Always 18.
    pub normalized_decimals: u32,
    pub hub: Hub,
    pub spokes: Vec<Spoke>,
    /// When the reads were taken (ISO-8601 UTC).
    pub observed_at: String,
    /// true when the numbers are made up (sample data).
    pub sample: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub note: Option<String>,
}

fn pow10(e: u32) -> Option<u128> {
    10u128.checked_pow(e)
}

/// Converts a raw amount to 18 decimals. `round_up` is used for liabilities (spokes) so that
/// rounding can never make reserves look better than they are.
pub fn normalize(raw: &str, decimals: u32, round_up: bool) -> Result<u128, String> {
    let raw: u128 = raw
        .trim()
        .parse()
        .map_err(|_| format!("amount '{raw}' is not a non-negative integer"))?;
    let v = if decimals <= NORMALIZED_DECIMALS {
        raw.checked_mul(pow10(NORMALIZED_DECIMALS - decimals).ok_or("decimals too large")?)
            .ok_or("amount too large")?
    } else {
        let div = pow10(decimals - NORMALIZED_DECIMALS).ok_or("decimals too large")?;
        if round_up {
            raw.div_ceil(div)
        } else {
            raw / div
        }
    };
    if v >= (1u128 << RANGE_BITS) {
        return Err(format!("amount {v} (18 decimals) is not below 2^{RANGE_BITS}"));
    }
    Ok(v)
}

#[derive(Clone, Debug)]
pub struct ReservesValues {
    pub hub: u128,
    pub spokes: Vec<u128>,
}

impl ReservesValues {
    pub fn total(&self) -> u128 {
        self.spokes.iter().sum()
    }
}

pub fn parse_statement(v: &Value) -> Result<ReservesStatement, String> {
    let s: ReservesStatement =
        serde_json::from_value(v.clone()).map_err(|e| format!("bad reserves statement: {e}"))?;
    if s.kind != "reserves" {
        return Err(format!("statement kind is '{}', expected 'reserves'", s.kind));
    }
    if s.version != 1 {
        return Err(format!("unsupported statement version {}", s.version));
    }
    if s.normalized_decimals != NORMALIZED_DECIMALS {
        return Err("normalized_decimals must be 18".into());
    }
    if s.spokes.is_empty() || s.spokes.len() > MAX_SPOKES {
        return Err(format!("need 1..={MAX_SPOKES} spokes, got {}", s.spokes.len()));
    }
    Ok(s)
}

pub fn values(s: &ReservesStatement) -> Result<ReservesValues, String> {
    let hub = normalize(&s.hub.amount_raw, s.hub.decimals, false)?;
    let spokes = s
        .spokes
        .iter()
        .map(|sp| normalize(&sp.total_supply_raw, sp.decimals, true))
        .collect::<Result<Vec<_>, _>>()?;
    Ok(ReservesValues { hub, spokes })
}

pub fn public_inputs(stmt_hash: [u8; 32], vals: &ReservesValues) -> ReservesPublicInputs {
    ReservesPublicInputs { statement_hash: stmt_hash, hub: vals.hub, spokes: vals.spokes.clone() }
}

pub fn public_inputs_json(vals: &ReservesValues) -> Value {
    json!({
        "hub": vals.hub.to_string(),
        "spokes": vals.spokes.iter().map(|s| s.to_string()).collect::<Vec<_>>(),
        "spokes_total": vals.total().to_string(),
        "headroom": vals.hub.saturating_sub(vals.total()).to_string(),
        "normalized_decimals": NORMALIZED_DECIMALS,
    })
}
