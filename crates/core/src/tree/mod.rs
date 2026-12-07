//! Card float and vault totals: Merkle trees of hidden balances with a STARK over the sums.
//! See `air.rs` for the circuit and FORMAT.md for every file format.

pub mod air;
#[cfg(feature = "prover")]
pub mod prover;

use serde::{Deserialize, Serialize};
use serde_json::Value;
use winter_math::{fields::f64::BaseElement as Felt, StarkField};

use crate::rescue::{
    digest_hex, id_elements, parse_digest, parse_words, root_from_path, words_hex, Digest, Leaf,
    Tree, TAG_CARD_LEAF, TAG_VAULT_LEAF,
};
use air::{TreePublicInputs, MAX_DEPTH, MAX_SLOTS, SLACK_BITS, VALUE_BITS};

/// Every balance in these proofs is an integer number of 10^-6 units.
pub const UNIT_DECIMALS: u32 = 6;
pub const KIND_CARD: &str = "card-float";
pub const KIND_VAULT: &str = "vault-totals";
pub const ID_DOMAIN_CARD: &str = "card";
pub const ID_DOMAIN_VAULT: &str = "vault";
/// Largest bound a card float statement may state (2^56 - 1 units).
pub const MAX_BOUND: u64 = (1u64 << SLACK_BITS) - 1;
pub const MAX_VALUE: u64 = (1u64 << VALUE_BITS) - 1;

pub fn tag_of(kind: &str) -> Result<u64, String> {
    match kind {
        KIND_CARD => Ok(TAG_CARD_LEAF),
        KIND_VAULT => Ok(TAG_VAULT_LEAF),
        k => Err(format!("unknown tree kind '{k}'")),
    }
}

fn id_domain(kind: &str) -> &'static str {
    if kind == KIND_CARD {
        ID_DOMAIN_CARD
    } else {
        ID_DOMAIN_VAULT
    }
}

// ------------------------------------------------------------------------------------------
// Amounts
// ------------------------------------------------------------------------------------------

/// "12.34" -> 12_340_000 units (6 decimals). No sign, no exponent, at most 6 decimals.
pub fn parse_units(s: &str) -> Result<u64, String> {
    let t = s.trim();
    let (int, frac) = match t.split_once('.') {
        Some((a, b)) => (a, b),
        None => (t, ""),
    };
    if int.is_empty() || !int.bytes().all(|c| c.is_ascii_digit()) {
        return Err(format!("amount '{s}' is not a non-negative decimal"));
    }
    if frac.len() > UNIT_DECIMALS as usize || !frac.bytes().all(|c| c.is_ascii_digit()) {
        return Err(format!("amount '{s}' has more than {UNIT_DECIMALS} decimals"));
    }
    let mut f = frac.to_string();
    while f.len() < UNIT_DECIMALS as usize {
        f.push('0');
    }
    let v: u128 = format!("{int}{f}").parse().map_err(|_| format!("amount '{s}' too large"))?;
    u64::try_from(v).map_err(|_| format!("amount '{s}' too large"))
}

pub fn format_units(u: u64) -> String {
    let d = 10u64.pow(UNIT_DECIMALS);
    let frac = format!("{:06}", u % d);
    let frac = frac.trim_end_matches('0');
    if frac.is_empty() {
        format!("{}", u / d)
    } else {
        format!("{}.{}", u / d, frac)
    }
}

/// Raw on-chain amount with `decimals` -> units, rounding down (assets are never rounded up).
pub fn raw_to_units_down(raw: &str, decimals: u32) -> Result<u64, String> {
    let r: u128 =
        raw.trim().parse().map_err(|_| format!("amount '{raw}' is not a non-negative integer"))?;
    let v = if decimals >= UNIT_DECIMALS {
        r / 10u128.pow(decimals - UNIT_DECIMALS)
    } else {
        r.checked_mul(10u128.pow(UNIT_DECIMALS - decimals)).ok_or("amount too large")?
    };
    u64::try_from(v).map_err(|_| "amount too large".to_string())
}

// ------------------------------------------------------------------------------------------
// Private inputs (stay with the operator)
// ------------------------------------------------------------------------------------------

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct CardUser {
    /// Account id as known to the user (shown in their app).
    pub id: String,
    /// Card balance, decimal string, at most 6 decimals.
    pub balance: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct CardBalances {
    pub version: u32,
    pub currency: String,
    pub users: Vec<CardUser>,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
pub struct VaultChain {
    pub chain: String,
    pub chain_id: u64,
    /// Asset symbol, e.g. "USDC" or "ETH".
    pub asset: String,
    /// Token address, or "native".
    pub token: String,
    /// Block the vault balances were read at.
    pub block: u64,
    /// Hash of that block ("0x" + 64 hex). Anchors the snapshot to one exact chain state: the statement hash
    /// covers it, so a proof cannot be moved to another block or a reorged one. Optional for older inputs.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub block_hash: Option<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct VaultEntry {
    /// Name of a chain in `chains`.
    pub chain: String,
    /// Vault address.
    pub id: String,
    /// Balance of `asset` held by the vault, decimal string, at most 6 decimals.
    pub balance: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct VaultBalances {
    pub version: u32,
    pub chains: Vec<VaultChain>,
    pub vaults: Vec<VaultEntry>,
}

/// One leaf of a tree file. Padding leaves have `id: null`.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct TreeLeaf {
    pub index: u64,
    pub id: Option<String>,
    pub slot: u64,
    pub value_units: String,
    /// 2 field elements, 32 hex chars.
    pub salt: String,
}

/// The operator's private record of a tree: every leaf with its salt. Never published.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct TreeFile {
    pub format: String,
    pub version: u32,
    pub kind: String,
    pub depth: usize,
    pub root: String,
    /// Chain slots (vault totals) in slot order; empty for card float.
    #[serde(default)]
    pub chains: Vec<VaultChain>,
    pub leaves: Vec<TreeLeaf>,
}

pub const TREE_FORMAT: &str = "everleaf-balance-tree";
pub const INCLUSION_FORMAT: &str = "everleaf-inclusion";

fn depth_for(entries: usize) -> usize {
    // leaf 0 is reserved, so entries + 1 leaves are needed; at least 2 leaves
    let need = (entries + 1).max(2);
    need.next_power_of_two().trailing_zeros() as usize
}

impl TreeFile {
    pub fn leaves(&self) -> Result<Vec<Leaf>, String> {
        let dom = id_domain(&self.kind);
        self.leaves
            .iter()
            .map(|l| {
                Ok(Leaf {
                    id: match &l.id {
                        Some(s) => id_elements(dom, s),
                        None => [0; 4],
                    },
                    slot: l.slot,
                    value: l.value_units.parse().map_err(|_| "bad value_units".to_string())?,
                    salt: parse_words::<2>(&l.salt, "salt")?,
                })
            })
            .collect()
    }

    pub fn build_tree(&self) -> Result<Tree, String> {
        let tag = tag_of(&self.kind)?;
        Ok(Tree::new(self.leaves()?.iter().map(|l| l.hash(tag)).collect()))
    }

    pub fn totals(&self) -> Result<Vec<u64>, String> {
        let mut t = vec![0u64; self.chains.len().max(1)];
        for l in self.leaves()? {
            let s = l.slot as usize;
            if s >= t.len() {
                return Err("leaf slot out of range".into());
            }
            t[s] = t[s].checked_add(l.value).ok_or("total overflows")?;
        }
        Ok(t)
    }

    /// Checks the tree file is well formed: size, ranges, reserved leaf 0, root.
    pub fn check(&self) -> Result<(), String> {
        if self.format != TREE_FORMAT || self.version != 1 {
            return Err("not a version 1 balance tree file".into());
        }
        tag_of(&self.kind)?;
        if self.depth == 0 || self.depth > MAX_DEPTH {
            return Err(format!("depth must be 1..={MAX_DEPTH}"));
        }
        if self.leaves.len() != 1 << self.depth {
            return Err("leaf count must be 2^depth".into());
        }
        let leaves = self.leaves()?;
        for (i, (l, tl)) in leaves.iter().zip(&self.leaves).enumerate() {
            if tl.index != i as u64 {
                return Err("leaves must be in index order".into());
            }
            if l.value > MAX_VALUE {
                return Err(format!("leaf {i}: value above 2^{VALUE_BITS} - 1 units"));
            }
            if (l.slot as usize) >= self.chains.len().max(1) {
                return Err(format!("leaf {i}: slot out of range"));
            }
        }
        if leaves[0].value != 0 || self.leaves[0].id.is_some() {
            return Err("leaf 0 is reserved: no id, value 0".into());
        }
        if digest_hex(&self.build_tree()?.root()) != self.root {
            return Err("root does not match the leaves".into());
        }
        Ok(())
    }

    pub fn inclusion(&self, index: usize) -> Result<Inclusion, String> {
        let t = self.build_tree()?;
        let l = self.leaves.get(index).ok_or("index out of range")?;
        Ok(Inclusion {
            format: INCLUSION_FORMAT.into(),
            version: 1,
            kind: self.kind.clone(),
            root: self.root.clone(),
            depth: self.depth,
            index: index as u64,
            id: l.id.clone().ok_or("padding leaf has no owner")?,
            slot: l.slot,
            chain: self.chains.get(l.slot as usize).map(|c| c.chain.clone()),
            value_units: l.value_units.clone(),
            salt: l.salt.clone(),
            path: t.path(index).iter().map(digest_hex).collect(),
        })
    }

    pub fn find(&self, id: &str) -> Option<usize> {
        self.leaves.iter().position(|l| l.id.as_deref() == Some(id))
    }
}

fn make_tree(
    kind: &str,
    depth: usize,
    chains: Vec<VaultChain>,
    entries: Vec<(String, u64, u64)>,
    salt: &mut dyn FnMut() -> [u64; 2],
) -> Result<TreeFile, String> {
    if depth > MAX_DEPTH {
        return Err(format!("too many entries: at most {} per tree", (1 << MAX_DEPTH) - 1));
    }
    let mut leaves = Vec::with_capacity(1 << depth);
    for i in 0..(1usize << depth) {
        let s = salt();
        let (id, slot, value) = if i == 0 {
            (None, 0, 0)
        } else if let Some((id, slot, v)) = entries.get(i - 1) {
            if *v > MAX_VALUE {
                return Err(format!("{id}: balance above {} units", MAX_VALUE));
            }
            (Some(id.clone()), *slot, *v)
        } else {
            (None, 0, 0)
        };
        leaves.push(TreeLeaf { index: i as u64, id, slot, value_units: value.to_string(), salt: words_hex(&s) });
    }
    let mut tf = TreeFile {
        format: TREE_FORMAT.into(),
        version: 1,
        kind: kind.into(),
        depth,
        root: String::new(),
        chains,
        leaves,
    };
    tf.root = digest_hex(&tf.build_tree()?.root());
    Ok(tf)
}

/// Builds the card tree. `salt` must return 2 uniformly random field elements per call
/// (the CLI reads them from the OS).
pub fn card_tree(
    b: &CardBalances,
    min_depth: usize,
    salt: &mut dyn FnMut() -> [u64; 2],
) -> Result<TreeFile, String> {
    let mut seen = std::collections::BTreeSet::new();
    let mut entries = Vec::new();
    for u in &b.users {
        if !seen.insert(u.id.clone()) {
            return Err(format!("duplicate user id '{}'", u.id));
        }
        entries.push((u.id.clone(), 0, parse_units(&u.balance)?));
    }
    make_tree(KIND_CARD, depth_for(entries.len()).max(min_depth), vec![], entries, salt)
}

pub fn vault_tree(
    b: &VaultBalances,
    min_depth: usize,
    salt: &mut dyn FnMut() -> [u64; 2],
) -> Result<TreeFile, String> {
    if b.chains.is_empty() || b.chains.len() > MAX_SLOTS {
        return Err(format!("need 1..={MAX_SLOTS} chains"));
    }
    let mut seen = std::collections::BTreeSet::new();
    let mut entries = Vec::new();
    for v in &b.vaults {
        let slot = b
            .chains
            .iter()
            .position(|c| c.chain == v.chain)
            .ok_or_else(|| format!("vault {}: unknown chain '{}'", v.id, v.chain))?;
        let key = format!("{}:{}", v.chain, v.id.to_lowercase());
        if !seen.insert(key.clone()) {
            return Err(format!("duplicate vault {key}"));
        }
        entries.push((key, slot as u64, parse_units(&v.balance)?));
    }
    make_tree(KIND_VAULT, depth_for(entries.len()).max(min_depth), b.chains.clone(), entries, salt)
}

// ------------------------------------------------------------------------------------------
// Public statements
// ------------------------------------------------------------------------------------------

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
pub struct TreeRef {
    /// Root digest, 64 hex chars.
    pub root: String,
    pub depth: usize,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct FloatWallet {
    pub chain: String,
    pub chain_id: u64,
    pub token: String,
    pub wallet: String,
    pub block: u64,
    /// Hash of `block` ("0x" + 64 hex), optional; see VaultChain::block_hash.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub block_hash: Option<String>,
    pub decimals: u32,
    pub amount_raw: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct CardStatement {
    pub kind: String,
    pub version: u32,
    pub currency: String,
    pub unit_decimals: u32,
    pub float: FloatWallet,
    pub tree: TreeRef,
    pub observed_at: String,
    pub sample: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub note: Option<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ChainTotal {
    pub chain: String,
    pub chain_id: u64,
    pub asset: String,
    pub token: String,
    pub block: u64,
    /// Hash of `block` ("0x" + 64 hex), optional; see VaultChain::block_hash.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub block_hash: Option<String>,
    /// Sum of the vault balances on this chain, integer units of 10^-6 `asset`.
    pub total_units: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct VaultStatement {
    pub kind: String,
    pub version: u32,
    pub unit_decimals: u32,
    pub chains: Vec<ChainTotal>,
    pub tree: TreeRef,
    pub observed_at: String,
    pub sample: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub note: Option<String>,
}

pub fn card_statement(
    tf: &TreeFile,
    float: FloatWallet,
    currency: &str,
    observed_at: &str,
    sample: bool,
    note: Option<String>,
) -> Result<Value, String> {
    let st = CardStatement {
        kind: KIND_CARD.into(),
        version: 1,
        currency: currency.into(),
        unit_decimals: UNIT_DECIMALS,
        float,
        tree: TreeRef { root: tf.root.clone(), depth: tf.depth },
        observed_at: observed_at.into(),
        sample,
        note,
    };
    let v = serde_json::to_value(st).map_err(|e| e.to_string())?;
    public_inputs([0; 32], &v)?;
    Ok(v)
}

pub fn vault_statement(
    tf: &TreeFile,
    observed_at: &str,
    sample: bool,
    note: Option<String>,
) -> Result<Value, String> {
    let totals = tf.totals()?;
    let chains = tf
        .chains
        .iter()
        .zip(totals)
        .map(|(c, t)| ChainTotal {
            chain: c.chain.clone(),
            chain_id: c.chain_id,
            asset: c.asset.clone(),
            token: c.token.clone(),
            block: c.block,
            block_hash: c.block_hash.clone(),
            total_units: t.to_string(),
        })
        .collect();
    let st = VaultStatement {
        kind: KIND_VAULT.into(),
        version: 1,
        unit_decimals: UNIT_DECIMALS,
        chains,
        tree: TreeRef { root: tf.root.clone(), depth: tf.depth },
        observed_at: observed_at.into(),
        sample,
        note,
    };
    let v = serde_json::to_value(st).map_err(|e| e.to_string())?;
    public_inputs([0; 32], &v)?;
    Ok(v)
}

/// Statement -> public inputs of the tree AIR (validates the statement on the way).
pub fn public_inputs(stmt_hash: [u8; 32], v: &Value) -> Result<TreePublicInputs, String> {
    let kind = v.get("kind").and_then(Value::as_str).unwrap_or("");
    match kind {
        KIND_CARD => {
            let s: CardStatement = serde_json::from_value(v.clone())
                .map_err(|e| format!("bad card-float statement: {e}"))?;
            check_common(s.version, s.unit_decimals, &s.tree)?;
            check_block_hash(s.float.block_hash.as_deref())?;
            let bound = raw_to_units_down(&s.float.amount_raw, s.float.decimals)?;
            if bound > MAX_BOUND {
                return Err(format!("float balance above {MAX_BOUND} units"));
            }
            Ok(TreePublicInputs {
                statement_hash: stmt_hash,
                tag: TAG_CARD_LEAF,
                depth: s.tree.depth,
                slots: 1,
                root: parse_digest(&s.tree.root)?,
                bound,
                totals: vec![],
            })
        }
        KIND_VAULT => {
            let s: VaultStatement = serde_json::from_value(v.clone())
                .map_err(|e| format!("bad vault-totals statement: {e}"))?;
            check_common(s.version, s.unit_decimals, &s.tree)?;
            if s.chains.is_empty() || s.chains.len() > MAX_SLOTS {
                return Err(format!("need 1..={MAX_SLOTS} chains"));
            }
            for c in &s.chains {
                check_block_hash(c.block_hash.as_deref())?;
            }
            let totals = s
                .chains
                .iter()
                .map(|c| c.total_units.parse::<u64>().map_err(|_| "bad total_units".to_string()))
                .collect::<Result<Vec<_>, _>>()?;
            let sum: u128 = totals.iter().map(|t| *t as u128).sum();
            if sum > MAX_BOUND as u128 {
                return Err("totals too large".into());
            }
            Ok(TreePublicInputs {
                statement_hash: stmt_hash,
                tag: TAG_VAULT_LEAF,
                depth: s.tree.depth,
                slots: s.chains.len(),
                root: parse_digest(&s.tree.root)?,
                bound: MAX_BOUND,
                totals,
            })
        }
        k => Err(format!("not a tree statement: kind '{k}'")),
    }
}

/// A block hash, when given, must be "0x" + 64 hex digits.
pub fn check_block_hash(h: Option<&str>) -> Result<(), String> {
    match h {
        None => Ok(()),
        Some(h) if h.len() == 66 && h.starts_with("0x") && h[2..].bytes().all(|b| b.is_ascii_hexdigit()) => Ok(()),
        Some(h) => Err(format!("block_hash '{h}' is not 0x + 64 hex digits")),
    }
}

fn check_common(version: u32, decimals: u32, t: &TreeRef) -> Result<(), String> {
    if version != 1 {
        return Err(format!("unsupported statement version {version}"));
    }
    if decimals != UNIT_DECIMALS {
        return Err(format!("unit_decimals must be {UNIT_DECIMALS}"));
    }
    if t.depth == 0 || t.depth > MAX_DEPTH {
        return Err(format!("tree depth must be 1..={MAX_DEPTH}"));
    }
    Ok(())
}

/// Informational public values for proof.json.
pub fn public_json(pi: &TreePublicInputs) -> Value {
    let mut v = serde_json::json!({
        "root": digest_hex(&pi.root),
        "depth": pi.depth,
        "leaves": 1u64 << pi.depth,
        "slots": pi.slots,
    });
    if pi.totals.is_empty() {
        v["bound_units"] = pi.bound.to_string().into();
    } else {
        v["totals_units"] = pi.totals.iter().map(|t| t.to_string()).collect::<Vec<_>>().into();
    }
    v
}

// ------------------------------------------------------------------------------------------
// Inclusion (each user checks their own leaf)
// ------------------------------------------------------------------------------------------

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Inclusion {
    pub format: String,
    pub version: u32,
    pub kind: String,
    pub root: String,
    pub depth: usize,
    pub index: u64,
    pub id: String,
    pub slot: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub chain: Option<String>,
    pub value_units: String,
    pub salt: String,
    pub path: Vec<String>,
}

#[derive(Clone, Debug, Serialize)]
pub struct InclusionReport {
    pub ok: bool,
    pub reason: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub index: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub value: Option<String>,
}

/// Checks that the inclusion's leaf (id, value, salt) is at `index` in the tree whose root is
/// in `statement`. It does not check the STARK: verify the proof too.
pub fn check_inclusion(inc: &Inclusion, statement: &Value) -> Result<(), String> {
    if inc.format != INCLUSION_FORMAT || inc.version != 1 {
        return Err("not a version 1 inclusion file".into());
    }
    let kind = statement.get("kind").and_then(Value::as_str).unwrap_or("");
    if kind != inc.kind {
        return Err(format!("inclusion is for '{}', statement is '{kind}'", inc.kind));
    }
    let pi = public_inputs([0; 32], statement)?;
    if inc.depth != pi.depth || inc.path.len() != pi.depth {
        return Err("depth does not match the statement".into());
    }
    if inc.index == 0 || inc.index >= 1u64 << pi.depth {
        return Err("index out of range".into());
    }
    if parse_digest(&inc.root)? != pi.root {
        return Err("inclusion root differs from the statement's root".into());
    }
    let value: u64 = inc.value_units.parse().map_err(|_| "bad value_units")?;
    let leaf = Leaf {
        id: id_elements(id_domain(kind), &inc.id),
        slot: inc.slot,
        value,
        salt: parse_words::<2>(&inc.salt, "salt")?,
    };
    if kind == KIND_VAULT && (inc.slot as usize) >= pi.slots {
        return Err("slot out of range".into());
    }
    let path: Vec<Digest> = inc.path.iter().map(|h| parse_digest(h)).collect::<Result<_, _>>()?;
    let root = root_from_path(leaf.hash(pi.tag), inc.index, &path);
    if root != pi.root {
        return Err("leaf is not in the tree (id, balance, salt or path wrong)".into());
    }
    Ok(())
}

pub fn felt_ok(w: u64) -> bool {
    w < Felt::MODULUS
}
