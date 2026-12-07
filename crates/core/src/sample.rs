//! Made-up inputs for tests, examples and benchmarks. Everything built here is marked
//! `"sample": true` and says so in its note.

use serde_json::{json, Value};

use crate::tree::{format_units, CardBalances, CardUser, FloatWallet, VaultBalances, VaultChain, VaultEntry};

/// xorshift64*: tiny deterministic generator, NOT for secrets (sample data only).
pub struct Rng(u64);
impl Rng {
    pub fn new(seed: u64) -> Self {
        Rng(seed.wrapping_mul(0x9E37_79B9_7F4A_7C15) | 1)
    }
    #[allow(clippy::should_implement_trait)]
    pub fn next(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x >> 12;
        x ^= x << 25;
        x ^= x >> 27;
        self.0 = x;
        x.wrapping_mul(0x2545_F491_4F6C_DD1D)
    }
    pub fn below(&mut self, n: u64) -> u64 {
        self.next() % n
    }
    /// 2 field elements, for sample salts only.
    pub fn salt(&mut self) -> [u64; 2] {
        [self.below(crate::rescue::P), self.below(crate::rescue::P)]
    }
}

pub const SAMPLE_NOTE: &str = "SAMPLE DATA: made-up numbers that show the proof pipeline. Not Everleaf's real balances.";

/// Spoke chains used for sample reserves statements (public EVM chain ids).
pub const SAMPLE_SPOKES: [(&str, u64); 14] = [
    ("bsc", 56),
    ("base", 8453),
    ("arbitrum", 42161),
    ("avalanche", 43114),
    ("hyperevm", 999),
    ("robinhood", 4663),
    ("monad", 143),
    ("xlayer", 196),
    ("megaeth", 4326),
    ("elysium", 99901),
    ("optimism", 10),
    ("polygon", 137),
    ("linea", 59144),
    ("scroll", 534352),
];

/// The ten EVM chains used for the sample vault totals.
pub const SAMPLE_VAULT_CHAINS: [(&str, u64); 10] = [
    ("elysium", 99901),
    ("bsc", 56),
    ("hyperevm", 999),
    ("base", 8453),
    ("robinhood", 4663),
    ("arbitrum", 42161),
    ("avalanche", 43114),
    ("monad", 143),
    ("xlayer", 196),
    ("megaeth", 4326),
];

/// Sample reserves statement with `spokes` spoke chains (<= 14) plus the Solana hub.
/// `short_by` > 0 makes the spokes total exceed the hub by that many whole tokens.
pub fn reserves_statement(spokes: usize, seed: u64, short_by: u64) -> Value {
    let mut rng = Rng::new(seed);
    let hub_tokens: u128 = 250_000_000;
    let hub_raw = hub_tokens * 1_000_000; // 6 decimals
    let hub_norm: u128 = hub_tokens * 10u128.pow(18);
    let mut remaining: u128 = hub_tokens * 999 / 1000 * 10u128.pow(18);
    let mut used: u128 = 0;
    let mut list = Vec::new();
    for (i, (name, id)) in SAMPLE_SPOKES.iter().take(spokes).enumerate() {
        let amt = if i + 1 == spokes && short_by > 0 {
            hub_norm - used + (short_by as u128) * 10u128.pow(18)
        } else if i + 1 == spokes {
            remaining
        } else {
            let share = remaining / (spokes - i) as u128;
            let jitter = share / 4 * (rng.below(1000) as u128) / 1000;
            ((share - jitter) / 10u128.pow(10)) * 10u128.pow(10)
        };
        remaining -= amt.min(remaining);
        used += amt;
        let mut addr = [0u8; 20];
        for b in addr.iter_mut() {
            *b = rng.below(256) as u8;
        }
        list.push(json!({
            "chain": name,
            "chain_id": id,
            "token": format!("0x{}", hex::encode(addr)),
            "block": 30_000_000 + rng.below(1_000_000),
            "decimals": 18,
            "total_supply_raw": amt.to_string(),
        }));
    }
    json!({
        "kind": "reserves",
        "version": 1,
        "token": "LEAF",
        "normalized_decimals": 18,
        "hub": {
            "chain": "solana",
            "cluster": "mainnet-beta",
            "mint": "SampLeLeafMint11111111111111111111111111111",
            "custody": "SampLeCustody111111111111111111111111111111",
            "slot": 400_000_000u64 + rng.below(1_000_000),
            "decimals": 6,
            "amount_raw": hub_raw.to_string(),
        },
        "spokes": list,
        "observed_at": "2026-12-07T12:00:00Z",
        "sample": true,
        "note": SAMPLE_NOTE,
    })
}

/// `n` card users with balances between 0 and 2,500 USD (a few at 0).
pub fn card_balances(n: usize, seed: u64) -> CardBalances {
    let mut rng = Rng::new(seed);
    let users = (0..n)
        .map(|i| {
            let units = if rng.below(10) == 0 { 0 } else { rng.below(2_500_000_000) / 10_000 * 10_000 };
            CardUser { id: format!("sample-user-{:04}", i + 1), balance: format_units(units) }
        })
        .collect();
    CardBalances { version: 1, currency: "USD".into(), users }
}

pub fn card_total(b: &CardBalances) -> u64 {
    b.users.iter().map(|u| crate::tree::parse_units(&u.balance).unwrap()).sum()
}

/// The float wallet reading for a sample: `units` of a 6-decimal stablecoin.
pub fn float_wallet(units: u64) -> FloatWallet {
    FloatWallet {
        chain: "base".into(),
        chain_id: 8453,
        token: "sample-usdc".into(),
        wallet: "sample-float-wallet".into(),
        block: 39_000_000,
        block_hash: None,
        decimals: 6,
        amount_raw: units.to_string(),
    }
}

/// `per_chain` vaults on each of the ten sample chains, each holding up to 500 USDC
/// (the beta cap).
pub fn vault_balances(per_chain: usize, seed: u64) -> VaultBalances {
    let mut rng = Rng::new(seed);
    let chains: Vec<VaultChain> = SAMPLE_VAULT_CHAINS
        .iter()
        .map(|(c, id)| VaultChain {
            chain: (*c).into(),
            chain_id: *id,
            asset: "USDC".into(),
            token: "sample-usdc".into(),
            block: 1_000_000 + rng.below(1_000_000),
            block_hash: None,
        })
        .collect();
    let mut vaults = Vec::new();
    for c in &chains {
        let k = 1 + rng.below(per_chain as u64) as usize;
        for _ in 0..k {
            let mut addr = [0u8; 20];
            for b in addr.iter_mut() {
                *b = rng.below(256) as u8;
            }
            vaults.push(VaultEntry {
                chain: c.chain.clone(),
                id: format!("0x{}", hex::encode(addr)),
                balance: format_units(rng.below(500_000_000) / 1_000 * 1_000),
            });
        }
    }
    VaultBalances { version: 1, chains, vaults }
}
