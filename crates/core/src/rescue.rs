//! Rescue-Prime (Rp64_256, Goldilocks field) helpers shared by the tree AIR, the trace builder
//! and the off-chain inclusion check.
//!
//! One hash = one permutation of a 12-element state. The capacity (elements 0..4) holds a
//! domain tag in element 0 and zeros; the rate (4..12) holds 8 input elements; the digest is
//! state[4..8] after the permutation. Leaves and inner nodes use different tags, so a leaf can
//! never be read as a node or the other way round.

use winter_crypto::hashers::Rp64_256;
use winter_math::{fields::f64::BaseElement as Felt, FieldElement, StarkField};

pub const STATE: usize = 12;
pub const TAG_NODE: u64 = 1;
pub const TAG_CARD_LEAF: u64 = 2;
pub const TAG_VAULT_LEAF: u64 = 3;

pub type Digest = [Felt; 4];

/// Goldilocks modulus.
pub const P: u64 = Felt::MODULUS;

pub fn permute(tag: u64, rate: [Felt; 8]) -> [Felt; STATE] {
    let mut s = [Felt::ZERO; STATE];
    s[0] = Felt::new(tag);
    s[4..12].copy_from_slice(&rate);
    Rp64_256::apply_permutation(&mut s);
    s
}

pub fn hash8(tag: u64, rate: [Felt; 8]) -> Digest {
    let s = permute(tag, rate);
    [s[4], s[5], s[6], s[7]]
}

pub fn hash_node(l: &Digest, r: &Digest) -> Digest {
    hash8(TAG_NODE, [l[0], l[1], l[2], l[3], r[0], r[1], r[2], r[3]])
}

/// Leaf contents. `id` identifies the user or vault (4 field elements derived from a string),
/// `slot` is the chain slot (0 for card float), `value` the balance in units, `salt` 2 random
/// field elements that hide the balance.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Leaf {
    pub id: [u64; 4],
    pub slot: u64,
    pub value: u64,
    pub salt: [u64; 2],
}

impl Leaf {
    pub fn rate(&self) -> [Felt; 8] {
        [
            Felt::new(self.id[0]),
            Felt::new(self.id[1]),
            Felt::new(self.id[2]),
            Felt::new(self.id[3]),
            Felt::new(self.slot),
            Felt::new(self.value),
            Felt::new(self.salt[0]),
            Felt::new(self.salt[1]),
        ]
    }
    pub fn hash(&self, tag: u64) -> Digest {
        hash8(tag, self.rate())
    }
}

/// A string id -> 4 field elements: BLAKE3("everleaf-tree-id-v1:" || domain || ":" || id),
/// cut into 4 little-endian 7-byte words (each < 2^56 < p).
pub fn id_elements(domain: &str, id: &str) -> [u64; 4] {
    let mut h = blake3::Hasher::new();
    h.update(b"everleaf-tree-id-v1:");
    h.update(domain.as_bytes());
    h.update(b":");
    h.update(id.as_bytes());
    let d = h.finalize();
    let b = d.as_bytes();
    let mut out = [0u64; 4];
    for (i, o) in out.iter_mut().enumerate() {
        let mut buf = [0u8; 8];
        buf[..7].copy_from_slice(&b[i * 7..i * 7 + 7]);
        *o = u64::from_le_bytes(buf);
    }
    out
}

/// Digest -> 64 hex chars (4 little-endian u64 words).
pub fn digest_hex(d: &Digest) -> String {
    let mut b = Vec::with_capacity(32);
    for e in d {
        b.extend_from_slice(&e.as_int().to_le_bytes());
    }
    hex::encode(b)
}

pub fn parse_digest(h: &str) -> Result<Digest, String> {
    let w = parse_words::<4>(h, "digest")?;
    Ok([Felt::new(w[0]), Felt::new(w[1]), Felt::new(w[2]), Felt::new(w[3])])
}

/// Hex of N little-endian u64 words, each a canonical field element (< p).
pub fn parse_words<const N: usize>(h: &str, what: &str) -> Result<[u64; N], String> {
    let b = hex::decode(h.trim()).map_err(|_| format!("{what} is not hex"))?;
    if b.len() != 8 * N {
        return Err(format!("{what} must be {} hex chars", 16 * N));
    }
    let mut out = [0u64; N];
    for (i, o) in out.iter_mut().enumerate() {
        let w = u64::from_le_bytes(b[i * 8..i * 8 + 8].try_into().unwrap());
        if w >= P {
            return Err(format!("{what} word {i} is not a field element"));
        }
        *o = w;
    }
    Ok(out)
}

pub fn words_hex(w: &[u64]) -> String {
    let mut b = Vec::with_capacity(8 * w.len());
    for x in w {
        b.extend_from_slice(&x.to_le_bytes());
    }
    hex::encode(b)
}

/// Full binary Merkle tree over leaf digests (bottom level first).
pub struct Tree {
    pub levels: Vec<Vec<Digest>>,
}

impl Tree {
    pub fn new(leaves: Vec<Digest>) -> Tree {
        assert!(leaves.len().is_power_of_two() && leaves.len() >= 2);
        let mut levels = vec![leaves];
        while levels.last().unwrap().len() > 1 {
            let prev = levels.last().unwrap();
            let next = prev.chunks(2).map(|p| hash_node(&p[0], &p[1])).collect();
            levels.push(next);
        }
        Tree { levels }
    }
    pub fn depth(&self) -> usize {
        self.levels.len() - 1
    }
    pub fn root(&self) -> Digest {
        self.levels.last().unwrap()[0]
    }
    /// Sibling digests from the leaf level up.
    pub fn path(&self, index: usize) -> Vec<Digest> {
        let mut i = index;
        let mut out = Vec::with_capacity(self.depth());
        for lvl in &self.levels[..self.depth()] {
            out.push(lvl[i ^ 1]);
            i >>= 1;
        }
        out
    }
}

/// Recomputes the root from a leaf digest, its index and its path.
pub fn root_from_path(leaf: Digest, index: u64, path: &[Digest]) -> Digest {
    let mut cur = leaf;
    for (l, sib) in path.iter().enumerate() {
        cur = if (index >> l) & 1 == 1 { hash_node(sib, &cur) } else { hash_node(&cur, sib) };
    }
    cur
}

#[inline(always)]
pub fn pow7<E: FieldElement>(x: E) -> E {
    let x2 = x.square();
    let x4 = x2.square();
    x4 * x2 * x
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn digest_hex_roundtrip() {
        let d = hash_node(&[Felt::ONE; 4], &[Felt::ZERO; 4]);
        assert_eq!(parse_digest(&digest_hex(&d)).unwrap(), d);
    }
    #[test]
    fn path_roundtrip() {
        let leaves: Vec<Digest> =
            (0..8u64).map(|i| hash8(TAG_CARD_LEAF, [Felt::new(i); 8])).collect();
        let t = Tree::new(leaves.clone());
        for (i, leaf) in leaves.iter().enumerate() {
            assert_eq!(root_from_path(*leaf, i as u64, &t.path(i)), t.root());
        }
        assert_ne!(root_from_path(leaves[1], 0, &t.path(0)), t.root());
    }
    #[test]
    fn ids_are_field_elements_and_domain_separated() {
        let a = id_elements("card", "user-1");
        assert!(a.iter().all(|w| *w < (1 << 56)));
        assert_ne!(a, id_elements("vault", "user-1"));
    }
}
