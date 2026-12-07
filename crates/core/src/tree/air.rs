//! AIR for "a Merkle tree of hidden balances sums to (at most | exactly) the stated amounts".
//!
//! Used by two proofs:
//! * card float: every leaf is one card user's balance; the sum of all leaves is at most the
//!   float wallet's balance (`bound`). No total is published.
//! * vault totals: every leaf is one vault on one chain slot; per slot, the sum of its leaves
//!   equals the published total.
//!
//! Field: Goldilocks (p = 2^64 - 2^32 + 1), cubic extension for the random challenges.
//! Hash: Rescue-Prime Rp64_256 (7 rounds), one permutation per 8-row cycle.
//!
//! The tree has N = 2^D leaves. The trace has one block per leaf, in index order. A block is
//! L cycles of 8 rows, L = the next power of two >= D + 1:
//!
//!   cycle 0        leaf hash: state = [tag, 0, 0, 0 | id(4), slot, value, salt(2)]
//!   cycles 1..=D   node hash for level 0..D-1: [1, 0, 0, 0 | left(4), right(4)], where the
//!                  running digest goes left or right by the path bit b and the sibling is a
//!                  private column
//!   cycles > D     padding, unconstrained
//!
//! After cycle D the digest must equal the public root, and the index spelled by the path bits
//! must equal the block number. Block j therefore opens leaf j of the committed tree, so every
//! leaf is counted exactly once. Leaf 0 is reserved and must hold value 0 (this lets the
//! running totals start from a public 0).
//!
//! Columns (36 + 2C, C = number of chain slots):
//!   0..12   Rescue state
//!   12..16  sibling digest (constant in a cycle)
//!   16      path bit b (constant in a cycle)
//!   17      idx: path bits accumulated within a block
//!   18      cnt: block number
//!   19      value of the block's leaf (constant in a block)
//!   20..28  range check A: value < 2^42 (7 bits per row over cycle 0, top 14 bits forced 0)
//!   28..36  range check B: bound - sum(run) in [0, 2^56)
//!   36..    sel_c (one-hot chain slot), then run_c (running total of slot c, this leaf included)
//!
//! Why no wrap-around: values < 2^42 and N <= 2^14 keep every sum below 2^56. If the true sum
//! exceeded `bound` (< 2^56), bound - sum would be a field element >= p - 2^56, which has no
//! 56-bit decomposition.

use winter_air::{
    Air, AirContext, Assertion, EvaluationFrame, ProofOptions, TraceInfo,
    TransitionConstraintDegree,
};
use winter_crypto::hashers::Rp64_256;
use winter_math::{fields::f64::BaseElement as Felt, FieldElement, ToElements};

use crate::common::hash_to_u56x5;
use crate::rescue::{pow7, Digest, STATE, TAG_NODE};

pub const CYCLE: usize = 8;
pub const ROUNDS: usize = 7;
pub const VALUE_BITS: usize = 42;
pub const SLACK_BITS: usize = 56;
pub const RC_BITS: usize = 7;
pub const MAX_DEPTH: usize = 14;
pub const MAX_SLOTS: usize = 16;

pub const COL_SIB: usize = 12;
pub const COL_B: usize = 16;
pub const COL_IDX: usize = 17;
pub const COL_CNT: usize = 18;
pub const COL_VAL: usize = 19;
pub const COL_RCA: usize = 20;
pub const COL_RCB: usize = 28;
pub const COL_SEL: usize = 36;

pub fn width(slots: usize) -> usize {
    COL_SEL + 2 * slots
}
pub fn col_run(slots: usize, c: usize) -> usize {
    COL_SEL + slots + c
}

/// Cycles per block.
pub fn block_cycles(depth: usize) -> usize {
    (depth + 1).next_power_of_two()
}
pub fn block_rows(depth: usize) -> usize {
    block_cycles(depth) * CYCLE
}
pub fn trace_len(depth: usize) -> usize {
    (1usize << depth) * block_rows(depth)
}

// periodic columns
pub const P_ARK1: usize = 0;
pub const P_ARK2: usize = STATE;
pub const P_ROUND: usize = 2 * STATE; // rows 0..6 of cycles 0..=D
pub const P_ABS: usize = P_ROUND + 1; // row 7 of cycles 0..D-1
pub const P_LEAF0: usize = P_ROUND + 2; // row 0 of the block
pub const P_BEND: usize = P_ROUND + 3; // last row of the block
pub const P_CEND: usize = P_ROUND + 4; // row 7 of every cycle (period 8)
pub const P_POW: usize = P_ROUND + 5; // 2^l on row 7 of cycle l (l < D), else 0
pub const P_ROOT: usize = P_ROUND + 6; // row 6 of cycle D
pub const P_RC0: usize = P_ROUND + 7; // row 0 of cycle 0
pub const P_RCRUN: usize = P_ROUND + 8; // rows 0..6 of cycle 0
pub const P_RCCMP: usize = P_ROUND + 9; // row 6 of cycle 0
pub const P_Z14: usize = P_ROUND + 10; // rows 0, 1 of every cycle (period 8)
pub const NUM_PERIODIC: usize = P_ROUND + 11;

#[derive(Clone, Debug)]
pub struct TreePublicInputs {
    pub statement_hash: [u8; 32],
    /// Leaf domain tag (card or vault).
    pub tag: u64,
    pub depth: usize,
    pub slots: usize,
    pub root: Digest,
    /// sum over all leaves must be <= bound (< 2^56).
    pub bound: u64,
    /// If not empty: per slot, the sum must equal this total.
    pub totals: Vec<u64>,
}

impl ToElements<Felt> for TreePublicInputs {
    fn to_elements(&self) -> Vec<Felt> {
        let mut out: Vec<Felt> =
            hash_to_u56x5(&self.statement_hash).iter().map(|w| Felt::new(*w)).collect();
        out.push(Felt::new(self.tag));
        out.push(Felt::new(self.depth as u64));
        out.push(Felt::new(self.slots as u64));
        out.extend_from_slice(&self.root);
        out.push(Felt::new(self.bound));
        out.push(Felt::new(self.totals.len() as u64));
        out.extend(self.totals.iter().map(|t| Felt::new(*t)));
        out
    }
}

pub struct TreeAir {
    context: AirContext<Felt>,
    pi: TreePublicInputs,
}

pub fn num_constraints(slots: usize) -> usize {
    STATE + 6 + 5 + 1 + 1 + 1 + 1 + 2 * slots + 1 + slots + 5 + 2 * RC_BITS + 6
}

impl Air for TreeAir {
    type BaseField = Felt;
    type PublicInputs = TreePublicInputs;

    fn new(trace_info: TraceInfo, pi: Self::PublicInputs, options: ProofOptions) -> Self {
        let c = pi.slots;
        assert_eq!(width(c), trace_info.width());
        assert_eq!(trace_len(pi.depth), trace_info.length());
        let p = block_rows(pi.depth);
        let deg = |base: usize, cyc: &[usize]| {
            TransitionConstraintDegree::with_cycles(base, cyc.to_vec())
        };
        let mut d = Vec::new();
        for _ in 0..STATE {
            d.push(deg(7, &[p]));
        }
        for _ in 0..6 {
            d.push(deg(1, &[p]));
        }
        for _ in 0..5 {
            d.push(deg(1, &[CYCLE]));
        }
        d.push(TransitionConstraintDegree::new(2)); // b binary
        d.push(deg(1, &[p])); // idx
        d.push(deg(1, &[p])); // cnt
        d.push(deg(1, &[p])); // value constant in block
        for _ in 0..c {
            d.push(TransitionConstraintDegree::new(2)); // sel binary
        }
        for _ in 0..c {
            d.push(deg(1, &[p])); // sel constant in block
        }
        d.push(TransitionConstraintDegree::new(1)); // one-hot
        for _ in 0..c {
            d.push(deg(2, &[p])); // running totals
        }
        for _ in 0..5 {
            d.push(deg(1, &[p])); // root + index
        }
        for _ in 0..RC_BITS {
            d.push(deg(2, &[CYCLE]));
        }
        for _ in 0..RC_BITS {
            d.push(TransitionConstraintDegree::new(2));
        }
        for _ in 0..6 {
            d.push(deg(1, &[p]));
        }
        assert_eq!(d.len(), num_constraints(c));
        let num_assertions = 3 + c + pi.totals.len();
        TreeAir { context: AirContext::new(trace_info, d, num_assertions, options), pi }
    }

    fn context(&self) -> &AirContext<Felt> {
        &self.context
    }

    fn evaluate_transition<E: FieldElement + From<Felt>>(
        &self,
        frame: &EvaluationFrame<E>,
        p: &[E],
        result: &mut [E],
    ) {
        let c = frame.current();
        let x = frame.next();
        let one = E::ONE;
        let slots = self.pi.slots;
        let f = |v: u64| E::from(Felt::new(v));
        let mut i = 0;

        // ---- hash rounds (rows 0..6) and node absorption (row 7 -> next row 0) ----
        let mut s7 = [E::ZERO; STATE];
        for (k, v) in s7.iter_mut().enumerate() {
            *v = pow7(c[k]);
        }
        let b = x[COL_B];
        for k in 0..STATE {
            let mut mid = p[P_ARK1 + k];
            let mut w = E::ZERO;
            for j in 0..STATE {
                mid += E::from(Rp64_256::MDS[k][j]) * s7[j];
                w += E::from(Rp64_256::INV_MDS[k][j]) * (x[j] - p[P_ARK2 + j]);
            }
            let round = pow7(w) - mid;
            let absorbed = match k {
                0 => f(TAG_NODE),
                1..=3 => E::ZERO,
                4..=7 => c[k] + b * (x[COL_SIB + k - 4] - c[k]),
                _ => x[COL_SIB + k - 8] + b * (c[k - 4] - x[COL_SIB + k - 8]),
            };
            result[i] = p[P_ROUND] * round + p[P_ABS] * (x[k] - absorbed);
            i += 1;
        }

        // ---- leaf hash input on row 0 of a block ----
        let mut slot = E::ZERO;
        for s in 0..slots {
            slot += f(s as u64) * c[COL_SEL + s];
        }
        let leaf0 = p[P_LEAF0];
        for r in [
            c[0] - f(self.pi.tag),
            c[1],
            c[2],
            c[3],
            c[8] - slot,
            c[9] - c[COL_VAL],
        ] {
            result[i] = leaf0 * r;
            i += 1;
        }

        // ---- sibling and path bit constant inside a cycle ----
        let not_cend = one - p[P_CEND];
        for col in COL_SIB..=COL_B {
            result[i] = not_cend * (x[col] - c[col]);
            i += 1;
        }
        result[i] = c[COL_B] * (c[COL_B] - one);
        i += 1;

        // ---- index, block counter, value ----
        let bend = p[P_BEND];
        let not_bend = one - bend;
        result[i] = x[COL_IDX] - not_bend * c[COL_IDX] - p[P_POW] * x[COL_B];
        i += 1;
        result[i] = x[COL_CNT] - c[COL_CNT] - bend;
        i += 1;
        result[i] = not_bend * (x[COL_VAL] - c[COL_VAL]);
        i += 1;

        // ---- chain slot selector and running totals ----
        let mut sel_sum = E::ZERO;
        for s in 0..slots {
            let v = c[COL_SEL + s];
            result[i] = v * (v - one);
            i += 1;
            sel_sum += v;
        }
        for s in 0..slots {
            result[i] = not_bend * (x[COL_SEL + s] - c[COL_SEL + s]);
            i += 1;
        }
        result[i] = sel_sum - one;
        i += 1;
        let mut run_sum_x = E::ZERO;
        for s in 0..slots {
            let r = col_run(slots, s);
            result[i] = x[r] - c[r] - bend * x[COL_SEL + s] * x[COL_VAL];
            i += 1;
            run_sum_x += x[r];
        }

        // ---- root and index check at the end of the path ----
        let root = p[P_ROOT];
        for k in 0..4 {
            result[i] = root * (x[4 + k] - E::from(self.pi.root[k]));
            i += 1;
        }
        result[i] = root * (c[COL_IDX] - c[COL_CNT]);
        i += 1;

        // ---- range checks ----
        let z14 = p[P_Z14];
        for j in 0..RC_BITS {
            let v = c[COL_RCA + j];
            result[i] = v * (v - one + z14);
            i += 1;
        }
        for j in 0..RC_BITS {
            let v = c[COL_RCB + j];
            result[i] = v * (v - one);
            i += 1;
        }
        let two7 = f(1 << RC_BITS);
        let vals = [x[COL_VAL], f(self.pi.bound) - run_sum_x];
        for (k, base) in [COL_RCA, COL_RCB].into_iter().enumerate() {
            let acc = base + RC_BITS;
            result[i] = p[P_RC0] * (c[acc] - byte(c, base));
            result[i + 1] = p[P_RCRUN] * (x[acc] - two7 * c[acc] - byte(x, base));
            result[i + 2] = p[P_RCCMP] * (x[acc] - vals[k]);
            i += 3;
        }
        debug_assert_eq!(i, num_constraints(slots));
    }

    fn get_assertions(&self) -> Vec<Assertion<Felt>> {
        let n = self.trace_length();
        let slots = self.pi.slots;
        let mut a = vec![
            Assertion::single(COL_IDX, 0, Felt::ZERO),
            Assertion::single(COL_CNT, 0, Felt::ZERO),
            Assertion::single(COL_VAL, 0, Felt::ZERO),
        ];
        for s in 0..slots {
            a.push(Assertion::single(col_run(slots, s), 0, Felt::ZERO));
        }
        for (s, t) in self.pi.totals.iter().enumerate() {
            a.push(Assertion::single(col_run(slots, s), n - 1, Felt::new(*t)));
        }
        a
    }

    fn get_periodic_column_values(&self) -> Vec<Vec<Felt>> {
        periodic_columns(self.pi.depth)
    }
}

pub fn byte<E: FieldElement>(r: &[E], base: usize) -> E {
    let mut acc = E::ZERO;
    for j in 0..RC_BITS {
        acc = acc.double() + r[base + j];
    }
    acc
}

pub fn periodic_columns(depth: usize) -> Vec<Vec<Felt>> {
    let z = Felt::ZERO;
    let o = Felt::ONE;
    let p = block_rows(depth);
    let mut cols = Vec::with_capacity(NUM_PERIODIC);
    for k in 0..STATE {
        cols.push((0..CYCLE).map(|r| if r < ROUNDS { Rp64_256::ARK1[r][k] } else { z }).collect());
    }
    for k in 0..STATE {
        cols.push((0..CYCLE).map(|r| if r < ROUNDS { Rp64_256::ARK2[r][k] } else { z }).collect());
    }
    let block = |g: &dyn Fn(usize, usize) -> Felt| -> Vec<Felt> {
        (0..p).map(|i| g(i / CYCLE, i % CYCLE)).collect()
    };
    let flag = |b: bool| if b { o } else { z };
    cols.push(block(&|cy, r| flag(cy <= depth && r < ROUNDS)));
    cols.push(block(&|cy, r| flag(cy < depth && r == 7)));
    cols.push(block(&|cy, r| flag(cy == 0 && r == 0)));
    cols.push((0..p).map(|i| flag(i == p - 1)).collect());
    cols.push((0..CYCLE).map(|r| flag(r == 7)).collect());
    cols.push(block(&|cy, r| if cy < depth && r == 7 { Felt::new(1u64 << cy) } else { z }));
    cols.push(block(&|cy, r| flag(cy == depth && r == 6)));
    cols.push(block(&|cy, r| flag(cy == 0 && r == 0)));
    cols.push(block(&|cy, r| flag(cy == 0 && r < 7)));
    cols.push(block(&|cy, r| flag(cy == 0 && r == 6)));
    cols.push((0..CYCLE).map(|r| flag(r < 2)).collect());
    debug_assert_eq!(cols.len(), NUM_PERIODIC);
    cols
}
