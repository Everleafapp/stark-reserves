use winter_air::{AuxRandElements, PartitionOptions, ProofOptions, TraceInfo};
use winter_crypto::{
    hashers::{Blake3_256, Rp64_256},
    DefaultRandomCoin, MerkleTree,
};
use winter_math::{fields::f64::BaseElement as Felt, FieldElement};
use winter_prover::{
    matrix::ColMatrix, CompositionPoly, CompositionPolyTrace, ConstraintCompositionCoefficients,
    DefaultConstraintCommitment, DefaultConstraintEvaluator, DefaultTraceLde, Prover, StarkDomain,
    TracePolyTable, TraceTable,
};

use super::air::*;
use crate::rescue::{Leaf, Tree, STATE, TAG_NODE};

pub type Hasher = Blake3_256<Felt>;

/// Builds the execution trace for `leaves` (length 2^depth, leaf 0 must have value 0).
/// It does not check anything: with inputs that break a rule (a value out of range, a sum
/// above the bound, totals that do not match) some cell has no valid value, the trace is
/// written anyway and the resulting proof does not verify.
pub fn build_trace(leaves: &[Leaf], pi: &TreePublicInputs) -> TraceTable<Felt> {
    let depth = pi.depth;
    let slots = pi.slots;
    let n_leaves = 1usize << depth;
    assert_eq!(leaves.len(), n_leaves);
    let n = trace_len(depth);
    let bc = block_cycles(depth);
    let br = block_rows(depth);
    let w = width(slots);
    let z = Felt::ZERO;
    let mut cols = vec![vec![z; n]; w];

    let tree = Tree::new(leaves.iter().map(|l| l.hash(pi.tag)).collect());
    let mut run = vec![Felt::ZERO; slots];

    for (j, leaf) in leaves.iter().enumerate() {
        let base = j * br;
        let s = (leaf.slot as usize).min(slots - 1);
        run[s] += Felt::new(leaf.value);
        let run_f = run.clone();
        let run_sum: Felt = run_f.iter().fold(z, |a, b| a + *b);
        let slack = Felt::new(pi.bound) - run_sum;
        let path = tree.path(j);
        let mut cur = [z; STATE];
        let mut idx = 0u64;

        for cy in 0..bc {
            // state at row 0 of this cycle
            let (sib, bit) = if cy >= 1 && cy <= depth {
                (path[cy - 1], (j as u64 >> (cy - 1)) & 1)
            } else {
                ([z; 4], 0)
            };
            let mut state = [z; STATE];
            if cy == 0 {
                state[0] = Felt::new(pi.tag);
                state[4..12].copy_from_slice(&leaf.rate());
            } else if cy <= depth {
                state[0] = Felt::new(TAG_NODE);
                let d = [cur[4], cur[5], cur[6], cur[7]];
                let (l, r) = if bit == 1 { (sib, d) } else { (d, sib) };
                state[4..8].copy_from_slice(&l);
                state[8..12].copy_from_slice(&r);
                idx += bit << (cy - 1);
            }
            for r in 0..CYCLE {
                let i = base + cy * CYCLE + r;
                for k in 0..STATE {
                    cols[k][i] = state[k];
                }
                if cy <= depth && r < ROUNDS {
                    Rp64_256::apply_round(&mut state, r);
                }
                for k in 0..4 {
                    cols[COL_SIB + k][i] = sib[k];
                }
                cols[COL_B][i] = Felt::new(bit);
                cols[COL_IDX][i] = Felt::new(idx);
                cols[COL_CNT][i] = Felt::new(j as u64);
                cols[COL_VAL][i] = Felt::new(leaf.value);
                cols[COL_SEL + s][i] = Felt::ONE;
                for c in 0..slots {
                    cols[col_run(slots, c)][i] = run_f[c];
                }
                if cy == 0 {
                    write_rc(&mut cols, COL_RCA, i, r, leaf.value, VALUE_BITS);
                    write_rc(&mut cols, COL_RCB, i, r, slack.as_int(), SLACK_BITS);
                }
            }
            if cy <= depth {
                cur = state;
            }
        }
    }
    TraceTable::init(cols)
}

/// Writes row `r` (0..8) of a range-check slot for `v` truncated to `bits` bits: 7 bits per
/// row, most significant first, accumulator = value of the bits so far.
fn write_rc(cols: &mut [Vec<Felt>], base: usize, i: usize, r: usize, v: u64, bits: usize) {
    let x = if bits >= 64 { v } else { v & ((1u64 << bits) - 1) };
    let shift = RC_BITS * (CYCLE - 1 - r);
    let chunk = (x >> shift) & 0x7f;
    for j in 0..RC_BITS {
        cols[base + j][i] = Felt::new((chunk >> (RC_BITS - 1 - j)) & 1);
    }
    cols[base + RC_BITS][i] = Felt::new(x >> shift);
}

pub struct TreeProver {
    options: ProofOptions,
    pi: TreePublicInputs,
}

impl TreeProver {
    pub fn new(options: ProofOptions, pi: TreePublicInputs) -> Self {
        Self { options, pi }
    }
}

impl Prover for TreeProver {
    type BaseField = Felt;
    type Air = TreeAir;
    type Trace = TraceTable<Felt>;
    type HashFn = Hasher;
    type VC = MerkleTree<Hasher>;
    type RandomCoin = DefaultRandomCoin<Hasher>;
    type TraceLde<E: FieldElement<BaseField = Self::BaseField>> =
        DefaultTraceLde<E, Self::HashFn, Self::VC>;
    type ConstraintCommitment<E: FieldElement<BaseField = Self::BaseField>> =
        DefaultConstraintCommitment<E, Self::HashFn, Self::VC>;
    type ConstraintEvaluator<'a, E: FieldElement<BaseField = Self::BaseField>> =
        DefaultConstraintEvaluator<'a, Self::Air, E>;

    fn get_pub_inputs(&self, _trace: &Self::Trace) -> TreePublicInputs {
        self.pi.clone()
    }

    fn options(&self) -> &ProofOptions {
        &self.options
    }

    fn new_trace_lde<E: FieldElement<BaseField = Self::BaseField>>(
        &self,
        trace_info: &TraceInfo,
        main_trace: &ColMatrix<Self::BaseField>,
        domain: &StarkDomain<Self::BaseField>,
        partition_option: PartitionOptions,
    ) -> (Self::TraceLde<E>, TracePolyTable<E>) {
        DefaultTraceLde::new(trace_info, main_trace, domain, partition_option)
    }

    fn build_constraint_commitment<E: FieldElement<BaseField = Self::BaseField>>(
        &self,
        composition_poly_trace: CompositionPolyTrace<E>,
        num_constraint_composition_columns: usize,
        domain: &StarkDomain<Self::BaseField>,
        partition_options: PartitionOptions,
    ) -> (Self::ConstraintCommitment<E>, CompositionPoly<E>) {
        DefaultConstraintCommitment::new(
            composition_poly_trace,
            num_constraint_composition_columns,
            domain,
            partition_options,
        )
    }

    fn new_evaluator<'a, E: FieldElement<BaseField = Self::BaseField>>(
        &self,
        air: &'a Self::Air,
        aux_rand_elements: Option<AuxRandElements<E>>,
        composition_coefficients: ConstraintCompositionCoefficients<E>,
    ) -> Self::ConstraintEvaluator<'a, E> {
        DefaultConstraintEvaluator::new(air, aux_rand_elements, composition_coefficients)
    }
}

#[cfg(test)]
mod tests {
    //! Direct constraint evaluation: the honest trace satisfies every constraint, and changing
    //! any single constrained cell breaks at least one constraint or assertion.
    use super::*;
    use crate::rescue::Leaf;
    use winter_air::{Air, EvaluationFrame, FieldExtension};
    use winter_prover::Trace;

    fn setup() -> (Vec<Leaf>, TreePublicInputs) {
        let leaves: Vec<Leaf> = (0..8u64)
            .map(|i| Leaf {
                id: [i, i + 1, i + 2, i + 3],
                slot: i % 2,
                value: if i == 0 { 0 } else { 1000 * i },
                salt: [i * 7, i * 11],
            })
            .collect();
        let t = Tree::new(leaves.iter().map(|l| l.hash(3)).collect());
        let mut totals = vec![0u64; 2];
        for l in &leaves {
            totals[l.slot as usize] += l.value;
        }
        let pi = TreePublicInputs {
            statement_hash: [7; 32],
            tag: 3,
            depth: 3,
            slots: 2,
            root: t.root(),
            bound: (1 << 56) - 1,
            totals,
        };
        (leaves, pi)
    }

    /// Number of violated transition constraints + assertions.
    fn violations(trace: &TraceTable<Felt>, pi: &TreePublicInputs) -> usize {
        let n = trace.length();
        let w = trace.width();
        let air = TreeAir::new(
            TraceInfo::new(w, n),
            pi.clone(),
            crate::common::proof_options(FieldExtension::Cubic),
        );
        let periodic = periodic_columns(pi.depth);
        let mut bad = 0;
        let row = |i: usize| (0..w).map(|c| trace.get(c, i)).collect::<Vec<Felt>>();
        let mut res = vec![Felt::ZERO; num_constraints(pi.slots)];
        for i in 0..n - 1 {
            let frame = EvaluationFrame::from_rows(row(i), row(i + 1));
            let p: Vec<Felt> = periodic.iter().map(|c| c[i % c.len()]).collect();
            air.evaluate_transition(&frame, &p, &mut res);
            bad += res.iter().filter(|v| **v != Felt::ZERO).count();
        }
        for a in air.get_assertions() {
            if trace.get(a.column(), a.first_step()) != a.values()[0] {
                bad += 1;
            }
        }
        bad
    }

    #[test]
    fn honest_trace_satisfies_all_constraints() {
        let (leaves, pi) = setup();
        let t = build_trace(&leaves, &pi);
        assert_eq!(violations(&t, &pi), 0);
    }

    #[test]
    fn every_constrained_cell_is_bound() {
        let (leaves, pi) = setup();
        let t = build_trace(&leaves, &pi);
        let br = block_rows(pi.depth);
        // rows inside block 5: cycle 0 rows 0..8 and node cycles 1..=depth
        let rows: Vec<usize> = (0..(pi.depth + 1) * CYCLE).map(|r| 5 * br + r).collect();
        for col in 0..t.width() {
            for &r in &rows {
                // the last row of the last hashed cycle (row 7 of cycle D) only feeds padding
                if r % br == (pi.depth + 1) * CYCLE - 1 && col < STATE {
                    continue;
                }
                // range-check bits outside cycle 0 are free; sibling/bit in cycle 0 are unused
                // but constant inside the cycle, so a single-cell change is still caught
                if r % br >= CYCLE && (COL_RCA..COL_SEL).contains(&col) {
                    continue;
                }
                let mut m = t.clone();
                let v = m.get(col, r);
                m.set(col, r, v + Felt::ONE);
                assert!(violations(&m, &pi) > 0, "cell col {col} row {r} is unconstrained");
            }
        }
    }
}
