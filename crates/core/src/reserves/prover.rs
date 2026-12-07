use winter_air::{AuxRandElements, PartitionOptions, ProofOptions, TraceInfo};
use winter_crypto::{hashers::Blake3_256, DefaultRandomCoin, MerkleTree};
use winter_math::{fields::f128::BaseElement, FieldElement};
use winter_prover::{
    matrix::ColMatrix, CompositionPoly, CompositionPolyTrace, ConstraintCompositionCoefficients,
    DefaultConstraintCommitment, DefaultConstraintEvaluator, DefaultTraceLde, Prover, StarkDomain,
    Trace, TracePolyTable, TraceTable,
};

use super::air::*;

pub type Hasher = Blake3_256<BaseElement>;

/// Builds the execution trace. Works for any inputs (also dishonest ones, for tests):
/// if `hub < sum(spokes)` the slack column simply cannot represent the difference and the
/// resulting proof will not verify.
pub fn build_trace(hub: u128, spokes: &[u128]) -> TraceTable<BaseElement> {
    let n = TRACE_LEN;
    let mut v = vec![BaseElement::ZERO; n];
    for (i, s) in spokes.iter().enumerate() {
        v[i] = BaseElement::new(*s);
    }
    let mut d = vec![BaseElement::ZERO; n];
    d[0] = BaseElement::new(hub);
    for i in 0..n - 1 {
        d[i + 1] = d[i] - v[i];
    }
    let sum: u128 = spokes.iter().sum();
    // honest slack; a cheater has nothing better than the low bits of the wrapped value
    let slack = hub.wrapping_sub(sum);
    let mut b = vec![BaseElement::ZERO; n];
    for (j, bj) in b.iter_mut().enumerate().take(n - 1).skip(ZERO_ROWS) {
        let bit = (slack >> (n - 2 - j)) & 1;
        *bj = BaseElement::new(bit);
    }
    let mut r = vec![BaseElement::ZERO; n];
    for j in 0..n - 1 {
        r[j + 1] = r[j].double() + b[j];
    }
    TraceTable::init(vec![v, d, b, r])
}

pub struct ReservesProver {
    options: ProofOptions,
    pub_inputs: ReservesPublicInputs,
}

impl ReservesProver {
    pub fn new(options: ProofOptions, pub_inputs: ReservesPublicInputs) -> Self {
        Self { options, pub_inputs }
    }
}

impl Prover for ReservesProver {
    type BaseField = BaseElement;
    type Air = ReservesAir;
    type Trace = TraceTable<BaseElement>;
    type HashFn = Hasher;
    type VC = MerkleTree<Hasher>;
    type RandomCoin = DefaultRandomCoin<Hasher>;
    type TraceLde<E: FieldElement<BaseField = Self::BaseField>> =
        DefaultTraceLde<E, Self::HashFn, Self::VC>;
    type ConstraintCommitment<E: FieldElement<BaseField = Self::BaseField>> =
        DefaultConstraintCommitment<E, Self::HashFn, Self::VC>;
    type ConstraintEvaluator<'a, E: FieldElement<BaseField = Self::BaseField>> =
        DefaultConstraintEvaluator<'a, Self::Air, E>;

    fn get_pub_inputs(&self, _trace: &Self::Trace) -> ReservesPublicInputs {
        self.pub_inputs.clone()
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

pub fn trace_shape(t: &TraceTable<BaseElement>) -> (usize, usize) {
    (t.width(), t.length())
}
