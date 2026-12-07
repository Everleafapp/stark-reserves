//! AIR for "sum of spoke supplies <= hub custody balance".
//!
//! Trace: 128 rows, 4 columns, over the 128-bit prime field
//! p = 2^128 - 45 * 2^40 + 1.
//!
//! | col | name | meaning                                                         |
//! |-----|------|-----------------------------------------------------------------|
//! | 0   | v    | spoke supply i at row i (0 after the last spoke)                |
//! | 1   | d    | d[0] = H, d[i+1] = d[i] - v[i]  -> d[127] = H - sum(v)          |
//! | 2   | b    | bits of the slack, most significant first                       |
//! | 3   | r    | r[0] = 0, r[i+1] = 2 r[i] + b[i] -> r[127] = slack              |
//!
//! Transition constraints (rows 0..126):
//!   c0: d' - d + v = 0
//!   c1: b * (b - 1 + z) = 0         z = 1 on rows 0..26 forces those bits to 0,
//!                                   so r[127] < 2^100 (100 free bits, rows 27..126)
//!   c2: r' - 2 r - b = 0
//!   c3: e * (d' - r') = 0            e = 1 on row 126 only: links d[127] = r[127]
//!
//! Assertions: v[i] = s_i (public, 0 for unused rows), d[0] = H, r[0] = 0.
//!
//! Soundness of the comparison: all s_i and H are < 2^100 and there are at most 120 of them,
//! so S = sum(s_i) < 2^107. If H < S then d[127] = H - S mod p = p - (S - H) >= p - 2^107,
//! which has no 100-bit decomposition. So a valid trace exists iff H >= S.

use winter_air::{
    Air, AirContext, Assertion, EvaluationFrame, ProofOptions, TraceInfo,
    TransitionConstraintDegree,
};
use winter_math::{fields::f128::BaseElement, FieldElement, ToElements};

use crate::common::hash_to_u64x4;

pub const TRACE_LEN: usize = 128;
pub const TRACE_WIDTH: usize = 4;
pub const RANGE_BITS: usize = 100;
/// Rows 0..ZERO_ROWS have their slack bit forced to zero.
pub const ZERO_ROWS: usize = (TRACE_LEN - 1) - RANGE_BITS; // 27
pub const MAX_SPOKES: usize = 120;

pub const COL_V: usize = 0;
pub const COL_D: usize = 1;
pub const COL_B: usize = 2;
pub const COL_R: usize = 3;

#[derive(Clone, Debug)]
pub struct ReservesPublicInputs {
    pub statement_hash: [u8; 32],
    pub hub: u128,
    pub spokes: Vec<u128>,
}

impl ToElements<BaseElement> for ReservesPublicInputs {
    fn to_elements(&self) -> Vec<BaseElement> {
        let mut out: Vec<BaseElement> = hash_to_u64x4(&self.statement_hash)
            .iter()
            .map(|w| BaseElement::new(*w as u128))
            .collect();
        out.push(BaseElement::new(self.spokes.len() as u128));
        out.push(BaseElement::new(self.hub));
        out.extend(self.spokes.iter().map(|s| BaseElement::new(*s)));
        out
    }
}

pub struct ReservesAir {
    context: AirContext<BaseElement>,
    pub_inputs: ReservesPublicInputs,
}

impl Air for ReservesAir {
    type BaseField = BaseElement;
    type PublicInputs = ReservesPublicInputs;

    fn new(trace_info: TraceInfo, pub_inputs: Self::PublicInputs, options: ProofOptions) -> Self {
        assert_eq!(TRACE_WIDTH, trace_info.width());
        assert_eq!(TRACE_LEN, trace_info.length());
        let degrees = vec![
            TransitionConstraintDegree::new(1),
            TransitionConstraintDegree::with_cycles(2, vec![TRACE_LEN]),
            TransitionConstraintDegree::new(1),
            TransitionConstraintDegree::with_cycles(1, vec![TRACE_LEN]),
        ];
        let num_assertions = TRACE_LEN + 2;
        ReservesAir {
            context: AirContext::new(trace_info, degrees, num_assertions, options),
            pub_inputs,
        }
    }

    fn context(&self) -> &AirContext<Self::BaseField> {
        &self.context
    }

    fn evaluate_transition<E: FieldElement + From<Self::BaseField>>(
        &self,
        frame: &EvaluationFrame<E>,
        periodic_values: &[E],
        result: &mut [E],
    ) {
        let cur = frame.current();
        let nxt = frame.next();
        let z = periodic_values[0];
        let e = periodic_values[1];
        let b = cur[COL_B];
        result[0] = nxt[COL_D] - cur[COL_D] + cur[COL_V];
        result[1] = b * (b - E::ONE + z);
        result[2] = nxt[COL_R] - cur[COL_R].double() - b;
        result[3] = e * (nxt[COL_D] - nxt[COL_R]);
    }

    fn get_assertions(&self) -> Vec<Assertion<Self::BaseField>> {
        let mut a = Vec::with_capacity(TRACE_LEN + 2);
        for i in 0..TRACE_LEN {
            let v = self.pub_inputs.spokes.get(i).copied().unwrap_or(0);
            a.push(Assertion::single(COL_V, i, BaseElement::new(v)));
        }
        a.push(Assertion::single(COL_D, 0, BaseElement::new(self.pub_inputs.hub)));
        a.push(Assertion::single(COL_R, 0, BaseElement::ZERO));
        a
    }

    fn get_periodic_column_values(&self) -> Vec<Vec<Self::BaseField>> {
        let mut z = vec![BaseElement::ZERO; TRACE_LEN];
        for v in z.iter_mut().take(ZERO_ROWS) {
            *v = BaseElement::ONE;
        }
        let mut e = vec![BaseElement::ZERO; TRACE_LEN];
        e[TRACE_LEN - 2] = BaseElement::ONE;
        vec![z, e]
    }
}
