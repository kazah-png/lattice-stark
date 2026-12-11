//! Algebraic Intermediate Representation.
//!
//! An AIR describes a computation as an execution trace `T ∈ F^{n×w}` (rows indexed by
//! the subgroup `H = ⟨g⟩`, `|H| = n`) together with
//!
//! * **transition constraints** `P_k(T_i, T_{i+1}, periodic_i) = 0` for every row
//!   `0 ≤ i < n - 1`, and
//! * **boundary constraints** `T_{row, col} = value`.
//!
//! After interpolation (`T_{i,j} = t_j(g^i)`) these become the polynomial identities
//! `P_k(t(X), t(gX)) ≡ 0 mod Z_T(X)` with `Z_T(X) = (X^n - 1)/(X - g^{n-1})` and
//! `t_j(X) - value ≡ 0 mod (X - g^{row})`, which the prover turns into low-degree
//! quotients (see `prover.rs`).

use crate::hash::rescue_prime::{
    apply_round, mds_inv_mul, mds_mul, round_constant, sbox, Digest, RescuePrime, NUM_ROUNDS, STATE_WIDTH,
};
use crate::stark::field::Fp;
use alloc::vec;
use alloc::vec::Vec;

/// `trace[row, column] = value`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BoundaryConstraint {
    /// Column index.
    pub column: usize,
    /// Row index.
    pub row: usize,
    /// Required value.
    pub value: Fp,
}

/// An execution trace stored column-major: `columns[j][i] = T_{i,j}`.
pub type Trace = Vec<Vec<Fp>>;

/// An Algebraic Intermediate Representation of a computation.
pub trait Air {
    /// Domain-separation label bound into the Fiat–Shamir transcript.
    fn label(&self) -> &'static [u8];
    /// Number of trace columns `w`.
    fn trace_width(&self) -> usize;
    /// Number of trace rows `n` (power of two).
    fn trace_length(&self) -> usize;
    /// Maximum total degree of the transition polynomials.
    fn transition_degree(&self) -> usize;
    /// Number of transition constraints.
    fn num_transition_constraints(&self) -> usize;
    /// Public "periodic" columns (length `n` each), e.g. round constants.
    fn periodic_columns(&self) -> Vec<Vec<Fp>>;
    /// Evaluate all transition constraints on a pair of consecutive rows.
    fn evaluate_transition(&self, current: &[Fp], next: &[Fp], periodic: &[Fp], out: &mut [Fp]);
    /// Boundary constraints.
    fn boundary_constraints(&self) -> Vec<BoundaryConstraint>;
    /// Public inputs (absorbed into the transcript).
    fn public_inputs(&self) -> Vec<Fp>;

    /// Check that a trace satisfies every constraint (prover-side sanity check).
    fn check_trace(&self, trace: &Trace) -> bool {
        let (w, n) = (self.trace_width(), self.trace_length());
        if trace.len() != w || trace.iter().any(|c| c.len() != n) {
            return false;
        }
        let periodic = self.periodic_columns();
        let mut out = vec![Fp::ZERO; self.num_transition_constraints()];
        for i in 0..n - 1 {
            let cur: Vec<Fp> = (0..w).map(|j| trace[j][i]).collect();
            let nxt: Vec<Fp> = (0..w).map(|j| trace[j][i + 1]).collect();
            let per: Vec<Fp> = periodic.iter().map(|c| c[i]).collect();
            self.evaluate_transition(&cur, &nxt, &per, &mut out);
            if out.iter().any(|v| !v.is_zero()) {
                return false;
            }
        }
        self.boundary_constraints().iter().all(|b| trace[b.column][b.row] == b.value)
    }
}

// ---------------------------------------------------------------------------------
// Rescue-Prime preimage AIR
// ---------------------------------------------------------------------------------

/// Number of secret field elements in the preimage (one full 256-bit block).
pub const PREIMAGE_LEN: usize = 4;

/// Statement: "I know `w ∈ F_p^4` such that `RescuePrime::hash_elements(w) = digest`."
///
/// Trace: 8 rows × 12 columns. Row `r` is the sponge state before round `r`; row 7 is
/// the output state. For each round the single degree-7 constraint vector
///
/// `(M^{-1}·next − M^{-1}·C_{2r+1})^7 − (M·cur^7 + C_{2r}) = 0`
///
/// checks the forward half-round and the inverse-S-box half-round simultaneously.
/// Boundary constraints fix the capacity (length tag) and padding lanes of row 0 and
/// the digest lanes of row 7; the preimage lanes of row 0 are left free (secret).
#[derive(Clone, Debug)]
pub struct RescuePreimageAir {
    /// Public digest.
    pub digest: Digest,
}

impl RescuePreimageAir {
    /// New statement for a public digest.
    pub fn new(digest: Digest) -> Self {
        RescuePreimageAir { digest }
    }

    /// Build the execution trace for a witness.
    pub fn build_trace(preimage: &[Fp; PREIMAGE_LEN]) -> Trace {
        let mut state = RescuePrime::initial_state(PREIMAGE_LEN);
        for i in 0..PREIMAGE_LEN {
            state[4 + i] += preimage[i];
        }
        state[4 + PREIMAGE_LEN] += Fp::ONE; // padding
        let mut cols: Trace = (0..STATE_WIDTH).map(|_| Vec::with_capacity(NUM_ROUNDS + 1)).collect();
        for r in 0..=NUM_ROUNDS {
            for j in 0..STATE_WIDTH {
                cols[j].push(state[j]);
            }
            if r < NUM_ROUNDS {
                apply_round(&mut state, r);
            }
        }
        cols
    }

    /// The digest computed by the trace (last row, rate lanes 0..4).
    pub fn digest_of(preimage: &[Fp; PREIMAGE_LEN]) -> Digest {
        RescuePrime::hash_elements(preimage)
    }
}

impl Air for RescuePreimageAir {
    fn label(&self) -> &'static [u8] {
        b"LATTICE-STARK/AIR/RescuePrimePreimage/v1"
    }
    fn trace_width(&self) -> usize {
        STATE_WIDTH
    }
    fn trace_length(&self) -> usize {
        NUM_ROUNDS + 1
    }
    fn transition_degree(&self) -> usize {
        7
    }
    fn num_transition_constraints(&self) -> usize {
        STATE_WIDTH
    }

    /// 24 columns: `C_{2r}[i]` (12) and `(M^{-1} C_{2r+1})[i]` (12); zero on the last row.
    fn periodic_columns(&self) -> Vec<Vec<Fp>> {
        let n = self.trace_length();
        let mut cols = vec![vec![Fp::ZERO; n]; 2 * STATE_WIDTH];
        for r in 0..NUM_ROUNDS {
            let mut c2 = [Fp::ZERO; STATE_WIDTH];
            for i in 0..STATE_WIDTH {
                cols[i][r] = round_constant(2 * r, i);
                c2[i] = round_constant(2 * r + 1, i);
            }
            let k2 = mds_inv_mul(&c2);
            for i in 0..STATE_WIDTH {
                cols[STATE_WIDTH + i][r] = k2[i];
            }
        }
        cols
    }

    fn evaluate_transition(&self, current: &[Fp], next: &[Fp], periodic: &[Fp], out: &mut [Fp]) {
        let mut cur7 = [Fp::ZERO; STATE_WIDTH];
        let mut nxt = [Fp::ZERO; STATE_WIDTH];
        for i in 0..STATE_WIDTH {
            cur7[i] = sbox(current[i]);
            nxt[i] = next[i];
        }
        let fwd = mds_mul(&cur7);
        let back = mds_inv_mul(&nxt);
        for i in 0..STATE_WIDTH {
            let mid = fwd[i] + periodic[i];
            out[i] = sbox(back[i] - periodic[STATE_WIDTH + i]) - mid;
        }
    }

    fn boundary_constraints(&self) -> Vec<BoundaryConstraint> {
        let init = RescuePrime::initial_state(PREIMAGE_LEN);
        let mut v = Vec::new();
        // Capacity lanes (length tag).
        for c in 0..4 {
            v.push(BoundaryConstraint { column: c, row: 0, value: init[c] });
        }
        // Padding lanes: [1, 0, 0, 0].
        for c in 8..12 {
            v.push(BoundaryConstraint { column: c, row: 0, value: if c == 8 { Fp::ONE } else { Fp::ZERO } });
        }
        // Output digest.
        for k in 0..4 {
            v.push(BoundaryConstraint { column: 4 + k, row: NUM_ROUNDS, value: self.digest[k] });
        }
        v
    }

    fn public_inputs(&self) -> Vec<Fp> {
        self.digest.to_vec()
    }
}

// ---------------------------------------------------------------------------------
// Fibonacci AIR
// ---------------------------------------------------------------------------------

/// Statement: "the `n`-th term of the Fibonacci-like sequence `(a, b) ↦ (b, a + b)`
/// starting at `(1, 1)` equals `result`" (all arithmetic in `F_p`).
#[derive(Clone, Debug)]
pub struct FibonacciAir {
    /// Number of rows `n` (power of two).
    pub n: usize,
    /// Claimed value of column 1 in the last row.
    pub result: Fp,
}

impl FibonacciAir {
    /// Execution trace with `n` rows.
    pub fn build_trace(n: usize) -> Trace {
        let mut a = vec![Fp::ZERO; n];
        let mut b = vec![Fp::ZERO; n];
        a[0] = Fp::ONE;
        b[0] = Fp::ONE;
        for i in 1..n {
            a[i] = b[i - 1];
            b[i] = a[i - 1] + b[i - 1];
        }
        vec![a, b]
    }
}

impl Air for FibonacciAir {
    fn label(&self) -> &'static [u8] {
        b"LATTICE-STARK/AIR/Fibonacci/v1"
    }
    fn trace_width(&self) -> usize {
        2
    }
    fn trace_length(&self) -> usize {
        self.n
    }
    fn transition_degree(&self) -> usize {
        1
    }
    fn num_transition_constraints(&self) -> usize {
        2
    }
    fn periodic_columns(&self) -> Vec<Vec<Fp>> {
        Vec::new()
    }
    fn evaluate_transition(&self, c: &[Fp], n: &[Fp], _p: &[Fp], out: &mut [Fp]) {
        out[0] = n[0] - c[1];
        out[1] = n[1] - c[0] - c[1];
    }
    fn boundary_constraints(&self) -> Vec<BoundaryConstraint> {
        vec![
            BoundaryConstraint { column: 0, row: 0, value: Fp::ONE },
            BoundaryConstraint { column: 1, row: 0, value: Fp::ONE },
            BoundaryConstraint { column: 1, row: self.n - 1, value: self.result },
        ]
    }
    fn public_inputs(&self) -> Vec<Fp> {
        vec![Fp::new(self.n as u64), self.result]
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rescue_trace_satisfies_air() {
        let w = [Fp::new(11), Fp::new(22), Fp::new(33), Fp::new(44)];
        let trace = RescuePreimageAir::build_trace(&w);
        let air = RescuePreimageAir::new(RescuePreimageAir::digest_of(&w));
        assert!(air.check_trace(&trace));
        let mut bad = trace.clone();
        bad[5][3] += Fp::ONE;
        assert!(!air.check_trace(&bad));
    }

    #[test]
    fn fibonacci_trace_satisfies_air() {
        let t = FibonacciAir::build_trace(16);
        let air = FibonacciAir { n: 16, result: t[1][15] };
        assert!(air.check_trace(&t));
        assert_eq!(t[1][15], Fp::new(1597));
    }
}
