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
//!
//! Transition constraints are written once, generically over [`FieldElement`]: the
//! prover evaluates them over the base field on the LDE domain, the verifier over the
//! extension field `F_{p²}` at the out-of-domain point.

use crate::hash::rescue_prime::{
    apply_round, mds_inv_mul, mds_inv_mul_generic, mds_mul_generic, round_constant, sbox_generic, Digest, RescuePrime,
    NUM_ROUNDS, STATE_WIDTH,
};
use crate::stark::field::{FieldElement, Fp};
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
    /// Maximum total degree of the transition polynomials, counting each trace and
    /// periodic column as a degree-1 variable.
    fn transition_degree(&self) -> usize;
    /// Number of transition constraints.
    fn num_transition_constraints(&self) -> usize;
    /// Public "periodic" columns (length `n` each), e.g. round constants and selectors.
    fn periodic_columns(&self) -> Vec<Vec<Fp>>;
    /// Evaluate all transition constraints on a pair of consecutive rows.
    fn evaluate_transition<E: FieldElement>(&self, current: &[E], next: &[E], periodic: &[E], out: &mut [E]);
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
        self.boundary_constraints().iter().all(|b| b.column < w && b.row < n && trace[b.column][b.row] == b.value)
    }
}

// ---------------------------------------------------------------------------------
// Shared Rescue-Prime round constraint
// ---------------------------------------------------------------------------------

/// Number of secret field elements in a preimage (one full 256-bit block).
pub const PREIMAGE_LEN: usize = 4;

/// Periodic values for round `r`: `C_{2r}` and `M^{-1}·C_{2r+1}` (24 values).
pub(crate) fn round_periodic_values(r: usize) -> [Fp; 2 * STATE_WIDTH] {
    let mut v = [Fp::ZERO; 2 * STATE_WIDTH];
    let mut c2 = [Fp::ZERO; STATE_WIDTH];
    for i in 0..STATE_WIDTH {
        v[i] = round_constant(2 * r, i);
        c2[i] = round_constant(2 * r + 1, i);
    }
    let k2 = mds_inv_mul(&c2);
    v[STATE_WIDTH..].copy_from_slice(&k2);
    v
}

/// `out_i = (M^{-1}·next − K2)_i^7 − (M·cur^7 + C1)_i` — zero iff `next` is one
/// Rescue-Prime round applied to `cur` (degree 7).
pub(crate) fn rescue_round_constraint<E: FieldElement>(current: &[E], next: &[E], periodic: &[E], out: &mut [E]) {
    let mut cur7 = [E::ZERO; STATE_WIDTH];
    let mut nxt = [E::ZERO; STATE_WIDTH];
    for i in 0..STATE_WIDTH {
        cur7[i] = sbox_generic(current[i]);
        nxt[i] = next[i];
    }
    let fwd = mds_mul_generic(&cur7);
    let back = mds_inv_mul_generic(&nxt);
    for i in 0..STATE_WIDTH {
        let mid = fwd[i] + periodic[i];
        out[i] = sbox_generic(back[i] - periodic[STATE_WIDTH + i]) - mid;
    }
}

/// Initial sponge state for a 4-element message `x`: `[4,0,0,0 | x | 1,0,0,0]`.
pub(crate) fn sponge_input_state(x: &[Fp; PREIMAGE_LEN]) -> [Fp; STATE_WIDTH] {
    let mut state = RescuePrime::initial_state(PREIMAGE_LEN);
    for i in 0..PREIMAGE_LEN {
        state[4 + i] += x[i];
    }
    state[4 + PREIMAGE_LEN] += Fp::ONE; // padding
    state
}

/// Append the 8 rows (input state + 7 rounds) of one permutation to `cols`; returns
/// the digest.
fn push_permutation_rows(cols: &mut Trace, x: &[Fp; PREIMAGE_LEN]) -> [Fp; PREIMAGE_LEN] {
    let mut state = sponge_input_state(x);
    for r in 0..=NUM_ROUNDS {
        for j in 0..STATE_WIDTH {
            cols[j].push(state[j]);
        }
        if r < NUM_ROUNDS {
            apply_round(&mut state, r);
        }
    }
    [state[4], state[5], state[6], state[7]]
}

/// Boundary constraints fixing capacity + padding lanes at `row`.
fn input_lane_constraints(row: usize) -> Vec<BoundaryConstraint> {
    let init = sponge_input_state(&[Fp::ZERO; PREIMAGE_LEN]);
    (0..4).chain(8..12).map(|c| BoundaryConstraint { column: c, row, value: init[c] }).collect()
}

fn digest_constraints(row: usize, digest: &Digest) -> Vec<BoundaryConstraint> {
    (0..4).map(|k| BoundaryConstraint { column: 4 + k, row, value: digest[k] }).collect()
}

// ---------------------------------------------------------------------------------
// Rescue-Prime preimage AIR
// ---------------------------------------------------------------------------------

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
        let mut cols: Trace = (0..STATE_WIDTH).map(|_| Vec::with_capacity(NUM_ROUNDS + 1)).collect();
        push_permutation_rows(&mut cols, preimage);
        cols
    }

    /// The public digest for a witness.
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
            for (k, v) in round_periodic_values(r).into_iter().enumerate() {
                cols[k][r] = v;
            }
        }
        cols
    }

    fn evaluate_transition<E: FieldElement>(&self, current: &[E], next: &[E], periodic: &[E], out: &mut [E]) {
        rescue_round_constraint(current, next, periodic, out);
    }

    fn boundary_constraints(&self) -> Vec<BoundaryConstraint> {
        let mut v = input_lane_constraints(0);
        v.extend(digest_constraints(NUM_ROUNDS, &self.digest));
        v
    }

    fn public_inputs(&self) -> Vec<Fp> {
        self.digest.to_vec()
    }
}

// ---------------------------------------------------------------------------------
// Rescue-Prime hash-chain AIR
// ---------------------------------------------------------------------------------

/// Rows per permutation block in the hash-chain trace.
pub(crate) const BLOCK: usize = NUM_ROUNDS + 1;

/// Statement: "I know `w ∈ F_p^4` such that `H^k(w) = digest`", where
/// `H = RescuePrime::hash_elements` on 4-element inputs and `k` is a power of two.
///
/// Trace: `n = 8k` rows × 12 columns — `k` consecutive permutation blocks. A periodic
/// selector `s` (1 on round rows, 0 on the last row of each block) switches between
///
/// * the Rescue-Prime round constraint (rows `8b + r`, `r < 7`), and
/// * the **link** constraint from the output of block `b` to the input of block `b+1`:
///   capacity `= [4,0,0,0]`, rate lanes 0..4 copy the previous digest, padding
///   `= [1,0,0,0]`.
///
/// `out = s·round + (1 − s)·link` has degree 8. Proving `k = 16` iterations costs a
/// 128-row trace; only `w` is secret.
#[derive(Clone, Debug)]
pub struct HashChainAir {
    /// Number of chained hash evaluations (power of two, ≥ 1).
    pub k: usize,
    /// Public final digest `H^k(w)`.
    pub digest: Digest,
}

impl HashChainAir {
    /// New statement.
    pub fn new(k: usize, digest: Digest) -> Self {
        assert!(k.is_power_of_two(), "chain length must be a power of two");
        HashChainAir { k, digest }
    }

    /// `H^k(w)`.
    pub fn digest_of(w: &[Fp; PREIMAGE_LEN], k: usize) -> Digest {
        let mut x = *w;
        for _ in 0..k {
            x = RescuePrime::hash_elements(&x);
        }
        x
    }

    /// Execution trace for witness `w` (`8k` rows).
    pub fn build_trace(w: &[Fp; PREIMAGE_LEN], k: usize) -> Trace {
        let mut cols: Trace = (0..STATE_WIDTH).map(|_| Vec::with_capacity(BLOCK * k)).collect();
        let mut x = *w;
        for _ in 0..k {
            x = push_permutation_rows(&mut cols, &x);
        }
        cols
    }
}

impl Air for HashChainAir {
    fn label(&self) -> &'static [u8] {
        b"LATTICE-STARK/AIR/RescuePrimeHashChain/v1"
    }
    fn trace_width(&self) -> usize {
        STATE_WIDTH
    }
    fn trace_length(&self) -> usize {
        BLOCK * self.k
    }
    fn transition_degree(&self) -> usize {
        8
    }
    fn num_transition_constraints(&self) -> usize {
        STATE_WIDTH
    }

    /// 24 round-constant columns (period 8) followed by the selector column.
    fn periodic_columns(&self) -> Vec<Vec<Fp>> {
        let n = self.trace_length();
        let mut cols = vec![vec![Fp::ZERO; n]; 2 * STATE_WIDTH + 1];
        let per_round: Vec<[Fp; 2 * STATE_WIDTH]> = (0..NUM_ROUNDS).map(round_periodic_values).collect();
        for row in 0..n {
            let r = row % BLOCK;
            if r < NUM_ROUNDS {
                for (k, v) in per_round[r].iter().enumerate() {
                    cols[k][row] = *v;
                }
                cols[2 * STATE_WIDTH][row] = Fp::ONE;
            }
        }
        cols
    }

    fn evaluate_transition<E: FieldElement>(&self, current: &[E], next: &[E], periodic: &[E], out: &mut [E]) {
        let s = periodic[2 * STATE_WIDTH];
        let mut round = [E::ZERO; STATE_WIDTH];
        rescue_round_constraint(current, next, periodic, &mut round);
        let init = sponge_input_state(&[Fp::ZERO; PREIMAGE_LEN]);
        for i in 0..STATE_WIDTH {
            let link = if (4..8).contains(&i) { next[i] - current[i] } else { next[i] - E::from(init[i]) };
            out[i] = s * round[i] + (E::ONE - s) * link;
        }
    }

    fn boundary_constraints(&self) -> Vec<BoundaryConstraint> {
        let mut v = input_lane_constraints(0);
        v.extend(digest_constraints(self.trace_length() - 1, &self.digest));
        v
    }

    fn public_inputs(&self) -> Vec<Fp> {
        let mut v = vec![Fp::new(self.k as u64)];
        v.extend_from_slice(&self.digest);
        v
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
    fn evaluate_transition<E: FieldElement>(&self, c: &[E], n: &[E], _p: &[E], out: &mut [E]) {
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
    use crate::stark::extension::Fp2;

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
    fn hash_chain_trace_satisfies_air() {
        let w = [Fp::new(5), Fp::new(6), Fp::new(7), Fp::new(8)];
        for k in [1usize, 2, 4, 8] {
            let trace = HashChainAir::build_trace(&w, k);
            let air = HashChainAir::new(k, HashChainAir::digest_of(&w, k));
            assert!(air.check_trace(&trace), "k={k}");
            assert_eq!(trace[4][8 * k - 1], air.digest[0]);
            // Break a link (copied digest lane) and a padding lane.
            if k > 1 {
                let mut bad = trace.clone();
                bad[5][8] += Fp::ONE;
                assert!(!air.check_trace(&bad));
                let mut bad = trace.clone();
                bad[9][8] += Fp::ONE;
                assert!(!air.check_trace(&bad));
            }
        }
    }

    #[test]
    fn generic_evaluation_agrees_on_base_field() {
        // Evaluating the constraints in F_{p²} on embedded base values equals the
        // embedding of the base-field evaluation.
        let w = [Fp::new(1), Fp::new(2), Fp::new(3), Fp::new(4)];
        let trace = HashChainAir::build_trace(&w, 2);
        let air = HashChainAir::new(2, HashChainAir::digest_of(&w, 2));
        let per = air.periodic_columns();
        let row = 3;
        let mut cur: Vec<Fp> = (0..12).map(|j| trace[j][row]).collect();
        cur[0] += Fp::new(9); // make the output non-zero
        let nxt: Vec<Fp> = (0..12).map(|j| trace[j][row + 1]).collect();
        let p: Vec<Fp> = per.iter().map(|c| c[row]).collect();
        let mut out_b = vec![Fp::ZERO; 12];
        air.evaluate_transition(&cur, &nxt, &p, &mut out_b);
        let lift = |v: &[Fp]| v.iter().map(|&x| Fp2::from(x)).collect::<Vec<_>>();
        let mut out_e = vec![Fp2::ZERO; 12];
        air.evaluate_transition(&lift(&cur), &lift(&nxt), &lift(&p), &mut out_e);
        assert_eq!(out_e, lift(&out_b));
        assert!(out_b.iter().any(|x| !x.is_zero()));
    }

    #[test]
    fn fibonacci_trace_satisfies_air() {
        let t = FibonacciAir::build_trace(16);
        let air = FibonacciAir { n: 16, result: t[1][15] };
        assert!(air.check_trace(&t));
        assert_eq!(t[1][15], Fp::new(1597));
    }
}
