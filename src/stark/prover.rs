//! End-to-end zk-STARK prover and verifier (DEEP-ALI + FRI, Fiat–Shamir).
//!
//! ## Protocol
//!
//! Let `n` be the trace length, `w` its width, `d` the transition degree, `ρ⁻¹` the
//! blowup, `Q` the number of queries and `H = ⟨g⟩` the trace domain. The trace lives in
//! the base field `F_p`; **all verifier challenges live in `F_{p²}`**.
//!
//! 1. **Trace commitment.** Each column is interpolated over `H`. In zero-knowledge
//!    mode it is randomised as `t̃_j = t_j + Z_H·r_j` with `Z_H = X^n − 1` and a random
//!    `r_j` of degree `< N − n`, where `N = 2^⌈log₂(n + 2Q + 4)⌉`. `t̃_j` agrees with the
//!    trace on `H`, while the `2Q` opened values plus the two `F_{p²}` out-of-domain
//!    values (= 4 base-field linear functionals) are uniformly random.
//!    The columns are low-degree-extended to `D = s·⟨ω⟩`, `|D| = M = ρ⁻¹·N`, and the
//!    rows `(x, −x)` are Merkle-committed together.
//! 2. **Constraint composition (ALI).** With challenges `α_k, β_b ∈ F_{p²}`:
//!    `C(X) = Σ_k α_k P_k(t̃(X), t̃(gX)) · (X − g^{n−1})/(X^n − 1) + Σ_b β_b (t̃_{c_b}(X) − v_b)/(X − g^{r_b})`.
//!    `C` is a polynomial of degree `< d·N` iff every constraint holds on the trace.
//!    It is split as `C(X) = Σ_{i<d} X^{iN}·H_i(X)` with `deg H_i < N`; each `H_i` (and
//!    in ZK mode a random mask `R`) is committed as two base-field columns (re, im).
//! 3. **DEEP.** An out-of-domain point `z ∈ F_{p²}` is drawn; the prover sends
//!    `t̃_j(z)`, `t̃_j(gz)`, `H_i(z)`. The verifier checks `C(z) = Σ z^{iN} H_i(z)`.
//! 4. **DEEP composition + FRI.** With fresh `γ ∈ F_{p²}`,
//!    `f(X) = Σ_j γ_j (t̃_j(X) − t̃_j(z))/(X − z) + γ'_j (t̃_j(X) − t̃_j(gz))/(X − gz)
//!          + Σ_i γ''_i (H_i(X) − H_i(z))/(X − z) + γ_R·R(X)`
//!    has degree `< N` iff all openings are honest; FRI (over `F_{p²}`) proves this.
//! 5. **Grinding.** The prover finds a nonce whose hash with the transcript has
//!    `grinding_bits` trailing zeros (raises query-phase soundness by that many bits).
//! 6. **Queries.** `Q` positions are drawn; for each, the trace/composition rows at
//!    `±x` are opened, `f(±x)` recomputed, and the FRI folding chain checked.

use super::air::{Air, HashChainAir, RescuePreimageAir, Trace, PREIMAGE_LEN};
use super::extension::Fp2;
use super::field::{batch_inverse, coset_interpolate, coset_lde, ifft, FieldElement, Fp, GENERATOR};
use super::fri::{replay_commit, verify_query, FriLayerOpening, FriProver};
use super::merkle::{hash_leaf, BatchVerifier, MerkleTree};
use super::poly::{barycentric_eval, eval};
use super::transcript::Transcript;
use super::VerifyError;
use crate::hash::rescue_prime::{Digest, RescuePrime};
use crate::hash::ShakeDrbg;
use crate::Error;
use alloc::vec;
use alloc::vec::Vec;

/// Protocol parameters.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct StarkParams {
    /// Reed–Solomon blowup factor `ρ⁻¹` (power of two, `≥ max(2, d)`).
    pub blowup: usize,
    /// Number of FRI queries.
    pub num_queries: usize,
    /// Enable trace randomisation and composition masking.
    pub zero_knowledge: bool,
    /// Proof-of-work bits required before the query positions are drawn (`≤ 32`).
    pub grinding_bits: u32,
}

impl Default for StarkParams {
    fn default() -> Self {
        StarkParams { blowup: 8, num_queries: 32, zero_knowledge: true, grinding_bits: 8 }
    }
}

impl StarkParams {
    /// Conjectured soundness of the FRI query phase in bits,
    /// `Q · log₂(1/ρ) + grinding_bits` (ethSTARK conjecture). See
    /// [`estimated_security_bits`] for the end-to-end figure.
    pub fn conjectured_security_bits(&self) -> u32 {
        (self.num_queries as u32) * self.blowup.trailing_zeros() + self.grinding_bits
    }
}

/// End-to-end conjectured soundness in bits for `air` under `params`:
/// `min(Q·log₂ ρ⁻¹ + grinding, 128 − ⌈log₂(d·N + M)⌉)`.
///
/// The second term bounds the DEEP-ALI and FRI commit-phase errors
/// (`≈ (d·N + M)/|F_{p²}|`); all challenges are drawn from the 128-bit extension field.
pub fn estimated_security_bits<A: Air>(air: &A, params: &StarkParams) -> u32 {
    let Ok(lay) = layout(air, params) else {
        return 0;
    };
    let degree_mass = (lay.segments * lay.big_n + lay.m) as u64;
    let field_bits = 128 - (64 - (degree_mass - 1).leading_zeros());
    params.conjectured_security_bits().min(field_bits)
}

/// Openings for one query.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct QueryProof {
    /// Trace rows at `x` then at `−x` (`2w` base-field values).
    pub trace_values: Vec<Fp>,
    /// Merkle path in the trace tree.
    pub trace_path: Vec<Digest>,
    /// Composition columns (re/im pairs) at `x` then at `−x`.
    pub comp_values: Vec<Fp>,
    /// Merkle path in the composition tree.
    pub comp_path: Vec<Digest>,
    /// FRI layer openings (layers `1 .. L−1`).
    pub fri: Vec<FriLayerOpening>,
}

/// A non-interactive zk-STARK proof.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StarkProof {
    /// Trace commitment.
    pub trace_root: Digest,
    /// Composition (+ mask) commitment.
    pub comp_root: Digest,
    /// `t̃_j(z)`.
    pub ood_trace_z: Vec<Fp2>,
    /// `t̃_j(gz)`.
    pub ood_trace_gz: Vec<Fp2>,
    /// `H_i(z)`.
    pub ood_comp_z: Vec<Fp2>,
    /// FRI layer commitments.
    pub fri_roots: Vec<Digest>,
    /// Final FRI constant.
    pub fri_final: Fp2,
    /// Proof-of-work nonce.
    pub pow_nonce: u64,
    /// Query openings.
    pub queries: Vec<QueryProof>,
}

/// Derived domain sizes.
#[derive(Clone, Copy, Debug)]
struct Layout {
    n: usize,
    w: usize,
    segments: usize,
    big_n: usize,
    m: usize,
    shift: Fp,
    g: Fp,
    omega: Fp,
    /// Number of `F_{p²}` composition columns (segments + optional mask).
    comp_ext_cols: usize,
    num_folds: usize,
    zk: bool,
}

fn layout<A: Air>(air: &A, p: &StarkParams) -> Result<Layout, VerifyError> {
    let n = air.trace_length();
    let d = air.transition_degree().max(1);
    if n < 2
        || !n.is_power_of_two()
        || !p.blowup.is_power_of_two()
        || p.blowup < d.max(2)
        || p.num_queries == 0
        || p.grinding_bits > 32
    {
        return Err(VerifyError::InvalidParameters);
    }
    let hiding = if p.zero_knowledge { 2 * p.num_queries + 4 } else { 0 };
    let big_n = (n + hiding).next_power_of_two().max(2);
    let m = big_n * p.blowup;
    if m > (1 << 30) {
        return Err(VerifyError::InvalidParameters);
    }
    Ok(Layout {
        n,
        w: air.trace_width(),
        segments: d,
        big_n,
        m,
        shift: GENERATOR,
        g: Fp::root_of_unity(n.trailing_zeros()),
        omega: Fp::root_of_unity(m.trailing_zeros()),
        comp_ext_cols: d + p.zero_knowledge as usize,
        num_folds: big_n.trailing_zeros() as usize,
        zk: p.zero_knowledge,
    })
}

fn init_transcript<A: Air>(air: &A, p: &StarkParams, lay: &Layout) -> Transcript {
    let mut t = Transcript::new(b"LATTICE-STARK/zk-STARK/DEEP-ALI-FRI/Fp2/v2");
    t.absorb_digest(&RescuePrime::hash_bytes(air.label()));
    for v in [lay.n, lay.w, lay.segments, p.blowup, p.num_queries, p.zero_knowledge as usize, p.grinding_bits as usize]
    {
        t.absorb_u64(v as u64);
    }
    let pi = air.public_inputs();
    t.absorb_u64(pi.len() as u64);
    t.absorb(&pi);
    t
}

/// Draw the out-of-domain point `z ∈ F_{p²}`: `z ∉ H`, `z ∉ D`, `gz ∉ D`.
fn draw_ood(t: &mut Transcript, lay: &Layout) -> Fp2 {
    let s_inv = lay.shift.inverse();
    loop {
        let z = t.challenge_ext();
        let ok = z.exp(lay.n as u64) != Fp2::ONE
            && z.mul_base(s_inv).exp(lay.m as u64) != Fp2::ONE
            && z.mul_base(lay.g * s_inv).exp(lay.m as u64) != Fp2::ONE;
        if ok {
            return z;
        }
    }
}

fn row_leaf(cols: &[Vec<Fp>], i: usize, half: usize) -> Vec<Fp> {
    let mut v = Vec::with_capacity(2 * cols.len());
    v.extend(cols.iter().map(|c| c[i]));
    v.extend(cols.iter().map(|c| c[i + half]));
    v
}

/// Prove that `trace` satisfies `air` (the trace is checked first).
pub fn prove<A: Air>(air: &A, trace: &Trace, params: &StarkParams, seed: &[u8; 32]) -> Result<StarkProof, Error> {
    if !air.check_trace(trace) {
        return Err(Error::InvalidWitness);
    }
    prove_unchecked(air, trace, params, seed)
}

/// Run the prover **without** checking the trace. A cheating prover can do exactly
/// this; it exists so that the test-suite can demonstrate soundness.
pub fn prove_unchecked<A: Air>(
    air: &A,
    trace: &Trace,
    params: &StarkParams,
    seed: &[u8; 32],
) -> Result<StarkProof, Error> {
    let lay = layout(air, params).map_err(Error::Verification)?;
    if trace.len() != lay.w || trace.iter().any(|c| c.len() != lay.n) {
        return Err(Error::InvalidWitness);
    }
    let (n, big_n, m, d) = (lay.n, lay.big_n, lay.m, lay.segments);
    let half = m / 2;
    let mut seed_material = [0u8; 64];
    seed_material[..32].copy_from_slice(seed);
    seed_material[32..].copy_from_slice(b"LATTICE-STARK/zk-randomness/v2\0\0");
    let mut rng = ShakeDrbg::from_seed(&seed_material);
    let mut rand_fp = || Fp::new(rng.next_u64());
    let mut tr = init_transcript(air, params, &lay);

    // ---- 1. Trace polynomials (randomised) and their LDE --------------------------
    let mut trace_coeffs: Vec<Vec<Fp>> = Vec::with_capacity(lay.w);
    for col in trace {
        let mut c = col.clone();
        ifft(&mut c);
        c.resize(big_n, Fp::ZERO);
        if lay.zk {
            // t̃ = t + (X^n − 1)·r
            for i in 0..big_n - n {
                let r = rand_fp();
                c[i + n] += r;
                c[i] -= r;
            }
        }
        trace_coeffs.push(c);
    }
    let trace_lde: Vec<Vec<Fp>> = trace_coeffs.iter().map(|c| coset_lde(c, lay.shift, m)).collect();
    let trace_tree = MerkleTree::new((0..half).map(|i| hash_leaf(&row_leaf(&trace_lde, i, half))).collect());
    tr.absorb_digest(&trace_tree.root());

    // ---- 2. Composition polynomial (values in F_{p²}) ---------------------------
    let ntc = air.num_transition_constraints();
    let bcs = air.boundary_constraints();
    let alphas = tr.challenges_ext(ntc);
    let betas = tr.challenges_ext(bcs.len());

    let periodic_lde: Vec<Vec<Fp>> = air
        .periodic_columns()
        .into_iter()
        .map(|mut c| {
            ifft(&mut c);
            coset_lde(&c, lay.shift, m)
        })
        .collect();

    let mut xs = Vec::with_capacity(m);
    let mut x = lay.shift;
    for _ in 0..m {
        xs.push(x);
        x *= lay.omega;
    }
    let g_last = lay.g.pow((n - 1) as u64);
    let zt_den = batch_inverse(&xs.iter().map(|&x| x.pow(n as u64) - Fp::ONE).collect::<Vec<_>>());
    let mut boundary_rows: Vec<usize> = bcs.iter().map(|b| b.row).collect();
    boundary_rows.sort_unstable();
    boundary_rows.dedup();
    let boundary_inv: Vec<Vec<Fp>> = boundary_rows
        .iter()
        .map(|&r| {
            let gr = lay.g.pow(r as u64);
            batch_inverse(&xs.iter().map(|&x| x - gr).collect::<Vec<_>>())
        })
        .collect();
    let bc_row_idx: Vec<usize> =
        bcs.iter().map(|bc| boundary_rows.iter().position(|&r| r == bc.row).unwrap_or(0)).collect();

    let step = m / n; // index offset of g·x in D
    let mut comp_re = vec![Fp::ZERO; m];
    let mut comp_im = vec![Fp::ZERO; m];
    let mut cur = vec![Fp::ZERO; lay.w];
    let mut nxt = vec![Fp::ZERO; lay.w];
    let mut per = vec![Fp::ZERO; periodic_lde.len()];
    let mut tvals = vec![Fp::ZERO; ntc];
    for i in 0..m {
        let j = (i + step) % m;
        for c in 0..lay.w {
            cur[c] = trace_lde[c][i];
            nxt[c] = trace_lde[c][j];
        }
        for (k, col) in periodic_lde.iter().enumerate() {
            per[k] = col[i];
        }
        air.evaluate_transition(&cur, &nxt, &per, &mut tvals);
        let mut acc = Fp2::ZERO;
        for k in 0..ntc {
            acc += alphas[k].mul_base(tvals[k]);
        }
        let mut val = acc.mul_base((xs[i] - g_last) * zt_den[i]);
        for (b, bc) in bcs.iter().enumerate() {
            val += betas[b].mul_base((trace_lde[bc.column][i] - bc.value) * boundary_inv[bc_row_idx[b]][i]);
        }
        comp_re[i] = val.0;
        comp_im[i] = val.1;
    }
    let coeffs_re = coset_interpolate(&comp_re, lay.shift);
    let coeffs_im = coset_interpolate(&comp_im, lay.shift);
    // Base-field columns: [H_0.re, H_0.im, H_1.re, H_1.im, …, (R.re, R.im)].
    let mut comp_cols_coeffs: Vec<Vec<Fp>> = Vec::with_capacity(2 * lay.comp_ext_cols);
    for s in 0..d {
        comp_cols_coeffs.push(coeffs_re[s * big_n..(s + 1) * big_n].to_vec());
        comp_cols_coeffs.push(coeffs_im[s * big_n..(s + 1) * big_n].to_vec());
    }
    if lay.zk {
        for _ in 0..2 {
            comp_cols_coeffs.push((0..big_n).map(|_| rand_fp()).collect());
        }
    }
    let comp_lde: Vec<Vec<Fp>> = comp_cols_coeffs.iter().map(|c| coset_lde(c, lay.shift, m)).collect();
    let comp_tree = MerkleTree::new((0..half).map(|i| hash_leaf(&row_leaf(&comp_lde, i, half))).collect());
    tr.absorb_digest(&comp_tree.root());

    // ---- 3. Out-of-domain sampling in F_{p²} ------------------------------------------
    let z = draw_ood(&mut tr, &lay);
    let gz = z.mul_base(lay.g);
    let ood_trace_z: Vec<Fp2> = trace_coeffs.iter().map(|c| eval(c, z)).collect();
    let ood_trace_gz: Vec<Fp2> = trace_coeffs.iter().map(|c| eval(c, gz)).collect();
    let ood_comp_z: Vec<Fp2> = (0..d)
        .map(|s| eval::<Fp2>(&comp_cols_coeffs[2 * s], z) + Fp2::U * eval::<Fp2>(&comp_cols_coeffs[2 * s + 1], z))
        .collect();
    tr.absorb_ext(&ood_trace_z);
    tr.absorb_ext(&ood_trace_gz);
    tr.absorb_ext(&ood_comp_z);

    // ---- 4. DEEP composition polynomial -----------------------------------------
    let gamma_t = tr.challenges_ext(2 * lay.w);
    let gamma_c = tr.challenges_ext(d);
    let gamma_r = if lay.zk { tr.challenge_ext() } else { Fp2::ZERO };
    let (a_const, b_const) = deep_constants(&gamma_t, &gamma_c, &ood_trace_z, &ood_trace_gz, &ood_comp_z);
    let inv_xz = batch_inverse(&xs.iter().map(|&x| Fp2::from(x) - z).collect::<Vec<_>>());
    let inv_xgz = batch_inverse(&xs.iter().map(|&x| Fp2::from(x) - gz).collect::<Vec<_>>());
    let mut deep = vec![Fp2::ZERO; m];
    let mut tv = vec![Fp::ZERO; lay.w];
    let mut cv = vec![Fp::ZERO; comp_lde.len()];
    for i in 0..m {
        for (t, col) in tv.iter_mut().zip(trace_lde.iter()) {
            *t = col[i];
        }
        for (c, col) in cv.iter_mut().zip(comp_lde.iter()) {
            *c = col[i];
        }
        let dc =
            DeepCoeffs { gamma_t: &gamma_t, gamma_c: &gamma_c, gamma_r, a_const, b_const, segments: d, zk: lay.zk };
        deep[i] = dc.value(&tv, &cv, inv_xz[i], inv_xgz[i]);
    }

    // ---- 5. FRI ------------------------------------------------------------------
    let fri = FriProver::commit(deep, lay.shift, lay.num_folds, &mut tr);

    // ---- 6. Grinding ---------------------------------------------------------------
    let pow_nonce = tr.grind(params.grinding_bits);
    tr.absorb_u64(pow_nonce);

    // ---- 7. Queries --------------------------------------------------------------
    let mut queries = Vec::with_capacity(params.num_queries);
    for _ in 0..params.num_queries {
        let idx = tr.challenge_index(half);
        queries.push(QueryProof {
            trace_values: row_leaf(&trace_lde, idx, half),
            trace_path: trace_tree.prove(idx),
            comp_values: row_leaf(&comp_lde, idx, half),
            comp_path: comp_tree.prove(idx),
            fri: fri.open(idx),
        });
    }

    Ok(StarkProof {
        trace_root: trace_tree.root(),
        comp_root: comp_tree.root(),
        ood_trace_z,
        ood_trace_gz,
        ood_comp_z,
        fri_roots: fri.roots.clone(),
        fri_final: fri.final_value,
        pow_nonce,
        queries,
    })
}

/// `A = Σ γ_{2c}·t̃_c(z) + Σ γ''_s·H_s(z)`, `B = Σ γ_{2c+1}·t̃_c(gz)`.
fn deep_constants(gamma_t: &[Fp2], gamma_c: &[Fp2], tz: &[Fp2], tgz: &[Fp2], cz: &[Fp2]) -> (Fp2, Fp2) {
    let mut a = Fp2::ZERO;
    let mut b = Fp2::ZERO;
    for c in 0..tz.len() {
        a += gamma_t[2 * c] * tz[c];
        b += gamma_t[2 * c + 1] * tgz[c];
    }
    for s in 0..cz.len() {
        a += gamma_c[s] * cz[s];
    }
    (a, b)
}

/// DEEP-composition coefficients shared by prover and verifier.
struct DeepCoeffs<'a> {
    gamma_t: &'a [Fp2],
    gamma_c: &'a [Fp2],
    gamma_r: Fp2,
    a_const: Fp2,
    b_const: Fp2,
    segments: usize,
    zk: bool,
}

impl DeepCoeffs<'_> {
    /// `f(x)` from the trace row `tv` and composition row `cv` (re/im pairs) at `x`,
    /// given `1/(x − z)` and `1/(x − gz)`.
    #[inline]
    fn value(&self, tv: &[Fp], cv: &[Fp], inv_xz: Fp2, inv_xgz: Fp2) -> Fp2 {
        let mut a = -self.a_const;
        let mut b = -self.b_const;
        for (c, &t) in tv.iter().enumerate() {
            a += self.gamma_t[2 * c].mul_base(t);
            b += self.gamma_t[2 * c + 1].mul_base(t);
        }
        for s in 0..self.segments {
            a += self.gamma_c[s] * Fp2(cv[2 * s], cv[2 * s + 1]);
        }
        let mut v = a * inv_xz + b * inv_xgz;
        if self.zk {
            v += self.gamma_r * Fp2(cv[2 * self.segments], cv[2 * self.segments + 1]);
        }
        v
    }
}

/// Verify a proof for `air`.
pub fn verify<A: Air>(air: &A, proof: &StarkProof, params: &StarkParams) -> Result<(), VerifyError> {
    let lay = layout(air, params)?;
    let (n, big_n, m, d) = (lay.n, lay.big_n, lay.m, lay.segments);
    let half = m / 2;
    let depth = half.trailing_zeros() as usize;

    // ---- Shape checks (all public) ------------------------------------------------
    if proof.ood_trace_z.len() != lay.w
        || proof.ood_trace_gz.len() != lay.w
        || proof.ood_comp_z.len() != d
        || proof.fri_roots.len() + 1 != lay.num_folds
        || proof.queries.len() != params.num_queries
    {
        return Err(VerifyError::MalformedProof);
    }
    for q in &proof.queries {
        if q.trace_values.len() != 2 * lay.w
            || q.comp_values.len() != 4 * lay.comp_ext_cols
            || q.fri.len() + 1 != lay.num_folds
        {
            return Err(VerifyError::MalformedProof);
        }
    }

    // ---- Replay transcript --------------------------------------------------------
    let mut tr = init_transcript(air, params, &lay);
    tr.absorb_digest(&proof.trace_root);
    let ntc = air.num_transition_constraints();
    let bcs = air.boundary_constraints();
    let alphas = tr.challenges_ext(ntc);
    let betas = tr.challenges_ext(bcs.len());
    tr.absorb_digest(&proof.comp_root);
    let z = draw_ood(&mut tr, &lay);
    let gz = z.mul_base(lay.g);
    tr.absorb_ext(&proof.ood_trace_z);
    tr.absorb_ext(&proof.ood_trace_gz);
    tr.absorb_ext(&proof.ood_comp_z);

    // ---- DEEP-ALI consistency check at z (in F_{p²}) ------------------------------------
    let periodic_z: Vec<Fp2> = air.periodic_columns().iter().map(|c| barycentric_eval(c, lay.g, z)).collect();
    let mut tvals = vec![Fp2::ZERO; ntc];
    air.evaluate_transition(&proof.ood_trace_z, &proof.ood_trace_gz, &periodic_z, &mut tvals);
    let g_last = lay.g.pow((n - 1) as u64);
    let zt = (z - Fp2::from(g_last)) * (z.exp(n as u64) - Fp2::ONE).inverse();
    let mut c_z = Fp2::ZERO;
    for k in 0..ntc {
        c_z += alphas[k] * tvals[k] * zt;
    }
    for (b, bc) in bcs.iter().enumerate() {
        if bc.column >= lay.w || bc.row >= n {
            return Err(VerifyError::InvalidParameters);
        }
        let den = (z - Fp2::from(lay.g.pow(bc.row as u64))).inverse();
        c_z += betas[b] * (proof.ood_trace_z[bc.column] - Fp2::from(bc.value)) * den;
    }
    let z_n = z.exp(big_n as u64);
    let mut h_z = Fp2::ZERO;
    let mut zp = Fp2::ONE;
    for s in 0..d {
        h_z += zp * proof.ood_comp_z[s];
        zp *= z_n;
    }
    if c_z != h_z {
        return Err(VerifyError::ConstraintMismatch);
    }

    // ---- DEEP coefficients, FRI challenges, grinding, query positions -------------------
    let gamma_t = tr.challenges_ext(2 * lay.w);
    let gamma_c = tr.challenges_ext(d);
    let gamma_r = if lay.zk { tr.challenge_ext() } else { Fp2::ZERO };
    let (a_const, b_const) =
        deep_constants(&gamma_t, &gamma_c, &proof.ood_trace_z, &proof.ood_trace_gz, &proof.ood_comp_z);
    let dc = DeepCoeffs { gamma_t: &gamma_t, gamma_c: &gamma_c, gamma_r, a_const, b_const, segments: d, zk: lay.zk };
    let mut fri_ch = replay_commit(&proof.fri_roots, proof.fri_final, lay.num_folds, m, &mut tr);
    if !tr.check_pow(proof.pow_nonce, params.grinding_bits) {
        return Err(VerifyError::ProofOfWork);
    }
    tr.absorb_u64(proof.pow_nonce);

    // ---- Query phase ----------------------------------------------------------------
    let mut trace_bv = BatchVerifier::new(proof.trace_root, depth);
    let mut comp_bv = BatchVerifier::new(proof.comp_root, depth);
    let cw = 2 * lay.comp_ext_cols;
    for q in &proof.queries {
        let idx = tr.challenge_index(half);
        if !trace_bv.verify(idx, &hash_leaf(&q.trace_values), &q.trace_path) {
            return Err(VerifyError::TraceMerkle);
        }
        if !comp_bv.verify(idx, &hash_leaf(&q.comp_values), &q.comp_path) {
            return Err(VerifyError::CompositionMerkle);
        }
        let x = lay.shift * lay.omega.pow(idx as u64);
        let mut pair = [Fp2::ZERO; 2];
        for (side, pt) in [x, -x].into_iter().enumerate() {
            let tv = &q.trace_values[side * lay.w..(side + 1) * lay.w];
            let cv = &q.comp_values[side * cw..(side + 1) * cw];
            let inv_xz = (Fp2::from(pt) - z).inverse();
            let inv_xgz = (Fp2::from(pt) - gz).inverse();
            pair[side] = dc.value(tv, cv, inv_xz, inv_xgz);
        }
        verify_query(&mut fri_ch, proof.fri_final, m, lay.shift, idx, pair, &q.fri)?;
    }
    Ok(())
}

// ---------------------------------------------------------------------------------
// Canonical serialization
// ---------------------------------------------------------------------------------

/// Magic bytes of the proof encoding.
const MAGIC: &[u8; 4] = b"LSTK";
/// Encoding version.
const VERSION: u8 = 2;

struct Writer(Vec<u8>);

impl Writer {
    fn u32(&mut self, x: usize) {
        self.0.extend_from_slice(&(x as u32).to_le_bytes());
    }
    fn u64(&mut self, x: u64) {
        self.0.extend_from_slice(&x.to_le_bytes());
    }
    fn fp(&mut self, x: Fp) {
        self.u64(x.as_u64());
    }
    fn fp2(&mut self, x: Fp2) {
        self.fp(x.0);
        self.fp(x.1);
    }
    fn digest(&mut self, d: &Digest) {
        for x in d {
            self.fp(*x);
        }
    }
    fn fps(&mut self, v: &[Fp]) {
        self.u32(v.len());
        v.iter().for_each(|x| self.fp(*x));
    }
    fn fp2s(&mut self, v: &[Fp2]) {
        self.u32(v.len());
        v.iter().for_each(|x| self.fp2(*x));
    }
    fn digests(&mut self, v: &[Digest]) {
        self.u32(v.len());
        v.iter().for_each(|d| self.digest(d));
    }
}

struct Reader<'a> {
    buf: &'a [u8],
    pos: usize,
}

type R<T> = Result<T, VerifyError>;

impl Reader<'_> {
    fn take(&mut self, k: usize) -> R<&[u8]> {
        let end = self.pos.checked_add(k).ok_or(VerifyError::MalformedProof)?;
        let s = self.buf.get(self.pos..end).ok_or(VerifyError::MalformedProof)?;
        self.pos = end;
        Ok(s)
    }
    fn u32(&mut self) -> R<usize> {
        let mut b = [0u8; 4];
        b.copy_from_slice(self.take(4)?);
        Ok(u32::from_le_bytes(b) as usize)
    }
    fn u64(&mut self) -> R<u64> {
        let mut b = [0u8; 8];
        b.copy_from_slice(self.take(8)?);
        Ok(u64::from_le_bytes(b))
    }
    /// Field elements must be canonical (`< p`): the encoding is unique.
    fn fp(&mut self) -> R<Fp> {
        Fp::from_canonical_checked(self.u64()?).ok_or(VerifyError::MalformedProof)
    }
    fn fp2(&mut self) -> R<Fp2> {
        Ok(Fp2(self.fp()?, self.fp()?))
    }
    fn digest(&mut self) -> R<Digest> {
        Ok([self.fp()?, self.fp()?, self.fp()?, self.fp()?])
    }
    /// Length prefix, refusing lengths that cannot fit in the remaining input
    /// (prevents allocation blow-ups on hostile input).
    fn len(&mut self, elem_bytes: usize) -> R<usize> {
        let n = self.u32()?;
        if n.saturating_mul(elem_bytes) > self.buf.len() - self.pos {
            return Err(VerifyError::MalformedProof);
        }
        Ok(n)
    }
    fn fps(&mut self) -> R<Vec<Fp>> {
        let n = self.len(8)?;
        (0..n).map(|_| self.fp()).collect()
    }
    fn fp2s(&mut self) -> R<Vec<Fp2>> {
        let n = self.len(16)?;
        (0..n).map(|_| self.fp2()).collect()
    }
    fn digests(&mut self) -> R<Vec<Digest>> {
        let n = self.len(32)?;
        (0..n).map(|_| self.digest()).collect()
    }
}

impl StarkProof {
    /// Canonical byte encoding (`"LSTK" ‖ version ‖ fields`, little-endian).
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut w = Writer(Vec::with_capacity(64 * 1024));
        w.0.extend_from_slice(MAGIC);
        w.0.push(VERSION);
        w.digest(&self.trace_root);
        w.digest(&self.comp_root);
        w.fp2s(&self.ood_trace_z);
        w.fp2s(&self.ood_trace_gz);
        w.fp2s(&self.ood_comp_z);
        w.digests(&self.fri_roots);
        w.fp2(self.fri_final);
        w.u64(self.pow_nonce);
        w.u32(self.queries.len());
        for q in &self.queries {
            w.fps(&q.trace_values);
            w.digests(&q.trace_path);
            w.fps(&q.comp_values);
            w.digests(&q.comp_path);
            w.u32(q.fri.len());
            for o in &q.fri {
                w.fp2(o.values[0]);
                w.fp2(o.values[1]);
                w.digests(&o.path);
            }
        }
        w.0
    }

    /// Parse a proof. Rejects wrong magic/version, non-canonical field elements,
    /// impossible lengths and trailing bytes, so every proof has exactly one encoding.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, VerifyError> {
        let mut r = Reader { buf: bytes, pos: 0 };
        if r.take(4)? != MAGIC || r.take(1)?[0] != VERSION {
            return Err(VerifyError::MalformedProof);
        }
        let trace_root = r.digest()?;
        let comp_root = r.digest()?;
        let ood_trace_z = r.fp2s()?;
        let ood_trace_gz = r.fp2s()?;
        let ood_comp_z = r.fp2s()?;
        let fri_roots = r.digests()?;
        let fri_final = r.fp2()?;
        let pow_nonce = r.u64()?;
        let nq = r.len(1)?;
        let mut queries = Vec::with_capacity(nq);
        for _ in 0..nq {
            let trace_values = r.fps()?;
            let trace_path = r.digests()?;
            let comp_values = r.fps()?;
            let comp_path = r.digests()?;
            let nf = r.len(1)?;
            let mut fri = Vec::with_capacity(nf);
            for _ in 0..nf {
                let values = [r.fp2()?, r.fp2()?];
                let path = r.digests()?;
                fri.push(FriLayerOpening { values, path });
            }
            queries.push(QueryProof { trace_values, trace_path, comp_values, comp_path, fri });
        }
        if r.pos != bytes.len() {
            return Err(VerifyError::MalformedProof);
        }
        Ok(StarkProof {
            trace_root,
            comp_root,
            ood_trace_z,
            ood_trace_gz,
            ood_comp_z,
            fri_roots,
            fri_final,
            pow_nonce,
            queries,
        })
    }

    /// Size of the canonical encoding in bytes.
    pub fn size_in_bytes(&self) -> usize {
        self.to_bytes().len()
    }
}

// ---------------------------------------------------------------------------------
// Convenience API for the flagship statements
// ---------------------------------------------------------------------------------

/// Prove knowledge of a Rescue-Prime preimage. Returns the public digest and the proof.
pub fn prove_rescue_preimage(
    preimage: &[Fp; PREIMAGE_LEN],
    params: &StarkParams,
    seed: &[u8; 32],
) -> Result<(Digest, StarkProof), Error> {
    let digest = RescuePreimageAir::digest_of(preimage);
    let air = RescuePreimageAir::new(digest);
    let trace = RescuePreimageAir::build_trace(preimage);
    let proof = prove(&air, &trace, params, seed)?;
    Ok((digest, proof))
}

/// Verify a Rescue-Prime preimage proof against a public digest.
pub fn verify_rescue_preimage(digest: &Digest, proof: &StarkProof, params: &StarkParams) -> Result<(), VerifyError> {
    verify(&RescuePreimageAir::new(*digest), proof, params)
}

/// Prove knowledge of `w` with `H^k(w) = digest` (`k` a power of two).
pub fn prove_hash_chain(
    w: &[Fp; PREIMAGE_LEN],
    k: usize,
    params: &StarkParams,
    seed: &[u8; 32],
) -> Result<(Digest, StarkProof), Error> {
    if !k.is_power_of_two() {
        return Err(Error::InvalidWitness);
    }
    let digest = HashChainAir::digest_of(w, k);
    let air = HashChainAir::new(k, digest);
    let proof = prove(&air, &HashChainAir::build_trace(w, k), params, seed)?;
    Ok((digest, proof))
}

/// Verify a hash-chain proof.
pub fn verify_hash_chain(
    k: usize,
    digest: &Digest,
    proof: &StarkProof,
    params: &StarkParams,
) -> Result<(), VerifyError> {
    if !k.is_power_of_two() {
        return Err(VerifyError::InvalidParameters);
    }
    verify(&HashChainAir::new(k, *digest), proof, params)
}
