//! End-to-end zk-STARK prover and verifier (DEEP-ALI + FRI, Fiat–Shamir).
//!
//! ## Protocol
//!
//! Let `n` be the trace length, `w` its width, `d` the transition degree, `ρ⁻¹` the
//! blowup, `Q` the number of queries and `H = ⟨g⟩` the trace domain.
//!
//! 1. **Trace commitment.** Each column is interpolated over `H`. In zero-knowledge
//!    mode it is randomised as `t̃_j = t_j + Z_H·r_j` with `Z_H = X^n − 1` and a random
//!    `r_j` of degree `< N − n`, where `N = 2^⌈log₂(n + 2Q + 2)⌉`. `t̃_j` agrees with the
//!    trace on `H` but any `2Q + 2` evaluations outside `H` are uniformly random.
//!    The columns are low-degree-extended to `D = s·⟨ω⟩`, `|D| = M = ρ⁻¹·N`, and the
//!    rows `(x, −x)` are Merkle-committed together.
//! 2. **Constraint composition (ALI).** With transcript challenges `α_k, β_b`:
//!    `C(X) = Σ_k α_k P_k(t̃(X), t̃(gX)) · (X − g^{n−1})/(X^n − 1) + Σ_b β_b (t̃_{c_b}(X) − v_b)/(X − g^{r_b})`.
//!    `C` is a polynomial of degree `< d·N` iff every constraint holds on the trace.
//!    It is split as `C(X) = Σ_{i<d} X^{iN}·H_i(X)` with `deg H_i < N`; the `H_i` (and in
//!    ZK mode a random mask `R`, `deg R < N`) are extended to `D` and committed.
//! 3. **DEEP.** An out-of-domain point `z` is drawn; the prover sends `t̃_j(z)`,
//!    `t̃_j(gz)`, `H_i(z)`. The verifier checks `C(z) = Σ z^{iN} H_i(z)` using the AIR.
//! 4. **DEEP composition + FRI.** With fresh challenges `γ`,
//!    `f(X) = Σ_j γ_j (t̃_j(X) − t̃_j(z))/(X − z) + γ'_j (t̃_j(X) − t̃_j(gz))/(X − gz)
//!          + Σ_i γ''_i (H_i(X) − H_i(z))/(X − z) + γ_R·R(X)`
//!    has degree `< N` iff all openings are honest; FRI proves this.
//! 5. **Queries.** `Q` positions are drawn; for each, the trace/composition rows at
//!    `±x` are opened, `f(±x)` recomputed, and the FRI folding chain checked.

use super::air::{Air, RescuePreimageAir, Trace, PREIMAGE_LEN};
use super::field::{batch_inverse, coset_interpolate, coset_lde, ifft, Fp, GENERATOR};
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
}

impl Default for StarkParams {
    fn default() -> Self {
        StarkParams { blowup: 8, num_queries: 32, zero_knowledge: true }
    }
}

impl StarkParams {
    /// Conjectured soundness of the FRI query phase in bits, `Q · log₂(1/ρ)`
    /// (ethSTARK / "toy problem" conjecture). See [`estimated_security_bits`] for the
    /// end-to-end figure, which is also limited by the field size.
    pub fn conjectured_security_bits(&self) -> u32 {
        (self.num_queries as u32) * self.blowup.trailing_zeros()
    }
}

/// End-to-end conjectured soundness in bits for `air` under `params`:
/// `min(Q·log₂ ρ⁻¹, 64 − ⌈log₂(d·N + M)⌉)`.
///
/// The second term bounds the DEEP-ALI and FRI commit-phase errors
/// (`≈ (d·N + M)/|F|`) because all challenges are drawn from the 64-bit base field;
/// a quadratic extension field would lift it above 100 bits.
pub fn estimated_security_bits<A: Air>(air: &A, params: &StarkParams) -> u32 {
    let Ok(lay) = layout(air, params) else {
        return 0;
    };
    let degree_mass = (lay.segments * lay.big_n + lay.m) as u64;
    let field_bits = 64 - (64 - (degree_mass - 1).leading_zeros());
    params.conjectured_security_bits().min(field_bits)
}

/// Openings for one query.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct QueryProof {
    /// Trace rows at `x` then at `−x` (`2w` values).
    pub trace_values: Vec<Fp>,
    /// Merkle path in the trace tree.
    pub trace_path: Vec<Digest>,
    /// Composition columns at `x` then at `−x`.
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
    pub ood_trace_z: Vec<Fp>,
    /// `t̃_j(gz)`.
    pub ood_trace_gz: Vec<Fp>,
    /// `H_i(z)`.
    pub ood_comp_z: Vec<Fp>,
    /// FRI layer commitments.
    pub fri_roots: Vec<Digest>,
    /// Final FRI constant.
    pub fri_final: Fp,
    /// Query openings.
    pub queries: Vec<QueryProof>,
}

impl StarkProof {
    /// Serialized size in bytes (8 bytes per field element).
    pub fn size_in_bytes(&self) -> usize {
        let d = 4;
        let mut e = 2 * d + self.ood_trace_z.len() + self.ood_trace_gz.len() + self.ood_comp_z.len();
        e += self.fri_roots.len() * d + 1;
        for q in &self.queries {
            e += q.trace_values.len() + q.comp_values.len() + (q.trace_path.len() + q.comp_path.len()) * d;
            for o in &q.fri {
                e += 2 + o.path.len() * d;
            }
        }
        8 * e
    }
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
    comp_cols: usize,
    num_folds: usize,
    zk: bool,
}

fn layout<A: Air>(air: &A, p: &StarkParams) -> Result<Layout, VerifyError> {
    let n = air.trace_length();
    let d = air.transition_degree().max(1);
    if n < 2 || !n.is_power_of_two() || !p.blowup.is_power_of_two() || p.blowup < d.max(2) || p.num_queries == 0 {
        return Err(VerifyError::InvalidParameters);
    }
    let hiding = if p.zero_knowledge { 2 * p.num_queries + 2 } else { 0 };
    let big_n = (n + hiding).next_power_of_two();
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
        comp_cols: d + p.zero_knowledge as usize,
        num_folds: big_n.trailing_zeros() as usize,
        zk: p.zero_knowledge,
    })
}

fn init_transcript<A: Air>(air: &A, p: &StarkParams, lay: &Layout) -> Transcript {
    let mut t = Transcript::new(b"LATTICE-STARK/zk-STARK/DEEP-ALI-FRI/v1");
    t.absorb_digest(&RescuePrime::hash_bytes(air.label()));
    for v in [lay.n, lay.w, lay.segments, p.blowup, p.num_queries, p.zero_knowledge as usize] {
        t.absorb_u64(v as u64);
    }
    let pi = air.public_inputs();
    t.absorb_u64(pi.len() as u64);
    t.absorb(&pi);
    t
}

/// Draw the out-of-domain point: `z ∉ H`, `z ∉ D`, `gz ∉ D`.
fn draw_ood(t: &mut Transcript, lay: &Layout) -> Fp {
    let s_inv = lay.shift.inverse();
    loop {
        let z = t.challenge();
        let ok = z.pow(lay.n as u64) != Fp::ONE
            && (z * s_inv).pow(lay.m as u64) != Fp::ONE
            && (lay.g * z * s_inv).pow(lay.m as u64) != Fp::ONE;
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
    let (n, big_n, m) = (lay.n, lay.big_n, lay.m);
    let half = m / 2;
    let mut seed_material = [0u8; 64];
    seed_material[..32].copy_from_slice(seed);
    seed_material[32..].copy_from_slice(b"LATTICE-STARK/zk-randomness/v1\0\0");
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

    // ---- 2. Composition polynomial ----------------------------------------------
    let ntc = air.num_transition_constraints();
    let bcs = air.boundary_constraints();
    let alphas = tr.challenges(ntc);
    let betas = tr.challenges(bcs.len());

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

    let step = m / n; // index offset of g·x in D
    let mut comp_evals = vec![Fp::ZERO; m];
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
        let mut acc = Fp::ZERO;
        for k in 0..ntc {
            acc += alphas[k] * tvals[k];
        }
        let mut val = acc * (xs[i] - g_last) * zt_den[i];
        for (b, bc) in bcs.iter().enumerate() {
            let ri = boundary_rows.iter().position(|&r| r == bc.row).unwrap_or(0);
            val += betas[b] * (trace_lde[bc.column][i] - bc.value) * boundary_inv[ri][i];
        }
        comp_evals[i] = val;
    }
    let comp_coeffs = coset_interpolate(&comp_evals, lay.shift);
    let mut comp_cols_coeffs: Vec<Vec<Fp>> =
        (0..lay.segments).map(|s| comp_coeffs[s * big_n..(s + 1) * big_n].to_vec()).collect();
    if lay.zk {
        comp_cols_coeffs.push((0..big_n).map(|_| rand_fp()).collect());
    }
    let comp_lde: Vec<Vec<Fp>> = comp_cols_coeffs.iter().map(|c| coset_lde(c, lay.shift, m)).collect();
    let comp_tree = MerkleTree::new((0..half).map(|i| hash_leaf(&row_leaf(&comp_lde, i, half))).collect());
    tr.absorb_digest(&comp_tree.root());

    // ---- 3. Out-of-domain sampling ----------------------------------------------
    let z = draw_ood(&mut tr, &lay);
    let gz = lay.g * z;
    let ood_trace_z: Vec<Fp> = trace_coeffs.iter().map(|c| eval(c, z)).collect();
    let ood_trace_gz: Vec<Fp> = trace_coeffs.iter().map(|c| eval(c, gz)).collect();
    let ood_comp_z: Vec<Fp> = comp_cols_coeffs[..lay.segments].iter().map(|c| eval(c, z)).collect();
    tr.absorb(&ood_trace_z);
    tr.absorb(&ood_trace_gz);
    tr.absorb(&ood_comp_z);

    // ---- 4. DEEP composition polynomial -----------------------------------------
    let gamma_t = tr.challenges(2 * lay.w);
    let gamma_c = tr.challenges(lay.segments);
    let gamma_r = if lay.zk { tr.challenge() } else { Fp::ZERO };
    let inv_xz = batch_inverse(&xs.iter().map(|&x| x - z).collect::<Vec<_>>());
    let inv_xgz = batch_inverse(&xs.iter().map(|&x| x - gz).collect::<Vec<_>>());
    let mut deep = vec![Fp::ZERO; m];
    for i in 0..m {
        let mut a = Fp::ZERO;
        let mut b = Fp::ZERO;
        for c in 0..lay.w {
            a += gamma_t[2 * c] * (trace_lde[c][i] - ood_trace_z[c]);
            b += gamma_t[2 * c + 1] * (trace_lde[c][i] - ood_trace_gz[c]);
        }
        for s in 0..lay.segments {
            a += gamma_c[s] * (comp_lde[s][i] - ood_comp_z[s]);
        }
        let mut v = a * inv_xz[i] + b * inv_xgz[i];
        if lay.zk {
            v += gamma_r * comp_lde[lay.segments][i];
        }
        deep[i] = v;
    }

    // ---- 5. FRI ------------------------------------------------------------------
    let fri = FriProver::commit(deep, lay.shift, lay.num_folds, &mut tr);

    // ---- 6. Queries --------------------------------------------------------------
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
        queries,
    })
}

/// Verify a proof for `air`.
pub fn verify<A: Air>(air: &A, proof: &StarkProof, params: &StarkParams) -> Result<(), VerifyError> {
    let lay = layout(air, params)?;
    let (n, big_n, m) = (lay.n, lay.big_n, lay.m);
    let half = m / 2;
    let depth = half.trailing_zeros() as usize;

    // ---- Shape checks (all public) ------------------------------------------------
    if proof.ood_trace_z.len() != lay.w
        || proof.ood_trace_gz.len() != lay.w
        || proof.ood_comp_z.len() != lay.segments
        || proof.fri_roots.len() + 1 != lay.num_folds
        || proof.queries.len() != params.num_queries
    {
        return Err(VerifyError::MalformedProof);
    }
    for q in &proof.queries {
        if q.trace_values.len() != 2 * lay.w
            || q.comp_values.len() != 2 * lay.comp_cols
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
    let alphas = tr.challenges(ntc);
    let betas = tr.challenges(bcs.len());
    tr.absorb_digest(&proof.comp_root);
    let z = draw_ood(&mut tr, &lay);
    let gz = lay.g * z;
    tr.absorb(&proof.ood_trace_z);
    tr.absorb(&proof.ood_trace_gz);
    tr.absorb(&proof.ood_comp_z);

    // ---- DEEP-ALI consistency check at z ---------------------------------------------
    let periodic_z: Vec<Fp> = air.periodic_columns().iter().map(|c| barycentric_eval(c, lay.g, z)).collect();
    let mut tvals = vec![Fp::ZERO; ntc];
    air.evaluate_transition(&proof.ood_trace_z, &proof.ood_trace_gz, &periodic_z, &mut tvals);
    let g_last = lay.g.pow((n - 1) as u64);
    let zt = (z - g_last) * (z.pow(n as u64) - Fp::ONE).inverse();
    let mut c_z = Fp::ZERO;
    for k in 0..ntc {
        c_z += alphas[k] * tvals[k] * zt;
    }
    for (b, bc) in bcs.iter().enumerate() {
        if bc.column >= lay.w || bc.row >= n {
            return Err(VerifyError::InvalidParameters);
        }
        c_z += betas[b] * (proof.ood_trace_z[bc.column] - bc.value) * (z - lay.g.pow(bc.row as u64)).inverse();
    }
    let z_n = z.pow(big_n as u64);
    let mut h_z = Fp::ZERO;
    let mut zp = Fp::ONE;
    for s in 0..lay.segments {
        h_z += zp * proof.ood_comp_z[s];
        zp *= z_n;
    }
    if c_z != h_z {
        return Err(VerifyError::ConstraintMismatch);
    }

    // ---- DEEP coefficients, FRI challenges, query positions --------------------------
    let gamma_t = tr.challenges(2 * lay.w);
    let gamma_c = tr.challenges(lay.segments);
    let gamma_r = if lay.zk { tr.challenge() } else { Fp::ZERO };
    let mut fri_ch = replay_commit(&proof.fri_roots, proof.fri_final, lay.num_folds, m, &mut tr);

    // ---- Query phase ----------------------------------------------------------------
    let mut trace_bv = BatchVerifier::new(proof.trace_root, depth);
    let mut comp_bv = BatchVerifier::new(proof.comp_root, depth);
    for q in &proof.queries {
        let idx = tr.challenge_index(half);
        if !trace_bv.verify(idx, &hash_leaf(&q.trace_values), &q.trace_path) {
            return Err(VerifyError::TraceMerkle);
        }
        if !comp_bv.verify(idx, &hash_leaf(&q.comp_values), &q.comp_path) {
            return Err(VerifyError::CompositionMerkle);
        }
        let x = lay.shift * lay.omega.pow(idx as u64);
        let mut pair = [Fp::ZERO; 2];
        for (side, pt) in [x, -x].into_iter().enumerate() {
            let tv = &q.trace_values[side * lay.w..(side + 1) * lay.w];
            let cv = &q.comp_values[side * lay.comp_cols..(side + 1) * lay.comp_cols];
            let mut a = Fp::ZERO;
            let mut b = Fp::ZERO;
            for c in 0..lay.w {
                a += gamma_t[2 * c] * (tv[c] - proof.ood_trace_z[c]);
                b += gamma_t[2 * c + 1] * (tv[c] - proof.ood_trace_gz[c]);
            }
            for s in 0..lay.segments {
                a += gamma_c[s] * (cv[s] - proof.ood_comp_z[s]);
            }
            let mut v = a * (pt - z).inverse() + b * (pt - gz).inverse();
            if lay.zk {
                v += gamma_r * cv[lay.segments];
            }
            pair[side] = v;
        }
        verify_query(&mut fri_ch, proof.fri_final, m, lay.shift, idx, pair, &q.fri)?;
    }
    Ok(())
}

// ---------------------------------------------------------------------------------
// Convenience API for the flagship statement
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
