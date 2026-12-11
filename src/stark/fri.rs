//! FRI — Fast Reed–Solomon Interactive Oracle Proof of Proximity — over `F_{p²}`.
//!
//! Given evaluations of `f⁽⁰⁾` (values in `F_{p²}`) on the coset `D₀ = s·⟨ω⟩ ⊂ F_p`
//! (`|D₀| = M`), the prover repeatedly splits `f = f_E(X²) + X·f_O(X²)` and folds with
//! a verifier challenge `β_i ∈ F_{p²}`:
//!
//! `f⁽ⁱ⁺¹⁾(x²) = f_E(x²) + β_i·f_O(x²) = (f(x) + f(−x))/2 + β_i·(f(x) − f(−x))/(2x)`.
//!
//! Equivalently, the three points `(x, f(x))`, `(−x, f(−x))` and `(β_i, f⁽ⁱ⁺¹⁾(x²))`
//! are **collinear** — this is the check the verifier performs for every query and
//! every layer. Each fold halves both the domain (`D_{i+1} = D_i²`) and the degree
//! bound; after `log₂(N)` folds a degree-`< N` polynomial becomes a constant, which the
//! prover sends in the clear.
//!
//! Layer `0` is never committed: its values are recomputed by the verifier from the
//! trace/composition openings (DEEP composition). Committed layers store the pair
//! `(f(x), f(−x))` (4 base-field elements) in a single Merkle leaf so each query needs
//! one path per layer.

use super::extension::Fp2;
use super::field::{FieldElement, Fp};
use super::merkle::{hash_leaf, BatchVerifier, MerkleTree};
use super::transcript::Transcript;
use super::VerifyError;
use crate::hash::rescue_prime::Digest;
use alloc::vec::Vec;

/// Opening of one committed FRI layer at one query position.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FriLayerOpening {
    /// `(f(y), f(−y))` for the queried pair.
    pub values: [Fp2; 2],
    /// Merkle authentication path.
    pub path: Vec<Digest>,
}

/// Merkle leaf of a committed pair.
pub fn pair_leaf(a: Fp2, b: Fp2) -> Digest {
    hash_leaf(&[a.0, a.1, b.0, b.1])
}

/// One fold: the line through `(x, f(x))` and `(−x, f(−x))` evaluated at `β`.
#[inline]
pub fn fold_pair(f_x: Fp2, f_neg_x: Fp2, x_inv: Fp, beta: Fp2, two_inv: Fp) -> Fp2 {
    let even = (f_x + f_neg_x).mul_base(two_inv);
    let odd = (f_x - f_neg_x).mul_base(two_inv * x_inv);
    even + beta * odd
}

struct Layer {
    evals: Vec<Fp2>,
    tree: MerkleTree,
}

/// Prover state after the commit phase.
pub struct FriProver {
    layers: Vec<Layer>,
    /// Committed layer roots (layers `1 .. num_folds`).
    pub roots: Vec<Digest>,
    /// The final constant `f⁽ᴸ⁾`.
    pub final_value: Fp2,
}

fn pair_leaves(evals: &[Fp2]) -> Vec<Digest> {
    let half = evals.len() / 2;
    (0..half).map(|i| pair_leaf(evals[i], evals[i + half])).collect()
}

impl FriProver {
    /// Commit phase: fold `num_folds` times, committing to every intermediate layer and
    /// absorbing each root before drawing the next challenge.
    pub fn commit(evals0: Vec<Fp2>, shift: Fp, num_folds: usize, transcript: &mut Transcript) -> Self {
        let two_inv = Fp::TWO.inverse();
        let mut cur = evals0;
        let mut cur_shift = shift;
        let mut layers = Vec::new();
        let mut roots = Vec::new();
        let mut final_value = Fp2::ZERO;
        for k in 0..num_folds {
            let beta = transcript.challenge_ext();
            let m = cur.len();
            let half = m / 2;
            let omega_inv = Fp::root_of_unity(m.trailing_zeros()).inverse();
            let mut x_inv = cur_shift.inverse();
            let mut next = Vec::with_capacity(half);
            for i in 0..half {
                next.push(fold_pair(cur[i], cur[i + half], x_inv, beta, two_inv));
                x_inv *= omega_inv;
            }
            cur_shift = cur_shift.square();
            if k + 1 < num_folds {
                let tree = MerkleTree::new(pair_leaves(&next));
                transcript.absorb_digest(&tree.root());
                roots.push(tree.root());
                layers.push(Layer { evals: next.clone(), tree });
            } else {
                // Degree < 1: every entry equals the constant term.
                final_value = next[0];
                transcript.absorb_ext(&[final_value]);
            }
            cur = next;
        }
        FriProver { layers, roots, final_value }
    }

    /// Openings for a query at layer-0 pair index `idx0 ∈ [0, M/2)`.
    pub fn open(&self, idx0: usize) -> Vec<FriLayerOpening> {
        let mut out = Vec::with_capacity(self.layers.len());
        let mut idx = idx0;
        for layer in &self.layers {
            let half = layer.evals.len() / 2;
            idx %= half;
            out.push(FriLayerOpening {
                values: [layer.evals[idx], layer.evals[idx + half]],
                path: layer.tree.prove(idx),
            });
        }
        out
    }
}

/// Verifier-side FRI state: replayed challenges and one batch Merkle verifier per
/// committed layer.
pub struct FriChallenges {
    /// Folding challenges `β_0 … β_{L-1}`.
    pub betas: Vec<Fp2>,
    layer_verifiers: Vec<BatchVerifier>,
}

/// Replay the commit phase on the verifier's transcript. `m` is the size of layer 0.
///
/// The caller must ensure `roots.len() + 1 == num_folds`.
pub fn replay_commit(
    roots: &[Digest],
    final_value: Fp2,
    num_folds: usize,
    m: usize,
    transcript: &mut Transcript,
) -> FriChallenges {
    let mut betas = Vec::with_capacity(num_folds);
    let mut layer_verifiers = Vec::with_capacity(roots.len());
    for k in 0..num_folds {
        betas.push(transcript.challenge_ext());
        if k + 1 < num_folds {
            transcript.absorb_digest(&roots[k]);
            // Layer k+1 has m / 2^(k+1) values stored as m / 2^(k+2) pair-leaves.
            let leaves = m >> (k + 2);
            layer_verifiers.push(BatchVerifier::new(roots[k], leaves.trailing_zeros() as usize));
        } else {
            transcript.absorb_ext(&[final_value]);
        }
    }
    FriChallenges { betas, layer_verifiers }
}

/// Verify one query through all FRI layers.
///
/// * `m` — size of layer 0 (`M`), `shift` — its coset offset,
/// * `idx0` — queried pair index in `[0, M/2)`,
/// * `pair0` — `(f⁽⁰⁾(x), f⁽⁰⁾(−x))` recomputed by the caller (DEEP composition).
pub fn verify_query(
    ch: &mut FriChallenges,
    final_value: Fp2,
    m: usize,
    shift: Fp,
    idx0: usize,
    pair0: [Fp2; 2],
    openings: &[FriLayerOpening],
) -> Result<(), VerifyError> {
    let num_folds = ch.betas.len();
    if openings.len() + 1 != num_folds || ch.layer_verifiers.len() + 1 != num_folds {
        return Err(VerifyError::MalformedProof);
    }
    let two_inv = Fp::TWO.inverse();
    let mut size = m;
    let mut shift_k = shift;
    let mut idx = idx0;
    let mut pair = pair0;
    for k in 0..num_folds {
        let half = size / 2;
        // x = shift_k · ω_k^idx ;  x^{-1} = shift_k^{-1} · ω_k^{-idx}
        let omega_inv = Fp::root_of_unity(size.trailing_zeros()).inverse();
        let x_inv = shift_k.inverse() * omega_inv.pow(idx as u64);
        let folded = fold_pair(pair[0], pair[1], x_inv, ch.betas[k], two_inv);
        if k + 1 < num_folds {
            let next_half = half / 2;
            let next_idx = idx % next_half;
            let op = &openings[k];
            let leaf = pair_leaf(op.values[0], op.values[1]);
            if !ch.layer_verifiers[k].verify(next_idx, &leaf, &op.path) {
                return Err(VerifyError::FriMerkle(k + 1));
            }
            let expected = if idx < next_half { op.values[0] } else { op.values[1] };
            if folded != expected {
                return Err(VerifyError::FriFolding(k + 1));
            }
            pair = op.values;
            idx = next_idx;
        } else if folded != final_value {
            return Err(VerifyError::FriFinal);
        }
        size = half;
        shift_k = shift_k.square();
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::stark::field::{coset_lde, GENERATOR};

    /// Evaluations of `c0(X) + u·c1(X)` on the coset.
    fn ext_lde(c0: &[Fp], c1: &[Fp], m: usize) -> Vec<Fp2> {
        let a = coset_lde(c0, GENERATOR, m);
        let b = coset_lde(c1, GENERATOR, m);
        a.into_iter().zip(b).map(|(x, y)| Fp2(x, y)).collect()
    }

    fn run(evals: &[Fp2], m: usize, num_folds: usize) -> Result<(), VerifyError> {
        let mut tp = Transcript::new(b"fri-test");
        let prover = FriProver::commit(evals.to_vec(), GENERATOR, num_folds, &mut tp);
        let mut tv = Transcript::new(b"fri-test");
        let mut ch = replay_commit(&prover.roots, prover.final_value, num_folds, m, &mut tv);
        for q in [0usize, 3, m / 2 - 1, 17 % (m / 2)] {
            let ops = prover.open(q);
            verify_query(&mut ch, prover.final_value, m, GENERATOR, q, [evals[q], evals[q + m / 2]], &ops)?;
        }
        Ok(())
    }

    #[test]
    fn low_degree_passes_high_degree_fails() {
        let c0: Vec<Fp> = (0..16u64).map(|i| Fp::new(i * 7 + 1)).collect();
        let c1: Vec<Fp> = (0..16u64).map(|i| Fp::new(i * i + 5)).collect();
        assert!(run(&ext_lde(&c0, &c1, 128), 128, 4).is_ok());
        // Degree-16 imaginary part: after 4 folds it is not constant.
        let mut hi = c1.clone();
        hi.push(Fp::new(5));
        assert!(run(&ext_lde(&c0, &hi, 128), 128, 4).is_err());
    }
}
