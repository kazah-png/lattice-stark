//! Rescue-Prime Merkle trees with a constant-time authentication-path verifier.
//!
//! Leaves are `RescuePrime::hash_elements(values)`; internal nodes use the
//! domain-separated 2-to-1 compression `RescuePrime::merge`. The verifier orders each
//! (current, sibling) pair with a masked conditional swap instead of a branch on the
//! index bit, and compares the recomputed root with a constant-time equality.

use crate::ct::{conditional_swap, ct_eq_u64, Choice};
use crate::hash::rescue_prime::{Digest, RescuePrime, DIGEST_SIZE};
use crate::stark::field::Fp;
use alloc::collections::BTreeMap;
use alloc::vec;
use alloc::vec::Vec;

/// Hash a leaf (a row of field elements).
pub fn hash_leaf(values: &[Fp]) -> Digest {
    RescuePrime::hash_elements(values)
}

/// A complete binary Merkle tree over `2^k` leaves, stored as a heap
/// (`nodes[1]` is the root, `nodes[L + i]` is leaf `i`).
#[derive(Clone, Debug)]
pub struct MerkleTree {
    nodes: Vec<Digest>,
    num_leaves: usize,
}

impl MerkleTree {
    /// Build from leaf digests (count must be a power of two ≥ 2).
    pub fn new(leaves: Vec<Digest>) -> Self {
        let n = leaves.len();
        assert!(n >= 2 && n.is_power_of_two(), "Merkle tree needs 2^k ≥ 2 leaves");
        let mut nodes = vec![[Fp::ZERO; DIGEST_SIZE]; 2 * n];
        nodes[n..].copy_from_slice(&leaves);
        for i in (1..n).rev() {
            nodes[i] = RescuePrime::merge(&nodes[2 * i], &nodes[2 * i + 1]);
        }
        MerkleTree { nodes, num_leaves: n }
    }

    /// The root commitment.
    pub fn root(&self) -> Digest {
        self.nodes[1]
    }

    /// Number of leaves.
    pub fn num_leaves(&self) -> usize {
        self.num_leaves
    }

    /// Depth (= authentication-path length).
    pub fn depth(&self) -> usize {
        self.num_leaves.trailing_zeros() as usize
    }

    /// Authentication path for leaf `index` (siblings bottom-up).
    pub fn prove(&self, index: usize) -> Vec<Digest> {
        assert!(index < self.num_leaves);
        let mut path = Vec::with_capacity(self.depth());
        let mut i = index + self.num_leaves;
        while i > 1 {
            path.push(self.nodes[i ^ 1]);
            i >>= 1;
        }
        path
    }
}

fn digest_to_u64(d: &Digest) -> [u64; DIGEST_SIZE] {
    [d[0].as_u64(), d[1].as_u64(), d[2].as_u64(), d[3].as_u64()]
}

fn u64_to_digest(v: &[u64; DIGEST_SIZE]) -> Digest {
    [Fp::from_canonical(v[0]), Fp::from_canonical(v[1]), Fp::from_canonical(v[2]), Fp::from_canonical(v[3])]
}

/// Recompute the root from a leaf digest and its path without index-dependent branches.
pub fn compute_root(index: usize, leaf: &Digest, path: &[Digest]) -> Digest {
    let mut cur = *leaf;
    let mut idx = index as u64;
    for sib in path {
        let mut left = digest_to_u64(&cur);
        let mut right = digest_to_u64(sib);
        // If the current node is a right child (bit = 1), swap so it ends up on the right.
        conditional_swap(&mut left, &mut right, Choice::from_u8((idx & 1) as u8));
        cur = RescuePrime::merge(&u64_to_digest(&left), &u64_to_digest(&right));
        idx >>= 1;
    }
    cur
}

/// Constant-time Merkle authentication: `true` iff `path` proves `leaf` at `index`
/// under `root` and the path has the expected `depth`.
pub fn verify_path(root: &Digest, index: usize, leaf: &Digest, path: &[Digest], depth: usize) -> bool {
    if path.len() != depth || (index >> depth) != 0 {
        return false; // shape is public
    }
    digests_eq(&compute_root(index, leaf, path), root)
}

/// Verifier for many authentication paths against the same root.
///
/// Every node (and every sibling) that has been authenticated up to the root is
/// memoised by `(level, index)`. When a later path reaches an already-authenticated
/// position it stops hashing: it is accepted iff its recomputed node equals the
/// authenticated one **and** every remaining sibling it carries equals the
/// authenticated sibling at that position. The second condition is not needed for
/// soundness (the node is already bound to the root) but makes proofs
/// non-malleable: any modified sibling is rejected exactly as by [`verify_path`].
/// For `Q` random queries this removes the shared upper levels of the tree from the
/// verifier's work. Only public data (query positions) influences the timing.
#[derive(Clone, Debug)]
pub struct BatchVerifier {
    root: Digest,
    depth: usize,
    verified: BTreeMap<(usize, usize), Digest>,
}

impl BatchVerifier {
    /// New batch verifier for a tree of the given depth.
    pub fn new(root: Digest, depth: usize) -> Self {
        BatchVerifier { root, depth, verified: BTreeMap::new() }
    }

    /// Verify one path (same semantics as [`verify_path`]).
    pub fn verify(&mut self, index: usize, leaf: &Digest, path: &[Digest]) -> bool {
        if path.len() != self.depth || (index >> self.depth) != 0 {
            return false;
        }
        let mut trail: Vec<((usize, usize), Digest)> = Vec::with_capacity(2 * self.depth + 1);
        let mut cur = *leaf;
        let mut idx = index;
        for level in 0..=self.depth {
            if let Some(known) = self.verified.get(&(level, idx)) {
                if !digests_eq(known, &cur) {
                    return false;
                }
                // Remaining siblings must equal the authenticated ones.
                for l in level..self.depth {
                    let pos = (l, (idx >> (l - level)) ^ 1);
                    match self.verified.get(&pos) {
                        Some(s) if digests_eq(s, &path[l]) => {}
                        _ => return false,
                    }
                }
                self.verified.extend(trail);
                return true;
            }
            trail.push(((level, idx), cur));
            if level == self.depth {
                break;
            }
            trail.push(((level, idx ^ 1), path[level]));
            let mut left = digest_to_u64(&cur);
            let mut right = digest_to_u64(&path[level]);
            conditional_swap(&mut left, &mut right, Choice::from_u8((idx & 1) as u8));
            cur = RescuePrime::merge(&u64_to_digest(&left), &u64_to_digest(&right));
            idx >>= 1;
        }
        let ok = digests_eq(&cur, &self.root);
        if ok {
            self.verified.extend(trail);
        }
        ok
    }
}

fn digests_eq(a: &Digest, b: &Digest) -> bool {
    let mut eq = Choice::TRUE;
    for k in 0..DIGEST_SIZE {
        eq = eq & ct_eq_u64(a[k].as_u64(), b[k].as_u64());
    }
    eq.unwrap_u8() == 1
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn paths_verify_and_tampering_fails() {
        let leaves: Vec<Digest> = (0..16u64).map(|i| hash_leaf(&[Fp::new(i), Fp::new(i * i)])).collect();
        let t = MerkleTree::new(leaves.clone());
        for i in 0..16 {
            let p = t.prove(i);
            assert!(verify_path(&t.root(), i, &leaves[i], &p, 4));
            assert!(!verify_path(&t.root(), i ^ 1, &leaves[i], &p, 4));
            let mut bad = p.clone();
            bad[2][1] += Fp::ONE;
            assert!(!verify_path(&t.root(), i, &leaves[i], &bad, 4));
        }
    }

    #[test]
    fn batch_verifier_matches_single_and_rejects_forgeries() {
        let leaves: Vec<Digest> = (0..32u64).map(|i| hash_leaf(&[Fp::new(i)])).collect();
        let t = MerkleTree::new(leaves.clone());
        let mut bv = BatchVerifier::new(t.root(), 5);
        for &i in &[3usize, 4, 3, 31, 0, 17, 16] {
            assert!(bv.verify(i, &leaves[i], &t.prove(i)));
        }
        // A wrong leaf at an already-authenticated position is rejected.
        assert!(!bv.verify(3, &leaves[5], &t.prove(3)));
        // A forged sibling for a fresh leaf is rejected even though upper nodes are cached.
        let mut p = t.prove(2);
        p[0][0] += Fp::ONE;
        assert!(!bv.verify(2, &leaves[2], &p));
        // A forged *upper* sibling on an otherwise cached path is rejected (non-malleability).
        for lvl in 0..5 {
            let mut p = t.prove(4);
            p[lvl][1] += Fp::ONE;
            assert!(!bv.verify(4, &leaves[4], &p), "level {lvl}");
        }
        // ...and the honest one is then accepted.
        assert!(bv.verify(2, &leaves[2], &t.prove(2)));
    }
}
