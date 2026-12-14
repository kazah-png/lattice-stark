//! Anonymous group membership with nullifiers (Semaphore-style) as a zk-STARK.
//!
//! **Statement.** For public `(depth, root, topic, nullifier, message)`:
//!
//! > I know a secret `w ∈ F_p^4` and a leaf index `i < 2^depth` such that
//! > `leaf = H(w)` sits at position `i` of the Rescue-Prime Merkle tree with root
//! > `root`, and `nullifier = merge(w, topic)`.
//!
//! `H = RescuePrime::hash_elements` (one permutation for 4 elements) and
//! `merge = RescuePrime::merge` (the 2-to-1 compression of [`MerkleTree`]), so group
//! trees are built with the ordinary [`MerkleTree`] over identity commitments `H(w)`.
//! The proof reveals neither `w` nor `i`. The nullifier is a deterministic function
//! of `(w, topic)`: a member can signal at most once per topic without being linkable
//! across topics. `message` is only absorbed into the Fiat–Shamir transcript, which
//! turns the proof into a *signature of knowledge* on the message.
//!
//! ## Trace (17 columns, `n = 2^⌈log₂ 8(d+2)⌉` rows)
//!
//! | columns | content |
//! |---|---|
//! | `0..12`  | Rescue-Prime state |
//! | `12..16` | `aux`: `w` in block 0, the Merkle sibling on link rows |
//! | `16`     | path bit on link rows (1 = current node is a right child) |
//!
//! Permutation blocks of 8 rows (input state + 7 rounds):
//!
//! * block 0: `merge(w, topic)` — input `[0,1,0,0 | w | topic]`, output lanes 4..8 = nullifier;
//! * block 1: `H(w)` — input `[4,0,0,0 | w | 1,0,0,0]`, output = leaf;
//! * blocks `2..=d+1`: `merge(left, right)` up the tree, output of block `d+1` = root.
//!
//! Padding rows are zero and unconstrained.
//!
//! ## Constraints (21, degree 8)
//!
//! With public selector columns `s_round`, `s_first`, `s_b0`, `s_link0`, `s_linkm`
//! and `c = cur[4..8]` (digest lanes):
//!
//! * `s_round·Round_i + s_link0·(next_i − SpongeIn(aux)_i) + s_linkm·(next_i − MergeIn_i)`
//!   with `MergeIn = [0,1,0,0 | c + b(aux − c) | aux + b(c − aux)]` (12 constraints);
//! * `s_first·(aux − cur[4..8])` — `aux` holds the same `w` as the nullifier block (4);
//! * `s_b0·(next.aux − aux)` — `aux` is constant through block 0 (4);
//! * `s_linkm·b·(b − 1)` — path bits are boolean (1).
//!
//! Boundary: row 0 lanes `0..4 = [0,1,0,0]`, lanes `8..12 = topic`; row 7 lanes `4..8 =
//! nullifier`; row `8(d+1)+7` lanes `4..8 = root`.

use super::air::{
    rescue_round_constraint, round_periodic_values, sponge_input_state, Air, BoundaryConstraint, Trace, BLOCK,
    PREIMAGE_LEN,
};
use super::field::{FieldElement, Fp};
use super::merkle::{compute_root, MerkleTree};
use super::prover::{prove, verify, StarkParams, StarkProof};
use super::VerifyError;
use crate::ct::Zeroize;
use crate::hash::rescue_prime::{apply_round, Digest, RescuePrime, DIGEST_SIZE, NUM_ROUNDS, STATE_WIDTH};
use crate::Error;
use alloc::vec;
use alloc::vec::Vec;

/// Maximum supported tree depth (`2^32` members).
pub const MAX_DEPTH: usize = 32;

/// Trace width.
pub const MEMBERSHIP_WIDTH: usize = STATE_WIDTH + DIGEST_SIZE + 1;

const AUX: usize = STATE_WIDTH;
const BIT: usize = STATE_WIDTH + DIGEST_SIZE;
const S_ROUND: usize = 2 * STATE_WIDTH;
const S_FIRST: usize = S_ROUND + 1;
const S_B0: usize = S_ROUND + 2;
const S_LINK0: usize = S_ROUND + 3;
const S_LINKM: usize = S_ROUND + 4;
const NUM_PERIODIC: usize = S_ROUND + 5;
const NUM_CONSTRAINTS: usize = STATE_WIDTH + 2 * DIGEST_SIZE + 1;
/// Capacity lane 1 tag of `RescuePrime::merge`.
const MERGE_CAPACITY: [u64; 4] = [0, 1, 0, 0];

/// Identity commitment `H(w)` — the public leaf a member registers in the group tree.
pub fn identity_commitment(secret: &[Fp; PREIMAGE_LEN]) -> Digest {
    RescuePrime::hash_elements(secret)
}

/// Nullifier `merge(w, topic)`.
pub fn nullifier(secret: &[Fp; PREIMAGE_LEN], topic: &Digest) -> Digest {
    RescuePrime::merge(secret, topic)
}

fn labelled_digest(label: &[u8], bytes: &[u8]) -> Digest {
    let mut v = Vec::with_capacity(label.len() + bytes.len());
    v.extend_from_slice(label);
    v.extend_from_slice(bytes);
    RescuePrime::hash_bytes(&v)
}

/// Map an application topic (e.g. `b"poll-42"`) to a field digest.
pub fn topic_digest(topic: &[u8]) -> Digest {
    labelled_digest(b"LATTICE-STARK/topic/v1\0", topic)
}

/// Map a signalled message to a field digest.
pub fn message_digest(message: &[u8]) -> Digest {
    labelled_digest(b"LATTICE-STARK/message/v1\0", message)
}

/// Public statement of a membership proof.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MembershipStatement {
    /// Depth of the group tree (`1 ..= MAX_DEPTH`).
    pub depth: usize,
    /// Root of the group tree.
    pub root: Digest,
    /// Topic (scope) of the signal.
    pub topic: Digest,
    /// Nullifier `merge(w, topic)`.
    pub nullifier: Digest,
    /// Digest of the signalled message (bound via Fiat–Shamir only).
    pub message: Digest,
}

/// Private witness: the member secret and its Merkle authentication path.
/// The secret is wiped on drop.
#[derive(Clone)]
pub struct MembershipWitness {
    /// Member secret `w`.
    pub secret: [Fp; PREIMAGE_LEN],
    /// Leaf index in the group tree.
    pub index: usize,
    /// Authentication path, siblings bottom-up (as returned by [`MerkleTree::prove`]).
    pub siblings: Vec<Digest>,
}

impl MembershipWitness {
    /// Witness for leaf `index` of `tree`.
    pub fn from_tree(secret: [Fp; PREIMAGE_LEN], tree: &MerkleTree, index: usize) -> Self {
        MembershipWitness { secret, index, siblings: tree.prove(index) }
    }

    /// Path bits as field elements (bit `b` of `index`).
    fn bits(&self) -> Vec<Fp> {
        (0..self.siblings.len()).map(|b| Fp::new(((self.index >> b) & 1) as u64)).collect()
    }
}

impl Drop for MembershipWitness {
    fn drop(&mut self) {
        self.secret.zeroize();
        core::slice::from_mut(&mut self.index).zeroize();
    }
}

impl core::fmt::Debug for MembershipWitness {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("MembershipWitness { .. }")
    }
}

/// The AIR of the membership statement.
#[derive(Clone, Copy, Debug)]
pub struct MembershipAir {
    /// The public statement.
    pub statement: MembershipStatement,
}

impl MembershipAir {
    /// AIR for a statement (panics if the depth is out of range).
    pub fn new(statement: MembershipStatement) -> Self {
        assert!((1..=MAX_DEPTH).contains(&statement.depth), "tree depth out of range");
        MembershipAir { statement }
    }

    /// Number of trace rows for a tree of depth `d`.
    pub fn trace_length_for(depth: usize) -> usize {
        (BLOCK * (depth + 2)).next_power_of_two()
    }

    /// Build the execution trace for a witness. Path bits are taken from `index`.
    pub fn build_trace(witness: &MembershipWitness, topic: &Digest) -> Trace {
        Self::build_trace_with_bits(&witness.secret, topic, &witness.siblings, &witness.bits())
    }

    /// Build a trace from explicit (possibly non-boolean) path bits. The merges follow
    /// the algebraic rule `left = c + b(s − c)`, `right = s + b(c − s)`, so a malicious
    /// prover can use this to craft traces that satisfy every constraint except
    /// booleanity. Exposed for soundness tests.
    #[doc(hidden)]
    pub fn build_trace_with_bits(
        secret: &[Fp; PREIMAGE_LEN],
        topic: &Digest,
        siblings: &[Digest],
        bits: &[Fp],
    ) -> Trace {
        assert_eq!(siblings.len(), bits.len());
        let d = siblings.len();
        let n = Self::trace_length_for(d);
        let mut rows: Vec<[Fp; MEMBERSHIP_WIDTH]> = Vec::with_capacity(n);

        // Block 0: nullifier = merge(w, topic); aux = w on all 8 rows.
        let mut aux0 = [Fp::ZERO; DIGEST_SIZE];
        aux0.copy_from_slice(secret);
        let nul_in = merge_input(secret, topic);
        push_block(&mut rows, nul_in, &aux0);

        // Block 1: leaf = H(w).
        let mut cur = push_block(&mut rows, sponge_input_state(secret), &[Fp::ZERO; DIGEST_SIZE]);

        // Blocks 2..=d+1: merges. The link row (last row of the previous block) holds
        // the sibling and the bit.
        for (sib, &bit) in siblings.iter().zip(bits) {
            let link = rows.len() - 1;
            rows[link][AUX..AUX + DIGEST_SIZE].copy_from_slice(sib);
            rows[link][BIT] = bit;
            let mut left = [Fp::ZERO; DIGEST_SIZE];
            let mut right = [Fp::ZERO; DIGEST_SIZE];
            for k in 0..DIGEST_SIZE {
                left[k] = cur[k] + bit * (sib[k] - cur[k]);
                right[k] = sib[k] + bit * (cur[k] - sib[k]);
            }
            cur = push_block(&mut rows, merge_input(&left, &right), &[Fp::ZERO; DIGEST_SIZE]);
        }
        rows.resize(n, [Fp::ZERO; MEMBERSHIP_WIDTH]);

        let mut cols: Trace = (0..MEMBERSHIP_WIDTH).map(|_| Vec::with_capacity(n)).collect();
        for row in &rows {
            for (j, col) in cols.iter_mut().enumerate() {
                col.push(row[j]);
            }
        }
        cols
    }
}

fn merge_input(left: &Digest, right: &Digest) -> [Fp; STATE_WIDTH] {
    let mut s = [Fp::ZERO; STATE_WIDTH];
    for k in 0..4 {
        s[k] = Fp::new(MERGE_CAPACITY[k]);
    }
    s[4..8].copy_from_slice(left);
    s[8..12].copy_from_slice(right);
    s
}

/// Push the 8 rows of one permutation (with constant `aux`); returns the digest lanes.
fn push_block(rows: &mut Vec<[Fp; MEMBERSHIP_WIDTH]>, mut state: [Fp; STATE_WIDTH], aux: &Digest) -> Digest {
    for r in 0..=NUM_ROUNDS {
        let mut row = [Fp::ZERO; MEMBERSHIP_WIDTH];
        row[..STATE_WIDTH].copy_from_slice(&state);
        row[AUX..AUX + DIGEST_SIZE].copy_from_slice(aux);
        rows.push(row);
        if r < NUM_ROUNDS {
            apply_round(&mut state, r);
        }
    }
    [state[4], state[5], state[6], state[7]]
}

impl Air for MembershipAir {
    fn label(&self) -> &'static [u8] {
        b"LATTICE-STARK/AIR/GroupMembership/v1"
    }
    fn trace_width(&self) -> usize {
        MEMBERSHIP_WIDTH
    }
    fn trace_length(&self) -> usize {
        Self::trace_length_for(self.statement.depth)
    }
    fn transition_degree(&self) -> usize {
        8
    }
    fn num_transition_constraints(&self) -> usize {
        NUM_CONSTRAINTS
    }

    /// 24 round-constant columns, then `s_round`, `s_first`, `s_b0`, `s_link0`, `s_linkm`.
    fn periodic_columns(&self) -> Vec<Vec<Fp>> {
        let n = self.trace_length();
        let d = self.statement.depth;
        let active_blocks = d + 2;
        let mut cols = vec![vec![Fp::ZERO; n]; NUM_PERIODIC];
        let per_round: Vec<[Fp; 2 * STATE_WIDTH]> = (0..NUM_ROUNDS).map(round_periodic_values).collect();
        for row in 0..BLOCK * active_blocks {
            let r = row % BLOCK;
            if r < NUM_ROUNDS {
                for (k, v) in per_round[r].iter().enumerate() {
                    cols[k][row] = *v;
                }
                cols[S_ROUND][row] = Fp::ONE;
            }
        }
        cols[S_FIRST][0] = Fp::ONE;
        for row in 0..NUM_ROUNDS {
            cols[S_B0][row] = Fp::ONE;
        }
        cols[S_LINK0][BLOCK - 1] = Fp::ONE;
        for b in 1..=d {
            cols[S_LINKM][BLOCK * b + BLOCK - 1] = Fp::ONE;
        }
        cols
    }

    fn evaluate_transition<E: FieldElement>(&self, cur: &[E], next: &[E], periodic: &[E], out: &mut [E]) {
        let (s_round, s_first, s_b0, s_link0, s_linkm) =
            (periodic[S_ROUND], periodic[S_FIRST], periodic[S_B0], periodic[S_LINK0], periodic[S_LINKM]);
        let mut round = [E::ZERO; STATE_WIDTH];
        rescue_round_constraint(cur, next, periodic, &mut round);

        let aux = &cur[AUX..AUX + DIGEST_SIZE];
        let bit = cur[BIT];
        let init = sponge_input_state(&[Fp::ZERO; PREIMAGE_LEN]);
        let mut sponge_in = [E::ZERO; STATE_WIDTH];
        let mut merge_in = [E::ZERO; STATE_WIDTH];
        for i in 0..STATE_WIDTH {
            sponge_in[i] = E::from(init[i]);
        }
        for k in 0..4 {
            merge_in[k] = E::from(Fp::new(MERGE_CAPACITY[k]));
        }
        for k in 0..DIGEST_SIZE {
            sponge_in[4 + k] = aux[k];
            let c = cur[4 + k];
            merge_in[4 + k] = c + bit * (aux[k] - c);
            merge_in[8 + k] = aux[k] + bit * (c - aux[k]);
        }
        for i in 0..STATE_WIDTH {
            out[i] = s_round * round[i] + s_link0 * (next[i] - sponge_in[i]) + s_linkm * (next[i] - merge_in[i]);
        }
        for k in 0..DIGEST_SIZE {
            out[STATE_WIDTH + k] = s_first * (aux[k] - cur[4 + k]);
            out[STATE_WIDTH + DIGEST_SIZE + k] = s_b0 * (next[AUX + k] - aux[k]);
        }
        out[STATE_WIDTH + 2 * DIGEST_SIZE] = s_linkm * bit * (bit - E::ONE);
    }

    fn boundary_constraints(&self) -> Vec<BoundaryConstraint> {
        let st = &self.statement;
        let mut v = Vec::with_capacity(16);
        for (k, &c) in MERGE_CAPACITY.iter().enumerate() {
            v.push(BoundaryConstraint { column: k, row: 0, value: Fp::new(c) });
        }
        for k in 0..DIGEST_SIZE {
            v.push(BoundaryConstraint { column: 8 + k, row: 0, value: st.topic[k] });
        }
        for k in 0..DIGEST_SIZE {
            v.push(BoundaryConstraint { column: 4 + k, row: BLOCK - 1, value: st.nullifier[k] });
        }
        let root_row = BLOCK * (st.depth + 1) + BLOCK - 1;
        for k in 0..DIGEST_SIZE {
            v.push(BoundaryConstraint { column: 4 + k, row: root_row, value: st.root[k] });
        }
        v
    }

    fn public_inputs(&self) -> Vec<Fp> {
        let st = &self.statement;
        let mut v = Vec::with_capacity(1 + 4 * DIGEST_SIZE);
        v.push(Fp::new(st.depth as u64));
        v.extend_from_slice(&st.root);
        v.extend_from_slice(&st.topic);
        v.extend_from_slice(&st.nullifier);
        v.extend_from_slice(&st.message);
        v
    }
}

/// Prove membership. Fails with [`Error::InvalidWitness`] if the witness does not
/// open to `statement.root` at depth `statement.depth`, or the nullifier is wrong.
pub fn prove_membership(
    statement: &MembershipStatement,
    witness: &MembershipWitness,
    params: &StarkParams,
    seed: &[u8; 32],
) -> Result<StarkProof, Error> {
    let d = statement.depth;
    if !(1..=MAX_DEPTH).contains(&d) || witness.siblings.len() != d || (witness.index >> d) != 0 {
        return Err(Error::InvalidWitness);
    }
    let leaf = identity_commitment(&witness.secret);
    if compute_root(witness.index, &leaf, &witness.siblings) != statement.root
        || nullifier(&witness.secret, &statement.topic) != statement.nullifier
    {
        return Err(Error::InvalidWitness);
    }
    let air = MembershipAir::new(*statement);
    let trace = MembershipAir::build_trace(witness, &statement.topic);
    prove(&air, &trace, params, seed)
}

/// Verify a membership proof.
pub fn verify_membership(
    statement: &MembershipStatement,
    proof: &StarkProof,
    params: &StarkParams,
) -> Result<(), VerifyError> {
    if !(1..=MAX_DEPTH).contains(&statement.depth) {
        return Err(VerifyError::InvalidParameters);
    }
    verify(&MembershipAir::new(*statement), proof, params)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::stark::extension::Fp2;
    use crate::stark::prover::prove_unchecked;

    fn secret(i: u64) -> [Fp; 4] {
        [Fp::new(1000 + i), Fp::new(2000 + i), Fp::new(3000 + i), Fp::new(4000 + i)]
    }

    fn group(depth: usize) -> MerkleTree {
        MerkleTree::new((0..1u64 << depth).map(|i| identity_commitment(&secret(i))).collect())
    }

    fn statement(tree: &MerkleTree, w: &[Fp; 4], topic: &Digest) -> MembershipStatement {
        MembershipStatement {
            depth: tree.depth(),
            root: tree.root(),
            topic: *topic,
            nullifier: nullifier(w, topic),
            message: message_digest(b"m"),
        }
    }

    #[test]
    fn honest_trace_satisfies_air() {
        let topic = topic_digest(b"t");
        for depth in [1usize, 2, 3, 5] {
            let tree = group(depth);
            for idx in [0, (1 << depth) - 1, (1 << depth) / 2] {
                let wit = MembershipWitness::from_tree(secret(idx as u64), &tree, idx);
                let st = statement(&tree, &wit.secret, &topic);
                let air = MembershipAir::new(st);
                let trace = MembershipAir::build_trace(&wit, &topic);
                assert!(air.check_trace(&trace), "depth={depth} idx={idx}");
                // Each auxiliary column matters.
                for (col, row) in [(AUX, 3), (AUX + 2, 7), (BIT, 15), (AUX + 1, 15)] {
                    let mut bad = trace.clone();
                    bad[col][row] += Fp::ONE;
                    assert!(!air.check_trace(&bad), "depth={depth} idx={idx} col={col} row={row}");
                }
            }
        }
    }

    #[test]
    fn non_boolean_bit_is_rejected() {
        let depth = 3;
        let tree = group(depth);
        let topic = topic_digest(b"t");
        let w = secret(5);
        let wit = MembershipWitness::from_tree(w, &tree, 5);
        let mut bits = wit.bits();
        bits[1] = Fp::new(2);
        let trace = MembershipAir::build_trace_with_bits(&w, &topic, &wit.siblings, &bits);
        let fake_root_row = BLOCK * (depth + 1) + BLOCK - 1;
        let fake_root =
            [trace[4][fake_root_row], trace[5][fake_root_row], trace[6][fake_root_row], trace[7][fake_root_row]];
        let mut st = statement(&tree, &w, &topic);
        st.root = fake_root;
        let air = MembershipAir::new(st);
        assert!(!air.check_trace(&trace));
        let params = StarkParams::default();
        let proof = prove_unchecked(&air, &trace, &params, &[1; 32]).unwrap();
        assert!(verify(&air, &proof, &params).is_err());
    }

    #[test]
    fn generic_evaluation_agrees_on_base_field() {
        let tree = group(2);
        let topic = topic_digest(b"t");
        let wit = MembershipWitness::from_tree(secret(2), &tree, 2);
        let air = MembershipAir::new(statement(&tree, &wit.secret, &topic));
        let trace = MembershipAir::build_trace(&wit, &topic);
        let per = air.periodic_columns();
        for row in [0usize, 7, 15, 20] {
            let mut cur: Vec<Fp> = (0..MEMBERSHIP_WIDTH).map(|j| trace[j][row]).collect();
            cur[BIT] += Fp::new(3);
            cur[AUX] += Fp::new(5);
            let nxt: Vec<Fp> = (0..MEMBERSHIP_WIDTH).map(|j| trace[j][row + 1]).collect();
            let p: Vec<Fp> = per.iter().map(|c| c[row]).collect();
            let mut out_b = vec![Fp::ZERO; NUM_CONSTRAINTS];
            air.evaluate_transition(&cur, &nxt, &p, &mut out_b);
            let lift = |v: &[Fp]| v.iter().map(|&x| Fp2::from(x)).collect::<Vec<_>>();
            let mut out_e = vec![Fp2::ZERO; NUM_CONSTRAINTS];
            air.evaluate_transition(&lift(&cur), &lift(&nxt), &lift(&p), &mut out_e);
            assert_eq!(out_e, lift(&out_b), "row={row}");
        }
    }
}
