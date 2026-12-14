//! Anonymous group membership (zk-STARK) and post-quantum credential tests.
//!
//! * Completeness: membership proofs for trees of depth 3 and 6 at the first, middle
//!   and last leaf verify.
//! * Soundness: wrong root / nullifier / topic / message / depth are rejected; the
//!   honest prover refuses non-members, wrong indices and wrong nullifiers; cheating
//!   provers that tamper the secret copy, a sibling, a path bit or the nullifier block
//!   (via `prove_unchecked`) are rejected; a valid proof cannot be re-bound to another
//!   member's nullifier.
//! * Nullifiers: deterministic per (member, topic), distinct across members/topics.
//! * Credentials: issue → present → verify; double signal detected; wrong issuer,
//!   tampered root / epoch / depth rejected; canonical presentation encoding.

use lattice_stark::credential::{
    self, check_presentation, present, sign_root, verify_presentation, verify_root, CredentialError, NullifierRegistry,
    Presentation,
};
use lattice_stark::hash::{Digest, ShakeDrbg};
use lattice_stark::lattice::ml_dsa;
use lattice_stark::stark::merkle::MerkleTree;
use lattice_stark::stark::{
    self, identity_commitment, message_digest, nullifier, prove_membership, topic_digest, verify_membership, Fp,
    MembershipAir, MembershipStatement, MembershipWitness, StarkParams, VerifyError,
};
use std::time::Instant;

fn secret(i: u64) -> [Fp; 4] {
    [
        Fp::new(0xA5A5_0000 + i),
        Fp::new(0x1234_5678_9ABC + 7 * i),
        Fp::new(((i * i + 3) << 40) | 0xAB_CDEF),
        Fp::new(0xFFFF_0000_1111 ^ i),
    ]
}

fn group(depth: usize) -> MerkleTree {
    MerkleTree::new((0..1u64 << depth).map(|i| identity_commitment(&secret(i))).collect())
}

fn statement(tree: &MerkleTree, w: &[Fp; 4], topic: &[u8], msg: &[u8]) -> MembershipStatement {
    let t = topic_digest(topic);
    MembershipStatement {
        depth: tree.depth(),
        root: tree.root(),
        topic: t,
        nullifier: nullifier(w, &t),
        message: message_digest(msg),
    }
}

fn honest(depth: usize, idx: usize) -> (MembershipStatement, stark::StarkProof, StarkParams) {
    let tree = group(depth);
    let wit = MembershipWitness::from_tree(secret(idx as u64), &tree, idx);
    let st = statement(&tree, &wit.secret, b"poll-1", b"yes");
    let params = StarkParams::default();
    let proof = prove_membership(&st, &wit, &params, &[idx as u8; 32]).unwrap();
    (st, proof, params)
}

#[test]
fn completeness_depth_3_and_6() {
    for depth in [3usize, 6] {
        let last = (1 << depth) - 1;
        for idx in [0, last / 2 + 1, last] {
            let (st, proof, params) = honest(depth, idx);
            let t = Instant::now();
            verify_membership(&st, &proof, &params).unwrap_or_else(|e| panic!("depth={depth} idx={idx}: {e:?}"));
            if idx == last {
                println!(
                    "membership depth {depth}: {} rows, proof {} bytes, verify {:.2} ms",
                    MembershipAir::trace_length_for(depth),
                    proof.size_in_bytes(),
                    t.elapsed().as_secs_f64() * 1e3
                );
            }
        }
    }
}

#[test]
fn wrong_public_inputs_are_rejected() {
    let (st, proof, params) = honest(3, 5);
    let bump = |d: &Digest| {
        let mut d = *d;
        d[2] += Fp::ONE;
        d
    };
    let cases = [
        MembershipStatement { root: bump(&st.root), ..st },
        MembershipStatement { nullifier: bump(&st.nullifier), ..st },
        MembershipStatement { topic: topic_digest(b"poll-2"), ..st },
        MembershipStatement { message: message_digest(b"no"), ..st },
        MembershipStatement { depth: 4, ..st },
    ];
    for (k, bad) in cases.iter().enumerate() {
        assert!(verify_membership(bad, &proof, &params).is_err(), "case {k} accepted");
    }
    assert_eq!(
        verify_membership(&MembershipStatement { depth: 0, ..st }, &proof, &params),
        Err(VerifyError::InvalidParameters)
    );
    assert_eq!(
        verify_membership(&MembershipStatement { depth: 33, ..st }, &proof, &params),
        Err(VerifyError::InvalidParameters)
    );
}

#[test]
fn honest_prover_refuses_invalid_witnesses() {
    let tree = group(3);
    let params = StarkParams::default();
    let seed = [9u8; 32];
    // Non-member secret with a real path.
    let outsider = secret(999);
    let wit = MembershipWitness::from_tree(outsider, &tree, 2);
    let st = statement(&tree, &outsider, b"t", b"m");
    assert_eq!(prove_membership(&st, &wit, &params, &seed), Err(lattice_stark::Error::InvalidWitness));
    // Member with the wrong index (path of leaf 3, claims index 2 — a left/right swap).
    let mut wit = MembershipWitness::from_tree(secret(3), &tree, 3);
    wit.index = 2;
    let st = statement(&tree, &secret(3), b"t", b"m");
    assert_eq!(prove_membership(&st, &wit, &params, &seed), Err(lattice_stark::Error::InvalidWitness));
    // Index out of range / wrong path length.
    let mut wit = MembershipWitness::from_tree(secret(3), &tree, 3);
    wit.index = 8 + 3;
    assert_eq!(prove_membership(&st, &wit, &params, &seed), Err(lattice_stark::Error::InvalidWitness));
    let mut wit = MembershipWitness::from_tree(secret(3), &tree, 3);
    wit.siblings.pop();
    assert_eq!(prove_membership(&st, &wit, &params, &seed), Err(lattice_stark::Error::InvalidWitness));
    // Someone else's nullifier.
    let wit = MembershipWitness::from_tree(secret(3), &tree, 3);
    let st_other = MembershipStatement { nullifier: nullifier(&secret(4), &topic_digest(b"t")), ..st };
    assert_eq!(prove_membership(&st_other, &wit, &params, &seed), Err(lattice_stark::Error::InvalidWitness));
}

#[test]
fn cheating_traces_are_rejected() {
    let depth = 3;
    let tree = group(depth);
    let idx = 6;
    let wit = MembershipWitness::from_tree(secret(idx as u64), &tree, idx);
    let st = statement(&tree, &wit.secret, b"t", b"m");
    let air = MembershipAir::new(st);
    let trace = MembershipAir::build_trace(&wit, &st.topic);
    let params = StarkParams::default();
    // (column, row): secret copy in block 0, nullifier lane, leaf-block input,
    // sibling and bit on a link row, final root lane.
    let cells = [(12usize, 4usize), (5, 7), (6, 8), (13, 15), (16, 23), (4, 8 * (depth + 1) + 7)];
    for (k, &(col, row)) in cells.iter().enumerate() {
        let mut bad = trace.clone();
        bad[col][row] += Fp::new(1 + k as u64);
        assert!(!lattice_stark::stark::Air::check_trace(&air, &bad));
        let proof = stark::prove_unchecked(&air, &bad, &params, &[k as u8; 32]).unwrap();
        assert!(stark::verify(&air, &proof, &params).is_err(), "tampered cell ({col},{row}) accepted");
    }
}

#[test]
fn proof_cannot_be_rebound_to_another_nullifier() {
    // A valid proof for member A must not validate member B's nullifier (that would
    // let A spend B's signal), nor its own nullifier on another topic.
    let tree = group(3);
    let params = StarkParams::default();
    let wa = MembershipWitness::from_tree(secret(1), &tree, 1);
    let st_a = statement(&tree, &wa.secret, b"t", b"m");
    let proof_a = prove_membership(&st_a, &wa, &params, &[3; 32]).unwrap();
    verify_membership(&st_a, &proof_a, &params).unwrap();
    let st_b = statement(&tree, &secret(2), b"t", b"m");
    assert!(verify_membership(&st_b, &proof_a, &params).is_err());
}

#[test]
fn nullifiers_are_scoped() {
    let t1 = topic_digest(b"election-2026");
    let t2 = topic_digest(b"election-2027");
    let (a, b) = (secret(1), secret(2));
    assert_eq!(nullifier(&a, &t1), nullifier(&a, &t1));
    assert_ne!(nullifier(&a, &t1), nullifier(&b, &t1));
    assert_ne!(nullifier(&a, &t1), nullifier(&a, &t2));
    assert_ne!(nullifier(&a, &t1), identity_commitment(&a));
    assert_ne!(topic_digest(b"x"), message_digest(b"x"));
}

#[test]
fn proofs_do_not_contain_the_secret() {
    let (st, proof, _) = honest(3, 4);
    let bytes = proof.to_bytes();
    for x in secret(4) {
        let needle = x.as_u64().to_le_bytes();
        assert!(!bytes.windows(8).any(|w| w == needle), "secret limb leaked");
    }
    // Two proofs of the same statement are randomised.
    let tree = group(3);
    let wit = MembershipWitness::from_tree(secret(4), &tree, 4);
    let p2 = prove_membership(&st, &wit, &StarkParams::default(), &[0xEE; 32]).unwrap();
    assert_ne!(p2.trace_root, proof.trace_root);
}

// ---------------------------------------------------------------------------------
// Credentials
// ---------------------------------------------------------------------------------

struct Setup {
    issuer_pk: ml_dsa::PublicKey,
    tree: MerkleTree,
    signed: credential::SignedRoot,
    params: StarkParams,
}

fn setup() -> Setup {
    let mut rng = ShakeDrbg::from_seed(&[42u8; 32]);
    let (issuer_pk, issuer_sk) = ml_dsa::keygen(&mut rng);
    let tree = group(4);
    let signed = sign_root(&issuer_sk, &tree.root(), tree.depth(), 7, &mut rng).unwrap();
    Setup { issuer_pk, tree, signed, params: StarkParams::default() }
}

#[test]
fn credential_flow_and_double_signal() {
    let s = setup();
    assert!(verify_root(&s.issuer_pk, &s.signed));
    let mut registry = NullifierRegistry::new();
    let alice = MembershipWitness::from_tree(secret(5), &s.tree, 5);
    let bob = MembershipWitness::from_tree(secret(12), &s.tree, 12);

    let p1 = present(&s.signed, &alice, b"poll-9", b"option A", &s.params, &[1; 32]).unwrap();
    verify_presentation(&s.issuer_pk, &s.signed, b"poll-9", b"option A", &p1, &s.params, &mut registry).unwrap();
    let p2 = present(&s.signed, &bob, b"poll-9", b"option B", &s.params, &[2; 32]).unwrap();
    verify_presentation(&s.issuer_pk, &s.signed, b"poll-9", b"option B", &p2, &s.params, &mut registry).unwrap();
    assert_eq!(registry.len(), 2);
    assert_ne!(p1.nullifier, p2.nullifier);

    // Alice votes again (different message, fresh randomness): same nullifier.
    let p3 = present(&s.signed, &alice, b"poll-9", b"option B", &s.params, &[3; 32]).unwrap();
    assert_eq!(p3.nullifier, p1.nullifier);
    assert_eq!(
        verify_presentation(&s.issuer_pk, &s.signed, b"poll-9", b"option B", &p3, &s.params, &mut registry),
        Err(CredentialError::DoubleSignal)
    );
    // A different topic is a fresh scope.
    let p4 = present(&s.signed, &alice, b"poll-10", b"option A", &s.params, &[4; 32]).unwrap();
    verify_presentation(&s.issuer_pk, &s.signed, b"poll-10", b"option A", &p4, &s.params, &mut registry).unwrap();
    assert_eq!(registry.len(), 3);

    // An invalid proof must not poison the registry.
    let mut reg2 = NullifierRegistry::new();
    let r = verify_presentation(&s.issuer_pk, &s.signed, b"poll-9", b"forged msg", &p1, &s.params, &mut reg2);
    assert!(matches!(r, Err(CredentialError::Proof(_))));
    assert!(reg2.is_empty());
}

#[test]
fn credential_rejects_wrong_issuer_and_tampered_roots() {
    let s = setup();
    let alice = MembershipWitness::from_tree(secret(0), &s.tree, 0);
    let pres = present(&s.signed, &alice, b"t", b"m", &s.params, &[5; 32]).unwrap();
    check_presentation(&s.issuer_pk, &s.signed, b"t", b"m", &pres, &s.params).unwrap();

    // Another issuer.
    let mut rng = ShakeDrbg::from_seed(&[43u8; 32]);
    let (mallory_pk, mallory_sk) = ml_dsa::keygen(&mut rng);
    assert_eq!(
        check_presentation(&mallory_pk, &s.signed, b"t", b"m", &pres, &s.params),
        Err(CredentialError::BadRootSignature)
    );
    // A root signed by Mallory for a tree she controls is rejected under the real issuer.
    let rogue_tree = group(4);
    let rogue = sign_root(&mallory_sk, &rogue_tree.root(), 4, 7, &mut rng).unwrap();
    assert!(!verify_root(&s.issuer_pk, &rogue));

    // Tampered root / epoch / depth / signature.
    let mut t = s.signed.clone();
    t.root[0] += Fp::ONE;
    assert!(!verify_root(&s.issuer_pk, &t));
    let mut t = s.signed.clone();
    t.epoch += 1;
    assert!(!verify_root(&s.issuer_pk, &t));
    let mut t = s.signed.clone();
    t.depth = 5;
    assert!(!verify_root(&s.issuer_pk, &t));
    let mut t = s.signed.clone();
    t.signature.0[100] ^= 1;
    assert_eq!(
        check_presentation(&s.issuer_pk, &t, b"t", b"m", &pres, &s.params),
        Err(CredentialError::BadRootSignature)
    );

    // A member of a different (validly signed) epoch cannot present against this root.
    let mut tree2_leaves: Vec<Digest> = (0..16u64).map(|i| identity_commitment(&secret(i + 100))).collect();
    tree2_leaves[0] = identity_commitment(&secret(500));
    let tree2 = MerkleTree::new(tree2_leaves);
    let outsider = MembershipWitness::from_tree(secret(500), &tree2, 0);
    assert!(present(&s.signed, &outsider, b"t", b"m", &s.params, &[6; 32]).is_err());
}

#[test]
fn presentation_encoding_roundtrip() {
    let s = setup();
    let alice = MembershipWitness::from_tree(secret(9), &s.tree, 9);
    let pres = present(&s.signed, &alice, b"t", b"m", &s.params, &[7; 32]).unwrap();
    let bytes = pres.to_bytes();
    let back = Presentation::from_bytes(&bytes).unwrap();
    assert_eq!(back, pres);
    check_presentation(&s.issuer_pk, &s.signed, b"t", b"m", &back, &s.params).unwrap();
    // Non-canonical nullifier limb and truncation are rejected.
    let mut bad = bytes.clone();
    bad[..8].copy_from_slice(&u64::MAX.to_le_bytes());
    assert_eq!(Presentation::from_bytes(&bad), Err(VerifyError::MalformedProof));
    assert!(Presentation::from_bytes(&bytes[..bytes.len() - 1]).is_err());
    assert!(Presentation::from_bytes(&bytes[..16]).is_err());
}
