//! zk-STARK completeness, soundness, serialization and zero-knowledge sanity tests.
//!
//! * Completeness: honest proofs for a secret Rescue-Prime preimage, a Rescue-Prime
//!   hash chain and Fibonacci traces verify (with and without zero-knowledge), and
//!   verification of the preimage proof is < 50 ms.
//! * Soundness: a single tampered trace cell, a wrong public input, a tampered trace /
//!   composition / FRI opening, a tampered Merkle sibling, a tampered FRI layer
//!   commitment or final value, a bad proof-of-work nonce and a non-low-degree FRI
//!   codeword are all rejected.
//! * Serialization: canonical round-trip; non-canonical, truncated, extended and
//!   randomly corrupted encodings are rejected.
//! * Zero knowledge (sanity): proofs are randomised, and the witness never appears in
//!   the opened values.

use lattice_stark::hash::RescuePrime;
use lattice_stark::stark::fri::{replay_commit, verify_query, FriProver};
use lattice_stark::stark::transcript::Transcript;
use lattice_stark::stark::{
    self, field::coset_lde, field::GENERATOR, Air, FibonacciAir, Fp, Fp2, HashChainAir, RescuePreimageAir, StarkParams,
    StarkProof, VerifyError,
};
use std::time::Instant;

fn witness() -> [Fp; 4] {
    [Fp::new(0x0123_4567_89AB_CDEF), Fp::new(0xFEDC_BA98_7654_3210), Fp::new(42), Fp::new(0xDEAD_BEEF)]
}

fn honest() -> (lattice_stark::hash::Digest, StarkProof, StarkParams) {
    let params = StarkParams::default();
    let (d, p) = stark::prove_rescue_preimage(&witness(), &params, &[1u8; 32]).unwrap();
    (d, p, params)
}

/// Best-of-5 wall-clock time in milliseconds.
fn best_ms<F: FnMut()>(mut f: F) -> f64 {
    f();
    (0..5)
        .map(|_| {
            let t = Instant::now();
            f();
            t.elapsed().as_secs_f64() * 1e3
        })
        .fold(f64::MAX, f64::min)
}

/// Target: < 50 ms on a developer machine. Shared CI runners (`CI` is set by GitHub
/// Actions) are slower and noisier, so they get head-room.
fn time_limit_ms() -> f64 {
    if std::env::var_os("CI").is_some() {
        150.0
    } else {
        50.0
    }
}

#[test]
fn completeness_rescue_preimage() {
    let (digest, proof, params) = honest();
    assert_eq!(digest, RescuePrime::hash_elements(&witness()));
    let best = best_ms(|| stark::verify_rescue_preimage(&digest, &proof, &params).expect("honest proof must verify"));
    let air = RescuePreimageAir::new(digest);
    let bits = stark::estimated_security_bits(&air, &params);
    println!(
        "Rescue-Prime preimage proof: {} bytes, verification {:.2} ms, ~{} bits conjectured security",
        proof.size_in_bytes(),
        best,
        bits
    );
    // F_{p²} challenges: the field term (128 − 11 = 117) no longer limits soundness.
    assert_eq!(bits, params.conjectured_security_bits());
    assert!(bits >= 100);
    if !cfg!(debug_assertions) {
        let limit = time_limit_ms();
        assert!(best < limit, "verification took {best:.2} ms (limit {limit} ms)");
    }
}

#[test]
fn completeness_hash_chain() {
    let params = StarkParams::default();
    for k in [1usize, 4, 16] {
        let (digest, proof) = stark::prove_hash_chain(&witness(), k, &params, &[4u8; 32]).unwrap();
        assert_eq!(digest, HashChainAir::digest_of(&witness(), k));
        let best = best_ms(|| stark::verify_hash_chain(k, &digest, &proof, &params).unwrap());
        println!("hash chain k={k:>2}: {} bytes, verification {best:.2} ms", proof.size_in_bytes());
        // Wrong chain length or digest.
        assert!(stark::verify_hash_chain(k * 2, &digest, &proof, &params).is_err());
        let mut d = digest;
        d[2] += Fp::ONE;
        assert!(stark::verify_hash_chain(k, &d, &proof, &params).is_err());
    }
}

#[test]
fn soundness_hash_chain_tampered_cells() {
    let params = StarkParams::default();
    let k = 4;
    let w = witness();
    let air = HashChainAir::new(k, HashChainAir::digest_of(&w, k));
    let trace = HashChainAir::build_trace(&w, k);
    // Round row, link-carried lane at a block boundary, capacity and padding of a
    // later block, and the last row.
    for &(row, col) in &[(3usize, 2usize), (8, 5), (16, 0), (24, 9), (31, 4)] {
        let mut t = trace.clone();
        t[col][row] += Fp::ONE;
        let proof = stark::prove_unchecked(&air, &t, &params, &[5u8; 32]).unwrap();
        assert!(stark::verify(&air, &proof, &params).is_err(), "tampered ({row},{col}) accepted");
    }
}

#[test]
fn completeness_fibonacci_with_and_without_zk() {
    for (n, zk) in [(64usize, true), (256, false), (1024, true)] {
        let trace = FibonacciAir::build_trace(n);
        let air = FibonacciAir { n, result: trace[1][n - 1] };
        let params = StarkParams { zero_knowledge: zk, ..StarkParams::default() };
        let proof = stark::prove(&air, &trace, &params, &[2u8; 32]).unwrap();
        stark::verify(&air, &proof, &params).unwrap();
        // Wrong claimed result.
        let bad_air = FibonacciAir { n, result: air.result + Fp::ONE };
        assert!(stark::verify(&bad_air, &proof, &params).is_err());
    }
}

#[test]
fn prover_refuses_invalid_witness() {
    let air = RescuePreimageAir::new([Fp::ONE; 4]);
    let trace = RescuePreimageAir::build_trace(&witness());
    assert_eq!(
        stark::prove(&air, &trace, &StarkParams::default(), &[0; 32]).err(),
        Some(lattice_stark::Error::InvalidWitness)
    );
}

#[test]
fn soundness_single_tampered_trace_cell() {
    let params = StarkParams::default();
    let w = witness();
    let digest = RescuePreimageAir::digest_of(&w);
    let air = RescuePreimageAir::new(digest);
    let honest_trace = RescuePreimageAir::build_trace(&w);
    assert!(air.check_trace(&honest_trace));
    // Tamper one cell at a time and let a cheating prover (no trace check) produce a proof.
    for &(row, col) in &[(0usize, 5usize), (3, 0), (4, 11), (7, 4), (7, 9), (0, 0), (6, 7)] {
        let mut t = honest_trace.clone();
        t[col][row] += Fp::ONE;
        assert!(!air.check_trace(&t));
        let proof = stark::prove_unchecked(&air, &t, &params, &[3u8; 32]).unwrap();
        let res = stark::verify(&air, &proof, &params);
        assert!(res.is_err(), "tampered cell ({row},{col}) accepted");
        println!("tampered trace cell ({row},{col}) → {:?}", res.unwrap_err());
    }
}

#[test]
fn soundness_wrong_public_digest() {
    let (digest, proof, params) = honest();
    for k in 0..4 {
        let mut d = digest;
        d[k] += Fp::ONE;
        assert_eq!(stark::verify_rescue_preimage(&d, &proof, &params), Err(VerifyError::ConstraintMismatch));
    }
}

fn expect_reject(proof: &StarkProof, what: &str) -> VerifyError {
    let params = StarkParams::default();
    let digest = RescuePrime::hash_elements(&witness());
    let r = stark::verify_rescue_preimage(&digest, proof, &params);
    assert!(r.is_err(), "{what}: tampered proof accepted");
    r.unwrap_err()
}

#[test]
fn soundness_tampered_openings() {
    let (_, proof, _) = honest();
    // Trace opening value.
    let mut p = proof.clone();
    p.queries[5].trace_values[7] += Fp::ONE;
    assert_eq!(expect_reject(&p, "trace value"), VerifyError::TraceMerkle);
    // Composition opening value.
    let mut p = proof.clone();
    p.queries[9].comp_values[2] += Fp::ONE;
    assert_eq!(expect_reject(&p, "composition value"), VerifyError::CompositionMerkle);
    // Merkle sibling in the trace path (lowest and highest level).
    for lvl in [0usize, proof.queries[0].trace_path.len() - 1] {
        let mut p = proof.clone();
        p.queries[0].trace_path[lvl][0] += Fp::ONE;
        assert_eq!(expect_reject(&p, "trace sibling"), VerifyError::TraceMerkle);
    }
    // Merkle sibling in the composition path.
    let mut p = proof.clone();
    p.queries[3].comp_path[4][2] += Fp::ONE;
    assert_eq!(expect_reject(&p, "composition sibling"), VerifyError::CompositionMerkle);
    // FRI layer opening value (both F_{p²} components) and FRI Merkle sibling, at every layer.
    for layer in 0..proof.queries[0].fri.len() {
        for delta in [Fp2::ONE, Fp2::U] {
            let mut p = proof.clone();
            p.queries[1].fri[layer].values[1] += delta;
            assert_eq!(expect_reject(&p, "fri value"), VerifyError::FriMerkle(layer + 1));
        }
        let mut p = proof.clone();
        p.queries[2].fri[layer].path[0][3] += Fp::ONE;
        assert_eq!(expect_reject(&p, "fri sibling"), VerifyError::FriMerkle(layer + 1));
    }
}

#[test]
fn soundness_tampered_commitments_ood_values_and_pow() {
    let (_, proof, _) = honest();
    let mut p = proof.clone();
    p.trace_root[0] += Fp::ONE;
    expect_reject(&p, "trace root");
    let mut p = proof.clone();
    p.comp_root[1] += Fp::ONE;
    expect_reject(&p, "composition root");
    for i in 0..proof.fri_roots.len() {
        let mut p = proof.clone();
        p.fri_roots[i][2] += Fp::ONE;
        expect_reject(&p, "fri layer root");
    }
    for delta in [Fp2::ONE, Fp2::U] {
        let mut p = proof.clone();
        p.fri_final += delta;
        expect_reject(&p, "fri final value");
        let mut p = proof.clone();
        p.ood_trace_z[3] += delta;
        assert_eq!(expect_reject(&p, "ood trace"), VerifyError::ConstraintMismatch);
        let mut p = proof.clone();
        p.ood_trace_gz[11] += delta;
        assert_eq!(expect_reject(&p, "ood trace gz"), VerifyError::ConstraintMismatch);
        let mut p = proof.clone();
        p.ood_comp_z[6] += delta;
        assert_eq!(expect_reject(&p, "ood composition"), VerifyError::ConstraintMismatch);
    }
    // Proof-of-work nonce: with 8 grinding bits most nonces fail the PoW check, and
    // any that pass change the query positions.
    let mut pow_failures = 0;
    for d in 1..=64u64 {
        let mut p = proof.clone();
        p.pow_nonce = proof.pow_nonce.wrapping_add(d);
        if expect_reject(&p, "pow nonce") == VerifyError::ProofOfWork {
            pow_failures += 1;
        }
    }
    assert!(pow_failures >= 48, "only {pow_failures}/64 nonces failed the PoW check");
    // Structural tampering.
    let mut p = proof.clone();
    p.queries.pop();
    assert_eq!(expect_reject(&p, "missing query"), VerifyError::MalformedProof);
    let mut p = proof.clone();
    p.queries[0].trace_path.pop();
    assert_eq!(expect_reject(&p, "short path"), VerifyError::TraceMerkle);
}

#[test]
fn soundness_fri_rejects_non_low_degree_codewords() {
    // A degree-<64 codeword passes; corrupting a single evaluation (making it far from
    // every low-degree codeword in that position) is caught by the folding checks.
    let m = 512;
    let folds = 6; // degree bound 64
    let c0: Vec<Fp> = (0..64u64).map(|i| Fp::new(i * i + 3)).collect();
    let c1: Vec<Fp> = (0..64u64).map(|i| Fp::new(7 * i + 1)).collect();
    let good: Vec<Fp2> =
        coset_lde(&c0, GENERATOR, m).into_iter().zip(coset_lde(&c1, GENERATOR, m)).map(|(a, b)| Fp2(a, b)).collect();
    let run = |evals: &Vec<Fp2>, queries: &[usize]| -> Result<(), VerifyError> {
        let mut tp = Transcript::new(b"fri-soundness");
        let prover = FriProver::commit(evals.clone(), GENERATOR, folds, &mut tp);
        let mut tv = Transcript::new(b"fri-soundness");
        let mut ch = replay_commit(&prover.roots, prover.final_value, folds, m, &mut tv);
        for &q in queries {
            verify_query(&mut ch, prover.final_value, m, GENERATOR, q, [evals[q], evals[q + m / 2]], &prover.open(q))?;
        }
        Ok(())
    };
    let all: Vec<usize> = (0..m / 2).collect();
    assert!(run(&good, &all).is_ok());
    let mut bad = good.clone();
    bad[77] += Fp2::U;
    let err = run(&bad, &all).unwrap_err();
    println!("corrupted FRI codeword → {err:?}");
    assert!(matches!(err, VerifyError::FriFolding(_) | VerifyError::FriFinal));
    // A random function (degree ≈ m), folded honestly: the last layer has m/2^folds = 8
    // values but only one of them can equal the claimed constant, so a single query
    // accepts with probability ≈ 1/8 = ρ and Q = 32 queries with ≈ 2^-96.
    let mut x = 0x1234_5678u64;
    let mut next = || {
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        Fp::new(x)
    };
    let random: Vec<Fp2> = (0..m).map(|_| Fp2(next(), next())).collect();
    let rejected = all.iter().filter(|&&q| run(&random, &[q]).is_err()).count();
    println!("random codeword rejected by {rejected}/{} single queries (theory: 7/8 = 224)", all.len());
    assert!(rejected >= all.len() * 3 / 4, "single-query rejection rate too low");
    assert!(run(&random, &all).is_err());
}

#[test]
fn serialization_roundtrip_is_canonical() {
    let (digest, proof, params) = honest();
    let bytes = proof.to_bytes();
    assert_eq!(&bytes[..4], b"LSTK");
    let parsed = StarkProof::from_bytes(&bytes).unwrap();
    assert_eq!(parsed, proof);
    assert_eq!(parsed.to_bytes(), bytes);
    stark::verify_rescue_preimage(&digest, &parsed, &params).unwrap();
    println!("serialized proof: {} bytes", bytes.len());

    // Trailing bytes, truncation, wrong magic / version.
    let mut ext = bytes.clone();
    ext.push(0);
    assert_eq!(StarkProof::from_bytes(&ext), Err(VerifyError::MalformedProof));
    for cut in [0usize, 4, 5, 40, bytes.len() / 2, bytes.len() - 1] {
        assert!(StarkProof::from_bytes(&bytes[..cut]).is_err(), "truncated at {cut}");
    }
    let mut bad = bytes.clone();
    bad[0] ^= 1;
    assert!(StarkProof::from_bytes(&bad).is_err());
    let mut bad = bytes.clone();
    bad[4] = 1;
    assert!(StarkProof::from_bytes(&bad).is_err());

    // Non-canonical field element: replace trace_root[0] (bytes 5..13) by x + p.
    let x = u64::from_le_bytes(bytes[5..13].try_into().unwrap());
    if let Some(alias) = x.checked_add(lattice_stark::stark::field::P) {
        let mut nc = bytes.clone();
        nc[5..13].copy_from_slice(&alias.to_le_bytes());
        assert_eq!(StarkProof::from_bytes(&nc), Err(VerifyError::MalformedProof));
    }
    // Absurd length prefix must not allocate or panic.
    let mut huge = bytes.clone();
    huge[69..73].copy_from_slice(&u32::MAX.to_le_bytes()); // ood_trace_z length
    assert_eq!(StarkProof::from_bytes(&huge), Err(VerifyError::MalformedProof));
}

#[test]
fn random_byte_corruption_is_always_rejected() {
    let (digest, proof, params) = honest();
    let bytes = proof.to_bytes();
    let mut s = 0x9E37_79B9_7F4A_7C15u64;
    let mut rejected_by_parser = 0;
    for _ in 0..300 {
        s ^= s << 13;
        s ^= s >> 7;
        s ^= s << 17;
        let pos = (s % bytes.len() as u64) as usize;
        let bit = (s >> 32) % 8;
        let mut b = bytes.clone();
        b[pos] ^= 1 << bit;
        match StarkProof::from_bytes(&b) {
            Err(_) => rejected_by_parser += 1,
            Ok(p) => assert!(
                stark::verify_rescue_preimage(&digest, &p, &params).is_err(),
                "corrupted byte {pos} bit {bit} accepted"
            ),
        }
    }
    println!("300 random bit flips: {rejected_by_parser} rejected by the parser, the rest by the verifier");
}

#[test]
fn proofs_are_randomised_and_hide_the_witness() {
    let params = StarkParams::default();
    let w = witness();
    let (d1, p1) = stark::prove_rescue_preimage(&w, &params, &[10u8; 32]).unwrap();
    let (d2, p2) = stark::prove_rescue_preimage(&w, &params, &[11u8; 32]).unwrap();
    assert_eq!(d1, d2);
    assert_ne!(p1.trace_root, p2.trace_root, "trace commitment must be randomised");
    assert_ne!(p1.ood_trace_z, p2.ood_trace_z, "OOD evaluations must be randomised");
    stark::verify_rescue_preimage(&d1, &p1, &params).unwrap();
    stark::verify_rescue_preimage(&d2, &p2, &params).unwrap();
    // No opened or OOD value (or OOD component) equals a witness element.
    let mut opened: Vec<Fp> = Vec::new();
    for v in p1.ood_trace_z.iter().chain(p1.ood_trace_gz.iter()) {
        opened.extend([v.0, v.1]);
    }
    for q in &p1.queries {
        opened.extend(&q.trace_values);
    }
    for v in &w {
        assert!(!opened.contains(v), "witness element leaked in proof");
    }
    // Without zero-knowledge the proof is deterministic in the witness.
    let nzk = StarkParams { zero_knowledge: false, ..params };
    let (_, a) = stark::prove_rescue_preimage(&w, &nzk, &[10u8; 32]).unwrap();
    let (_, b) = stark::prove_rescue_preimage(&w, &nzk, &[11u8; 32]).unwrap();
    assert_eq!(a, b);
    stark::verify_rescue_preimage(&d1, &a, &nzk).unwrap();
}

#[test]
fn proof_does_not_transfer_between_statements() {
    let (digest, proof, params) = honest();
    // A Fibonacci AIR cannot accept a Rescue proof (shape/transcript mismatch).
    let air = FibonacciAir { n: 8, result: Fp::ONE };
    assert!(stark::verify(&air, &proof, &params).is_err());
    // Nor can the hash-chain AIR with k = 1 (same trace shape, different label/degree).
    assert!(stark::verify_hash_chain(1, &digest, &proof, &params).is_err());
    // Different parameters (query count, grinding) also reject.
    for p2 in [StarkParams { num_queries: 31, ..params }, StarkParams { grinding_bits: 0, ..params }] {
        assert!(stark::verify_rescue_preimage(&digest, &proof, &p2).is_err());
    }
}
