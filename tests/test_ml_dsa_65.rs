//! ML-DSA-65 (FIPS 204): NIST ACVP known-answer tests (key generation, deterministic
//! and hedged signing through both the internal and external interfaces,
//! verification) plus end-to-end and forgery-rejection tests.

mod common;

use common::{parse_kat, TestRng};
use lattice_stark::hash::ShakeDrbg;
use lattice_stark::lattice::ml_dsa::{self, PublicKey, Signature, SigningKey, PK_BYTES, SIG_BYTES, SK_BYTES};

const KAT: &str = include_str!("data/ml_dsa_65.kat");

#[test]
fn sizes_match_fips204() {
    assert_eq!((PK_BYTES, SK_BYTES, SIG_BYTES), (1952, 4032, 3309));
}

#[test]
fn acvp_keygen() {
    let cases: Vec<_> = parse_kat(KAT).into_iter().filter(|c| c.kind == "keygen").collect();
    assert!(!cases.is_empty());
    for c in &cases {
        let seed: [u8; 32] = c.bytes("seed").try_into().unwrap();
        let (pk, sk) = ml_dsa::keygen_internal(&seed);
        assert_eq!(pk.0.to_vec(), c.bytes("pk"));
        assert_eq!(sk.0.to_vec(), c.bytes("sk"));
    }
    println!("ACVP ML-DSA-65 keyGen: {} vectors OK", cases.len());
}

fn m_prime(interface: &str, msg: &[u8], ctx: &[u8]) -> Vec<u8> {
    match interface {
        "internal" => msg.to_vec(),
        _ => {
            let mut v = vec![0u8, ctx.len() as u8];
            v.extend_from_slice(ctx);
            v.extend_from_slice(msg);
            v
        }
    }
}

#[test]
fn acvp_sign() {
    let cases: Vec<_> = parse_kat(KAT).into_iter().filter(|c| c.kind == "sign").collect();
    assert!(!cases.is_empty());
    let (mut det, mut hedged) = (0, 0);
    for c in &cases {
        let sk = SigningKey::from_bytes(&c.bytes("sk")).unwrap();
        let rnd: [u8; 32] = c.bytes("rnd").try_into().unwrap();
        let (msg, ctx) = (c.bytes("message"), c.bytes("context"));
        let mp = m_prime(c.get("interface"), &msg, &ctx);
        let sig = ml_dsa::sign_internal(&sk, &[&mp], &rnd).unwrap();
        assert_eq!(sig.0.to_vec(), c.bytes("signature"), "interface {}", c.get("interface"));
        if rnd == [0u8; 32] {
            det += 1;
            if c.get("interface") == "external" {
                // The public deterministic API must agree.
                assert_eq!(ml_dsa::sign_deterministic(&sk, &msg, &ctx).unwrap(), sig);
            }
        } else {
            hedged += 1;
        }
    }
    println!("ACVP ML-DSA-65 sigGen: {} deterministic + {} hedged vectors OK", det, hedged);
}

#[test]
fn acvp_verify() {
    let cases: Vec<_> = parse_kat(KAT).into_iter().filter(|c| c.kind == "verify").collect();
    assert!(!cases.is_empty());
    for c in &cases {
        let pk = PublicKey::from_bytes(&c.bytes("pk")).unwrap();
        let sig = Signature::from_bytes(&c.bytes("signature")).unwrap();
        let (msg, ctx) = (c.bytes("message"), c.bytes("context"));
        let mp = m_prime(c.get("interface"), &msg, &ctx);
        let ok = ml_dsa::verify_internal(&pk, &[&mp], &sig);
        assert_eq!(ok, c.get("passed") == "1", "reason: {}", c.get("reason"));
    }
    println!("ACVP ML-DSA-65 sigVer: {} vectors OK", cases.len());
}

#[test]
fn keygen_sign_verify_roundtrip() {
    let mut rng = ShakeDrbg::from_seed(b"ml-dsa roundtrip");
    for i in 0..25u32 {
        let (pk, sk) = ml_dsa::keygen(&mut rng);
        let msg = format!("message number {i}").into_bytes();
        let sig = ml_dsa::sign(&sk, &msg, b"ctx", &mut rng).unwrap();
        assert!(ml_dsa::verify(&pk, &msg, b"ctx", &sig));
        let det = ml_dsa::sign_deterministic(&sk, &msg, b"").unwrap();
        assert!(ml_dsa::verify(&pk, &msg, b"", &det));
        assert_eq!(det, ml_dsa::sign_deterministic(&sk, &msg, b"").unwrap(), "deterministic signing must be stable");
    }
}

#[test]
fn single_bit_message_mutations_are_rejected() {
    let mut rng = ShakeDrbg::from_seed(b"ml-dsa msg flip");
    let (pk, sk) = ml_dsa::keygen(&mut rng);
    let msg = b"transfer 100 coins to alice".to_vec();
    let sig = ml_dsa::sign(&sk, &msg, b"", &mut rng).unwrap();
    assert!(ml_dsa::verify(&pk, &msg, b"", &sig));
    for byte in 0..msg.len() {
        for bit in 0..8 {
            let mut m = msg.clone();
            m[byte] ^= 1 << bit;
            assert!(!ml_dsa::verify(&pk, &m, b"", &sig), "accepted flipped message bit {byte}:{bit}");
        }
    }
    // Truncation / extension.
    assert!(!ml_dsa::verify(&pk, &msg[..msg.len() - 1], b"", &sig));
    let mut longer = msg.clone();
    longer.push(0);
    assert!(!ml_dsa::verify(&pk, &longer, b"", &sig));
}

#[test]
fn single_bit_signature_mutations_are_rejected() {
    let mut rng = ShakeDrbg::from_seed(b"ml-dsa sig flip");
    let (pk, sk) = ml_dsa::keygen(&mut rng);
    let msg = b"post-quantum".to_vec();
    let sig = ml_dsa::sign(&sk, &msg, b"", &mut rng).unwrap();
    let mut pos = TestRng(0xDEAD_BEEF_CAFE_F00D);
    // Deterministically cover c̃, every z polynomial and the hint section, plus random bits.
    let mut positions: Vec<usize> =
        vec![0, 47, 48, 48 + 640, 48 + 4 * 640 + 639, SIG_BYTES - 61, SIG_BYTES - 7, SIG_BYTES - 1];
    for _ in 0..400 {
        positions.push(pos.below(SIG_BYTES as u64) as usize);
    }
    for &byte in &positions {
        for bit in [0u8, 3, 7] {
            let mut s = sig.clone();
            s.0[byte] ^= 1 << bit;
            assert!(!ml_dsa::verify(&pk, &msg, b"", &s), "accepted signature with flipped bit {byte}:{bit}");
        }
    }
}

#[test]
fn wrong_key_and_context_are_rejected() {
    let mut rng = ShakeDrbg::from_seed(b"ml-dsa wrong key");
    let (pk, sk) = ml_dsa::keygen(&mut rng);
    let (pk2, _) = ml_dsa::keygen(&mut rng);
    let sig = ml_dsa::sign(&sk, b"m", b"A", &mut rng).unwrap();
    assert!(ml_dsa::verify(&pk, b"m", b"A", &sig));
    assert!(!ml_dsa::verify(&pk2, b"m", b"A", &sig));
    assert!(!ml_dsa::verify(&pk, b"m", b"B", &sig));
    assert!(!ml_dsa::verify(&pk, b"m", b"", &sig));
    let long_ctx = [0u8; 256];
    assert_eq!(ml_dsa::sign(&sk, b"m", &long_ctx, &mut rng).err(), Some(lattice_stark::Error::ContextTooLong));
    assert!(!ml_dsa::verify(&pk, b"m", &long_ctx, &sig));
}

#[test]
fn malformed_hint_encodings_are_rejected() {
    let mut rng = ShakeDrbg::from_seed(b"ml-dsa hints");
    let (pk, sk) = ml_dsa::keygen(&mut rng);
    let sig = ml_dsa::sign_deterministic(&sk, b"hint", b"").unwrap();
    let hint = SIG_BYTES - (55 + 6);
    // Non-monotone cumulative counts.
    let mut s = sig.clone();
    s.0[SIG_BYTES - 6] = 56; // > ω
    assert!(!ml_dsa::verify(&pk, b"hint", b"", &s));
    // Non-zero padding after the last index.
    let mut s = sig.clone();
    let used = s.0[SIG_BYTES - 1] as usize;
    if used < 55 {
        s.0[hint + 54] = 1;
        assert!(!ml_dsa::verify(&pk, b"hint", b"", &s));
    }
}
