//! ML-KEM-768 (FIPS 203): NIST ACVP known-answer tests, end-to-end correctness,
//! input validation and implicit rejection of corrupted ciphertexts.

mod common;

use common::{parse_kat, TestRng};
use lattice_stark::hash::{Shake256, ShakeDrbg};
use lattice_stark::lattice::ml_kem::{
    self, Ciphertext, DecapsulationKey, EncapsulationKey, CT_BYTES, DK_BYTES, EK_BYTES,
};

const KAT: &str = include_str!("data/ml_kem_768.kat");

#[test]
fn sizes_match_fips203() {
    assert_eq!((EK_BYTES, DK_BYTES, CT_BYTES), (1184, 2400, 1088));
}

#[test]
fn acvp_keygen() {
    let cases: Vec<_> = parse_kat(KAT).into_iter().filter(|c| c.kind == "keygen").collect();
    assert!(!cases.is_empty());
    for c in &cases {
        let d: [u8; 32] = c.bytes("d").try_into().unwrap();
        let z: [u8; 32] = c.bytes("z").try_into().unwrap();
        let (ek, dk) = ml_kem::keygen_internal(&d, &z);
        assert_eq!(ek.0.to_vec(), c.bytes("ek"), "ek mismatch");
        assert_eq!(dk.0.to_vec(), c.bytes("dk"), "dk mismatch");
    }
    println!("ACVP ML-KEM-768 keyGen: {} vectors OK", cases.len());
}

#[test]
fn acvp_encaps() {
    let cases: Vec<_> = parse_kat(KAT).into_iter().filter(|c| c.kind == "encaps").collect();
    assert!(!cases.is_empty());
    for c in &cases {
        let ek = EncapsulationKey::from_bytes(&c.bytes("ek")).unwrap();
        let m: [u8; 32] = c.bytes("m").try_into().unwrap();
        let (k, ct) = ml_kem::encaps_internal(&ek, &m);
        assert_eq!(ct.0.to_vec(), c.bytes("c"));
        assert_eq!(k.as_bytes().to_vec(), c.bytes("k"));
    }
    println!("ACVP ML-KEM-768 encapsulation: {} vectors OK", cases.len());
}

#[test]
fn acvp_decaps_including_implicit_rejection() {
    let cases: Vec<_> = parse_kat(KAT).into_iter().filter(|c| c.kind == "decaps").collect();
    assert!(!cases.is_empty());
    let mut rejected = 0;
    for c in &cases {
        let dk = DecapsulationKey::from_bytes(&c.bytes("dk")).unwrap();
        let ct = Ciphertext::from_bytes(&c.bytes("c")).unwrap();
        let k = ml_kem::decaps(&dk, &ct);
        assert_eq!(k.as_bytes().to_vec(), c.bytes("k"), "reason: {}", c.get("reason"));
        if c.get("reason") != "valid decapsulation" {
            rejected += 1;
        }
    }
    println!("ACVP ML-KEM-768 decapsulation: {} vectors OK ({} implicit rejections)", cases.len(), rejected);
}

#[test]
fn acvp_key_checks() {
    let cases = parse_kat(KAT);
    let mut n = 0;
    for c in cases.iter().filter(|c| c.kind == "ekcheck") {
        let ok = EncapsulationKey::from_bytes(&c.bytes("ek")).is_ok();
        assert_eq!(ok, c.get("passed") == "1");
        n += 1;
    }
    for c in cases.iter().filter(|c| c.kind == "dkcheck") {
        let ok = DecapsulationKey::from_bytes(&c.bytes("dk")).is_ok();
        assert_eq!(ok, c.get("passed") == "1");
        n += 1;
    }
    assert!(n > 0);
}

#[test]
fn keygen_encaps_decaps_roundtrip() {
    let mut rng = ShakeDrbg::from_seed(b"ml-kem roundtrip");
    for _ in 0..200 {
        let (ek, dk) = ml_kem::keygen(&mut rng);
        assert!(ek.modulus_check());
        assert!(dk.hash_check());
        assert!(dk.encapsulation_key() == ek);
        let (ss_b, ct) = ml_kem::encaps(&ek, &mut rng).unwrap();
        let ss_a = ml_kem::decaps(&dk, &ct);
        assert_eq!(ss_a.as_bytes(), ss_b.as_bytes());
    }
}

/// `J(z ‖ c)` — the value implicit rejection must return.
fn implicit_reject_key(dk: &DecapsulationKey, ct: &[u8]) -> [u8; 32] {
    let z = &dk.0[DK_BYTES - 32..];
    let mut out = [0u8; 32];
    Shake256::digest_into(&[z, ct], &mut out);
    out
}

#[test]
fn tampered_ciphertexts_are_implicitly_rejected() {
    let mut rng = ShakeDrbg::from_seed(b"ml-kem tamper");
    let mut pos = TestRng(0x9E37_79B9_7F4A_7C15);
    let (ek, dk) = ml_kem::keygen(&mut rng);
    let (ss, ct) = ml_kem::encaps(&ek, &mut rng).unwrap();
    // Every byte region (u part and v part), random bit positions.
    for trial in 0..300 {
        let byte = if trial < 2 { [0, CT_BYTES - 1][trial] } else { pos.below(CT_BYTES as u64) as usize };
        let bit = pos.below(8) as u8;
        let mut bad = ct.clone();
        bad.0[byte] ^= 1 << bit;
        let k = ml_kem::decaps(&dk, &bad);
        assert_ne!(k.as_bytes(), ss.as_bytes(), "byte {byte} bit {bit}");
        assert_eq!(k.as_bytes(), &implicit_reject_key(&dk, &bad.0), "rejection key must be J(z||c)");
        // Deterministic.
        assert_eq!(ml_kem::decaps(&dk, &bad).as_bytes(), k.as_bytes());
    }
    // The untouched ciphertext still decapsulates correctly.
    assert_eq!(ml_kem::decaps(&dk, &ct).as_bytes(), ss.as_bytes());
}

#[test]
fn wrong_key_yields_unrelated_secret() {
    let mut rng = ShakeDrbg::from_seed(b"ml-kem wrong key");
    let (ek, _dk) = ml_kem::keygen(&mut rng);
    let (_ek2, dk2) = ml_kem::keygen(&mut rng);
    let (ss, ct) = ml_kem::encaps(&ek, &mut rng).unwrap();
    assert_ne!(ml_kem::decaps(&dk2, &ct).as_bytes(), ss.as_bytes());
}

#[test]
fn malformed_inputs_are_rejected() {
    assert!(EncapsulationKey::from_bytes(&[0u8; 10]).is_err());
    assert!(Ciphertext::from_bytes(&[0u8; CT_BYTES + 1]).is_err());
    // A coefficient ≥ q in ek fails the modulus check.
    let mut rng = ShakeDrbg::from_seed(b"ml-kem modcheck");
    let (ek, _) = ml_kem::keygen(&mut rng);
    let mut bad = ek.0;
    bad[0] = 0xFF;
    bad[1] |= 0x0F; // first 12-bit coefficient = 0xFFF = 4095 ≥ 3329
    assert_eq!(EncapsulationKey::from_bytes(&bad).err(), Some(lattice_stark::Error::InvalidEncapsulationKey));
    let bad_ek = EncapsulationKey(bad);
    assert!(ml_kem::encaps(&bad_ek, &mut rng).is_err());
    // A modified H(ek) inside dk fails the hash check.
    let (_, dk) = ml_kem::keygen(&mut rng);
    let mut raw = dk.0;
    raw[DK_BYTES - 40] ^= 1;
    assert_eq!(DecapsulationKey::from_bytes(&raw).err(), Some(lattice_stark::Error::InvalidDecapsulationKey));
}
