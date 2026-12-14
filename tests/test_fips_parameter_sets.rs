//! Every FIPS 203 / FIPS 204 parameter set: ML-KEM-512/768/1024 and ML-DSA-44/65/87.
//!
//! For each set, a macro instantiates the same battery:
//!
//! * NIST ACVP known-answer tests (`tests/data/*.kat`): ML-KEM keyGen, encapsulation,
//!   decapsulation (incl. implicit rejection) and ek/dk checks; ML-DSA keyGen,
//!   deterministic + hedged sigGen through the internal and external interfaces, and
//!   sigVer (valid and invalid signatures);
//! * end-to-end round trips with random keys, implicit rejection of tampered
//!   ciphertexts, single-bit message / signature mutations, malformed hint encodings,
//!   wrong keys / contexts, and cross-parameter-set length rejection.
//!
//! The ML-KEM-768 / ML-DSA-65 modules are also checked to be exactly the items
//! re-exported by `ml_kem::*` / `ml_dsa::*`.

mod common;

use common::{parse_kat, TestRng};
use lattice_stark::hash::ShakeDrbg;
use lattice_stark::lattice::{ml_dsa, ml_kem};

macro_rules! kem_suite {
    ($name:ident, $m:path, $kat:literal, $sizes:expr) => {
        mod $name {
            use super::*;
            use kem::{Ciphertext, DecapsulationKey, EncapsulationKey, CT_BYTES, DK_BYTES, EK_BYTES};
            use $m as kem;

            const KAT: &str = include_str!($kat);

            #[test]
            fn sizes_match_fips203() {
                assert_eq!((EK_BYTES, DK_BYTES, CT_BYTES), $sizes);
            }

            #[test]
            fn acvp_keygen_encaps_decaps() {
                let cases = parse_kat(KAT);
                let mut counts = [0usize; 4];
                for c in &cases {
                    match c.kind.as_str() {
                        "keygen" => {
                            let d: [u8; 32] = c.bytes("d").try_into().unwrap();
                            let z: [u8; 32] = c.bytes("z").try_into().unwrap();
                            let (ek, dk) = kem::keygen_internal(&d, &z);
                            assert_eq!(ek.0.to_vec(), c.bytes("ek"), "ek");
                            assert_eq!(dk.0.to_vec(), c.bytes("dk"), "dk");
                            counts[0] += 1;
                        }
                        "encaps" => {
                            let ek = EncapsulationKey::from_bytes(&c.bytes("ek")).unwrap();
                            let m: [u8; 32] = c.bytes("m").try_into().unwrap();
                            let (k, ct) = kem::encaps_internal(&ek, &m);
                            assert_eq!(ct.0.to_vec(), c.bytes("c"));
                            assert_eq!(k.as_bytes().to_vec(), c.bytes("k"));
                            counts[1] += 1;
                        }
                        "decaps" => {
                            let dk = DecapsulationKey::from_bytes(&c.bytes("dk")).unwrap();
                            let ct = Ciphertext::from_bytes(&c.bytes("c")).unwrap();
                            assert_eq!(kem::decaps(&dk, &ct).as_bytes().to_vec(), c.bytes("k"), "{}", c.get("reason"));
                            counts[2] += 1;
                        }
                        "ekcheck" => {
                            let ok = EncapsulationKey::from_bytes(&c.bytes("ek")).is_ok();
                            assert_eq!(ok, c.get("passed") == "1", "{}", c.get("reason"));
                            counts[3] += 1;
                        }
                        "dkcheck" => {
                            let ok = DecapsulationKey::from_bytes(&c.bytes("dk")).is_ok();
                            assert_eq!(ok, c.get("passed") == "1", "{}", c.get("reason"));
                            counts[3] += 1;
                        }
                        k => panic!("unknown section {k}"),
                    }
                }
                assert!(counts.iter().all(|&n| n > 0), "{counts:?}");
                println!(
                    "ACVP {}: {} keyGen, {} encaps, {} decaps, {} key checks OK",
                    stringify!($name),
                    counts[0],
                    counts[1],
                    counts[2],
                    counts[3]
                );
            }

            #[test]
            fn roundtrip_and_implicit_rejection() {
                let mut rng = ShakeDrbg::from_seed(concat!("kem-", stringify!($name)).as_bytes());
                let mut pos = TestRng(0x5EED);
                for _ in 0..20 {
                    let (ek, dk) = kem::keygen(&mut rng);
                    assert_eq!(dk.encapsulation_key(), ek);
                    let (ss, ct) = kem::encaps(&ek, &mut rng).unwrap();
                    assert_eq!(kem::decaps(&dk, &ct).as_bytes(), ss.as_bytes());
                    let mut bad = ct.clone();
                    bad.0[pos.below(CT_BYTES as u64) as usize] ^= 1 << pos.below(8);
                    let k1 = kem::decaps(&dk, &bad);
                    assert_ne!(k1.as_bytes(), ss.as_bytes(), "tampered ciphertext accepted");
                    assert_eq!(k1.as_bytes(), kem::decaps(&dk, &bad).as_bytes(), "rejection key must be deterministic");
                }
            }

            #[test]
            fn wrong_lengths_are_rejected() {
                for len in [0, EK_BYTES - 1, EK_BYTES + 1, 800, 1184, 1568] {
                    if len != EK_BYTES {
                        assert!(EncapsulationKey::from_bytes(&vec![0u8; len]).is_err());
                    }
                }
                for len in [0, CT_BYTES - 1, CT_BYTES + 1, 768, 1088, 1568] {
                    if len != CT_BYTES {
                        assert!(Ciphertext::from_bytes(&vec![0u8; len]).is_err());
                    }
                }
                assert!(DecapsulationKey::from_bytes(&vec![0u8; DK_BYTES + 32]).is_err());
            }
        }
    };
}

macro_rules! dsa_suite {
    ($name:ident, $m:path, $kat:literal, $sizes:expr) => {
        mod $name {
            use super::*;
            use dsa::{PublicKey, Signature, SigningKey, CTILDE_BYTES, K, OMEGA, PK_BYTES, SIG_BYTES, SK_BYTES};
            use $m as dsa;

            const KAT: &str = include_str!($kat);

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
            fn sizes_match_fips204() {
                assert_eq!((PK_BYTES, SK_BYTES, SIG_BYTES), $sizes);
            }

            #[test]
            fn acvp_keygen_sign_verify() {
                let cases = parse_kat(KAT);
                let (mut kg, mut det, mut hedged, mut good, mut bad) = (0, 0, 0, 0, 0);
                for c in &cases {
                    match c.kind.as_str() {
                        "keygen" => {
                            let seed: [u8; 32] = c.bytes("seed").try_into().unwrap();
                            let (pk, sk) = dsa::keygen_internal(&seed);
                            assert_eq!(pk.0.to_vec(), c.bytes("pk"), "pk");
                            assert_eq!(sk.0.to_vec(), c.bytes("sk"), "sk");
                            kg += 1;
                        }
                        "sign" => {
                            let sk = SigningKey::from_bytes(&c.bytes("sk")).unwrap();
                            let rnd: [u8; 32] = c.bytes("rnd").try_into().unwrap();
                            let (msg, ctx) = (c.bytes("message"), c.bytes("context"));
                            let mp = m_prime(c.get("interface"), &msg, &ctx);
                            let sig = dsa::sign_internal(&sk, &[&mp], &rnd).unwrap();
                            assert_eq!(sig.0.to_vec(), c.bytes("signature"), "{}", c.get("interface"));
                            if rnd == [0u8; 32] {
                                det += 1;
                                if c.get("interface") == "external" {
                                    assert_eq!(dsa::sign_deterministic(&sk, &msg, &ctx).unwrap(), sig);
                                }
                            } else {
                                hedged += 1;
                            }
                        }
                        "verify" => {
                            let pk = PublicKey::from_bytes(&c.bytes("pk")).unwrap();
                            let sig = Signature::from_bytes(&c.bytes("signature")).unwrap();
                            let (msg, ctx) = (c.bytes("message"), c.bytes("context"));
                            let mp = m_prime(c.get("interface"), &msg, &ctx);
                            let ok = dsa::verify_internal(&pk, &[&mp], &sig);
                            assert_eq!(ok, c.get("passed") == "1", "{}", c.get("reason"));
                            if ok {
                                good += 1;
                            } else {
                                bad += 1;
                            }
                        }
                        k => panic!("unknown section {k}"),
                    }
                }
                assert!(kg > 0 && det > 0 && hedged > 0 && good > 0 && bad > 0);
                println!(
                    "ACVP {}: {kg} keyGen, {det} det + {hedged} hedged sigGen, {good} valid + {bad} invalid sigVer OK",
                    stringify!($name)
                );
            }

            #[test]
            fn roundtrip_and_mutations() {
                let mut rng = ShakeDrbg::from_seed(concat!("dsa-", stringify!($name)).as_bytes());
                let mut pos = TestRng(0xC0FFEE);
                for i in 0..8u32 {
                    let (pk, sk) = dsa::keygen(&mut rng);
                    let msg = format!("message {i}").into_bytes();
                    let sig = dsa::sign(&sk, &msg, b"ctx", &mut rng).unwrap();
                    assert!(dsa::verify(&pk, &msg, b"ctx", &sig));
                    let det = dsa::sign_deterministic(&sk, &msg, b"").unwrap();
                    assert!(dsa::verify(&pk, &msg, b"", &det));
                    assert!(!dsa::verify(&pk, &msg, b"ctx", &det), "context must be bound");
                    // Message bit flips.
                    for _ in 0..8 {
                        let mut m = msg.clone();
                        let at = pos.below(m.len() as u64) as usize;
                        m[at] ^= 1 << pos.below(8);
                        assert!(!dsa::verify(&pk, &m, b"ctx", &sig));
                    }
                    // Signature bit flips: c̃, z and the hint section.
                    let mut spots = vec![0, CTILDE_BYTES - 1, CTILDE_BYTES, SIG_BYTES - OMEGA - K, SIG_BYTES - 1];
                    for _ in 0..40 {
                        spots.push(pos.below(SIG_BYTES as u64) as usize);
                    }
                    for b in spots {
                        let mut s = sig.clone();
                        s.0[b] ^= 1 << pos.below(8);
                        assert!(!dsa::verify(&pk, &msg, b"ctx", &s), "flipped byte {b} accepted");
                    }
                }
            }

            #[test]
            fn malformed_hints_wrong_keys_and_lengths() {
                let mut rng = ShakeDrbg::from_seed(concat!("dsa-hint-", stringify!($name)).as_bytes());
                let (pk, sk) = dsa::keygen(&mut rng);
                let (pk2, _) = dsa::keygen(&mut rng);
                let sig = dsa::sign_deterministic(&sk, b"hint", b"").unwrap();
                assert!(dsa::verify(&pk, b"hint", b"", &sig));
                assert!(!dsa::verify(&pk2, b"hint", b"", &sig));
                // Cumulative hint count above ω.
                let mut s = sig.clone();
                s.0[SIG_BYTES - K] = (OMEGA + 1) as u8;
                assert!(!dsa::verify(&pk, b"hint", b"", &s));
                // Non-zero padding after the last used hint index.
                let used = sig.0[SIG_BYTES - 1] as usize;
                if used < OMEGA {
                    let mut s = sig.clone();
                    s.0[SIG_BYTES - OMEGA - K + OMEGA - 1] = 1;
                    assert!(!dsa::verify(&pk, b"hint", b"", &s));
                }
                for len in [0, PK_BYTES - 1, PK_BYTES + 1] {
                    assert!(PublicKey::from_bytes(&vec![0u8; len]).is_err());
                }
                for len in [SIG_BYTES - 1, SIG_BYTES + 1, 2420, 3309, 4627] {
                    if len != SIG_BYTES {
                        assert!(Signature::from_bytes(&vec![0u8; len]).is_err());
                    }
                }
            }
        }
    };
}

kem_suite!(ml_kem_512, lattice_stark::lattice::ml_kem_512, "data/ml_kem_512.kat", (800, 1632, 768));
kem_suite!(ml_kem_768, lattice_stark::lattice::ml_kem_768, "data/ml_kem_768.kat", (1184, 2400, 1088));
kem_suite!(ml_kem_1024, lattice_stark::lattice::ml_kem_1024, "data/ml_kem_1024.kat", (1568, 3168, 1568));
dsa_suite!(ml_dsa_44, lattice_stark::lattice::ml_dsa_44, "data/ml_dsa_44.kat", (1312, 2560, 2420));
dsa_suite!(ml_dsa_65, lattice_stark::lattice::ml_dsa_65, "data/ml_dsa_65.kat", (1952, 4032, 3309));
dsa_suite!(ml_dsa_87, lattice_stark::lattice::ml_dsa_87, "data/ml_dsa_87.kat", (2592, 4896, 4627));

#[test]
fn default_modules_are_the_768_and_65_sets() {
    // `ml_kem::*` / `ml_dsa::*` are re-exports, not copies: the types unify.
    let (ek, _dk): (ml_kem::EncapsulationKey, ml_kem::DecapsulationKey) =
        lattice_stark::lattice::ml_kem_768::keygen_internal(&[1; 32], &[2; 32]);
    assert_eq!(ek.0.len(), ml_kem::EK_BYTES);
    let (pk, _sk): (ml_dsa::PublicKey, ml_dsa::SigningKey) =
        lattice_stark::lattice::ml_dsa_65::keygen_internal(&[3; 32]);
    assert_eq!(pk.0.len(), ml_dsa::PK_BYTES);
    assert_eq!((ml_kem::K, ml_dsa::K, ml_dsa::L), (3, 6, 5));
}
