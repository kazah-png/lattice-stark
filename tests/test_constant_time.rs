//! Constant-time discipline and ring-arithmetic equivalence.
//!
//! 1. **Algebra**: NTT-based multiplication in `Z_q[X]/(X^256+1)` equals schoolbook
//!    negacyclic convolution for 1,000 random pairs, for both `q = 3329` and
//!    `q = 8380417`; Montgomery/NTT round-trips are exact.
//! 2. **Static audit**: the bodies of the secret-handling kernels contain no `if`,
//!    `match`, `/`, `%`, `while`, `loop` or early `return` — the source-level
//!    definition of "no secret-dependent control flow and no hardware division".
//! 3. **Dynamic audit (dudect)**: Welch's t-test on wall-clock timings of
//!    ML-KEM decapsulation (valid vs. invalid ciphertexts) and `ct_eq`
//!    (equal vs. differing inputs). A deliberately leaky comparison is measured as a
//!    positive control so the harness is shown to have detection power.

mod common;

use common::{crop, welch_t, TestRng};
use lattice_stark::ct::{conditional_assign, conditional_swap, ct_eq, ct_lt_u64, ct_select_u64, Choice};
use lattice_stark::hash::ShakeDrbg;
use lattice_stark::lattice::{ml_kem, ring_dilithium as rd, ring_kyber as rk};
use std::hint::black_box;
use std::time::Instant;

// ---------------------------------------------------------------------------------
// 1. Algebra
// ---------------------------------------------------------------------------------

fn schoolbook_negacyclic(a: &[i64], b: &[i64], q: i64) -> Vec<i64> {
    let n = a.len();
    let mut c = vec![0i64; n];
    for i in 0..n {
        for j in 0..n {
            let p = a[i] * b[j] % q;
            if i + j < n {
                c[i + j] = (c[i + j] + p) % q;
            } else {
                c[i + j - n] = (c[i + j - n] - p) % q; // X^256 = -1
            }
        }
    }
    c.into_iter().map(|x| x.rem_euclid(q)).collect()
}

#[test]
fn kyber_ntt_multiplication_matches_schoolbook_1000() {
    let mut r = TestRng(0x1234_5678);
    let q = rk::Q as i64;
    for _ in 0..1000 {
        let mut a = rk::Poly::zero();
        let mut b = rk::Poly::zero();
        for i in 0..rk::N {
            a.coeffs[i] = r.below(q as u64) as i16;
            b.coeffs[i] = (r.below(q as u64) as i64 - q / 2) as i16; // also exercise negatives
        }
        let av: Vec<i64> = a.coeffs.iter().map(|&x| x as i64).collect();
        let bv: Vec<i64> = b.coeffs.iter().map(|&x| x as i64).collect();
        let expect = schoolbook_negacyclic(&av, &bv, q);

        let (mut ah, mut bh) = (a, b);
        ah.ntt();
        ah.reduce();
        bh.ntt();
        bh.reduce();
        let mut c = ah.basemul_montgomery(&bh); // × 2^-16
        c.reduce();
        c.invntt_tomont(); // × 2^16
        let got: Vec<i64> = c.canonical().iter().map(|&x| x as i64).collect();
        assert_eq!(got, expect);
    }
}

#[test]
fn dilithium_ntt_multiplication_matches_schoolbook_1000() {
    let mut r = TestRng(0xABCD_EF01);
    let q = rd::Q as i64;
    for _ in 0..1000 {
        let mut a = rd::Poly::zero();
        let mut b = rd::Poly::zero();
        for i in 0..rd::N {
            a.coeffs[i] = r.below(q as u64) as i32;
            b.coeffs[i] = (r.below(q as u64) as i64 - q / 2) as i32;
        }
        let av: Vec<i64> = a.coeffs.iter().map(|&x| x as i64).collect();
        let bv: Vec<i64> = b.coeffs.iter().map(|&x| x as i64).collect();
        let expect = schoolbook_negacyclic(&av, &bv, q);

        let (mut ah, mut bh) = (a, b);
        ah.ntt();
        bh.ntt();
        let mut c = ah.pointwise_montgomery(&bh); // × 2^-32
        c.invntt_tomont(); // × 2^32
        let got: Vec<i64> = c.coeffs.iter().map(|&x| rd::freeze(x) as i64).collect();
        assert_eq!(got, expect);
    }
}

#[test]
fn montgomery_ntt_roundtrips_are_exact() {
    let mut r = TestRng(42);
    for _ in 0..1000 {
        // Kyber: invntt_tomont(ntt(a)) = a · 2^16 mod q.
        let mut a = rk::Poly::zero();
        for c in a.coeffs.iter_mut() {
            *c = r.below(rk::Q as u64) as i16;
        }
        let mut t = a;
        t.ntt();
        t.reduce();
        t.invntt_tomont();
        let mont = (1i64 << 16) % rk::Q as i64;
        for (&got, &orig) in t.canonical().iter().zip(a.coeffs.iter()) {
            assert_eq!(got as i64, (orig as i64 * mont).rem_euclid(rk::Q as i64));
        }
        // Dilithium: invntt_tomont(ntt(a)) = a · 2^32 mod q.
        let mut b = rd::Poly::zero();
        for c in b.coeffs.iter_mut() {
            *c = r.below(rd::Q as u64) as i32;
        }
        let mut u = b;
        u.ntt();
        u.reduce();
        u.invntt_tomont();
        let mont = (1i64 << 32) % rd::Q as i64;
        for (&got, &orig) in u.coeffs.iter().zip(b.coeffs.iter()) {
            assert_eq!(rd::freeze(got) as i64, (orig as i64 * mont).rem_euclid(rd::Q as i64));
        }
    }
    // Montgomery reduction identities on random products.
    for _ in 0..100_000 {
        let a = (r.below(2 * rk::Q as u64) as i32) - rk::Q as i32;
        let b = (r.below(2 * rk::Q as u64) as i32) - rk::Q as i32;
        let m = rk::fqmul(a as i16, b as i16) as i64;
        assert_eq!((m << 16).rem_euclid(rk::Q as i64), (a as i64 * b as i64).rem_euclid(rk::Q as i64));
        let x = (r.next_u64() % (rd::Q as u64)) as i64;
        let y = (r.next_u64() % (rd::Q as u64)) as i64 - rd::Q as i64 / 2;
        let m = rd::montgomery_reduce(x * y) as i64;
        assert!(m.abs() < rd::Q as i64);
        assert_eq!((m << 32).rem_euclid(rd::Q as i64), (x * y).rem_euclid(rd::Q as i64));
    }
}

#[test]
fn ct_primitives_are_functionally_correct() {
    let mut r = TestRng(7);
    for _ in 0..10_000 {
        let (a, b) = (r.next_u64() >> r.below(64), r.next_u64() >> r.below(64));
        assert_eq!(ct_lt_u64(a, b).unwrap_u8() == 1, a < b);
        assert_eq!(ct_select_u64(a, b, Choice::from_u8(0)), a);
        assert_eq!(ct_select_u64(a, b, Choice::from_u8(1)), b);
    }
    for len in [0usize, 1, 31, 32, 1088] {
        let x: Vec<u8> = (0..len).map(|_| r.next_u64() as u8).collect();
        let mut y = x.clone();
        assert_eq!(ct_eq(&x, &y).unwrap_u8(), 1);
        if len > 0 {
            let i = r.below(len as u64) as usize;
            y[i] ^= 1 << r.below(8);
            assert_eq!(ct_eq(&x, &y).unwrap_u8(), 0);
        }
    }
    let mut a = [1u64, 2, 3];
    let mut b = [7u64, 8, 9];
    conditional_swap(&mut a, &mut b, Choice::from_u8(1));
    assert_eq!((a, b), ([7, 8, 9], [1, 2, 3]));
    let mut d = [0u8; 4];
    conditional_assign(&mut d, &[1, 2, 3, 4], Choice::from_u8(0));
    assert_eq!(d, [0; 4]);
}

// ---------------------------------------------------------------------------------
// 2. Static audit of secret-handling kernels
// ---------------------------------------------------------------------------------

/// Extract the body of `fn name` from Rust source (brace matching).
fn fn_body<'a>(src: &'a str, name: &str) -> &'a str {
    let pat = format!("fn {name}(");
    let start = src.find(&pat).unwrap_or_else(|| panic!("fn {name} not found"));
    let open = start + src[start..].find('{').unwrap();
    let mut depth = 0;
    for (i, ch) in src[open..].char_indices() {
        match ch {
            '{' => depth += 1,
            '}' => {
                depth -= 1;
                if depth == 0 {
                    return &src[open..open + i + 1];
                }
            }
            _ => {}
        }
    }
    panic!("unbalanced braces in {name}");
}

fn strip_comments(body: &str) -> String {
    body.lines().map(|l| l.split("//").next().unwrap_or("")).collect::<Vec<_>>().join("\n")
}

fn assert_branch_free(file: &str, src: &str, funcs: &[&str]) {
    for f in funcs {
        let body = strip_comments(fn_body(src, f));
        for bad in ["if ", "match ", "while ", "loop ", "return", " / ", " % ", "/=", "%="] {
            assert!(!body.contains(bad), "{file}::{f} contains `{}` — not constant-time by construction", bad.trim());
        }
    }
}

#[test]
fn secret_kernels_have_no_branches_or_divisions() {
    let kyber = include_str!("../src/lattice/ring_kyber.rs");
    assert_branch_free(
        "ring_kyber",
        kyber,
        &[
            "montgomery_reduce",
            "barrett_reduce",
            "fqmul",
            "caddq",
            "compress",
            "decompress",
            "cbd2",
            "cbd3",
            "from_msg",
            "to_msg",
            "basemul",
            "canonical",
        ],
    );
    let dil = include_str!("../src/lattice/ring_dilithium.rs");
    assert_branch_free(
        "ring_dilithium",
        dil,
        &[
            "montgomery_reduce",
            "reduce32",
            "caddq",
            "freeze",
            "power2round",
            "decompose",
            "make_hint",
            "use_hint",
            "make_hint_gamma",
            "decompose_88",
            "make_hint_88",
            "use_hint_88",
            "pointwise_montgomery",
        ],
    );
    // The η = 2 / η = 4 coefficient map of RejBoundedPoly (shared by all ML-DSA sets).
    let dsa = include_str!("../src/lattice/ml_dsa_impl.rs");
    assert_branch_free("ml_dsa_impl", dsa, &["coeff_from_half_byte"]);
    let subtle = include_str!("../src/ct/subtle.rs");
    assert_branch_free(
        "ct::subtle",
        subtle,
        &[
            "ct_is_zero_u64",
            "ct_eq_u64",
            "ct_lt_u64",
            "ct_lt_u32",
            "ct_select_u8",
            "ct_select_u64",
            "ct_select_i16",
            "ct_select_i32",
            "mask_u64",
        ],
    );
    let field = include_str!("../src/stark/field.rs");
    assert_branch_free("stark::field", field, &["canonicalize", "reduce128"]);
    // Decapsulation (shared by ML-KEM-512/768/1024): the only data-dependent decision is a
    // masked conditional_assign.
    let kem = include_str!("../src/lattice/ml_kem_impl.rs");
    let decaps = strip_comments(fn_body(kem, "decaps"));
    assert!(decaps.contains("conditional_assign") && decaps.contains("ct_eq"));
    assert!(!decaps.contains("if "), "decaps must not branch on ciphertext validity");
}

// ---------------------------------------------------------------------------------
// 3. Dynamic timing audit (dudect-style Welch t-test)
// ---------------------------------------------------------------------------------

/// |t| above this is "definitely leaking" in dudect terminology.
const T_THRESHOLD: f64 = 10.0;

/// Interleave two input classes in random order, time `f` and return Welch's t.
fn dudect<F: FnMut(bool)>(samples: usize, mut f: F) -> f64 {
    let mut order = TestRng(0x5EED);
    let (mut a, mut b) = (Vec::with_capacity(samples), Vec::with_capacity(samples));
    for _ in 0..samples / 10 {
        f(order.next_u64() & 1 == 0); // warm-up
    }
    for _ in 0..2 * samples {
        let class = order.next_u64() & 1 == 0;
        let t = Instant::now();
        f(class);
        let dt = t.elapsed().as_nanos() as f64;
        if class {
            a.push(dt);
        } else {
            b.push(dt);
        }
    }
    welch_t(&crop(a, 0.9), &crop(b, 0.9))
}

#[test]
fn dudect_harness_detects_a_leaky_comparison() {
    // Positive control: early-exit comparison on 64 KiB, class A differs at byte 0.
    let x = vec![0xA5u8; 1 << 16];
    let y_eq = x.clone();
    let mut y_ne = x.clone();
    y_ne[0] ^= 1;
    let t = dudect(3000, |class| {
        let y = if class { &y_ne } else { &y_eq };
        black_box(black_box(&x[..]) == black_box(&y[..]));
    });
    println!("leaky slice == : t = {t:.1}");
    assert!(t.abs() > T_THRESHOLD, "harness failed to detect an obvious leak (t = {t:.2})");
}

#[test]
fn dudect_ct_eq_is_constant_time() {
    let x = vec![0xA5u8; 1 << 16];
    let y_eq = x.clone();
    let mut y_ne = x.clone();
    y_ne[0] ^= 1;
    let t = dudect(3000, |class| {
        let y = if class { &y_ne } else { &y_eq };
        black_box(ct_eq(black_box(&x), black_box(y)).unwrap_u8());
    });
    println!("ct_eq: t = {t:.2}");
    assert!(t.abs() < T_THRESHOLD, "ct_eq timing depends on data (t = {t:.2})");
}

#[test]
fn dudect_ml_kem_decaps_valid_vs_invalid_ciphertext() {
    let mut rng = ShakeDrbg::from_seed(b"dudect");
    let (ek, dk) = ml_kem::keygen(&mut rng);
    let (_, valid) = ml_kem::encaps(&ek, &mut rng).unwrap();
    let mut invalid = valid.clone();
    invalid.0[500] ^= 0x10;
    let t = dudect(4000, |class| {
        let ct = if class { &invalid } else { &valid };
        black_box(ml_kem::decaps(black_box(&dk), black_box(ct)));
    });
    println!("ML-KEM decaps valid vs. invalid: t = {t:.2}");
    assert!(t.abs() < T_THRESHOLD, "decapsulation time depends on ciphertext validity (t = {t:.2})");
}
