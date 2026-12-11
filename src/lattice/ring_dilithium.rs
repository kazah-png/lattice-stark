//! The ML-DSA ring `R_q = Z_8380417[X]/(X^256 + 1)`.
//!
//! * Montgomery arithmetic with `R = 2^32` (`q^{-1} mod 2^32 = 58728449`).
//! * Full 8-layer negacyclic NTT with the primitive 512-th root `ζ = 1753`
//!   (`X^256 + 1 = Π (X - ζ^{2·brv8(i)+1})`), so NTT-domain multiplication is pointwise.
//! * Constant-time `Power2Round`, `Decompose`, `HighBits`, `LowBits`, `MakeHint`,
//!   `UseHint` and `ℓ∞` norm checks for `γ2 = (q-1)/32`.

use crate::ct::Zeroize;

/// Polynomial degree.
pub const N: usize = 256;
/// The modulus `q = 2^23 - 2^13 + 1`.
pub const Q: i32 = 8_380_417;
/// `q^{-1} mod 2^32`.
const QINV: i32 = 58_728_449;
/// Dropped bits of `t`.
pub const D: u32 = 13;
/// Low-order rounding range for ML-DSA-65.
pub const GAMMA2: i32 = (Q - 1) / 32;
/// `(q - 1)/2` (compile-time).
const HALF_Q: i32 = (Q - 1) / 2;

const fn pow_mod(mut b: u64, mut e: u64, m: u64) -> u64 {
    let mut r = 1u64;
    b %= m;
    while e > 0 {
        if e & 1 == 1 {
            r = r * b % m;
        }
        b = b * b % m;
        e >>= 1;
    }
    r
}

const fn brv8(i: usize) -> usize {
    let mut r = 0;
    let mut k = 0;
    while k < 8 {
        r |= ((i >> k) & 1) << (7 - k);
        k += 1;
    }
    r
}

/// `ZETAS[i] = 1753^{brv8(i)} · 2^32 mod q`, centered.
const fn gen_zetas() -> [i32; N] {
    let mut z = [0i32; N];
    let mut i = 0;
    while i < N {
        let v = (pow_mod(1753, brv8(i) as u64, Q as u64) as u128 * (1u128 << 32) % Q as u128) as i64;
        z[i] = if v > (Q as i64) / 2 { (v - Q as i64) as i32 } else { v as i32 };
        i += 1;
    }
    z
}

/// Twiddle factors (Montgomery form, bit-reversed order).
pub const ZETAS: [i32; N] = gen_zetas();

/// Montgomery reduction: for `|a| < q·2^31`, returns `a·2^{-32} mod q` in `(-q, q)`.
#[inline(always)]
pub fn montgomery_reduce(a: i64) -> i32 {
    let t = (a as i32).wrapping_mul(QINV);
    ((a - (t as i64) * (Q as i64)) >> 32) as i32
}

/// For `a ≤ 2^31 - 2^22 - 1`, a representative of `a mod q` in `[-6283008, 6283008]`.
#[inline(always)]
pub fn reduce32(a: i32) -> i32 {
    let t = (a + (1 << 22)) >> 23;
    a - t * Q
}

/// Add `q` if negative.
#[inline(always)]
pub fn caddq(a: i32) -> i32 {
    a + ((a >> 31) & Q)
}

/// Canonical representative in `[0, q)`.
#[inline(always)]
pub fn freeze(a: i32) -> i32 {
    caddq(reduce32(a))
}

/// `Power2Round`: `a = a1·2^D + a0` with `a0 ∈ (-2^{D-1}, 2^{D-1}]`; input in `[0, q)`.
#[inline(always)]
pub fn power2round(a: i32) -> (i32, i32) {
    let a1 = (a + (1 << (D - 1)) - 1) >> D;
    let a0 = a - (a1 << D);
    (a1, a0)
}

/// `Decompose` for `γ2 = (q-1)/32`: `a ≡ a1·2γ2 + a0` with `a0 ∈ (-γ2, γ2]`,
/// `a1 ∈ [0, 15]`; input in `[0, q)`. Division-free and branch-free.
#[inline(always)]
pub fn decompose(a: i32) -> (i32, i32) {
    let mut a1 = (a + 127) >> 7;
    a1 = (a1 * 1025 + (1 << 21)) >> 22;
    a1 &= 15;
    let mut a0 = a - a1 * 2 * GAMMA2;
    a0 -= ((HALF_Q - a0) >> 31) & Q;
    (a1, a0)
}

/// `HighBits(a)`.
#[inline(always)]
pub fn high_bits(a: i32) -> i32 {
    decompose(a).0
}

/// `LowBits(a)`.
#[inline(always)]
pub fn low_bits(a: i32) -> i32 {
    decompose(a).1
}

/// `MakeHint` in the reference-implementation form: given the low part `a0` of
/// `w - cs2 + ct0` and the high part `a1` of `w`, return 1 iff adding `-ct0` changes
/// the high bits. Branch-free.
#[inline(always)]
pub fn make_hint(a0: i32, a1: i32) -> i32 {
    let gt = ((GAMMA2 - a0) >> 31) & 1; // a0 > γ2
    let lt = ((a0 + GAMMA2) >> 31) & 1; // a0 < -γ2
    let eq_neg = (((a0 + GAMMA2) | -(a0 + GAMMA2)) >> 31) + 1; // a0 == -γ2  → 1
    let a1_nz = ((a1 | -a1) >> 31) & 1; // a1 != 0
    gt | lt | (eq_neg & a1_nz)
}

/// `UseHint(h, a)`: corrected high bits. Branch-free.
#[inline(always)]
pub fn use_hint(a: i32, hint: i32) -> i32 {
    let (a1, a0) = decompose(a);
    let up = (a1 + 1) & 15;
    let down = (a1 - 1) & 15;
    let pos = ((-a0) >> 31) & 1; // a0 > 0
    let adj = (up & -pos) | (down & !(-pos));
    let hmask = -(hint & 1);
    (adj & hmask) | (a1 & !hmask)
}

/// A polynomial in `R_q`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Poly {
    /// Coefficients.
    pub coeffs: [i32; N],
}

impl Default for Poly {
    fn default() -> Self {
        Poly { coeffs: [0; N] }
    }
}

impl Zeroize for Poly {
    fn zeroize(&mut self) {
        self.coeffs.zeroize();
    }
}

impl Poly {
    /// Zero polynomial.
    pub const fn zero() -> Self {
        Poly { coeffs: [0; N] }
    }

    /// Forward NTT. Input `|a| < q`, output `|a| < 9q`, bit-reversed order.
    pub fn ntt(&mut self) {
        let a = &mut self.coeffs;
        let mut k = 0;
        let mut len = 128;
        while len > 0 {
            let mut start = 0;
            while start < N {
                k += 1;
                let zeta = ZETAS[k] as i64;
                for j in start..start + len {
                    let t = montgomery_reduce(zeta * a[j + len] as i64);
                    a[j + len] = a[j] - t;
                    a[j] += t;
                }
                start += 2 * len;
            }
            len >>= 1;
        }
    }

    /// Inverse NTT and multiplication by `2^32` (Montgomery factor).
    /// Input `|a| < q`, output `|a| < q`.
    pub fn invntt_tomont(&mut self) {
        const F: i64 = 41_978; // mont^2 / 256
        let a = &mut self.coeffs;
        let mut k = 256;
        let mut len = 1;
        while len < N {
            let mut start = 0;
            while start < N {
                k -= 1;
                let zeta = -(ZETAS[k] as i64);
                for j in start..start + len {
                    let t = a[j];
                    a[j] = t + a[j + len];
                    a[j + len] = t - a[j + len];
                    a[j + len] = montgomery_reduce(zeta * a[j + len] as i64);
                }
                start += 2 * len;
            }
            len <<= 1;
        }
        for c in a.iter_mut() {
            *c = montgomery_reduce(F * *c as i64);
        }
    }

    /// Pointwise product in the NTT domain (carries a factor `2^{-32}`).
    pub fn pointwise_montgomery(&self, b: &Poly) -> Poly {
        let mut r = Poly::zero();
        for i in 0..N {
            r.coeffs[i] = montgomery_reduce(self.coeffs[i] as i64 * b.coeffs[i] as i64);
        }
        r
    }

    /// `self += b`.
    pub fn add_assign(&mut self, b: &Poly) {
        for i in 0..N {
            self.coeffs[i] += b.coeffs[i];
        }
    }

    /// `self -= b`.
    pub fn sub_assign(&mut self, b: &Poly) {
        for i in 0..N {
            self.coeffs[i] -= b.coeffs[i];
        }
    }

    /// `reduce32` every coefficient.
    pub fn reduce(&mut self) {
        for c in self.coeffs.iter_mut() {
            *c = reduce32(*c);
        }
    }

    /// `caddq` every coefficient.
    pub fn caddq(&mut self) {
        for c in self.coeffs.iter_mut() {
            *c = caddq(*c);
        }
    }

    /// Multiply by `2^D`.
    pub fn shiftl(&mut self) {
        for c in self.coeffs.iter_mut() {
            *c <<= D;
        }
    }

    /// Constant-time `‖self‖∞ ≥ bound`. Coefficients must be `reduce32`-reduced.
    /// Unlike the reference code this does not exit early, so even *which*
    /// coefficient failed is not revealed.
    pub fn chknorm(&self, bound: i32) -> bool {
        if bound > (Q - 1) / 8 {
            return true;
        }
        let mut fail = 0i32;
        for &a in self.coeffs.iter() {
            let t = a >> 31;
            let abs = a - (t & (2 * a));
            fail |= (bound - 1 - abs) >> 31; // abs ≥ bound → -1
        }
        fail != 0
    }
}

/// Generic little-endian bit packing of `bits`-bit unsigned values.
pub fn pack_bits(vals: &[u32; N], bits: u32, out: &mut [u8]) {
    assert_eq!(out.len(), 32 * bits as usize);
    let mut acc: u64 = 0;
    let mut nb = 0u32;
    let mut idx = 0;
    let mask = (1u64 << bits) - 1;
    for &v in vals.iter() {
        acc |= ((v as u64) & mask) << nb;
        nb += bits;
        while nb >= 8 {
            out[idx] = acc as u8;
            idx += 1;
            acc >>= 8;
            nb -= 8;
        }
    }
}

/// Inverse of [`pack_bits`].
pub fn unpack_bits(bytes: &[u8], bits: u32, out: &mut [u32; N]) {
    assert_eq!(bytes.len(), 32 * bits as usize);
    let mut acc: u64 = 0;
    let mut nb = 0u32;
    let mut idx = 0;
    let mask = (1u64 << bits) - 1;
    for o in out.iter_mut() {
        while nb < bits {
            acc |= (bytes[idx] as u64) << nb;
            idx += 1;
            nb += 8;
        }
        *o = (acc & mask) as u32;
        acc >>= bits;
        nb -= bits;
    }
}

/// FIPS 204 `BitPack(w, a, b)`: stores `b - w_i` in `bitlen(a+b)` bits.
pub fn bit_pack(p: &Poly, b: i32, bits: u32, out: &mut [u8]) {
    let mut v = [0u32; N];
    for i in 0..N {
        v[i] = (b - p.coeffs[i]) as u32;
    }
    pack_bits(&v, bits, out);
    v.zeroize();
}

/// FIPS 204 `BitUnpack`: `w_i = b - value`.
pub fn bit_unpack(bytes: &[u8], b: i32, bits: u32) -> Poly {
    let mut v = [0u32; N];
    unpack_bits(bytes, bits, &mut v);
    let mut p = Poly::zero();
    for i in 0..N {
        p.coeffs[i] = b - v[i] as i32;
    }
    v.zeroize();
    p
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn zetas_match_reference_table_prefix() {
        // pq-crystals reference table (index 0 is unused there and set to 0).
        assert_eq!(&ZETAS[1..8], &[25847, -2608894, -518909, 237124, -777960, -876248, 466468]);
    }

    #[test]
    fn decompose_matches_definition() {
        for r in (0..Q).step_by(17).chain([0, 1, Q - 1, GAMMA2, 2 * GAMMA2, Q - GAMMA2]) {
            let (a1, a0) = decompose(r);
            // Definition (FIPS 204 Alg. 36).
            let mut r0 = r % (2 * GAMMA2);
            if r0 > GAMMA2 {
                r0 -= 2 * GAMMA2;
            }
            let (e1, e0) = if r - r0 == Q - 1 { (0, r0 - 1) } else { ((r - r0) / (2 * GAMMA2), r0) };
            assert_eq!((a1, a0), (e1, e0), "r={r}");
        }
    }

    #[test]
    fn power2round_matches_definition() {
        for r in (0..Q).step_by(13) {
            let (a1, a0) = power2round(r);
            assert!(a0 > -(1 << (D - 1)) && a0 <= (1 << (D - 1)));
            assert_eq!(a1 * (1 << D) + a0, r);
        }
    }

    fn lcg(x: &mut u64) -> u64 {
        *x = x.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407);
        *x >> 16
    }

    #[test]
    fn fips_hint_lemma() {
        // FIPS 204: for ‖z‖∞ ≤ γ2, UseHint(MakeHint(z, r), r) = HighBits(r + z).
        let mut x = 1u64;
        for _ in 0..50_000 {
            let r = (lcg(&mut x) % Q as u64) as i32;
            let z = (lcg(&mut x) % (2 * GAMMA2 as u64 + 1)) as i32 - GAMMA2;
            let h = (high_bits(r) != high_bits(freeze(r + z))) as i32;
            assert_eq!(use_hint(freeze(r + z), 0), high_bits(freeze(r + z)));
            assert_eq!(use_hint(r, h), high_bits(freeze(r + z)), "r={r} z={z}");
        }
    }

    #[test]
    fn reference_form_hint_recovers_w1() {
        // Signer: (w1, w0) = Decompose(w); a0 = w0 - cs2 + ct0 with the signer's
        // rejection bounds; h = MakeHint(a0, w1). Verifier sees w' = w - cs2 + ct0.
        const BETA: i32 = 196;
        let mut x = 7u64;
        let mut checked = 0;
        while checked < 50_000 {
            let w = (lcg(&mut x) % Q as u64) as i32;
            let cs2 = (lcg(&mut x) % (2 * BETA as u64 + 1)) as i32 - BETA;
            let ct0 = (lcg(&mut x) % (2 * GAMMA2 as u64 - 1)) as i32 - (GAMMA2 - 1);
            let (w1, w0) = decompose(w);
            if (w0 - cs2).abs() >= GAMMA2 - BETA {
                continue; // signer would reject
            }
            let h = make_hint(w0 - cs2 + ct0, w1);
            let w_prime = freeze(w - cs2 + ct0);
            assert_eq!(use_hint(w_prime, h), w1, "w={w} cs2={cs2} ct0={ct0}");
            checked += 1;
        }
    }
}
