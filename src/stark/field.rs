//! The 64-bit Goldilocks prime field `F_p`, `p = 2^64 - 2^32 + 1`, and radix-2 FFTs
//! over its multiplicative subgroups of order `2^k` (`k ≤ 32`).
//!
//! Reduction of a 128-bit product uses `2^64 ≡ 2^32 - 1 (mod p)` and
//! `2^96 ≡ -1 (mod p)`: writing `x = x_lo + 2^64 (x_hi_lo + 2^32 x_hi_hi)`,
//! `x ≡ x_lo - x_hi_hi + (2^32 - 1)·x_hi_lo`. All arithmetic is branch-free.

use alloc::vec::Vec;
use core::fmt;
use core::ops::{Add, AddAssign, Mul, MulAssign, Neg, Sub, SubAssign};

/// The Goldilocks prime.
pub const P: u64 = 0xFFFF_FFFF_0000_0001;
/// `2^64 mod p = 2^32 - 1`.
const EPSILON: u64 = 0xFFFF_FFFF;
/// `p - 1 = 2^32 · (2^32 - 1)`.
pub const TWO_ADICITY: u32 = 32;
/// A generator of the full multiplicative group `F_p^*`.
pub const GENERATOR: Fp = Fp(7);

/// An element of `F_p`, always stored in canonical form `[0, p)`.
#[derive(Clone, Copy, Default, PartialEq, Eq, Hash)]
pub struct Fp(u64);

impl fmt::Debug for Fp {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.0)
    }
}

impl fmt::Display for Fp {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.0)
    }
}

/// Conditionally subtract `p` once (input `< 2^64 < 2p`).
#[inline(always)]
fn canonicalize(x: u64) -> u64 {
    let (y, borrow) = x.overflowing_sub(P);
    // borrow == 1  ⇒ x < p ⇒ keep x.
    let mask = 0u64.wrapping_sub(borrow as u64);
    (x & mask) | (y & !mask)
}

/// `EPSILON` if `bit`, else `0` — computed with a mask, not a branch.
#[inline(always)]
fn eps_if(bit: bool) -> u64 {
    EPSILON & 0u64.wrapping_sub(bit as u64)
}

/// Reduce a 128-bit integer modulo `p`.
#[inline(always)]
pub fn reduce128(x: u128) -> u64 {
    let x_lo = x as u64;
    let x_hi = (x >> 64) as u64;
    let x_hi_hi = x_hi >> 32;
    let x_hi_lo = x_hi & EPSILON;

    let (mut t0, borrow) = x_lo.overflowing_sub(x_hi_hi);
    // A borrow added 2^64 ≡ EPSILON; remove it.
    t0 = t0.wrapping_sub(EPSILON & 0u64.wrapping_sub(borrow as u64));
    let t1 = x_hi_lo * EPSILON;
    let (res, carry) = t0.overflowing_add(t1);
    // A carry dropped 2^64 ≡ EPSILON; add it back (cannot overflow again).
    canonicalize(res.wrapping_add(EPSILON & 0u64.wrapping_sub(carry as u64)))
}

impl Fp {
    /// Additive identity.
    pub const ZERO: Fp = Fp(0);
    /// Multiplicative identity.
    pub const ONE: Fp = Fp(1);
    /// `2`.
    pub const TWO: Fp = Fp(2);

    /// Reduce an arbitrary `u64`.
    #[inline]
    pub const fn new(x: u64) -> Self {
        // x < 2^64 < 2p: at most one subtraction (const-friendly form).
        Fp(if x >= P { x - P } else { x })
    }

    /// Build from a value already known to be canonical (`< p`).
    #[inline]
    pub const fn from_canonical(x: u64) -> Self {
        Fp(x)
    }

    /// `Some(x)` iff `x < p` (used to reject non-canonical encodings).
    #[inline]
    pub const fn from_canonical_checked(x: u64) -> Option<Self> {
        if x < P {
            Some(Fp(x))
        } else {
            None
        }
    }

    /// Canonical representative.
    #[inline]
    pub const fn as_u64(self) -> u64 {
        self.0
    }

    /// `true` iff zero (only use on public values).
    #[inline]
    pub fn is_zero(self) -> bool {
        self.0 == 0
    }

    /// `self^2`.
    #[inline]
    pub fn square(self) -> Self {
        self * self
    }

    /// `self^e` by left-to-right square-and-multiply. The schedule depends only on the
    /// (public) exponent.
    pub fn pow(self, mut e: u64) -> Self {
        let mut base = self;
        let mut acc = Fp::ONE;
        while e > 0 {
            if e & 1 == 1 {
                acc *= base;
            }
            base = base.square();
            e >>= 1;
        }
        acc
    }

    /// Multiplicative inverse via Fermat (`x^(p-2)`); `inverse(0) = 0`.
    pub fn inverse(self) -> Self {
        self.pow(P - 2)
    }

    /// A primitive `2^log_n`-th root of unity.
    pub fn root_of_unity(log_n: u32) -> Self {
        assert!(log_n <= TWO_ADICITY, "Goldilocks two-adicity is 32");
        // g^((p-1)/2^32) has order exactly 2^32; square it down.
        let mut w = GENERATOR.pow((P - 1) >> TWO_ADICITY);
        for _ in log_n..TWO_ADICITY {
            w = w.square();
        }
        w
    }

    /// Interpret 8 little-endian bytes and reduce.
    pub fn from_le_bytes(b: [u8; 8]) -> Self {
        Fp::new(u64::from_le_bytes(b))
    }
}

impl From<u64> for Fp {
    fn from(x: u64) -> Self {
        Fp::new(x)
    }
}

impl Add for Fp {
    type Output = Fp;
    #[inline(always)]
    fn add(self, rhs: Fp) -> Fp {
        let (s, carry) = self.0.overflowing_add(rhs.0);
        // carry ⇒ true sum = s + 2^64 ≡ s + EPSILON (no further overflow possible).
        Fp(canonicalize(s.wrapping_add(eps_if(carry))))
    }
}

impl Sub for Fp {
    type Output = Fp;
    #[inline(always)]
    fn sub(self, rhs: Fp) -> Fp {
        let (d, borrow) = self.0.overflowing_sub(rhs.0);
        // borrow ⇒ d = a - b + 2^64; subtract EPSILON to get a - b + p ∈ [0, p).
        Fp(d.wrapping_sub(eps_if(borrow)))
    }
}

impl Neg for Fp {
    type Output = Fp;
    #[inline(always)]
    fn neg(self) -> Fp {
        Fp::ZERO - self
    }
}

impl Mul for Fp {
    type Output = Fp;
    #[inline(always)]
    fn mul(self, rhs: Fp) -> Fp {
        Fp(reduce128((self.0 as u128) * (rhs.0 as u128)))
    }
}

impl AddAssign for Fp {
    #[inline(always)]
    fn add_assign(&mut self, rhs: Fp) {
        *self = *self + rhs;
    }
}
impl SubAssign for Fp {
    #[inline(always)]
    fn sub_assign(&mut self, rhs: Fp) {
        *self = *self - rhs;
    }
}
impl MulAssign for Fp {
    #[inline(always)]
    fn mul_assign(&mut self, rhs: Fp) {
        *self = *self * rhs;
    }
}

impl core::iter::Sum for Fp {
    fn sum<I: Iterator<Item = Fp>>(iter: I) -> Fp {
        iter.fold(Fp::ZERO, |a, b| a + b)
    }
}

/// Common interface of the base field [`Fp`] and its quadratic extension
/// [`Fp2`](super::extension::Fp2), so AIR constraints can be evaluated both on the
/// trace (base field) and at out-of-domain points (extension field).
pub trait FieldElement:
    Copy
    + Default
    + PartialEq
    + Eq
    + fmt::Debug
    + Add<Output = Self>
    + Sub<Output = Self>
    + Mul<Output = Self>
    + Neg<Output = Self>
    + AddAssign
    + SubAssign
    + MulAssign
    + From<Fp>
{
    /// Additive identity.
    const ZERO: Self;
    /// Multiplicative identity.
    const ONE: Self;
    /// Multiplicative inverse (`0 ↦ 0`).
    fn inv(self) -> Self;
    /// Multiply by a base-field scalar (cheaper than a full product).
    fn mul_base(self, b: Fp) -> Self;
    /// `self^e` (schedule depends only on the public exponent).
    fn exp(self, mut e: u64) -> Self {
        let mut base = self;
        let mut acc = Self::ONE;
        while e > 0 {
            if e & 1 == 1 {
                acc *= base;
            }
            base = base * base;
            e >>= 1;
        }
        acc
    }
}

impl FieldElement for Fp {
    const ZERO: Self = Fp::ZERO;
    const ONE: Self = Fp::ONE;
    #[inline]
    fn inv(self) -> Self {
        self.inverse()
    }
    #[inline(always)]
    fn mul_base(self, b: Fp) -> Self {
        self * b
    }
}

/// Montgomery batch inversion: one field inversion for the whole slice.
///
/// Branch-free; every input must be non-zero (if any input is zero, every output is
/// zero, which callers detect as a failure).
pub fn batch_inverse<E: FieldElement>(xs: &[E]) -> Vec<E> {
    let mut prefix = Vec::with_capacity(xs.len());
    let mut acc = E::ONE;
    for &x in xs {
        prefix.push(acc);
        acc *= x;
    }
    let mut inv = acc.inv();
    let mut out = alloc::vec![E::ZERO; xs.len()];
    for i in (0..xs.len()).rev() {
        out[i] = prefix[i] * inv;
        inv *= xs[i];
    }
    out
}

fn bit_reverse_permute(a: &mut [Fp]) {
    let n = a.len();
    let log_n = n.trailing_zeros();
    if n <= 2 {
        return;
    }
    for i in 0..n {
        let j = i.reverse_bits() >> (usize::BITS - log_n);
        if i < j {
            a.swap(i, j);
        }
    }
}

/// In-place radix-2 DIT FFT: coefficients (natural order) → evaluations at
/// `ω^0, …, ω^{n-1}` (natural order), with `ω` a primitive `n`-th root of unity.
pub fn fft(a: &mut [Fp]) {
    let n = a.len();
    assert!(n.is_power_of_two(), "FFT size must be a power of two");
    if n == 1 {
        return;
    }
    let log_n = n.trailing_zeros();
    bit_reverse_permute(a);
    // Twiddles for the largest stage; smaller stages stride through them.
    let w = Fp::root_of_unity(log_n);
    let mut tw = Vec::with_capacity(n / 2);
    let mut t = Fp::ONE;
    for _ in 0..n / 2 {
        tw.push(t);
        t *= w;
    }
    let mut len = 2;
    while len <= n {
        let half = len / 2;
        let stride = n / len;
        for start in (0..n).step_by(len) {
            for j in 0..half {
                let u = a[start + j];
                let v = a[start + j + half] * tw[j * stride];
                a[start + j] = u + v;
                a[start + j + half] = u - v;
            }
        }
        len <<= 1;
    }
}

/// Inverse of [`fft`]: evaluations on the subgroup → coefficients.
pub fn ifft(a: &mut [Fp]) {
    let n = a.len();
    fft(a);
    // Evaluating at ω^{-i} = reversing indices 1..n.
    a[1..].reverse();
    let n_inv = Fp::new(n as u64).inverse();
    for x in a.iter_mut() {
        *x *= n_inv;
    }
}

/// Evaluate a polynomial (coefficients) on the coset `shift · ⟨ω⟩` of size `domain`
/// (`domain ≥ coeffs.len()`, power of two). This is the Reed–Solomon low-degree extension.
pub fn coset_lde(coeffs: &[Fp], shift: Fp, domain: usize) -> Vec<Fp> {
    assert!(domain >= coeffs.len());
    let mut v = alloc::vec![Fp::ZERO; domain];
    let mut s = Fp::ONE;
    for (i, &c) in coeffs.iter().enumerate() {
        v[i] = c * s;
        s *= shift;
    }
    fft(&mut v);
    v
}

/// Inverse of [`coset_lde`]: evaluations on `shift · ⟨ω⟩` → coefficients.
pub fn coset_interpolate(evals: &[Fp], shift: Fp) -> Vec<Fp> {
    let mut v = evals.to_vec();
    ifft(&mut v);
    let s_inv = shift.inverse();
    let mut s = Fp::ONE;
    for c in v.iter_mut() {
        *c *= s;
        s *= s_inv;
    }
    v
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::hash::ShakeDrbg;

    fn rnd(r: &mut ShakeDrbg) -> Fp {
        Fp::new(r.next_u64())
    }

    #[test]
    fn arithmetic_matches_u128_reference() {
        let mut r = ShakeDrbg::from_seed(b"field");
        let edge = [0u64, 1, 2, EPSILON, P - 1, P - 2, 1 << 32, (1 << 63) + 5];
        let mut vals: Vec<u64> = edge.to_vec();
        for _ in 0..2000 {
            vals.push(r.next_u64() % P);
        }
        for w in vals.windows(2) {
            let (a, b) = (w[0], w[1]);
            let (fa, fb) = (Fp::new(a), Fp::new(b));
            let p = P as u128;
            assert_eq!((fa + fb).as_u64() as u128, (a as u128 + b as u128) % p);
            assert_eq!((fa - fb).as_u64() as u128, (a as u128 + p - b as u128) % p);
            assert_eq!((fa * fb).as_u64() as u128, (a as u128 * b as u128) % p);
        }
        // Raw 128-bit reduction including the largest possible input.
        assert_eq!(reduce128(u128::MAX) as u128, u128::MAX % (P as u128));
    }

    #[test]
    fn inverse_and_roots() {
        let mut r = ShakeDrbg::from_seed(b"inv");
        for _ in 0..100 {
            let x = rnd(&mut r);
            if !x.is_zero() {
                assert_eq!(x * x.inverse(), Fp::ONE);
            }
        }
        let w = Fp::root_of_unity(32);
        assert_eq!(w.pow(1 << 31), Fp::new(P - 1)); // order exactly 2^32
        assert_eq!(Fp::root_of_unity(1), Fp::new(P - 1));
        let xs: Vec<Fp> = (0..50).map(|_| rnd(&mut r)).collect();
        let inv = batch_inverse(&xs);
        for (x, y) in xs.iter().zip(inv.iter()) {
            assert_eq!(*x * *y, Fp::ONE);
        }
    }

    #[test]
    fn fft_roundtrip_and_matches_horner() {
        let mut r = ShakeDrbg::from_seed(b"fft");
        let n = 64;
        let coeffs: Vec<Fp> = (0..n).map(|_| rnd(&mut r)).collect();
        let mut ev = coeffs.clone();
        fft(&mut ev);
        let w = Fp::root_of_unity(6);
        for i in [0usize, 1, 5, 63] {
            let x = w.pow(i as u64);
            let h = coeffs.iter().rev().fold(Fp::ZERO, |acc, &c| acc * x + c);
            assert_eq!(ev[i], h);
        }
        ifft(&mut ev);
        assert_eq!(ev, coeffs);
        let lde = coset_lde(&coeffs, GENERATOR, 256);
        let back = coset_interpolate(&lde, GENERATOR);
        assert_eq!(&back[..n], &coeffs[..]);
        assert!(back[n..].iter().all(|c| c.is_zero()));
    }
}
