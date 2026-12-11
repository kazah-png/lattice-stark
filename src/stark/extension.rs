//! The quadratic extension `F_{p²} = F_p[u]/(u² − 7)` of the Goldilocks field.
//!
//! `7` is a quadratic non-residue modulo `p` (checked in the tests), so `u² − 7` is
//! irreducible and `|F_{p²}| = p² ≈ 2^128`. The STARK keeps the execution trace in the
//! base field but draws **every verifier challenge** (composition coefficients, the
//! out-of-domain point, DEEP coefficients, FRI folding challenges) from `F_{p²}`.
//! Errors of the form `degree / |F|` therefore drop from `≈ 2^-53` to `≈ 2^-117`.

use super::field::{FieldElement, Fp};
use core::fmt;
use core::ops::{Add, AddAssign, Mul, MulAssign, Neg, Sub, SubAssign};

/// Non-residue `W` defining `u² = W`.
pub const W: Fp = Fp::from_canonical(7);

/// An element `a0 + a1·u` of `F_{p²}`.
#[derive(Clone, Copy, Default, PartialEq, Eq, Hash)]
pub struct Fp2(pub Fp, pub Fp);

impl fmt::Debug for Fp2 {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "({} + {}·u)", self.0, self.1)
    }
}

impl Fp2 {
    /// `0`.
    pub const ZERO: Fp2 = Fp2(Fp::ZERO, Fp::ZERO);
    /// `1`.
    pub const ONE: Fp2 = Fp2(Fp::ONE, Fp::ZERO);
    /// The generator `u` of the extension.
    pub const U: Fp2 = Fp2(Fp::ZERO, Fp::ONE);

    /// Embed a base-field element.
    #[inline]
    pub const fn from_base(x: Fp) -> Self {
        Fp2(x, Fp::ZERO)
    }

    /// `true` iff the element lies in the base field.
    pub fn is_base(self) -> bool {
        self.1.is_zero()
    }

    /// Conjugate `a0 − a1·u` (the Frobenius map `x ↦ x^p`).
    #[inline]
    pub fn conjugate(self) -> Self {
        Fp2(self.0, -self.1)
    }

    /// Norm `a0² − 7·a1² ∈ F_p`.
    #[inline]
    pub fn norm(self) -> Fp {
        self.0 * self.0 - W * self.1 * self.1
    }

    /// Inverse `conj(x)/N(x)`; `0 ↦ 0`.
    pub fn inverse(self) -> Self {
        let n_inv = self.norm().inverse();
        Fp2(self.0 * n_inv, -(self.1 * n_inv))
    }

    /// Base-field components as an array (for hashing / serialization).
    pub fn to_base_array(self) -> [Fp; 2] {
        [self.0, self.1]
    }
}

impl From<Fp> for Fp2 {
    fn from(x: Fp) -> Self {
        Fp2::from_base(x)
    }
}

impl Add for Fp2 {
    type Output = Fp2;
    #[inline(always)]
    fn add(self, r: Fp2) -> Fp2 {
        Fp2(self.0 + r.0, self.1 + r.1)
    }
}

impl Sub for Fp2 {
    type Output = Fp2;
    #[inline(always)]
    fn sub(self, r: Fp2) -> Fp2 {
        Fp2(self.0 - r.0, self.1 - r.1)
    }
}

impl Neg for Fp2 {
    type Output = Fp2;
    #[inline(always)]
    fn neg(self) -> Fp2 {
        Fp2(-self.0, -self.1)
    }
}

impl Mul for Fp2 {
    type Output = Fp2;
    /// Karatsuba: `(a0 + a1u)(b0 + b1u) = (a0b0 + 7a1b1) + ((a0+a1)(b0+b1) − a0b0 − a1b1)u`.
    #[inline(always)]
    fn mul(self, r: Fp2) -> Fp2 {
        let a0b0 = self.0 * r.0;
        let a1b1 = self.1 * r.1;
        let cross = (self.0 + self.1) * (r.0 + r.1) - a0b0 - a1b1;
        Fp2(a0b0 + W * a1b1, cross)
    }
}

impl AddAssign for Fp2 {
    #[inline(always)]
    fn add_assign(&mut self, r: Fp2) {
        *self = *self + r;
    }
}
impl SubAssign for Fp2 {
    #[inline(always)]
    fn sub_assign(&mut self, r: Fp2) {
        *self = *self - r;
    }
}
impl MulAssign for Fp2 {
    #[inline(always)]
    fn mul_assign(&mut self, r: Fp2) {
        *self = *self * r;
    }
}

impl FieldElement for Fp2 {
    const ZERO: Self = Fp2::ZERO;
    const ONE: Self = Fp2::ONE;
    #[inline]
    fn inv(self) -> Self {
        self.inverse()
    }
    #[inline(always)]
    fn mul_base(self, b: Fp) -> Self {
        Fp2(self.0 * b, self.1 * b)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::hash::ShakeDrbg;
    use crate::stark::field::P;

    fn rnd(r: &mut ShakeDrbg) -> Fp2 {
        Fp2(Fp::new(r.next_u64()), Fp::new(r.next_u64()))
    }

    #[test]
    fn seven_is_a_non_residue() {
        // Euler's criterion: 7^((p-1)/2) = -1.
        assert_eq!(W.pow((P - 1) / 2), -Fp::ONE);
    }

    #[test]
    fn field_axioms_and_frobenius() {
        let mut r = ShakeDrbg::from_seed(b"fp2");
        for _ in 0..500 {
            let (a, b, c) = (rnd(&mut r), rnd(&mut r), rnd(&mut r));
            assert_eq!(a * (b + c), a * b + a * c);
            assert_eq!((a * b) * c, a * (b * c));
            assert_eq!(a * b, b * a);
            if a != Fp2::ZERO {
                assert_eq!(a * a.inverse(), Fp2::ONE);
            }
            // Frobenius: a^p = conj(a)
            assert_eq!(a.exp(P), a.conjugate());
            assert_eq!(a.mul_base(Fp::new(5)), a * Fp2::from_base(Fp::new(5)));
        }
        assert_eq!(Fp2::U * Fp2::U, Fp2::from_base(W));
        // The multiplicative group has order p² − 1: x^(p²−1) = 1, via (x^(p-1))^(p+1).
        let x = Fp2(Fp::new(3), Fp::new(11));
        let y = x.exp(P - 1);
        assert_eq!(y.exp(P) * y, Fp2::ONE);
    }
}
