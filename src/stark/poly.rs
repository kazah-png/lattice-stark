//! Univariate polynomials over `F_p`: dense arithmetic, Horner evaluation, synthetic
//! division by `(X - a)`, Lagrange interpolation and barycentric evaluation over
//! multiplicative subgroups.

use super::field::{batch_inverse, FieldElement, Fp};
use alloc::vec;
use alloc::vec::Vec;

/// A dense polynomial `Σ c_i X^i` (coefficients in ascending order).
#[derive(Clone, Debug, PartialEq, Eq, Default)]
pub struct Polynomial {
    /// Coefficients, lowest degree first. May contain trailing zeros.
    pub coeffs: Vec<Fp>,
}

impl Polynomial {
    /// Wrap a coefficient vector.
    pub fn new(coeffs: Vec<Fp>) -> Self {
        Polynomial { coeffs }
    }

    /// The zero polynomial.
    pub fn zero() -> Self {
        Polynomial { coeffs: Vec::new() }
    }

    /// Degree (`None` for the zero polynomial).
    pub fn degree(&self) -> Option<usize> {
        self.coeffs.iter().rposition(|c| !c.is_zero())
    }

    /// Drop trailing zero coefficients.
    pub fn trim(mut self) -> Self {
        while self.coeffs.last().is_some_and(|c| c.is_zero()) {
            self.coeffs.pop();
        }
        self
    }

    /// Horner evaluation at `x`.
    pub fn eval(&self, x: Fp) -> Fp {
        eval(&self.coeffs, x)
    }

    /// `self + other`.
    pub fn add(&self, other: &Polynomial) -> Polynomial {
        let n = self.coeffs.len().max(other.coeffs.len());
        let mut c = vec![Fp::ZERO; n];
        for (i, v) in self.coeffs.iter().enumerate() {
            c[i] += *v;
        }
        for (i, v) in other.coeffs.iter().enumerate() {
            c[i] += *v;
        }
        Polynomial::new(c)
    }

    /// `self - other`.
    pub fn sub(&self, other: &Polynomial) -> Polynomial {
        let n = self.coeffs.len().max(other.coeffs.len());
        let mut c = vec![Fp::ZERO; n];
        for (i, v) in self.coeffs.iter().enumerate() {
            c[i] += *v;
        }
        for (i, v) in other.coeffs.iter().enumerate() {
            c[i] -= *v;
        }
        Polynomial::new(c)
    }

    /// `self · other` (schoolbook; used for small polynomials and tests).
    pub fn mul(&self, other: &Polynomial) -> Polynomial {
        if self.coeffs.is_empty() || other.coeffs.is_empty() {
            return Polynomial::zero();
        }
        let mut c = vec![Fp::ZERO; self.coeffs.len() + other.coeffs.len() - 1];
        for (i, a) in self.coeffs.iter().enumerate() {
            for (j, b) in other.coeffs.iter().enumerate() {
                c[i + j] += *a * *b;
            }
        }
        Polynomial::new(c)
    }

    /// `self · s`.
    pub fn scale(&self, s: Fp) -> Polynomial {
        Polynomial::new(self.coeffs.iter().map(|c| *c * s).collect())
    }

    /// Synthetic division by `(X - a)`: returns `(q, r)` with `self = q·(X - a) + r`.
    pub fn div_by_linear(&self, a: Fp) -> (Polynomial, Fp) {
        let n = self.coeffs.len();
        if n == 0 {
            return (Polynomial::zero(), Fp::ZERO);
        }
        let mut q = vec![Fp::ZERO; n - 1];
        let mut acc = Fp::ZERO;
        for i in (0..n).rev() {
            acc = acc * a + self.coeffs[i];
            if i > 0 {
                q[i - 1] = acc;
            }
        }
        (Polynomial::new(q), acc)
    }

    /// `Π (X - r_i)`.
    pub fn zerofier(roots: &[Fp]) -> Polynomial {
        let mut p = Polynomial::new(vec![Fp::ONE]);
        for &r in roots {
            p = p.mul(&Polynomial::new(vec![-r, Fp::ONE]));
        }
        p
    }

    /// Lagrange interpolation through `(xs[i], ys[i])` (O(n²), distinct `xs`).
    pub fn interpolate(xs: &[Fp], ys: &[Fp]) -> Polynomial {
        assert_eq!(xs.len(), ys.len());
        let z = Polynomial::zerofier(xs);
        let mut acc = Polynomial::new(vec![Fp::ZERO; xs.len()]);
        for (&xi, &yi) in xs.iter().zip(ys.iter()) {
            let (li, _) = z.div_by_linear(xi);
            let denom = li.eval(xi);
            acc = acc.add(&li.scale(yi * denom.inverse()));
        }
        acc
    }
}

/// Horner evaluation of a base-field coefficient slice at a point of `F_p` or `F_{p²}`.
pub fn eval<E: FieldElement>(coeffs: &[Fp], x: E) -> E {
    coeffs.iter().rev().fold(E::ZERO, |acc, &c| acc * x + E::from(c))
}

/// Barycentric evaluation at `z` of the unique polynomial of degree `< n` taking
/// `values[i]` at `g^i`, where `g` generates the subgroup `H` of order `n = values.len()`:
///
/// `P(z) = (z^n - 1)/n · Σ_i values[i] · g^i / (z - g^i)`, for `z` in `F_p` or `F_{p²}`.
pub fn barycentric_eval<E: FieldElement>(values: &[Fp], g: Fp, z: E) -> E {
    let n = values.len();
    let mut points = Vec::with_capacity(n);
    let mut x = Fp::ONE;
    for _ in 0..n {
        points.push(x);
        x *= g;
    }
    if let Some(i) = points.iter().position(|&p| E::from(p) == z) {
        return E::from(values[i]);
    }
    let diffs: Vec<E> = points.iter().map(|&p| z - E::from(p)).collect();
    let inv = batch_inverse(&diffs);
    let mut sum = E::ZERO;
    for i in 0..n {
        sum += inv[i].mul_base(values[i] * points[i]);
    }
    (z.exp(n as u64) - E::ONE).mul_base(Fp::new(n as u64).inverse()) * sum
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::stark::field::{ifft, Fp};

    #[test]
    fn division_interpolation_barycentric() {
        let p = Polynomial::new((1..=9).map(Fp::new).collect());
        let a = Fp::new(12345);
        let (q, r) = p.div_by_linear(a);
        assert_eq!(r, p.eval(a));
        let back = q.mul(&Polynomial::new(vec![-a, Fp::ONE])).add(&Polynomial::new(vec![r]));
        assert_eq!(back.trim(), p.clone().trim());

        let xs: Vec<Fp> = (0..9).map(|i| Fp::new(3 * i + 1)).collect();
        let ys: Vec<Fp> = xs.iter().map(|&x| p.eval(x)).collect();
        assert_eq!(Polynomial::interpolate(&xs, &ys).trim(), p.clone().trim());

        let g = Fp::root_of_unity(3);
        let vals: Vec<Fp> = (0..8).map(|i| Fp::new(i * i + 7)).collect();
        let mut coeffs = vals.clone();
        ifft(&mut coeffs);
        let z = Fp::new(987654321);
        assert_eq!(barycentric_eval(&vals, g, z), eval(&coeffs, z));
        assert_eq!(barycentric_eval(&vals, g, g.pow(3)), vals[3]);
    }
}
