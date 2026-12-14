//! The ML-KEM ring `R_q = Z_3329[X]/(X^256 + 1)`.
//!
//! * Montgomery arithmetic with `R = 2^16` (`q^{-1} mod 2^16 = -3327`).
//! * Barrett reduction with `v = ⌊(2^26 + q/2)/q⌋ = 20159`.
//! * 7-layer *incomplete* negacyclic NTT: `X^256 + 1` splits into 128 quadratic
//!   factors `X^2 - ζ^{2·brv7(i)+1}` using the primitive 256-th root `ζ = 17`.
//!   Multiplication in the NTT domain is therefore 128 degree-1 "base multiplications".
//! * `CBD_η` sampling, FIPS 203 `ByteEncode_d/ByteDecode_d` and `Compress_d/Decompress_d`
//!   (division-free, constant-time).

use crate::ct::Zeroize;

/// Polynomial degree.
pub const N: usize = 256;
/// The modulus `q = 3329`.
pub const Q: i16 = 3329;
/// `q^{-1} mod 2^16` as a signed 16-bit value.
const QINV: i16 = -3327;
/// `2^16 mod q`, centered.
pub const MONT: i16 = -1044;
/// `⌈q/2⌋ = 1665` = `Decompress_1(1)` (compile-time).
const Q_HALF_ROUNDED: i16 = (Q + 1) / 2;
/// Number of 32-bit words consumed by `CBD_2` (compile-time).
const CBD_WORDS: usize = N / 8;
/// 24-bit words consumed by `CBD_3` (4 coefficients each).
const CBD3_WORDS: usize = N / 4;
/// `2^32 mod q` (used to enter the Montgomery domain).
const MONT_SQ: i16 = 1353;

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

const fn brv7(i: usize) -> usize {
    let mut r = 0;
    let mut k = 0;
    while k < 7 {
        r |= ((i >> k) & 1) << (6 - k);
        k += 1;
    }
    r
}

/// `ZETAS[i] = 17^{brv7(i)} · 2^16 mod q`, centered in `(-q/2, q/2]`.
const fn gen_zetas() -> [i16; 128] {
    let mut z = [0i16; 128];
    let mut i = 0;
    while i < 128 {
        let v = pow_mod(17, brv7(i) as u64, 3329) * 65536 % 3329;
        z[i] = if v > 1664 { v as i16 - 3329 } else { v as i16 };
        i += 1;
    }
    z
}

/// Twiddle factors (Montgomery form, bit-reversed order).
pub const ZETAS: [i16; 128] = gen_zetas();

/// Montgomery reduction: for `|a| < q·2^15`, returns `a·2^{-16} mod q` in `(-q, q)`.
#[inline(always)]
pub fn montgomery_reduce(a: i32) -> i16 {
    let t = (a as i16).wrapping_mul(QINV);
    ((a - (t as i32) * (Q as i32)) >> 16) as i16
}

/// Barrett constant `⌊(2^26 + ⌊q/2⌋)/q⌋ = 20159` (compile-time).
const BARRETT_V: i32 = ((1 << 26) + (Q as i32) / 2) / (Q as i32);

/// Barrett reduction: centered representative of `a mod q` in `[-(q-1)/2, (q-1)/2]`.
#[inline(always)]
pub fn barrett_reduce(a: i16) -> i16 {
    let t = ((BARRETT_V * a as i32 + (1 << 25)) >> 26) as i16;
    a.wrapping_sub(t.wrapping_mul(Q))
}

/// Montgomery multiplication `a·b·2^{-16} mod q`.
#[inline(always)]
pub fn fqmul(a: i16, b: i16) -> i16 {
    montgomery_reduce(a as i32 * b as i32)
}

/// Map a centered/negative representative in `(-q, q)` to `[0, q)` without branches.
#[inline(always)]
pub fn caddq(a: i16) -> i16 {
    a + ((a >> 15) & Q)
}

/// A polynomial in `R_q` (coefficient or NTT representation, depending on context).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Poly {
    /// Coefficients.
    pub coeffs: [i16; N],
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
    /// The zero polynomial.
    pub const fn zero() -> Self {
        Poly { coeffs: [0; N] }
    }

    /// Forward NTT (Cooley–Tukey butterflies, bit-reversed output). Input
    /// coefficients must satisfy `|a| < q`; output `|a| < 8q`.
    pub fn ntt(&mut self) {
        let r = &mut self.coeffs;
        let mut k = 1;
        let mut len = 128;
        while len >= 2 {
            let mut start = 0;
            while start < N {
                let zeta = ZETAS[k];
                k += 1;
                for j in start..start + len {
                    let t = fqmul(zeta, r[j + len]);
                    r[j + len] = r[j] - t;
                    r[j] += t;
                }
                start += 2 * len;
            }
            len >>= 1;
        }
    }

    /// Inverse NTT (Gentleman–Sande butterflies) followed by multiplication by the
    /// Montgomery factor `2^16` (folded into the final scaling `f = 2^32/128 mod q`).
    pub fn invntt_tomont(&mut self) {
        const F: i16 = 1441; // mont^2 / 128
        let r = &mut self.coeffs;
        let mut k = 127;
        let mut len = 2;
        while len <= 128 {
            let mut start = 0;
            while start < N {
                let zeta = ZETAS[k];
                k -= 1;
                for j in start..start + len {
                    let t = r[j];
                    r[j] = barrett_reduce(t + r[j + len]);
                    r[j + len] -= t;
                    r[j + len] = fqmul(zeta, r[j + len]);
                }
                start += 2 * len;
            }
            len <<= 1;
        }
        for c in r.iter_mut() {
            *c = fqmul(*c, F);
        }
    }

    /// Pointwise product in the NTT domain (128 products in `Z_q[X]/(X^2 - γ_i)`),
    /// result carries a factor `2^{-16}`.
    pub fn basemul_montgomery(&self, b: &Poly) -> Poly {
        let mut r = Poly::zero();
        for i in 0..N / 4 {
            let zeta = ZETAS[64 + i];
            basemul(&mut r.coeffs[4 * i..4 * i + 2], &self.coeffs[4 * i..4 * i + 2], &b.coeffs[4 * i..4 * i + 2], zeta);
            basemul(
                &mut r.coeffs[4 * i + 2..4 * i + 4],
                &self.coeffs[4 * i + 2..4 * i + 4],
                &b.coeffs[4 * i + 2..4 * i + 4],
                -zeta,
            );
        }
        r
    }

    /// Multiply every coefficient by `2^16` (enter Montgomery domain).
    pub fn tomont(&mut self) {
        for c in self.coeffs.iter_mut() {
            *c = montgomery_reduce(*c as i32 * MONT_SQ as i32);
        }
    }

    /// Barrett-reduce every coefficient.
    pub fn reduce(&mut self) {
        for c in self.coeffs.iter_mut() {
            *c = barrett_reduce(*c);
        }
    }

    /// `self += b` (no reduction).
    pub fn add_assign(&mut self, b: &Poly) {
        for i in 0..N {
            self.coeffs[i] += b.coeffs[i];
        }
    }

    /// `self -= b` (no reduction).
    pub fn sub_assign(&mut self, b: &Poly) {
        for i in 0..N {
            self.coeffs[i] -= b.coeffs[i];
        }
    }

    /// Fully reduced canonical coefficients in `[0, q)`.
    pub fn canonical(&self) -> [u16; N] {
        let mut out = [0u16; N];
        for i in 0..N {
            out[i] = caddq(barrett_reduce(self.coeffs[i])) as u16;
        }
        out
    }

    /// `CBD_2` sampling from 128 bytes of PRF output (FIPS 203 Alg. 8, η = 2).
    pub fn cbd2(buf: &[u8; 128]) -> Poly {
        let mut r = Poly::zero();
        for i in 0..CBD_WORDS {
            let t = u32::from_le_bytes([buf[4 * i], buf[4 * i + 1], buf[4 * i + 2], buf[4 * i + 3]]);
            let mut d = t & 0x5555_5555;
            d += (t >> 1) & 0x5555_5555;
            for j in 0..8 {
                let a = ((d >> (4 * j)) & 0x3) as i16;
                let b = ((d >> (4 * j + 2)) & 0x3) as i16;
                r.coeffs[8 * i + j] = a - b;
            }
        }
        r
    }

    /// `CBD_3` sampling from 192 bytes of PRF output (FIPS 203 Alg. 8, η = 3; used by
    /// ML-KEM-512 for `s`, `e`, `y`). Each 24-bit word yields 4 coefficients
    /// `(a₀+a₁+a₂) − (b₀+b₁+b₂)`.
    pub fn cbd3(buf: &[u8; 192]) -> Poly {
        let mut r = Poly::zero();
        for i in 0..CBD3_WORDS {
            let t = (buf[3 * i] as u32) | ((buf[3 * i + 1] as u32) << 8) | ((buf[3 * i + 2] as u32) << 16);
            let mut d = t & 0x0024_9249;
            d += (t >> 1) & 0x0024_9249;
            d += (t >> 2) & 0x0024_9249;
            for j in 0..4 {
                let a = ((d >> (6 * j)) & 0x7) as i16;
                let b = ((d >> (6 * j + 3)) & 0x7) as i16;
                r.coeffs[4 * i + j] = a - b;
            }
        }
        r
    }

    /// `ByteEncode_12` of canonical coefficients (384 bytes).
    pub fn to_bytes(&self, out: &mut [u8]) {
        let c = self.canonical();
        byte_encode(&c, 12, out);
    }

    /// `ByteDecode_12` (values may be up to 4095; see the FIPS 203 modulus check).
    pub fn from_bytes(bytes: &[u8]) -> Poly {
        let mut c = [0u16; N];
        byte_decode(bytes, 12, &mut c);
        let mut p = Poly::zero();
        for i in 0..N {
            p.coeffs[i] = c[i] as i16;
        }
        p
    }

    /// `Decompress_1(ByteDecode_1(m))`: bit `b` ↦ `b·⌈q/2⌋`, branch-free.
    pub fn from_msg(msg: &[u8; 32]) -> Poly {
        let mut p = Poly::zero();
        for i in 0..32 {
            for j in 0..8 {
                let bit = ((msg[i] >> j) & 1) as i16;
                p.coeffs[8 * i + j] = (-bit) & Q_HALF_ROUNDED;
            }
        }
        p
    }

    /// `ByteEncode_1(Compress_1(self))`.
    pub fn to_msg(&self) -> [u8; 32] {
        let c = self.canonical();
        let mut m = [0u8; 32];
        for i in 0..32 {
            for j in 0..8 {
                m[i] |= (compress(c[8 * i + j], 1) as u8) << j;
            }
        }
        m
    }

    /// `ByteEncode_d(Compress_d(self))`, writing `32·d` bytes.
    pub fn compress_to(&self, d: u32, out: &mut [u8]) {
        let c = self.canonical();
        let mut t = [0u16; N];
        for i in 0..N {
            t[i] = compress(c[i], d);
        }
        byte_encode(&t, d, out);
    }

    /// `Decompress_d(ByteDecode_d(bytes))`.
    pub fn decompress_from(bytes: &[u8], d: u32) -> Poly {
        let mut t = [0u16; N];
        byte_decode(bytes, d, &mut t);
        let mut p = Poly::zero();
        for i in 0..N {
            p.coeffs[i] = decompress(t[i], d) as i16;
        }
        p
    }
}

#[inline(always)]
fn basemul(r: &mut [i16], a: &[i16], b: &[i16], zeta: i16) {
    r[0] = fqmul(fqmul(a[1], b[1]), zeta) + fqmul(a[0], b[0]);
    r[1] = fqmul(a[0], b[1]) + fqmul(a[1], b[0]);
}

/// `⌊q/2⌋ = 1664`.
const HALF_Q: u64 = 1664;

/// `Compress_d(x) = ⌈(2^d/q)·x⌋ mod 2^d` for canonical `x ∈ [0, q)` and `d ≤ 11`.
///
/// Division by `q` is replaced by multiplication with `m = ⌈2^35/q⌉ = 10321340` and a
/// shift. The error term `n·(m·q − 2^35) / 2^35 < 1/q` for every `n < 2^23`, so the
/// result is exact (verified exhaustively in the unit tests).
#[inline(always)]
pub fn compress(x: u16, d: u32) -> u16 {
    let n = ((x as u64) << d) + HALF_Q;
    let quot = (n * 10_321_340) >> 35;
    (quot as u16) & ((1u16 << d) - 1)
}

/// `Decompress_d(y) = ⌈(q/2^d)·y⌋`.
#[inline(always)]
pub fn decompress(y: u16, d: u32) -> u16 {
    (((y as u32) * (Q as u32) + (1 << (d - 1))) >> d) as u16
}

/// FIPS 203 `ByteEncode_d`: little-endian bit packing of `d`-bit values.
pub fn byte_encode(vals: &[u16; N], d: u32, out: &mut [u8]) {
    assert_eq!(out.len(), 32 * d as usize);
    let mut acc: u32 = 0;
    let mut bits = 0u32;
    let mut idx = 0;
    let mask = (1u32 << d) - 1;
    for &v in vals.iter() {
        acc |= ((v as u32) & mask) << bits;
        bits += d;
        while bits >= 8 {
            out[idx] = acc as u8;
            idx += 1;
            acc >>= 8;
            bits -= 8;
        }
    }
}

/// FIPS 203 `ByteDecode_d` (for `d = 12` the values are *not* reduced mod q).
pub fn byte_decode(bytes: &[u8], d: u32, out: &mut [u16; N]) {
    assert_eq!(bytes.len(), 32 * d as usize);
    let mut acc: u32 = 0;
    let mut bits = 0u32;
    let mut idx = 0;
    let mask = (1u32 << d) - 1;
    for o in out.iter_mut() {
        while bits < d {
            acc |= (bytes[idx] as u32) << bits;
            idx += 1;
            bits += 8;
        }
        *o = (acc & mask) as u16;
        acc >>= d;
        bits -= d;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn zetas_match_reference_table_prefix() {
        // First entries of the pq-crystals reference table.
        assert_eq!(&ZETAS[..8], &[-1044, -758, -359, -1517, 1493, 1422, 287, 202]);
    }

    #[test]
    fn compress_is_exact_for_all_inputs() {
        for d in 1..=11u32 {
            for x in 0..Q as u64 {
                let exact = ((((x << d) * 2) + Q as u64) / (2 * Q as u64)) % (1 << d);
                assert_eq!(compress(x as u16, d) as u64, exact, "d={d} x={x}");
            }
        }
    }

    #[test]
    fn montgomery_and_barrett() {
        for a in -32768i32..32768 {
            let b = barrett_reduce(a as i16) as i32;
            assert!(b.abs() <= 1664);
            assert_eq!((b - a).rem_euclid(3329), 0);
        }
        for a in (-(3329 * 32768)..(3329 * 32768)).step_by(997) {
            let m = montgomery_reduce(a) as i64;
            assert!(m.abs() < 3329);
            assert_eq!((m * 65536 - a as i64).rem_euclid(3329), 0);
        }
    }
}
