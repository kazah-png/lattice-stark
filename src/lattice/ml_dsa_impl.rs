// Shared ML-DSA implementation (FIPS 204), included by every parameter-set module in
// `ml_dsa.rs` after it has defined `K`, `L`, `ETA`, `TAU`, `BETA`, `GAMMA1`, `GAMMA2`,
// `OMEGA`, `LAMBDA`, the packing widths `ETA_BITS`, `Z_BITS`, `W1_BITS`, and imported
// the `decompose` / `make_hint` / `use_hint` variant matching `GAMMA2`.
//
// Signing follows the Fiat–Shamir-with-aborts loop: rejection decisions are taken on
// a fully computed candidate with constant-time norm checks, and the only information
// revealed by timing is the number of rejected iterations (which is independent of
// the secret key by the design of the scheme).

use crate::ct::{ct_eq, Zeroize, Zeroizing};
use crate::hash::keccak::{Shake128, Shake256};
use crate::lattice::ring_dilithium::{bit_pack, bit_unpack, pack_bits, power2round, unpack_bits, Poly, D, N, Q};
use crate::{CryptoRng, Error};

/// Commitment hash length `λ/4`.
pub const CTILDE_BYTES: usize = LAMBDA / 4;

const T1_BITS: u32 = 10;
const T0_BITS: u32 = 13;

const POLY_T1: usize = 32 * T1_BITS as usize;
const POLY_T0: usize = 32 * T0_BITS as usize;
const POLY_ETA: usize = 32 * ETA_BITS as usize;
const POLY_Z: usize = 32 * Z_BITS as usize;
const POLY_W1: usize = 32 * W1_BITS as usize;

/// Public key size.
pub const PK_BYTES: usize = 32 + K * POLY_T1;
/// Secret key size.
pub const SK_BYTES: usize = 32 + 32 + 64 + (L + K) * POLY_ETA + K * POLY_T0;
/// Signature size.
pub const SIG_BYTES: usize = CTILDE_BYTES + L * POLY_Z + OMEGA + K;

/// Upper bound on signing iterations (expected 4.25 / 5.1 / 3.85 for ML-DSA-44 / 65 /
/// 87; the probability of exceeding it is far below 2^-128).
const MAX_SIGN_ITERATIONS: u32 = 1000;

type VecL = [Poly; L];
type VecK = [Poly; K];

/// Public (verification) key.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PublicKey(pub [u8; PK_BYTES]);

/// Secret (signing) key; wiped on drop.
#[derive(Clone)]
pub struct SigningKey(pub [u8; SK_BYTES]);

/// Signature.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Signature(pub [u8; SIG_BYTES]);

impl Drop for SigningKey {
    fn drop(&mut self) {
        self.0.zeroize();
    }
}

impl core::fmt::Debug for SigningKey {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("SigningKey(<redacted>)")
    }
}

impl PublicKey {
    /// Parse (length check).
    pub fn from_bytes(b: &[u8]) -> Result<Self, Error> {
        Ok(PublicKey(b.try_into().map_err(|_| Error::InvalidLength)?))
    }
}

impl SigningKey {
    /// Parse (length check).
    pub fn from_bytes(b: &[u8]) -> Result<Self, Error> {
        Ok(SigningKey(b.try_into().map_err(|_| Error::InvalidLength)?))
    }
}

impl Signature {
    /// Parse (length check).
    pub fn from_bytes(b: &[u8]) -> Result<Self, Error> {
        Ok(Signature(b.try_into().map_err(|_| Error::InvalidLength)?))
    }
}

fn h(parts: &[&[u8]], out: &mut [u8]) {
    Shake256::digest_into(parts, out)
}

/// `RejNTTPoly(ρ ‖ s ‖ r)` (FIPS 204 Alg. 30) — public data.
fn rej_ntt_poly(rho: &[u8; 32], s: u8, r: u8) -> Poly {
    let mut xof = Shake128::new();
    xof.absorb(rho).absorb(&[s, r]);
    let mut p = Poly::zero();
    let mut ctr = 0;
    let mut buf = [0u8; Shake128::RATE];
    while ctr < N {
        xof.squeeze(&mut buf);
        for c in buf.chunks_exact(3) {
            let t = ((c[0] as u32) | ((c[1] as u32) << 8) | ((c[2] as u32) << 16)) & 0x7F_FFFF;
            if t < Q as u32 && ctr < N {
                p.coeffs[ctr] = t as i32;
                ctr += 1;
            }
        }
    }
    p
}

/// `ExpandA(ρ)`: `Â[r][s] = RejNTTPoly(ρ ‖ s ‖ r)`.
fn expand_a(rho: &[u8; 32]) -> [VecL; K] {
    let mut a = [[Poly::zero(); L]; K];
    for r in 0..K {
        for s in 0..L {
            a[r][s] = rej_ntt_poly(rho, s as u8, r as u8);
        }
    }
    a
}

/// Nibble acceptance bound of `CoeffFromHalfByte` (FIPS 204 Alg. 15): 15 for η = 2,
/// 9 for η = 4.
const ETA_REJ_BOUND: i32 = if ETA == 2 { 15 } else { 9 };

/// `CoeffFromHalfByte` for an accepted nibble `z < ETA_REJ_BOUND`: `η − z` for η = 4,
/// `2 − (z mod 5)` for η = 2, with `z mod 5 = z − 5·⌊205z/1024⌋` (exact for
/// `z < 15`; no division).
#[inline(always)]
fn coeff_from_half_byte(z: i32) -> i32 {
    let reduced = z - 5 * ((205 * z) >> 10);
    let m = -((ETA == 2) as i32); // all-ones for η = 2 (public parameter)
    ETA - ((reduced & m) | (z & !m))
}

/// `RejBoundedPoly(ρ' ‖ nonce)` (FIPS 204 Alg. 31) for η ∈ {2, 4}.
///
/// Rejection is on SHAKE output nibbles; the accept/reject pattern reveals nothing
/// about the accepted coefficients (rejected nibbles are discarded).
fn rej_bounded_poly(rho_prime: &[u8; 64], nonce: u16) -> Poly {
    let mut xof = Shake256::new();
    xof.absorb(rho_prime).absorb(&nonce.to_le_bytes());
    let mut p = Poly::zero();
    let mut ctr = 0;
    let mut buf = Zeroizing::new([0u8; Shake256::RATE]);
    while ctr < N {
        xof.squeeze(&mut buf[..]);
        for &b in buf.iter() {
            let z0 = (b & 0x0F) as i32;
            let z1 = (b >> 4) as i32;
            if z0 < ETA_REJ_BOUND && ctr < N {
                p.coeffs[ctr] = coeff_from_half_byte(z0);
                ctr += 1;
            }
            if z1 < ETA_REJ_BOUND && ctr < N {
                p.coeffs[ctr] = coeff_from_half_byte(z1);
                ctr += 1;
            }
        }
    }
    p
}

/// `ExpandMask(ρ'', κ)`: `y[r] = BitUnpack(H(ρ'' ‖ (κ + r)), γ1 - 1, γ1)`.
fn expand_mask(rho2: &[u8; 64], kappa: u16) -> VecL {
    let mut y = [Poly::zero(); L];
    let mut buf = Zeroizing::new([0u8; POLY_Z]);
    for r in 0..L {
        let nonce = kappa.wrapping_add(r as u16).to_le_bytes();
        h(&[rho2, &nonce], &mut buf[..]);
        y[r] = bit_unpack(&buf[..], GAMMA1, Z_BITS);
    }
    y
}

/// `SampleInBall(c̃)` (FIPS 204 Alg. 29): a polynomial with exactly τ coefficients
/// in {±1}. Operates on the public challenge seed.
fn sample_in_ball(seed: &[u8]) -> Poly {
    let mut xof = Shake256::new();
    xof.absorb(seed);
    let mut sign_bytes = [0u8; 8];
    xof.squeeze(&mut sign_bytes);
    let mut signs = u64::from_le_bytes(sign_bytes);
    let mut c = Poly::zero();
    for i in (N - TAU)..N {
        let mut j = [0u8; 1];
        loop {
            xof.squeeze(&mut j);
            if (j[0] as usize) <= i {
                break;
            }
        }
        let j = j[0] as usize;
        c.coeffs[i] = c.coeffs[j];
        c.coeffs[j] = 1 - 2 * (signs & 1) as i32;
        signs >>= 1;
    }
    c
}

fn ntt_l(v: &mut VecL) {
    for p in v.iter_mut() {
        p.ntt();
    }
}

fn ntt_k(v: &mut VecK) {
    for p in v.iter_mut() {
        p.ntt();
    }
}

/// `w = Â · v` in the NTT domain, then reduced, inverse-transformed and made canonical.
fn mat_vec_invntt(a: &[VecL; K], v_hat: &VecL) -> VecK {
    let mut w = [Poly::zero(); K];
    for i in 0..K {
        let mut acc = a[i][0].pointwise_montgomery(&v_hat[0]);
        for j in 1..L {
            acc.add_assign(&a[i][j].pointwise_montgomery(&v_hat[j]));
        }
        acc.reduce();
        acc.invntt_tomont();
        acc.caddq();
        w[i] = acc;
    }
    w
}

fn pack_w1(w1: &VecK, out: &mut [u8; K * POLY_W1]) {
    for i in 0..K {
        let mut v = [0u32; N];
        for j in 0..N {
            v[j] = w1[i].coeffs[j] as u32;
        }
        pack_bits(&v, W1_BITS, &mut out[POLY_W1 * i..POLY_W1 * (i + 1)]);
    }
}

fn pk_encode(rho: &[u8; 32], t1: &VecK) -> [u8; PK_BYTES] {
    let mut pk = [0u8; PK_BYTES];
    pk[..32].copy_from_slice(rho);
    for i in 0..K {
        let mut v = [0u32; N];
        for j in 0..N {
            v[j] = t1[i].coeffs[j] as u32;
        }
        pack_bits(&v, T1_BITS, &mut pk[32 + POLY_T1 * i..32 + POLY_T1 * (i + 1)]);
    }
    pk
}

fn pk_decode(pk: &PublicKey) -> ([u8; 32], VecK) {
    let mut rho = [0u8; 32];
    rho.copy_from_slice(&pk.0[..32]);
    let mut t1 = [Poly::zero(); K];
    for i in 0..K {
        let mut v = [0u32; N];
        unpack_bits(&pk.0[32 + POLY_T1 * i..32 + POLY_T1 * (i + 1)], T1_BITS, &mut v);
        for j in 0..N {
            t1[i].coeffs[j] = v[j] as i32;
        }
    }
    (rho, t1)
}

/// Decoded secret key; every field is wiped on drop.
struct SkParts {
    rho: [u8; 32],
    key: [u8; 32],
    tr: [u8; 64],
    s1: VecL,
    s2: VecK,
    t0: VecK,
}

impl Drop for SkParts {
    fn drop(&mut self) {
        self.key.zeroize();
        for p in self.s1.iter_mut().chain(self.s2.iter_mut()).chain(self.t0.iter_mut()) {
            p.zeroize();
        }
    }
}

const SK_S1: usize = 128;
const SK_S2: usize = SK_S1 + L * POLY_ETA;
const SK_T0: usize = SK_S2 + K * POLY_ETA;

fn sk_decode(sk: &SigningKey) -> SkParts {
    let mut p = SkParts {
        rho: [0; 32],
        key: [0; 32],
        tr: [0; 64],
        s1: [Poly::zero(); L],
        s2: [Poly::zero(); K],
        t0: [Poly::zero(); K],
    };
    p.rho.copy_from_slice(&sk.0[..32]);
    p.key.copy_from_slice(&sk.0[32..64]);
    p.tr.copy_from_slice(&sk.0[64..128]);
    for i in 0..L {
        p.s1[i] = bit_unpack(&sk.0[SK_S1 + POLY_ETA * i..SK_S1 + POLY_ETA * (i + 1)], ETA, ETA_BITS);
    }
    for i in 0..K {
        p.s2[i] = bit_unpack(&sk.0[SK_S2 + POLY_ETA * i..SK_S2 + POLY_ETA * (i + 1)], ETA, ETA_BITS);
    }
    for i in 0..K {
        p.t0[i] = bit_unpack(&sk.0[SK_T0 + POLY_T0 * i..SK_T0 + POLY_T0 * (i + 1)], 1 << (D - 1), T0_BITS);
    }
    p
}

/// `ML-DSA.KeyGen_internal(ξ)` (FIPS 204 Alg. 6).
pub fn keygen_internal(xi: &[u8; 32]) -> (PublicKey, SigningKey) {
    let mut seeds = Zeroizing::new([0u8; 128]);
    h(&[xi, &[K as u8, L as u8]], &mut seeds[..]);
    let mut rho = [0u8; 32];
    let mut rho_prime = Zeroizing::new([0u8; 64]);
    let mut key = Zeroizing::new([0u8; 32]);
    rho.copy_from_slice(&seeds[..32]);
    rho_prime.copy_from_slice(&seeds[32..96]);
    key.copy_from_slice(&seeds[96..]);

    let a = expand_a(&rho);
    let mut s1 = [Poly::zero(); L];
    let mut s2 = [Poly::zero(); K];
    for r in 0..L {
        s1[r] = rej_bounded_poly(&rho_prime, r as u16);
    }
    for r in 0..K {
        s2[r] = rej_bounded_poly(&rho_prime, (L + r) as u16);
    }

    let mut s1_hat = s1;
    ntt_l(&mut s1_hat);
    let mut t = mat_vec_invntt(&a, &s1_hat);
    let mut t1 = [Poly::zero(); K];
    let mut t0 = [Poly::zero(); K];
    for i in 0..K {
        t[i].add_assign(&s2[i]);
        t[i].caddq();
        for j in 0..N {
            let (hi, lo) = power2round(t[i].coeffs[j]);
            t1[i].coeffs[j] = hi;
            t0[i].coeffs[j] = lo;
        }
    }

    let pk = pk_encode(&rho, &t1);
    let mut tr = [0u8; 64];
    h(&[&pk], &mut tr);

    let mut sk = [0u8; SK_BYTES];
    sk[..32].copy_from_slice(&rho);
    sk[32..64].copy_from_slice(&key[..]);
    sk[64..128].copy_from_slice(&tr);
    for i in 0..L {
        bit_pack(&s1[i], ETA, ETA_BITS, &mut sk[SK_S1 + POLY_ETA * i..SK_S1 + POLY_ETA * (i + 1)]);
    }
    for i in 0..K {
        bit_pack(&s2[i], ETA, ETA_BITS, &mut sk[SK_S2 + POLY_ETA * i..SK_S2 + POLY_ETA * (i + 1)]);
    }
    for i in 0..K {
        bit_pack(&t0[i], 1 << (D - 1), T0_BITS, &mut sk[SK_T0 + POLY_T0 * i..SK_T0 + POLY_T0 * (i + 1)]);
    }
    for p in s1.iter_mut().chain(s1_hat.iter_mut()) {
        p.zeroize();
    }
    for p in s2.iter_mut().chain(t0.iter_mut()).chain(t.iter_mut()) {
        p.zeroize();
    }
    (PublicKey(pk), SigningKey(sk))
}

/// `ML-DSA.KeyGen()` (FIPS 204 Alg. 1).
pub fn keygen<R: CryptoRng + ?Sized>(rng: &mut R) -> (PublicKey, SigningKey) {
    let mut xi = Zeroizing::new([0u8; 32]);
    rng.fill_bytes(&mut xi[..]);
    keygen_internal(&xi)
}

/// `ML-DSA.Sign_internal(sk, M', rnd)` (FIPS 204 Alg. 7). `m_prime` is given as a list
/// of byte strings whose concatenation is `M'`.
pub fn sign_internal(sk: &SigningKey, m_prime: &[&[u8]], rnd: &[u8; 32]) -> Result<Signature, Error> {
    let sk = sk_decode(sk);
    let mut s1_hat = Zeroizing::new(SecretVecL(sk.s1));
    let mut s2_hat = Zeroizing::new(SecretVecK(sk.s2));
    let mut t0_hat = Zeroizing::new(SecretVecK(sk.t0));
    ntt_l(&mut s1_hat.0);
    ntt_k(&mut s2_hat.0);
    ntt_k(&mut t0_hat.0);
    let a = expand_a(&sk.rho);

    // μ = H(tr ‖ M', 64)
    let mut mu = [0u8; 64];
    {
        let mut x = Shake256::new();
        x.absorb(&sk.tr);
        for part in m_prime {
            x.absorb(part);
        }
        x.squeeze(&mut mu);
    }
    // ρ'' = H(K ‖ rnd ‖ μ, 64)
    let mut rho2 = Zeroizing::new([0u8; 64]);
    h(&[&sk.key, rnd, &mu], &mut rho2[..]);

    let mut kappa: u16 = 0;
    for _ in 0..MAX_SIGN_ITERATIONS {
        let mut y = Zeroizing::new(SecretVecL(expand_mask(&rho2, kappa)));
        kappa = kappa.wrapping_add(L as u16);

        // w = NTT^{-1}(Â ∘ NTT(y)), w1 = HighBits(w)
        let mut y_hat = Zeroizing::new(SecretVecL(y.0));
        ntt_l(&mut y_hat.0);
        let w = Zeroizing::new(SecretVecK(mat_vec_invntt(&a, &y_hat.0)));
        let mut w1 = [Poly::zero(); K];
        let mut w0 = Zeroizing::new(SecretVecK([Poly::zero(); K]));
        for i in 0..K {
            for j in 0..N {
                let (hi, lo) = decompose(w.0[i].coeffs[j]);
                w1[i].coeffs[j] = hi;
                w0.0[i].coeffs[j] = lo;
            }
        }
        let mut w1_packed = [0u8; K * POLY_W1];
        pack_w1(&w1, &mut w1_packed);
        let mut c_tilde = [0u8; CTILDE_BYTES];
        h(&[&mu, &w1_packed], &mut c_tilde);
        let mut c_hat = sample_in_ball(&c_tilde);
        c_hat.ntt();

        // z = y + c·s1
        let mut z = Zeroizing::new(SecretVecL([Poly::zero(); L]));
        for i in 0..L {
            let mut t = c_hat.pointwise_montgomery(&s1_hat.0[i]);
            t.invntt_tomont();
            t.add_assign(&y.0[i]);
            t.reduce();
            z.0[i] = t;
        }
        // r0 = LowBits(w - c·s2)
        for i in 0..K {
            let mut t = c_hat.pointwise_montgomery(&s2_hat.0[i]);
            t.invntt_tomont();
            w0.0[i].sub_assign(&t);
            w0.0[i].reduce();
        }
        // c·t0
        let mut ct0 = Zeroizing::new(SecretVecK([Poly::zero(); K]));
        for i in 0..K {
            let mut t = c_hat.pointwise_montgomery(&t0_hat.0[i]);
            t.invntt_tomont();
            t.reduce();
            ct0.0[i] = t;
        }

        // Evaluate all rejection conditions without early exit.
        let mut reject = false;
        for i in 0..L {
            reject |= z.0[i].chknorm(GAMMA1 - BETA);
        }
        for i in 0..K {
            reject |= w0.0[i].chknorm(GAMMA2 - BETA);
            reject |= ct0.0[i].chknorm(GAMMA2);
        }
        // h = MakeHint(-ct0, w - cs2 + ct0)
        let mut hint = [Poly::zero(); K];
        let mut ones = 0usize;
        for i in 0..K {
            for j in 0..N {
                let hb = make_hint(w0.0[i].coeffs[j] + ct0.0[i].coeffs[j], w1[i].coeffs[j]);
                hint[i].coeffs[j] = hb;
                ones += hb as usize;
            }
        }
        reject |= ones > OMEGA;
        y.0.iter_mut().for_each(|p| p.zeroize());
        if reject {
            continue; // the rejection *event* is public (see module docs)
        }
        return Ok(Signature(sig_encode(&c_tilde, &z.0, &hint)));
    }
    Err(Error::SigningFailed)
}

/// Wrappers so secret polynomial vectors can live in [`Zeroizing`].
struct SecretVecL(VecL);
struct SecretVecK(VecK);

impl Zeroize for SecretVecL {
    fn zeroize(&mut self) {
        for p in self.0.iter_mut() {
            p.zeroize();
        }
    }
}
impl Zeroize for SecretVecK {
    fn zeroize(&mut self) {
        for p in self.0.iter_mut() {
            p.zeroize();
        }
    }
}

fn sig_encode(c_tilde: &[u8; CTILDE_BYTES], z: &VecL, hint: &VecK) -> [u8; SIG_BYTES] {
    let mut sig = [0u8; SIG_BYTES];
    sig[..CTILDE_BYTES].copy_from_slice(c_tilde);
    for i in 0..L {
        let off = CTILDE_BYTES + POLY_Z * i;
        // After reduce32 and the norm check, |z| < γ1 - β: already the centered
        // representative `z mod± q` required by sigEncode.
        bit_pack(&z[i], GAMMA1, Z_BITS, &mut sig[off..off + POLY_Z]);
    }
    // HintBitPack
    let hoff = CTILDE_BYTES + L * POLY_Z;
    let mut idx = 0;
    for i in 0..K {
        for j in 0..N {
            if hint[i].coeffs[j] != 0 {
                sig[hoff + idx] = j as u8;
                idx += 1;
            }
        }
        sig[hoff + OMEGA + i] = idx as u8;
    }
    sig
}

fn sig_decode(sig: &Signature) -> Option<([u8; CTILDE_BYTES], VecL, VecK)> {
    let mut c_tilde = [0u8; CTILDE_BYTES];
    c_tilde.copy_from_slice(&sig.0[..CTILDE_BYTES]);
    let mut z = [Poly::zero(); L];
    for i in 0..L {
        let off = CTILDE_BYTES + POLY_Z * i;
        z[i] = bit_unpack(&sig.0[off..off + POLY_Z], GAMMA1, Z_BITS);
    }
    // HintBitUnpack (FIPS 204 Alg. 21) with malformed-encoding checks.
    let y = &sig.0[CTILDE_BYTES + L * POLY_Z..];
    let mut hint = [Poly::zero(); K];
    let mut idx = 0usize;
    for i in 0..K {
        let end = y[OMEGA + i] as usize;
        if end < idx || end > OMEGA {
            return None;
        }
        let first = idx;
        while idx < end {
            if idx > first && y[idx - 1] >= y[idx] {
                return None;
            }
            hint[i].coeffs[y[idx] as usize] = 1;
            idx += 1;
        }
    }
    if y[idx..OMEGA].iter().any(|&b| b != 0) {
        return None;
    }
    Some((c_tilde, z, hint))
}

/// `ML-DSA.Verify_internal(pk, M', σ)` (FIPS 204 Alg. 8).
pub fn verify_internal(pk: &PublicKey, m_prime: &[&[u8]], sig: &Signature) -> bool {
    let (rho, mut t1) = pk_decode(pk);
    let Some((c_tilde, mut z, hint)) = sig_decode(sig) else {
        return false;
    };
    let mut z_too_big = false;
    for p in z.iter() {
        z_too_big |= p.chknorm(GAMMA1 - BETA);
    }
    if z_too_big {
        return false;
    }
    let a = expand_a(&rho);
    let mut tr = [0u8; 64];
    h(&[&pk.0], &mut tr);
    let mut mu = [0u8; 64];
    {
        let mut x = Shake256::new();
        x.absorb(&tr);
        for part in m_prime {
            x.absorb(part);
        }
        x.squeeze(&mut mu);
    }
    let mut c_hat = sample_in_ball(&c_tilde);
    c_hat.ntt();

    // w'_approx = NTT^{-1}(Â ∘ NTT(z) − NTT(c) ∘ NTT(t1 · 2^d))
    ntt_l(&mut z);
    let mut w1 = [Poly::zero(); K];
    for i in 0..K {
        let mut acc = a[i][0].pointwise_montgomery(&z[0]);
        for j in 1..L {
            acc.add_assign(&a[i][j].pointwise_montgomery(&z[j]));
        }
        t1[i].shiftl();
        t1[i].ntt();
        let ct1 = c_hat.pointwise_montgomery(&t1[i]);
        acc.sub_assign(&ct1);
        acc.reduce();
        acc.invntt_tomont();
        acc.caddq();
        for j in 0..N {
            w1[i].coeffs[j] = use_hint(acc.coeffs[j], hint[i].coeffs[j]);
        }
    }
    let mut w1_packed = [0u8; K * POLY_W1];
    pack_w1(&w1, &mut w1_packed);
    let mut c_tilde2 = [0u8; CTILDE_BYTES];
    h(&[&mu, &w1_packed], &mut c_tilde2);
    ct_eq(&c_tilde, &c_tilde2).unwrap_u8() == 1
}

fn check_ctx(ctx: &[u8]) -> Result<[u8; 2], Error> {
    if ctx.len() > 255 {
        return Err(Error::ContextTooLong);
    }
    Ok([0, ctx.len() as u8])
}

/// `ML-DSA.Sign(sk, M, ctx)` — hedged (randomised) signing (FIPS 204 Alg. 2).
pub fn sign<R: CryptoRng + ?Sized>(sk: &SigningKey, msg: &[u8], ctx: &[u8], rng: &mut R) -> Result<Signature, Error> {
    let prefix = check_ctx(ctx)?;
    let mut rnd = Zeroizing::new([0u8; 32]);
    rng.fill_bytes(&mut rnd[..]);
    sign_internal(sk, &[&prefix, ctx, msg], &rnd)
}

/// Deterministic variant of `ML-DSA.Sign` (`rnd = 0^32`).
pub fn sign_deterministic(sk: &SigningKey, msg: &[u8], ctx: &[u8]) -> Result<Signature, Error> {
    let prefix = check_ctx(ctx)?;
    sign_internal(sk, &[&prefix, ctx, msg], &[0u8; 32])
}

/// `ML-DSA.Verify(pk, M, σ, ctx)` (FIPS 204 Alg. 3).
pub fn verify(pk: &PublicKey, msg: &[u8], ctx: &[u8], sig: &Signature) -> bool {
    match check_ctx(ctx) {
        Ok(prefix) => verify_internal(pk, &[&prefix, ctx, msg], sig),
        Err(_) => false,
    }
}
