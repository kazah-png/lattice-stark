//! ML-KEM-768 (FIPS 203): module-lattice key encapsulation.
//!
//! Parameters: `k = 3`, `η1 = η2 = 2`, `d_u = 10`, `d_v = 4`.
//! Sizes: encapsulation key 1184 B, decapsulation key 2400 B, ciphertext 1088 B,
//! shared secret 32 B.
//!
//! The Fujisaki–Okamoto transform uses **implicit rejection**: decapsulation always
//! re-encrypts, compares the ciphertexts with a constant-time equality and selects
//! between the real key `K'` and the pseudorandom `K̄ = J(z‖c)` with a masked
//! byte-wise select. No branch ever depends on whether the ciphertext was valid.

use super::ring_kyber::{Poly, N, Q};
use crate::ct::{conditional_assign, ct_eq, Zeroize, Zeroizing};
use crate::hash::keccak::{sha3_256, sha3_512, Shake128, Shake256};
use crate::{CryptoRng, Error};

/// Module rank.
pub const K: usize = 3;
/// Noise parameter for `s`, `e`, `y`.
pub const ETA1: usize = 2;
/// Noise parameter for `e1`, `e2`.
pub const ETA2: usize = 2;
/// Compression of `u`.
pub const DU: u32 = 10;
/// Compression of `v`.
pub const DV: u32 = 4;

const POLY_BYTES: usize = 384;
/// Encapsulation key size.
pub const EK_BYTES: usize = POLY_BYTES * K + 32;
/// Decapsulation key size.
pub const DK_BYTES: usize = 2 * POLY_BYTES * K + 3 * 32;
/// Ciphertext size.
pub const CT_BYTES: usize = 32 * (DU as usize * K + DV as usize);
/// Shared secret size.
pub const SS_BYTES: usize = 32;

const PKE_SK_BYTES: usize = POLY_BYTES * K;

type PolyVec = [Poly; K];

/// ML-KEM-768 encapsulation (public) key.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EncapsulationKey(pub [u8; EK_BYTES]);

/// ML-KEM-768 decapsulation (secret) key; wiped on drop.
#[derive(Clone)]
pub struct DecapsulationKey(pub [u8; DK_BYTES]);

/// ML-KEM-768 ciphertext.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Ciphertext(pub [u8; CT_BYTES]);

/// 32-byte shared secret; wiped on drop.
#[derive(Clone)]
pub struct SharedSecret([u8; SS_BYTES]);

impl SharedSecret {
    /// Borrow the secret bytes.
    pub fn as_bytes(&self) -> &[u8; SS_BYTES] {
        &self.0
    }
}

impl Drop for DecapsulationKey {
    fn drop(&mut self) {
        self.0.zeroize();
    }
}

impl Drop for SharedSecret {
    fn drop(&mut self) {
        self.0.zeroize();
    }
}

impl core::fmt::Debug for DecapsulationKey {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("DecapsulationKey(<redacted>)")
    }
}

impl core::fmt::Debug for SharedSecret {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("SharedSecret(<redacted>)")
    }
}

impl EncapsulationKey {
    /// Parse from bytes, performing the FIPS 203 §7.2 modulus check.
    pub fn from_bytes(b: &[u8]) -> Result<Self, Error> {
        let arr: [u8; EK_BYTES] = b.try_into().map_err(|_| Error::InvalidLength)?;
        let ek = EncapsulationKey(arr);
        if ek.modulus_check() {
            Ok(ek)
        } else {
            Err(Error::InvalidEncapsulationKey)
        }
    }

    /// `ByteEncode_12(ByteDecode_12(ek)) == ek` for the polynomial part.
    pub fn modulus_check(&self) -> bool {
        let mut buf = [0u8; POLY_BYTES];
        for i in 0..K {
            let p = Poly::from_bytes(&self.0[POLY_BYTES * i..POLY_BYTES * (i + 1)]);
            // Values ≥ q would be reduced by `to_bytes`, changing the encoding.
            let mut c = [0u16; N];
            for j in 0..N {
                c[j] = p.coeffs[j] as u16;
            }
            if c.iter().any(|&x| x >= Q as u16) {
                return false; // ek is public: branching is fine.
            }
            p.to_bytes(&mut buf);
            if buf[..] != self.0[POLY_BYTES * i..POLY_BYTES * (i + 1)] {
                return false;
            }
        }
        true
    }
}

impl DecapsulationKey {
    /// Parse from bytes, performing the FIPS 203 §7.3 hash check `H(ek) == h`.
    pub fn from_bytes(b: &[u8]) -> Result<Self, Error> {
        let arr: [u8; DK_BYTES] = b.try_into().map_err(|_| Error::InvalidLength)?;
        let dk = DecapsulationKey(arr);
        if dk.hash_check() {
            Ok(dk)
        } else {
            Err(Error::InvalidDecapsulationKey)
        }
    }

    /// `H(dk[384k : 768k+32]) == dk[768k+32 : 768k+64]`.
    pub fn hash_check(&self) -> bool {
        let ek = &self.0[PKE_SK_BYTES..PKE_SK_BYTES + EK_BYTES];
        let h = &self.0[PKE_SK_BYTES + EK_BYTES..PKE_SK_BYTES + EK_BYTES + 32];
        ct_eq(&sha3_256(&[ek]), h).unwrap_u8() == 1
    }

    /// The embedded encapsulation key.
    pub fn encapsulation_key(&self) -> EncapsulationKey {
        let mut ek = [0u8; EK_BYTES];
        ek.copy_from_slice(&self.0[PKE_SK_BYTES..PKE_SK_BYTES + EK_BYTES]);
        EncapsulationKey(ek)
    }
}

impl Ciphertext {
    /// Parse from bytes (length check only).
    pub fn from_bytes(b: &[u8]) -> Result<Self, Error> {
        Ok(Ciphertext(b.try_into().map_err(|_| Error::InvalidLength)?))
    }
}

/// `PRF_η(s, b) = SHAKE256(s ‖ b, 64η)` followed by `CBD_η` (η = 2).
fn sample_cbd(seed: &[u8; 32], nonce: u8) -> Poly {
    let mut buf = Zeroizing::new([0u8; 64 * ETA1]);
    Shake256::digest_into(&[seed, &[nonce]], &mut buf[..]);
    let mut b128 = [0u8; 128];
    b128.copy_from_slice(&buf[..]);
    let p = Poly::cbd2(&b128);
    b128.zeroize();
    p
}

/// `SampleNTT(ρ ‖ i ‖ j)`: rejection sampling of a uniform NTT-domain polynomial from
/// SHAKE128 (FIPS 203 Alg. 7). Operates on public data only.
fn sample_ntt(rho: &[u8], i: u8, j: u8) -> Poly {
    let mut xof = Shake128::new();
    xof.absorb(rho).absorb(&[i, j]);
    let mut p = Poly::zero();
    let mut ctr = 0;
    let mut buf = [0u8; Shake128::RATE];
    while ctr < N {
        xof.squeeze(&mut buf);
        for c in buf.chunks_exact(3) {
            let d1 = (c[0] as u16) | (((c[1] as u16) & 0x0F) << 8);
            let d2 = ((c[1] as u16) >> 4) | ((c[2] as u16) << 4);
            if d1 < Q as u16 && ctr < N {
                p.coeffs[ctr] = d1 as i16;
                ctr += 1;
            }
            if d2 < Q as u16 && ctr < N {
                p.coeffs[ctr] = d2 as i16;
                ctr += 1;
            }
        }
    }
    p
}

/// `Â` (or `Âᵀ` if `transposed`), with `Â[i][j] = SampleNTT(ρ ‖ j ‖ i)`.
fn gen_matrix(rho: &[u8], transposed: bool) -> [PolyVec; K] {
    let mut a = [[Poly::zero(); K]; K];
    for i in 0..K {
        for j in 0..K {
            a[i][j] = if transposed { sample_ntt(rho, i as u8, j as u8) } else { sample_ntt(rho, j as u8, i as u8) };
        }
    }
    a
}

/// `Σ_j a_j ∘ b_j` in the NTT domain (carries a `2^{-16}` factor), reduced.
fn inner_product(a: &PolyVec, b: &PolyVec) -> Poly {
    let mut r = a[0].basemul_montgomery(&b[0]);
    for j in 1..K {
        let t = a[j].basemul_montgomery(&b[j]);
        r.add_assign(&t);
    }
    r.reduce();
    r
}

fn ntt_vec(v: &mut PolyVec) {
    for p in v.iter_mut() {
        p.ntt();
        p.reduce();
    }
}

/// K-PKE.KeyGen (FIPS 203 Alg. 13). Returns `(ek, dk_pke)`.
fn pke_keygen(d: &[u8; 32]) -> ([u8; EK_BYTES], Zeroizing<[u8; PKE_SK_BYTES]>) {
    let g = Zeroizing::new(sha3_512(&[d, &[K as u8]]));
    let rho = &g[..32];
    let mut sigma = Zeroizing::new([0u8; 32]);
    sigma.copy_from_slice(&g[32..]);

    let a = gen_matrix(rho, false);
    let mut s = [Poly::zero(); K];
    let mut e = [Poly::zero(); K];
    for i in 0..K {
        s[i] = sample_cbd(&sigma, i as u8);
    }
    for i in 0..K {
        e[i] = sample_cbd(&sigma, (K + i) as u8);
    }
    ntt_vec(&mut s);
    ntt_vec(&mut e);

    let mut ek = [0u8; EK_BYTES];
    for i in 0..K {
        let mut t = inner_product(&a[i], &s);
        t.tomont();
        t.add_assign(&e[i]);
        t.reduce();
        t.to_bytes(&mut ek[POLY_BYTES * i..POLY_BYTES * (i + 1)]);
    }
    ek[POLY_BYTES * K..].copy_from_slice(rho);

    let mut sk = Zeroizing::new([0u8; PKE_SK_BYTES]);
    for i in 0..K {
        s[i].to_bytes(&mut sk[POLY_BYTES * i..POLY_BYTES * (i + 1)]);
    }
    for p in s.iter_mut().chain(e.iter_mut()) {
        p.zeroize();
    }
    (ek, sk)
}

/// K-PKE.Encrypt (FIPS 203 Alg. 14).
fn pke_encrypt(ek: &[u8; EK_BYTES], m: &[u8; 32], r: &[u8; 32]) -> [u8; CT_BYTES] {
    let mut t_hat = [Poly::zero(); K];
    for i in 0..K {
        t_hat[i] = Poly::from_bytes(&ek[POLY_BYTES * i..POLY_BYTES * (i + 1)]);
    }
    let rho = &ek[POLY_BYTES * K..];
    let at = gen_matrix(rho, true);

    let mut y = [Poly::zero(); K];
    let mut e1 = [Poly::zero(); K];
    for i in 0..K {
        y[i] = sample_cbd(r, i as u8);
    }
    for i in 0..K {
        e1[i] = sample_cbd(r, (K + i) as u8);
    }
    let mut e2 = sample_cbd(r, (2 * K) as u8);
    ntt_vec(&mut y);

    let mut ct = [0u8; CT_BYTES];
    for i in 0..K {
        let mut u = inner_product(&at[i], &y);
        u.invntt_tomont();
        u.add_assign(&e1[i]);
        u.reduce();
        u.compress_to(DU, &mut ct[32 * DU as usize * i..32 * DU as usize * (i + 1)]);
    }
    let mut v = inner_product(&t_hat, &y);
    v.invntt_tomont();
    v.add_assign(&e2);
    let mut mu = Poly::from_msg(m);
    v.add_assign(&mu);
    v.reduce();
    v.compress_to(DV, &mut ct[32 * DU as usize * K..]);

    for p in y.iter_mut().chain(e1.iter_mut()) {
        p.zeroize();
    }
    e2.zeroize();
    mu.zeroize();
    v.zeroize();
    ct
}

/// K-PKE.Decrypt (FIPS 203 Alg. 15).
fn pke_decrypt(dk_pke: &[u8], ct: &[u8; CT_BYTES]) -> Zeroizing<[u8; 32]> {
    let mut u = [Poly::zero(); K];
    for i in 0..K {
        u[i] = Poly::decompress_from(&ct[32 * DU as usize * i..32 * DU as usize * (i + 1)], DU);
    }
    let v = Poly::decompress_from(&ct[32 * DU as usize * K..], DV);
    let mut s_hat = [Poly::zero(); K];
    for i in 0..K {
        s_hat[i] = Poly::from_bytes(&dk_pke[POLY_BYTES * i..POLY_BYTES * (i + 1)]);
    }
    ntt_vec(&mut u);
    let mut w = inner_product(&s_hat, &u);
    w.invntt_tomont();
    let mut mp = v;
    mp.sub_assign(&w);
    mp.reduce();
    let m = Zeroizing::new(mp.to_msg());
    for p in s_hat.iter_mut() {
        p.zeroize();
    }
    w.zeroize();
    mp.zeroize();
    m
}

/// `ML-KEM.KeyGen_internal(d, z)` (FIPS 203 Alg. 16).
pub fn keygen_internal(d: &[u8; 32], z: &[u8; 32]) -> (EncapsulationKey, DecapsulationKey) {
    let (ek, dk_pke) = pke_keygen(d);
    let mut dk = [0u8; DK_BYTES];
    dk[..PKE_SK_BYTES].copy_from_slice(&dk_pke[..]);
    dk[PKE_SK_BYTES..PKE_SK_BYTES + EK_BYTES].copy_from_slice(&ek);
    dk[PKE_SK_BYTES + EK_BYTES..PKE_SK_BYTES + EK_BYTES + 32].copy_from_slice(&sha3_256(&[&ek]));
    dk[PKE_SK_BYTES + EK_BYTES + 32..].copy_from_slice(z);
    (EncapsulationKey(ek), DecapsulationKey(dk))
}

/// `ML-KEM.KeyGen()` (FIPS 203 Alg. 19).
pub fn keygen<R: CryptoRng + ?Sized>(rng: &mut R) -> (EncapsulationKey, DecapsulationKey) {
    let mut d = Zeroizing::new([0u8; 32]);
    let mut z = Zeroizing::new([0u8; 32]);
    rng.fill_bytes(&mut d[..]);
    rng.fill_bytes(&mut z[..]);
    keygen_internal(&d, &z)
}

/// `ML-KEM.Encaps_internal(ek, m)` (FIPS 203 Alg. 17).
pub fn encaps_internal(ek: &EncapsulationKey, m: &[u8; 32]) -> (SharedSecret, Ciphertext) {
    let h = sha3_256(&[&ek.0]);
    let kr = Zeroizing::new(sha3_512(&[m, &h]));
    let mut key = [0u8; 32];
    let mut r = Zeroizing::new([0u8; 32]);
    key.copy_from_slice(&kr[..32]);
    r.copy_from_slice(&kr[32..]);
    let ct = pke_encrypt(&ek.0, m, &r);
    (SharedSecret(key), Ciphertext(ct))
}

/// `ML-KEM.Encaps(ek)` (FIPS 203 Alg. 20), including the encapsulation-key check.
pub fn encaps<R: CryptoRng + ?Sized>(ek: &EncapsulationKey, rng: &mut R) -> Result<(SharedSecret, Ciphertext), Error> {
    if !ek.modulus_check() {
        return Err(Error::InvalidEncapsulationKey);
    }
    let mut m = Zeroizing::new([0u8; 32]);
    rng.fill_bytes(&mut m[..]);
    Ok(encaps_internal(ek, &m))
}

/// `ML-KEM.Decaps(dk, c)` (FIPS 203 Alg. 18/21) with constant-time implicit rejection.
///
/// Never fails: an invalid ciphertext yields the pseudorandom key `J(z ‖ c)`.
pub fn decaps(dk: &DecapsulationKey, ct: &Ciphertext) -> SharedSecret {
    let dk_pke = &dk.0[..PKE_SK_BYTES];
    let mut ek = [0u8; EK_BYTES];
    ek.copy_from_slice(&dk.0[PKE_SK_BYTES..PKE_SK_BYTES + EK_BYTES]);
    let h = &dk.0[PKE_SK_BYTES + EK_BYTES..PKE_SK_BYTES + EK_BYTES + 32];
    let z = &dk.0[PKE_SK_BYTES + EK_BYTES + 32..];

    let m_prime = pke_decrypt(dk_pke, &ct.0);
    let kr = Zeroizing::new(sha3_512(&[&m_prime[..], h]));
    let mut r_prime = Zeroizing::new([0u8; 32]);
    r_prime.copy_from_slice(&kr[32..]);

    // K̄ = J(z ‖ c)
    let mut key = [0u8; 32];
    Shake256::digest_into(&[z, &ct.0], &mut key);

    let c_prime = pke_encrypt(&ek, &m_prime, &r_prime);
    let equal = ct_eq(&c_prime, &ct.0);
    // key ← K' if c == c' else K̄ (masked, branch-free).
    conditional_assign(&mut key, &kr[..32], equal);
    SharedSecret(key)
}

/// Decapsulate raw ciphertext bytes (length-checked).
pub fn decaps_bytes(dk: &DecapsulationKey, ct: &[u8]) -> Result<SharedSecret, Error> {
    Ok(decaps(dk, &Ciphertext::from_bytes(ct)?))
}
