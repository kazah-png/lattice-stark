//! Keccak-f\[1600\] and the FIPS 202 instances used by FIPS 203/204:
//! SHA3-256, SHA3-512, SHAKE128 and SHAKE256.
//!
//! The permutation is a straightforward 24-round implementation operating on
//! 25 little-endian 64-bit lanes (`A[x + 5y]`). It contains no data-dependent
//! branches or table lookups, so it is constant-time by construction.

use crate::ct::Zeroize;

/// Iota round constants.
const RC: [u64; 24] = [
    0x0000_0000_0000_0001,
    0x0000_0000_0000_8082,
    0x8000_0000_0000_808A,
    0x8000_0000_8000_8000,
    0x0000_0000_0000_808B,
    0x0000_0000_8000_0001,
    0x8000_0000_8000_8081,
    0x8000_0000_0000_8009,
    0x0000_0000_0000_008A,
    0x0000_0000_0000_0088,
    0x0000_0000_8000_8009,
    0x0000_0000_8000_000A,
    0x0000_0000_8000_808B,
    0x8000_0000_0000_008B,
    0x8000_0000_0000_8089,
    0x8000_0000_0000_8003,
    0x8000_0000_0000_8002,
    0x8000_0000_0000_0080,
    0x0000_0000_0000_800A,
    0x8000_0000_8000_000A,
    0x8000_0000_8000_8081,
    0x8000_0000_0000_8080,
    0x0000_0000_8000_0001,
    0x8000_0000_8000_8008,
];

/// Rho rotation offsets, in the order lanes are visited by the combined rho-pi walk.
const RHO: [u32; 24] = [1, 3, 6, 10, 15, 21, 28, 36, 45, 55, 2, 14, 27, 41, 56, 8, 25, 43, 62, 18, 39, 61, 20, 44];

/// Pi lane permutation walk starting from lane 1.
const PI: [usize; 24] = [10, 7, 11, 17, 18, 3, 5, 16, 8, 21, 24, 4, 15, 23, 19, 13, 12, 2, 20, 14, 22, 9, 6, 1];

/// The Keccak-f\[1600\] permutation (24 rounds of θ, ρ, π, χ, ι).
pub fn keccak_f1600(a: &mut [u64; 25]) {
    for &rc in RC.iter() {
        // θ
        let mut c = [0u64; 5];
        for x in 0..5 {
            c[x] = a[x] ^ a[x + 5] ^ a[x + 10] ^ a[x + 15] ^ a[x + 20];
        }
        for x in 0..5 {
            let d = c[(x + 4) % 5] ^ c[(x + 1) % 5].rotate_left(1);
            for y in 0..5 {
                a[5 * y + x] ^= d;
            }
        }
        // ρ and π
        let mut last = a[1];
        for i in 0..24 {
            let j = PI[i];
            let tmp = a[j];
            a[j] = last.rotate_left(RHO[i]);
            last = tmp;
        }
        // χ
        for y in 0..5 {
            let row = [a[5 * y], a[5 * y + 1], a[5 * y + 2], a[5 * y + 3], a[5 * y + 4]];
            for x in 0..5 {
                a[5 * y + x] = row[x] ^ (!row[(x + 1) % 5] & row[(x + 2) % 5]);
            }
        }
        // ι
        a[0] ^= rc;
    }
}

/// Generic Keccak sponge with byte-granular absorb/squeeze.
#[derive(Clone)]
pub struct KeccakSponge {
    state: [u64; 25],
    rate: usize,
    pos: usize,
    domain: u8,
    squeezing: bool,
}

impl KeccakSponge {
    /// New sponge with `rate` bytes and FIPS 202 domain-separation byte `domain`
    /// (`0x06` for SHA-3, `0x1F` for SHAKE).
    pub const fn new(rate: usize, domain: u8) -> Self {
        KeccakSponge { state: [0u64; 25], rate, pos: 0, domain, squeezing: false }
    }

    #[inline]
    fn xor_byte(&mut self, i: usize, b: u8) {
        self.state[i / 8] ^= (b as u64) << (8 * (i % 8));
    }

    #[inline]
    fn get_byte(&self, i: usize) -> u8 {
        (self.state[i / 8] >> (8 * (i % 8))) as u8
    }

    /// Absorb more input. Panics if called after squeezing started.
    pub fn absorb(&mut self, data: &[u8]) {
        assert!(!self.squeezing, "absorb after squeeze");
        let mut data = data;
        // Fast path: whole lanes when aligned.
        while !data.is_empty() {
            if self.pos % 8 == 0 && data.len() >= 8 && self.pos + 8 <= self.rate {
                let mut w = [0u8; 8];
                w.copy_from_slice(&data[..8]);
                self.state[self.pos / 8] ^= u64::from_le_bytes(w);
                self.pos += 8;
                data = &data[8..];
            } else {
                self.xor_byte(self.pos, data[0]);
                self.pos += 1;
                data = &data[1..];
            }
            if self.pos == self.rate {
                keccak_f1600(&mut self.state);
                self.pos = 0;
            }
        }
    }

    fn finalize(&mut self) {
        self.xor_byte(self.pos, self.domain);
        self.xor_byte(self.rate - 1, 0x80);
        keccak_f1600(&mut self.state);
        self.pos = 0;
        self.squeezing = true;
    }

    /// Squeeze output bytes (may be called repeatedly; XOF semantics).
    pub fn squeeze(&mut self, out: &mut [u8]) {
        if !self.squeezing {
            self.finalize();
        }
        for o in out.iter_mut() {
            if self.pos == self.rate {
                keccak_f1600(&mut self.state);
                self.pos = 0;
            }
            *o = self.get_byte(self.pos);
            self.pos += 1;
        }
    }
}

impl Drop for KeccakSponge {
    fn drop(&mut self) {
        // The sponge state may contain secret seeds (e.g. PRF(σ, N)).
        self.state.zeroize();
    }
}

macro_rules! xof {
    ($name:ident, $rate:expr, $doc:expr) => {
        #[doc = $doc]
        #[derive(Clone)]
        pub struct $name(KeccakSponge);

        impl Default for $name {
            fn default() -> Self {
                Self::new()
            }
        }

        impl $name {
            /// Rate in bytes.
            pub const RATE: usize = $rate;

            /// Fresh instance.
            pub const fn new() -> Self {
                $name(KeccakSponge::new($rate, 0x1F))
            }

            /// Absorb input.
            pub fn absorb(&mut self, data: &[u8]) -> &mut Self {
                self.0.absorb(data);
                self
            }

            /// Squeeze output (XOF).
            pub fn squeeze(&mut self, out: &mut [u8]) {
                self.0.squeeze(out)
            }

            /// One-shot helper: hash the concatenation of `parts` into `out`.
            pub fn digest_into(parts: &[&[u8]], out: &mut [u8]) {
                let mut h = Self::new();
                for p in parts {
                    h.absorb(p);
                }
                h.squeeze(out);
            }
        }
    };
}

xof!(Shake128, 168, "SHAKE128 extendable-output function (FIPS 202).");
xof!(Shake256, 136, "SHAKE256 extendable-output function (FIPS 202).");

/// SHA3-256 of the concatenation of `parts`.
pub fn sha3_256(parts: &[&[u8]]) -> [u8; 32] {
    let mut s = KeccakSponge::new(136, 0x06);
    for p in parts {
        s.absorb(p);
    }
    let mut out = [0u8; 32];
    s.squeeze(&mut out);
    out
}

/// SHA3-512 of the concatenation of `parts`.
pub fn sha3_512(parts: &[&[u8]]) -> [u8; 64] {
    let mut s = KeccakSponge::new(72, 0x06);
    for p in parts {
        s.absorb(p);
    }
    let mut out = [0u8; 64];
    s.squeeze(&mut out);
    out
}

/// Deterministic random bit generator built on SHAKE256.
///
/// Useful for reproducible tests, KAT generation and `no_std` targets that obtain a
/// single high-entropy seed from elsewhere. It is *not* a replacement for an OS
/// CSPRNG unless seeded with ≥ 256 bits of real entropy.
#[derive(Clone)]
pub struct ShakeDrbg(Shake256);

impl ShakeDrbg {
    /// Instantiate from a seed of arbitrary length.
    pub fn from_seed(seed: &[u8]) -> Self {
        let mut x = Shake256::new();
        x.absorb(b"LATTICE-STARK/ShakeDrbg/v1");
        x.absorb(&(seed.len() as u64).to_le_bytes());
        x.absorb(seed);
        ShakeDrbg(x)
    }

    /// Next little-endian `u64`.
    pub fn next_u64(&mut self) -> u64 {
        let mut b = [0u8; 8];
        self.0.squeeze(&mut b);
        u64::from_le_bytes(b)
    }
}

impl crate::CryptoRng for ShakeDrbg {
    fn fill_bytes(&mut self, dest: &mut [u8]) {
        self.0.squeeze(dest)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hex(b: &[u8]) -> alloc::string::String {
        use core::fmt::Write;
        let mut s = alloc::string::String::new();
        for x in b {
            write!(s, "{x:02x}").unwrap();
        }
        s
    }

    #[test]
    fn fips202_vectors() {
        assert_eq!(hex(&sha3_256(&[b""])), "a7ffc6f8bf1ed76651c14756a061d662f580ff4de43b49fa82d80a4b80f8434a");
        assert_eq!(hex(&sha3_256(&[b"abc"])), "3a985da74fe225b2045c172d6bd390bd855f086e3e9d525b46bfe24511431532");
        assert_eq!(
            hex(&sha3_512(&[b"abc"])),
            "b751850b1a57168a5693cd924b6b096e08f621827444f70d884f5d0240d2712e10e116e9192af3c91a7ec57647e3934057340b4cf408d5a56592f8274eec53f0"
        );
        let mut o = [0u8; 32];
        Shake128::digest_into(&[b""], &mut o);
        assert_eq!(hex(&o), "7f9c2ba4e88f827d616045507605853ed73b8093f6efbc88eb1a6eacfa66ef26");
        let mut o = [0u8; 64];
        Shake256::digest_into(&[b""], &mut o);
        assert_eq!(
            hex(&o),
            "46b9dd2b0ba88d13233b3feb743eeb243fcd52ea62b81b82b50c27646ed5762fd75dc4ddd8c0f200cb05019d67b592f6fc821c49479ab48640292eacb3b7c4be"
        );
    }

    #[test]
    fn multi_block_and_incremental() {
        // 200 x 'a' crosses the 136-byte rate boundary.
        let msg = [b'a'; 200];
        let one = sha3_256(&[&msg]);
        let split = sha3_256(&[&msg[..7], &msg[7..150], &msg[150..]]);
        assert_eq!(one, split);
        // Squeezing in pieces equals squeezing at once.
        let mut a = [0u8; 400];
        Shake128::digest_into(&[b"xof"], &mut a);
        let mut x = Shake128::new();
        x.absorb(b"xof");
        let mut b = [0u8; 400];
        let (b1, b2) = b.split_at_mut(171);
        x.squeeze(b1);
        x.squeeze(b2);
        assert_eq!(a, b);
    }
}
