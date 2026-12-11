//! Fiat–Shamir transcript built on the Rescue-Prime sponge.
//!
//! The transcript keeps a running 256-bit digest. Absorbed field elements are buffered;
//! the next challenge first folds the buffer into the state
//! (`state ← H(state ‖ pending)`), then derives challenges as `H(state ‖ ctr ‖ tag)[0]`.
//! Every prover message is absorbed before the challenge that depends on it is drawn,
//! which is exactly the condition for the BCS transformation of the IOP.

use crate::hash::rescue_prime::{Digest, RescuePrime};
use crate::stark::extension::Fp2;
use crate::stark::field::Fp;
use alloc::vec::Vec;

const CHALLENGE_TAG: u64 = 0x0043_4841_4c4c; // "CHALL"
const POW_TAG: u64 = 0x0050_4f57; // "POW"

/// A Fiat–Shamir transcript.
#[derive(Clone, Debug)]
pub struct Transcript {
    state: Digest,
    pending: Vec<Fp>,
    counter: u64,
}

impl Transcript {
    /// Start a transcript bound to a protocol label.
    pub fn new(label: &[u8]) -> Self {
        Transcript { state: RescuePrime::hash_bytes(label), pending: Vec::new(), counter: 0 }
    }

    /// Absorb field elements.
    pub fn absorb(&mut self, xs: &[Fp]) {
        self.pending.extend_from_slice(xs);
    }

    /// Absorb a commitment.
    pub fn absorb_digest(&mut self, d: &Digest) {
        self.pending.extend_from_slice(d);
    }

    /// Absorb a `u64` (e.g. a parameter).
    pub fn absorb_u64(&mut self, x: u64) {
        // Split into two 32-bit limbs so every value is canonical and injective.
        self.pending.push(Fp::new(x & 0xFFFF_FFFF));
        self.pending.push(Fp::new(x >> 32));
    }

    fn flush(&mut self) {
        if !self.pending.is_empty() {
            let mut buf = Vec::with_capacity(4 + self.pending.len());
            buf.extend_from_slice(&self.state);
            buf.append(&mut self.pending);
            self.state = RescuePrime::hash_elements(&buf);
            self.counter = 0;
        }
    }

    fn squeeze(&mut self) -> Digest {
        self.flush();
        let mut buf = [Fp::ZERO; 6];
        buf[..4].copy_from_slice(&self.state);
        buf[4] = Fp::new(self.counter);
        buf[5] = Fp::new(CHALLENGE_TAG);
        self.counter += 1;
        RescuePrime::hash_elements(&buf)
    }

    /// Draw a uniformly random base-field element.
    pub fn challenge(&mut self) -> Fp {
        self.squeeze()[0]
    }

    /// Draw a uniformly random element of the extension field `F_{p²}`.
    pub fn challenge_ext(&mut self) -> Fp2 {
        let d = self.squeeze();
        Fp2(d[0], d[1])
    }

    /// Draw `k` extension-field challenges.
    pub fn challenges_ext(&mut self, k: usize) -> Vec<Fp2> {
        (0..k).map(|_| self.challenge_ext()).collect()
    }

    /// Absorb extension-field elements.
    pub fn absorb_ext(&mut self, xs: &[Fp2]) {
        for x in xs {
            self.pending.push(x.0);
            self.pending.push(x.1);
        }
    }

    /// Proof-of-work predicate: `H(state ‖ nonce ‖ tag)[0]` has at least `bits`
    /// trailing zero bits. Does not modify the transcript (besides flushing).
    pub fn check_pow(&mut self, nonce: u64, bits: u32) -> bool {
        if bits == 0 {
            return true;
        }
        self.flush();
        let buf = [
            self.state[0],
            self.state[1],
            self.state[2],
            self.state[3],
            Fp::new(nonce & 0xFFFF_FFFF),
            Fp::new(nonce >> 32),
            Fp::new(POW_TAG),
        ];
        RescuePrime::hash_elements(&buf)[0].as_u64().trailing_zeros() >= bits
    }

    /// Grinding: find the smallest nonce satisfying [`Transcript::check_pow`]
    /// (expected `2^bits` hashes). Public computation, no secrets involved.
    pub fn grind(&mut self, bits: u32) -> u64 {
        (0u64..).find(|&n| self.check_pow(n, bits)).unwrap_or(0)
    }

    /// Draw `k` challenges.
    pub fn challenges(&mut self, k: usize) -> Vec<Fp> {
        (0..k).map(|_| self.challenge()).collect()
    }

    /// Draw an index in `[0, bound)` for a power-of-two `bound ≤ 2^32`
    /// (bias `< 2^-32` from `p ≠ 2^64`).
    pub fn challenge_index(&mut self, bound: usize) -> usize {
        assert!(bound.is_power_of_two() && (bound as u64) <= 1u64 << 32);
        (self.challenge().as_u64() & (bound as u64 - 1)) as usize
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn deterministic_and_binding() {
        let mut a = Transcript::new(b"t");
        let mut b = Transcript::new(b"t");
        a.absorb(&[Fp::new(1)]);
        b.absorb(&[Fp::new(1)]);
        assert_eq!(a.challenge(), b.challenge());
        // Successive challenges differ.
        let (x, y) = (a.challenge(), a.challenge());
        assert_ne!(x, y);
        let mut c = Transcript::new(b"t");
        c.absorb(&[Fp::new(2)]);
        let mut d = Transcript::new(b"t");
        d.absorb(&[Fp::new(1)]);
        assert_ne!(c.challenge(), d.challenge());
    }
}
