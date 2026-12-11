//! Fiat–Shamir transcript built on the Rescue-Prime sponge.
//!
//! The transcript keeps a running 256-bit digest. Absorbed field elements are buffered;
//! the next challenge first folds the buffer into the state
//! (`state ← H(state ‖ pending)`), then derives challenges as `H(state ‖ ctr ‖ tag)[0]`.
//! Every prover message is absorbed before the challenge that depends on it is drawn,
//! which is exactly the condition for the BCS transformation of the IOP.

use crate::hash::rescue_prime::{Digest, RescuePrime};
use crate::stark::field::Fp;
use alloc::vec::Vec;

const CHALLENGE_TAG: u64 = 0x0043_4841_4c4c; // "CHALL"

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

    /// Draw a uniformly random field element.
    pub fn challenge(&mut self) -> Fp {
        self.flush();
        let mut buf = [Fp::ZERO; 6];
        buf[..4].copy_from_slice(&self.state);
        buf[4] = Fp::new(self.counter);
        buf[5] = Fp::new(CHALLENGE_TAG);
        self.counter += 1;
        RescuePrime::hash_elements(&buf)[0]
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
