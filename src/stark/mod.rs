//! Transparent zk-STARK over the Goldilocks field.
//!
//! * [`field`] — `F_p`, `p = 2^64 − 2^32 + 1`, radix-2 FFT and coset LDE.
//! * [`poly`] — polynomial arithmetic, synthetic division, barycentric interpolation.
//! * [`merkle`] — Rescue-Prime Merkle commitments with a constant-time path verifier.
//! * [`transcript`] — Fiat–Shamir sponge transcript.
//! * [`air`] — AIR trait, Rescue-Prime preimage AIR, Fibonacci AIR.
//! * [`fri`] — FRI commit/query phases.
//! * [`prover`] — DEEP-ALI prover and verifier.

pub mod air;
pub mod field;
pub mod fri;
pub mod merkle;
pub mod poly;
pub mod prover;
pub mod transcript;

pub use air::{Air, BoundaryConstraint, FibonacciAir, RescuePreimageAir, Trace};
pub use field::Fp;
pub use prover::{
    estimated_security_bits, prove, prove_rescue_preimage, prove_unchecked, verify, verify_rescue_preimage, QueryProof,
    StarkParams, StarkProof,
};

/// Reasons a STARK proof can be rejected.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum VerifyError {
    /// Parameters are inconsistent with the AIR.
    InvalidParameters,
    /// The proof has the wrong shape.
    MalformedProof,
    /// `C(z) ≠ Σ z^{iN} H_i(z)`: the trace does not satisfy the AIR.
    ConstraintMismatch,
    /// A trace opening is not authenticated by the trace commitment.
    TraceMerkle,
    /// A composition opening is not authenticated by the composition commitment.
    CompositionMerkle,
    /// A FRI layer opening is not authenticated by its commitment (layer index).
    FriMerkle(usize),
    /// A FRI folding (collinearity) check failed (layer index).
    FriFolding(usize),
    /// The last folded value differs from the claimed constant.
    FriFinal,
}
