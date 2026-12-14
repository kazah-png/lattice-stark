//! Transparent zk-STARK over the Goldilocks field with `F_{p²}` challenges.
//!
//! * [`field`] — `F_p`, `p = 2^64 − 2^32 + 1`, radix-2 FFT and coset LDE, the
//!   [`FieldElement`] trait.
//! * [`extension`] — the quadratic extension `F_{p²} = F_p[u]/(u² − 7)`.
//! * [`poly`] — polynomial arithmetic, synthetic division, barycentric interpolation.
//! * [`merkle`] — Rescue-Prime Merkle commitments with a constant-time path verifier.
//! * [`transcript`] — Fiat–Shamir sponge transcript with proof-of-work grinding.
//! * [`air`] — AIR trait; Rescue-Prime preimage, Rescue-Prime hash-chain and Fibonacci AIRs.
//! * [`fri`] — FRI commit/query phases over `F_{p²}`.
//! * [`membership`] — anonymous Merkle-group membership with nullifiers (Semaphore-style).
//! * [`prover`] — DEEP-ALI prover and verifier, canonical proof serialization.

pub mod air;
pub mod extension;
pub mod field;
pub mod fri;
pub mod membership;
pub mod merkle;
pub mod poly;
pub mod prover;
pub mod transcript;

pub use air::{Air, BoundaryConstraint, FibonacciAir, HashChainAir, RescuePreimageAir, Trace};
pub use extension::Fp2;
pub use field::{FieldElement, Fp};
pub use membership::{
    identity_commitment, message_digest, nullifier, prove_membership, topic_digest, verify_membership, MembershipAir,
    MembershipStatement, MembershipWitness,
};
pub use prover::{
    estimated_security_bits, prove, prove_hash_chain, prove_rescue_preimage, prove_unchecked, verify,
    verify_hash_chain, verify_rescue_preimage, QueryProof, StarkParams, StarkProof,
};

/// Reasons a STARK proof can be rejected.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum VerifyError {
    /// Parameters are inconsistent with the AIR.
    InvalidParameters,
    /// The proof has the wrong shape or a non-canonical encoding.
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
    /// The proof-of-work nonce does not satisfy the grinding requirement.
    ProofOfWork,
}
