//! ML-DSA (FIPS 204): module-lattice digital signatures — all three parameter sets.
//!
//! | Set | `(k, ℓ)` | `η` | `τ` | `β` | `γ1` | `γ2` | `ω` | `λ` | pk | sk | sig | NIST category |
//! |---|---|---|---|---|---|---|---|---|---|---|---|---|
//! | [`ml_dsa_44`] | (4, 4) | 2 | 39 |  78 | 2¹⁷ | (q−1)/88 | 80 | 128 | 1312 B | 2560 B | 2420 B | 2 |
//! | [`ml_dsa_65`] | (6, 5) | 4 | 49 | 196 | 2¹⁹ | (q−1)/32 | 55 | 192 | 1952 B | 4032 B | 3309 B | 3 |
//! | [`ml_dsa_87`] | (8, 7) | 2 | 60 | 120 | 2¹⁹ | (q−1)/32 | 75 | 256 | 2592 B | 4896 B | 4627 B | 5 |
//!
//! Every set shares one implementation (`ml_dsa_impl.rs`) instantiated with
//! compile-time constants (fixed-size arrays, no allocation). The items of
//! **ML-DSA-65** are re-exported at this level, so `ml_dsa::keygen` / `ml_dsa::sign` /
//! `ml_dsa::verify` keep working.
//!
//! Signing follows the Fiat–Shamir-with-aborts loop: rejection decisions are taken on
//! a fully computed candidate with constant-time norm checks, and the only information
//! revealed by timing is the number of rejected iterations (which is independent of
//! the secret key by the design of the scheme).

/// ML-DSA-44 (NIST security category 2).
pub mod ml_dsa_44 {
    use crate::lattice::ring_dilithium::{
        decompose_88 as decompose, make_hint_88 as make_hint, use_hint_88 as use_hint,
    };

    /// Rows of `A`.
    pub const K: usize = 4;
    /// Columns of `A`.
    pub const L: usize = 4;
    /// Secret coefficient bound.
    pub const ETA: i32 = 2;
    /// Number of ±1 coefficients in the challenge.
    pub const TAU: usize = 39;
    /// `τ·η`.
    pub const BETA: i32 = 78;
    /// Mask range.
    pub const GAMMA1: i32 = 1 << 17;
    /// Low-order rounding range.
    pub const GAMMA2: i32 = crate::lattice::ring_dilithium::GAMMA2_88;
    /// Maximum number of hint ones.
    pub const OMEGA: usize = 80;
    /// Collision strength in bits.
    pub const LAMBDA: usize = 128;
    const ETA_BITS: u32 = 3;
    const Z_BITS: u32 = 18;
    const W1_BITS: u32 = 6;
    include!("ml_dsa_impl.rs");
}

/// ML-DSA-65 (NIST security category 3) — the default parameter set.
pub mod ml_dsa_65 {
    use crate::lattice::ring_dilithium::{decompose, make_hint, use_hint};

    /// Rows of `A`.
    pub const K: usize = 6;
    /// Columns of `A`.
    pub const L: usize = 5;
    /// Secret coefficient bound.
    pub const ETA: i32 = 4;
    /// Number of ±1 coefficients in the challenge.
    pub const TAU: usize = 49;
    /// `τ·η`.
    pub const BETA: i32 = 196;
    /// Mask range.
    pub const GAMMA1: i32 = 1 << 19;
    /// Low-order rounding range.
    pub const GAMMA2: i32 = crate::lattice::ring_dilithium::GAMMA2;
    /// Maximum number of hint ones.
    pub const OMEGA: usize = 55;
    /// Collision strength in bits.
    pub const LAMBDA: usize = 192;
    const ETA_BITS: u32 = 4;
    const Z_BITS: u32 = 20;
    const W1_BITS: u32 = 4;
    include!("ml_dsa_impl.rs");
}

/// ML-DSA-87 (NIST security category 5).
pub mod ml_dsa_87 {
    use crate::lattice::ring_dilithium::{decompose, make_hint, use_hint};

    /// Rows of `A`.
    pub const K: usize = 8;
    /// Columns of `A`.
    pub const L: usize = 7;
    /// Secret coefficient bound.
    pub const ETA: i32 = 2;
    /// Number of ±1 coefficients in the challenge.
    pub const TAU: usize = 60;
    /// `τ·η`.
    pub const BETA: i32 = 120;
    /// Mask range.
    pub const GAMMA1: i32 = 1 << 19;
    /// Low-order rounding range.
    pub const GAMMA2: i32 = crate::lattice::ring_dilithium::GAMMA2;
    /// Maximum number of hint ones.
    pub const OMEGA: usize = 75;
    /// Collision strength in bits.
    pub const LAMBDA: usize = 256;
    const ETA_BITS: u32 = 3;
    const Z_BITS: u32 = 20;
    const W1_BITS: u32 = 4;
    include!("ml_dsa_impl.rs");
}

pub use ml_dsa_65::*;
