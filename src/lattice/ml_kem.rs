//! ML-KEM (FIPS 203): module-lattice key encapsulation — all three parameter sets.
//!
//! | Set | `k` | `η1` | `η2` | `d_u` | `d_v` | ek | dk | ct | NIST category |
//! |---|---|---|---|---|---|---|---|---|---|
//! | [`ml_kem_512`]  | 2 | 3 | 2 | 10 | 4 |  800 B | 1632 B |  768 B | 1 |
//! | [`ml_kem_768`]  | 3 | 2 | 2 | 10 | 4 | 1184 B | 2400 B | 1088 B | 3 |
//! | [`ml_kem_1024`] | 4 | 2 | 2 | 11 | 5 | 1568 B | 3168 B | 1568 B | 5 |
//!
//! Every set shares one implementation (`ml_kem_impl.rs`), instantiated with
//! compile-time constants so that keys and ciphertexts are fixed-size arrays and no
//! allocation happens. The items of **ML-KEM-768** are re-exported at this level, so
//! `ml_kem::keygen` / `ml_kem::encaps` / `ml_kem::decaps` keep working.
//!
//! The Fujisaki–Okamoto transform uses **implicit rejection**: decapsulation always
//! re-encrypts, compares the ciphertexts with a constant-time equality and selects
//! between the real key `K'` and the pseudorandom `K̄ = J(z‖c)` with a masked
//! byte-wise select. No branch ever depends on whether the ciphertext was valid.

/// ML-KEM-512 (NIST security category 1).
pub mod ml_kem_512 {
    /// Module rank.
    pub const K: usize = 2;
    /// Noise parameter for `s`, `e`, `y`.
    pub const ETA1: usize = 3;
    /// Noise parameter for `e1`, `e2`.
    pub const ETA2: usize = 2;
    /// Compression of `u`.
    pub const DU: u32 = 10;
    /// Compression of `v`.
    pub const DV: u32 = 4;
    include!("ml_kem_impl.rs");
}

/// ML-KEM-768 (NIST security category 3) — the default parameter set.
pub mod ml_kem_768 {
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
    include!("ml_kem_impl.rs");
}

/// ML-KEM-1024 (NIST security category 5).
pub mod ml_kem_1024 {
    /// Module rank.
    pub const K: usize = 4;
    /// Noise parameter for `s`, `e`, `y`.
    pub const ETA1: usize = 2;
    /// Noise parameter for `e1`, `e2`.
    pub const ETA2: usize = 2;
    /// Compression of `u`.
    pub const DU: u32 = 11;
    /// Compression of `v`.
    pub const DV: u32 = 5;
    include!("ml_kem_impl.rs");
}

pub use ml_kem_768::*;
