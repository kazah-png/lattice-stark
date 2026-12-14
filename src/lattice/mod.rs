//! Module-lattice post-quantum cryptography (FIPS 203 / FIPS 204).
//!
//! * [`ml_kem`] — ML-KEM-512 / 768 / 1024 key encapsulation (`ml_kem::*` = ML-KEM-768).
//! * [`ml_dsa`] — ML-DSA-44 / 65 / 87 signatures (`ml_dsa::*` = ML-DSA-65).
//! * [`ring_kyber`], [`ring_dilithium`] — the two rings `Z_q[X]/(X^256 + 1)` with their
//!   NTTs, reductions, samplers and rounding functions.
//!
//! Each parameter set is also reachable directly, e.g. `lattice::ml_kem_1024::keygen`
//! or `lattice::ml_dsa_44::sign`.

pub mod ml_dsa;
pub mod ml_kem;
pub mod ring_dilithium;
pub mod ring_kyber;

pub use ml_dsa::{ml_dsa_44, ml_dsa_65, ml_dsa_87};
pub use ml_kem::{ml_kem_1024, ml_kem_512, ml_kem_768};
