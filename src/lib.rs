//! # LATTICE-STARK
//!
//! A zero-dependency, `#![no_std]` (+`alloc`) cryptographic engineering library that
//! combines:
//!
//! * **Post-quantum lattice cryptography** — ML-KEM-768 (FIPS 203) and ML-DSA-65
//!   (FIPS 204) over the cyclotomic rings `Z_q[X]/(X^256 + 1)`, accelerated with
//!   in-place Cooley–Tukey / Gentleman–Sande NTTs and Montgomery/Barrett reduction.
//! * **A transparent zk-STARK** — AIR arithmetization, Reed–Solomon low-degree
//!   extension over the Goldilocks prime field, Rescue-Prime Merkle commitments,
//!   DEEP-ALI composition and a FRI low-degree test, made non-interactive with a
//!   Fiat–Shamir sponge transcript. No trusted setup.
//! * **Post-quantum anonymous credentials** — ML-DSA-65 signed Merkle group roots and
//!   zk-STARK membership proofs with Semaphore-style nullifiers ([`credential`]).
//!
//! Every secret-dependent computation in the lattice schemes is written without
//! secret-dependent branches, secret-dependent memory indexing or hardware division.
//! See `SECURITY.md` for the precise threat model and known limitations.
//!
//! ## Quick tour
//!
//! ```
//! use lattice_stark::hash::ShakeDrbg;
//! use lattice_stark::lattice::{ml_dsa, ml_kem};
//!
//! let mut rng = ShakeDrbg::from_seed(&[7u8; 32]);
//!
//! // Post-quantum key exchange.
//! let (ek, dk) = ml_kem::keygen(&mut rng);
//! let (ss_bob, ct) = ml_kem::encaps(&ek, &mut rng).unwrap();
//! let ss_alice = ml_kem::decaps(&dk, &ct);
//! assert_eq!(ss_alice.as_bytes(), ss_bob.as_bytes());
//!
//! // Post-quantum signature.
//! let (pk, sk) = ml_dsa::keygen(&mut rng);
//! let sig = ml_dsa::sign(&sk, b"hello", b"", &mut rng).unwrap();
//! assert!(ml_dsa::verify(&pk, b"hello", b"", &sig));
//! ```

#![no_std]
#![deny(unsafe_code)]
#![warn(missing_docs, rust_2018_idioms)]
// Fixed-size cryptographic kernels index several arrays in lock-step; explicit
// index loops mirror the FIPS pseudo-code and keep the memory-access pattern obvious.
#![allow(clippy::needless_range_loop)]

extern crate alloc;

pub mod credential;
pub mod ct;
pub mod hash;
pub mod lattice;
pub mod stark;

/// Source of cryptographically secure random bytes.
///
/// The library is `no_std`, so it never touches the operating system itself. The CLI
/// binary implements this trait on top of the OS CSPRNG; tests use the deterministic
/// [`hash::ShakeDrbg`].
pub trait CryptoRng {
    /// Fill `dest` entirely with random bytes.
    fn fill_bytes(&mut self, dest: &mut [u8]);
}

impl<R: CryptoRng + ?Sized> CryptoRng for &mut R {
    fn fill_bytes(&mut self, dest: &mut [u8]) {
        (**self).fill_bytes(dest)
    }
}

/// Errors returned by the public API.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Error {
    /// An input had the wrong length.
    InvalidLength,
    /// An ML-KEM encapsulation key failed the FIPS 203 modulus check.
    InvalidEncapsulationKey,
    /// An ML-KEM decapsulation key failed the FIPS 203 hash check.
    InvalidDecapsulationKey,
    /// An ML-DSA context string was longer than 255 bytes.
    ContextTooLong,
    /// The ML-DSA rejection-sampling loop exceeded its iteration budget.
    SigningFailed,
    /// A STARK witness/trace is not valid for the requested statement.
    InvalidWitness,
    /// A STARK proof failed verification (the variant explains which check failed).
    Verification(stark::VerifyError),
}

impl core::fmt::Display for Error {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Error::InvalidLength => f.write_str("invalid input length"),
            Error::InvalidEncapsulationKey => f.write_str("ML-KEM encapsulation key failed modulus check"),
            Error::InvalidDecapsulationKey => f.write_str("ML-KEM decapsulation key failed hash check"),
            Error::ContextTooLong => f.write_str("ML-DSA context string longer than 255 bytes"),
            Error::SigningFailed => f.write_str("ML-DSA signing exceeded iteration budget"),
            Error::InvalidWitness => f.write_str("invalid STARK witness"),
            Error::Verification(e) => write!(f, "STARK verification failed: {e:?}"),
        }
    }
}

/// Crate version string.
pub const VERSION: &str = env!("CARGO_PKG_VERSION");
