//! Hash functions: the Keccak family (FIPS 202) for the lattice schemes and the
//! arithmetization-friendly Rescue-Prime sponge for the STARK.

pub mod keccak;
pub mod rescue_prime;

pub use keccak::{keccak_f1600, sha3_256, sha3_512, Shake128, Shake256, ShakeDrbg};
pub use rescue_prime::{Digest, RescuePrime};
