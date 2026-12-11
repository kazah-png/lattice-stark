# Changelog

All notable changes to this project are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and the project uses
[Semantic Versioning](https://semver.org/).

## [0.1.0] — 2026-12-11

### Added
- `ct`: constant-time `Choice`, `ct_eq`, `ct_lt`, `ct_select_*`, `conditional_swap`,
  `conditional_assign`, `Zeroize` / `Zeroizing`.
- `hash::keccak`: Keccak-f[1600], SHA3-256, SHA3-512, SHAKE128, SHAKE256, `ShakeDrbg`.
- `hash::rescue_prime`: Rescue-Prime over Goldilocks (m = 12, α = 7, 7 rounds, Cauchy
  MDS, SHAKE256-derived constants), 72-multiplication inverse S-box chain and
  lazy-reduction MDS.
- `lattice::ml_kem`: ML-KEM-768 (FIPS 203) with modulus / hash key checks and
  constant-time implicit rejection.
- `lattice::ml_dsa`: ML-DSA-65 (FIPS 204), deterministic and hedged signing,
  internal and external (context-string) interfaces, strict hint decoding.
- `stark`: Goldilocks field + FFT, polynomials, Rescue-Prime Merkle trees with a
  constant-time path verifier and a non-malleable batch verifier, Fiat–Shamir transcript,
  AIR trait with Rescue-Prime-preimage and Fibonacci AIRs, FRI, DEEP-ALI prover/verifier
  with zero-knowledge trace randomisation and composition masking.
- CLI (`--demo`, `--bench`) with a dependency-free OS RNG.
- Test-suite: NIST ACVP KATs, NTT-vs-schoolbook equivalence, static and dynamic
  (dudect) constant-time audits, STARK completeness/soundness/ZK tests.
- Documentation: README with derivations, `docs/LATTICE_MATH.md`,
  `docs/STARK_PROTOCOL.md`, `SECURITY.md`, GitHub Actions CI.
