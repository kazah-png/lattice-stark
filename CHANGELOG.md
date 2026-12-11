# Changelog

All notable changes to this project are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and the project uses
[Semantic Versioning](https://semver.org/).

## [0.2.0] — 2026-12-11

### Added
- `stark::extension`: quadratic extension `F_{p²} = F_p[u]/(u² − 7)` (Karatsuba
  multiplication, norm-based inversion, Frobenius).
- `stark::field::FieldElement` trait; AIR transition constraints are now generic over
  the base and extension fields; generic batch inversion, Horner and barycentric
  evaluation.
- `HashChainAir`: zero-knowledge proof of `H^k(w) = y` with a periodic selector
  switching between the Rescue-Prime round constraint and a block-link constraint;
  `prove_hash_chain` / `verify_hash_chain`.
- Proof-of-work grinding (`StarkParams::grinding_bits`, default 8) and
  `VerifyError::ProofOfWork`.
- Canonical, versioned proof encoding `StarkProof::to_bytes` / `from_bytes` that rejects
  non-canonical field elements, oversized length prefixes and trailing bytes.
- CLI subcommands `prove <secret> <file> [--chain K]` and `verify <digest> <file> [--chain K]`;
  the demo now also proves a 16-step hash chain and checks serialization.
- Tests: extension-field axioms, hash-chain completeness/soundness, serialization
  round-trip, non-canonical/truncated/oversized encodings, 300 random bit flips, PoW
  tampering (72 tests in total).

### Changed
- **All STARK verifier challenges** (composition coefficients, OOD point, DEEP
  coefficients, FRI folding challenges) are drawn from `F_{p²}`; composition segments
  are committed as (re, im) column pairs and FRI layers carry `F_{p²}` values.
  End-to-end conjectured soundness of the default instance rises from 53 to 104 bits.
- Zero-knowledge hiding degree raised to `2Q + 4` to cover the two `F_{p²}` OOD openings.
- Transcript label bumped to `…/Fp2/v2`; v0.1 proofs are not compatible.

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
