# Changelog

All notable changes to this project are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and the project uses
[Semantic Versioning](https://semver.org/).

## [Unreleased]

### Added
- Optionally include reference SHA-256 and exact-match fingerprints in
  the read-only fixture JSON report with `--check --json --fingerprint`.
  Unmatched, unreadable or invalidated entries have a null matched
  fingerprint; no additional fixture reads or changes to the existing
  JSON mode, fixtures, generator algorithms or library implementation.
  Three inert regressions cover mismatch, final recheck and CLI usage.

- Emit a versioned per-fixture JSON report with `--check --json`,
  including first differing byte or null, stable status codes and the
  final inventory recheck outcome. Retain the plain diagnostics and
  exit status; no vector bytes, generator algorithms or library
  implementation changed. Three inert report regressions and extended
  CLI checks cover matching and independently failing entries.

- Observe both requested fixture entries before reading either, and
  recheck each matching entry after the full inventory pass. Reject
  replacements (including same-content replacements), disappearance
  or observed metadata changes between reads while preserving
  independent diagnostics. Five portable inert tests cover one-shot
  inventories and changes before, during and after individual reads.
  No fixture bytes, generator algorithms or library implementation changed.

- Read checked fixture bytes from a single observed regular-file descriptor.
  Reject final symlinks, nonregular entries and observed identity/metadata
  changes; use nonblocking/no-follow flags when available. Assemble short
  reads within the existing expected-length-plus-one limit. Five additional
  inert regressions cover short reads, symlink/pipe rejection, replacement
  before open, concurrent mutation/replacement and descriptor cleanup.
  No fixture bytes, generator algorithms or library implementation changed.

- Six portable regression tests for the FIPS 202 fixture checker, including
  exact byte offsets, truncated and oversized files, simultaneous inventory
  failures, unrelated working directories and read-only behaviour. The
  checker now reports every failing inventory and bounds reads to the
  expected length plus one byte; CI runs these tests separately. No fixture
  bytes or library implementation changed.
- Eight independent FIPS 202 long-stream known answers: 65,537 and
  1,000,000 input bytes for every supported SHA-3/SHAKE function, with
  4,097 SHAKE output bytes each. Check 32 fragmented input layouts,
  one-shot values and independently partitioned, guarded incremental
  output. The fixture check now reproduces both inventories; all
  original boundary bytes, library algorithms and dependencies remain
  unchanged.
- Check 3,584 deterministic multi-fragment schedules across the existing
  56 independent SHA-3/SHAKE fixtures. SHAKE checks independently
  partitioned reads into separate guarded slices and the fragmented one-shot
  API. No library, dependency or vector changes.
- Extend the independent FIPS 202 inventory to 56 vectors, including
  empty, short and third-rate-boundary inputs, without changing the
  original 24. Check all 8,568 fresh SHAKE output prefix lengths with
  guarded slices, including zero and no-input-fragment calls.
- Check all 3,672 two-part output splits of the independent SHAKE vectors
  with bytewise absorption, zero-length fragments, guarded output subslices
  and bytewise squeezing. Also check SHA3 with bytewise and empty absorb
  fragments; existing fixtures and library code are unchanged.
- Extend independent FIPS 202 fixtures to the second absorb rate boundary:
  24 vectors in total, with every two-part split and exact length inventory.
  CI now reproduces the committed fixture bytes from `hashlib` without
  modifying them; Rust retains no external dependencies.
- Independent byte-aligned SHA3-256/512 and SHAKE128/256 test vectors at
  rate − 1, rate, and rate + 1 input bytes. Check every two-part absorb
  split, plus repeated SHAKE squeezing across two output rate boundaries.
  Regenerate the fixtures from Python's `hashlib`; no Rust dependencies added.

## [0.4.0] — 2026-12-14

### Added
- **Every FIPS 203 / FIPS 204 parameter set**: `lattice::ml_kem_512`, `ml_kem_768`,
  `ml_kem_1024` and `lattice::ml_dsa_44`, `ml_dsa_65`, `ml_dsa_87`. Each module defines
  its constants and `include!`s one shared body (`ml_kem_impl.rs` / `ml_dsa_impl.rs`), so
  all sizes stay compile-time constants (fixed arrays, no heap, no const-generic
  expressions).
- `ring_kyber::Poly::cbd3` (η = 3 for ML-KEM-512).
- `ring_dilithium`: `GAMMA2_88`, `decompose_88`, `make_hint_88`, `use_hint_88` and the
  generic `make_hint_gamma` for γ₂ = (q−1)/88 (ML-DSA-44), all branch- and
  division-free; `RejBoundedPoly` for η = 2 with a multiply-shift `mod 5`.
- NIST ACVP vectors for ML-KEM-512/1024 and ML-DSA-44/87 (`tests/data/*.kat`, same
  structure as the existing 768/65 subsets) and `tests/test_fips_parameter_sets.rs`
  (25 tests): ACVP + round trips, implicit rejection, bit-flip mutations, malformed
  hints, wrong keys / contexts / lengths for all six sets.
- Unit tests: `decompose_88` exhaustive over `[0, q)`, hint lemma and reference-form
  hint recovery for γ₂ = (q−1)/88 (and β of every set).
- Static constant-time audit extended to `cbd3`, `decompose_88`, `make_hint_88`,
  `use_hint_88`, `make_hint_gamma` and `coeff_from_half_byte`.
- `--bench` covers all six parameter sets; CI also checks the formatting of the
  `include!`d implementation files.

### Changed
- ML-KEM encryption now samples `e1`, `e2` with `η₂` and `y` with `η₁` explicitly
  (identical for ML-KEM-768/1024, required for ML-KEM-512).
- `lattice::ml_kem::*` and `lattice::ml_dsa::*` are re-exports of the 768 / 65 modules:
  the existing API is unchanged.

## [0.3.1] — 2026-12-14

### Added
- `examples/visuals.rs`: dependency-free SVG generator for the README figures, built
  from real library data. It renders the `MembershipAir` execution trace (validated with
  `check_trace`), benchmarks measured on the build machine, soundness from
  `estimated_security_bits`, and an animated terminal replay of `--demo` (respects
  `prefers-reduced-motion`).
- Hand-drawn `assets/architecture.svg` and `assets/stark-pipeline.svg`.
- README: visual tour (demo + architecture) and figures in sections 2.3–2.5 and 3.

### Changed
- CLI demo: shorter digest / rejected-key lines and section rules measured in
  characters rather than bytes.

## [0.3.0] — 2026-12-14

### Added
- `stark::membership`: zero-knowledge proof of membership in a Rescue-Prime Merkle
  group with a Semaphore-style nullifier (`MembershipAir`, 17 columns, 21 degree-8
  constraints, `n = 2^⌈log₂ 8(d+2)⌉` rows; depth 1–32). The signalled message is bound
  through Fiat–Shamir (signature of knowledge). API: `identity_commitment`,
  `nullifier`, `topic_digest`, `message_digest`, `MembershipStatement`,
  `MembershipWitness` (wiped on drop), `prove_membership`, `verify_membership`.
- `credential`: post-quantum anonymous credentials — ML-DSA-65 signed group roots
  (`SignedRoot`, `sign_root`, `verify_root`), presentations (`present`,
  `Presentation::to_bytes`/`from_bytes`), `NullifierRegistry`, `check_presentation`,
  `verify_presentation` and `CredentialError` (`BadRootSignature`, `Proof`,
  `DoubleSignal`).
- `tests/test_credentials.rs` (10 tests): completeness at depths 3 and 6, wrong public
  inputs, invalid witnesses, cheating traces, nullifier re-binding, nullifier scoping,
  secret non-leakage, full credential flow with double-signal detection, wrong issuer
  and tampered roots, presentation encoding. Unit tests for the membership AIR
  (including a non-boolean path-bit attack) and a credential doctest.
- CLI: demo section 5 (64-member group, signed root, anonymous vote, detected double
  vote, replay and wrong-issuer rejection) and membership benchmarks (depth 10 and 20).

### Changed
- `air.rs`: the Rescue round constraint, round constants, sponge input state and block
  size are shared with the membership AIR (`pub(crate)`).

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
