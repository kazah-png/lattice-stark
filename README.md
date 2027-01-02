<p align="center">
  <img src="assets/logo.svg" width="96" height="96" alt="LATTICE-STARK logo">
</p>

<h1 align="center">LATTICE-STARK</h1>

**Post-quantum Module-LWE cryptography (every FIPS 203 / 204 parameter set: ML-KEM-512/768/1024, ML-DSA-44/65/87) and a transparent zk-STARK prover, written from scratch in `#![no_std]` Rust with zero dependencies.**

[![CI](https://github.com/kazah-png/lattice-stark/actions/workflows/ci.yml/badge.svg)](https://github.com/kazah-png/lattice-stark/actions/workflows/ci.yml)
![no_std](https://img.shields.io/badge/no__std-alloc-blue)
![deps](https://img.shields.io/badge/dependencies-0-brightgreen)
![license](https://img.shields.io/badge/license-MIT-lightgrey)

| Component | Standard / construction | Status |
|---|---|---|
| Keccak-f[1600], SHA3-256/512, SHAKE128/256 | FIPS 202 | ✅ FIPS 202 test vectors, independent short-input/rate boundaries and long-stream checks |
| **ML-KEM-512 / 768 / 1024** | FIPS 203 | ✅ **NIST ACVP KATs for all three sets**: keyGen, encaps, decaps (incl. implicit rejection), ek/dk checks |
| **ML-DSA-44 / 65 / 87** | FIPS 204 | ✅ **NIST ACVP KATs for all three sets**: keyGen, sigGen (deterministic + hedged, internal + external), sigVer |
| Goldilocks field + radix-2 FFT | $p = 2^{64}-2^{32}+1$ | ✅ checked against `u128` reference |
| Rescue-Prime sponge | $m=12$, $\alpha=7$, Cauchy MDS, 7 rounds | ✅ cross-checked with an independent Python model |
| Quadratic extension $\mathbb F_{p^2} = \mathbb F_p[u]/(u^2-7)$ | all STARK challenges | ✅ field axioms, Frobenius, non-residue checks |
| zk-STARK (AIR + DEEP-ALI + FRI) | transparent, Fiat–Shamir, grinding | ✅ completeness, soundness, ZK and serialization tests |
| Statements | Rescue-Prime preimage, hash chain $H^k(w)$, Merkle-group membership, Fibonacci | ✅ ~104-bit conjectured soundness by default |
| **Anonymous credentials** | ML-DSA-65 signed group root + STARK membership + nullifiers (Semaphore-style) | ✅ double-signal detection, wrong-issuer / tampered-root / cheating-trace rejection |

> ⚠️ **Research / educational code. Not audited.** Read [SECURITY.md](SECURITY.md) before using it for anything that matters.

<p align="center">
  <img src="assets/demo.svg" alt="Animated replay of cargo run --release -- --demo: ML-KEM-768 key exchange, ML-DSA-65 signature, zk-STARK proofs and an anonymous vote with double-vote detection" width="100%">
</p>

<p align="center">
  <img src="assets/architecture.svg" alt="Architecture: applications (CLI, credential), protocols (ML-KEM, ML-DSA, STARK prover, AIRs), algebra (rings, fields, FRI, Merkle), hashing (Keccak, Rescue-Prime) and the constant-time layer" width="100%">
</p>

---

## Quick start

```bash
cargo build --release
cargo test --release                      # 35 unit + 77 integration + 2 doc tests
cargo clippy --all-targets -- -D warnings
cargo run --release -- --demo             # PQ handshake + signature + ZK proofs + anonymous vote
cargo run --release -- --bench            # micro-benchmarks

# Prove / verify with files (K = 1: plain preimage; K = 2^j: hash chain H^K)
cargo run --release -- prove  <secret: 64 hex> proof.bin --chain 16   # prints the digest
cargo run --release -- verify <digest: 64 hex> proof.bin --chain 16

# Regenerate the README figures from real data (trace, benchmarks, soundness, demo)
cargo run --release -- --demo > target/demo.txt
cargo run --release --example visuals -- assets target/demo.txt
```

```rust
use lattice_stark::hash::ShakeDrbg;
use lattice_stark::lattice::{ml_dsa, ml_kem};
use lattice_stark::stark::{self, Fp, StarkParams};

let mut rng = ShakeDrbg::from_seed(&[7u8; 32]); // use an OS-seeded RNG in production

// ML-KEM-768
let (ek, dk) = ml_kem::keygen(&mut rng);
let (ss_bob, ct) = ml_kem::encaps(&ek, &mut rng).unwrap();
assert_eq!(ml_kem::decaps(&dk, &ct).as_bytes(), ss_bob.as_bytes());

// ML-DSA-65
let (pk, sk) = ml_dsa::keygen(&mut rng);
let sig = ml_dsa::sign(&sk, b"msg", b"ctx", &mut rng).unwrap();
assert!(ml_dsa::verify(&pk, b"msg", b"ctx", &sig));

// zk-STARK: prove knowledge of w with RescuePrime(w) = digest, without revealing w
let w = [Fp::new(1), Fp::new(2), Fp::new(3), Fp::new(4)];
let params = StarkParams::default(); // blowup 8, 32 queries, 8 grinding bits, ZK on
let (digest, proof) = stark::prove_rescue_preimage(&w, &params, &[42u8; 32]).unwrap();
let bytes = proof.to_bytes(); // canonical, versioned encoding
let proof = stark::StarkProof::from_bytes(&bytes).unwrap();
stark::verify_rescue_preimage(&digest, &proof, &params).unwrap();
```

```rust
// Post-quantum anonymous credential: vote once per topic without revealing who you are.
use lattice_stark::credential::{present, sign_root, verify_presentation, NullifierRegistry};
use lattice_stark::stark::{identity_commitment, merkle::MerkleTree, MembershipWitness};

let members: Vec<[Fp; 4]> = (0..8u64).map(|i| [Fp::new(i + 100); 4]).collect(); // secrets
let tree = MerkleTree::new(members.iter().map(identity_commitment).collect());
let (issuer_pk, issuer_sk) = ml_dsa::keygen(&mut rng);
let signed = sign_root(&issuer_sk, &tree.root(), tree.depth(), /* epoch */ 1, &mut rng).unwrap();

let me = MembershipWitness::from_tree(members[5], &tree, 5);
let vote = present(&signed, &me, b"poll-42", b"YES", &params, &[1u8; 32]).unwrap();
let mut seen = NullifierRegistry::new();
verify_presentation(&issuer_pk, &signed, b"poll-42", b"YES", &vote, &params, &mut seen).unwrap();
// A second vote by the same member on "poll-42" fails with CredentialError::DoubleSignal.
```

---

## 1. Lattice cryptography

### 1.1 Rings and the NTT

Both schemes work in the power-of-two cyclotomic ring

$$R_q = \mathbb{Z}_q[X]/(X^{256}+1), \qquad q_{\text{KEM}} = 3329,\quad q_{\text{DSA}} = 8380417 = 2^{23}-2^{13}+1 .$$

Because $X^{256}+1 = \Phi_{512}(X)$, a primitive $512$-th root $\zeta$ (if one exists in $\mathbb{Z}_q$) factors it as $\prod_{i}(X-\zeta^{2\,\mathrm{brv}(i)+1})$ and the Chinese Remainder Theorem makes multiplication pointwise.

* **ML-DSA**: $512 \mid q-1$, $\zeta = 1753$ — a *complete* 8-layer NTT,
  $\hat a_i = a(\zeta^{2\,\mathrm{brv}_8(i)+1})$.
* **ML-KEM**: only $256 \mid q-1$, $\zeta = 17$ is a primitive $256$-th root — a 7-layer *incomplete* NTT into 128 quadratic factors
  $$X^{256}+1 = \prod_{i=0}^{127}\left(X^2 - \zeta^{2\,\mathrm{brv}_7(i)+1}\right),$$
  and NTT-domain products are 128 "base multiplications" in $\mathbb{Z}_q[X]/(X^2-\gamma_i)$:
  $(a_0+a_1X)(b_0+b_1X) = (a_0b_0 + \gamma_i a_1b_1) + (a_0b_1+a_1b_0)X$.

Butterflies: Cooley–Tukey forward $(a,b)\mapsto(a+\zeta b,\ a-\zeta b)$, Gentleman–Sande inverse $(a,b)\mapsto(a+b,\ (a-b)\zeta^{-1})$. All twiddles are stored in Montgomery form and generated at compile time by `const fn`.

**Modular reduction without division**

* Montgomery: $\mathrm{REDC}(a) = (a - (a\,q^{-1} \bmod R)\,q)/R \equiv aR^{-1}$, with $R = 2^{16}$ (KEM) or $2^{32}$ (DSA).
* Barrett (KEM): $a - \lfloor (v a + 2^{25})/2^{26} \rfloor q$, $v = \lfloor (2^{26} + \lfloor q/2 \rfloor)/q \rfloor = 20159$.
* $\mathrm{Compress}_d(x) = \lceil (2^d/q)\,x \rfloor \bmod 2^d$ uses $\lfloor n\cdot\lceil 2^{35}/q\rceil / 2^{35}\rfloor = \lfloor n/q \rfloor$ for $n<2^{23}$ — exhaustively tested for every $x<q$, $d\le 11$.

### 1.2 ML-KEM (FIPS 203)

| Set | $k$ | $\eta_1$ | $\eta_2$ | $(d_u, d_v)$ | ek / dk / ct (bytes) | Module |
|---|---|---|---|---|---|---|
| ML-KEM-512  | 2 | 3 | 2 | (10, 4) |  800 / 1632 /  768 | `lattice::ml_kem_512` |
| ML-KEM-768  | 3 | 2 | 2 | (10, 4) | 1184 / 2400 / 1088 | `lattice::ml_kem_768` = `lattice::ml_kem` |
| ML-KEM-1024 | 4 | 2 | 2 | (11, 5) | 1568 / 3168 / 1568 | `lattice::ml_kem_1024` |

All sets share one implementation instantiated with compile-time constants (fixed-size arrays, no allocation); $\eta = 3$ uses a branch-free $\mathrm{CBD}_3$ on 24-bit words. With $\hat{\mathbf A} \in R_q^{k\times k}$ expanded from $\rho$ by SHAKE128 rejection sampling:

$$\mathbf t = \mathbf A\mathbf s + \mathbf e, \qquad \mathbf u = \mathbf A^{\!\top}\mathbf y + \mathbf e_1, \qquad v = \mathbf t^{\!\top}\mathbf y + e_2 + \left\lceil q/2 \right\rfloor m,$$

and decryption recovers $m$ from $v - \mathbf s^{\!\top}\mathbf u = \lceil q/2\rfloor m + \underbrace{\mathbf e^{\!\top}\mathbf y - \mathbf s^{\!\top}\mathbf e_1 + e_2 + \text{compression noise}}_{\text{small}}$.
The Fujisaki–Okamoto transform re-encrypts in `Decaps` and returns $K'$ if $c = c'$ and $\bar K = J(z\Vert c)$ otherwise — the choice is a **masked byte select** after a **constant-time comparison** (`ct_eq` + `conditional_assign`), never a branch.

### 1.3 ML-DSA (FIPS 204)

| Set | $(k,\ell)$ | $\eta$ | $\tau$ | $\beta$ | $\gamma_1$ | $\gamma_2$ | $\omega$ | pk / sk / sig (bytes) | Module |
|---|---|---|---|---|---|---|---|---|---|
| ML-DSA-44 | (4, 4) | 2 | 39 |  78 | $2^{17}$ | $(q-1)/88$ | 80 | 1312 / 2560 / 2420 | `lattice::ml_dsa_44` |
| ML-DSA-65 | (6, 5) | 4 | 49 | 196 | $2^{19}$ | $(q-1)/32$ | 55 | 1952 / 4032 / 3309 | `lattice::ml_dsa_65` = `lattice::ml_dsa` |
| ML-DSA-87 | (8, 7) | 2 | 60 | 120 | $2^{19}$ | $(q-1)/32$ | 75 | 2592 / 4896 / 4627 | `lattice::ml_dsa_87` |

For $\gamma_2 = (q-1)/88$ the high part lives in $[0, 43]$: `decompose_88` computes $\lfloor a/2\gamma_2 \rceil$ as $\lfloor(\lceil a/128\rceil\cdot 11275 + 2^{23})/2^{24}\rfloor$ and folds $44 \mapsto 0$ with a mask (verified exhaustively for all $q$ inputs). For $\eta = 2$, `RejBoundedPoly` maps a nibble $z<15$ to $2 - (z \bmod 5)$ with $z \bmod 5 = z - 5\lfloor 205z/2^{10}\rfloor$ — no division. Fiat–Shamir with aborts:

$$\mathbf w = \mathbf A\mathbf y,\quad \tilde c = H(\mu \Vert \mathrm{HighBits}(\mathbf w)),\quad \mathbf z = \mathbf y + c\,\mathbf s_1,$$

rejecting unless $\Vert\mathbf z\Vert_\infty < \gamma_1-\beta$, $\Vert\mathrm{LowBits}(\mathbf w - c\mathbf s_2)\Vert_\infty < \gamma_2-\beta$, $\Vert c\mathbf t_0\Vert_\infty < \gamma_2$ and the hint weight is $\le\omega$. Verification recomputes $\mathrm{UseHint}(\mathbf h, \mathbf A\mathbf z - c\mathbf t_1 2^{d})$. `Decompose`, `MakeHint`, `UseHint` and the $\ell_\infty$ checks are branch-free; the norm check never exits early (stronger than the reference code).

Hardness: key recovery is Module-LWE, forgery is Module-SIS / SelfTargetMSIS — see [docs/LATTICE_MATH.md](docs/LATTICE_MATH.md).

---

## 2. The zk-STARK

### 2.1 Field and hash

Goldilocks $p = 2^{64}-2^{32}+1$, $p-1 = 2^{32}(2^{32}-1)$ (two-adicity 32, generator 7). A 128-bit product $x = x_0 + 2^{64}(x_1 + 2^{32}x_2)$ reduces with
$$2^{64} \equiv 2^{32}-1,\qquad 2^{96}\equiv -1 \pmod p \;\Longrightarrow\; x \equiv x_0 - x_2 + (2^{32}-1)\,x_1 .$$

**Rescue-Prime** ($m = 12$, capacity 4, rate 8, $N=7$ rounds, $\alpha = 7$, $\alpha^{-1} = 10540996611094048183$): each round is
$$\mathbf s \leftarrow M\,\mathbf s^{\alpha} + \mathbf c_{2r},\qquad \mathbf s \leftarrow M\,\mathbf s^{1/\alpha} + \mathbf c_{2r+1},$$
with the Cauchy MDS matrix $M_{ij} = (x_i - y_j)^{-1}$, $x_i = i$, $y_j = 12+j$ (every square sub-matrix of a Cauchy matrix is invertible ⇒ MDS) and SHAKE256-derived constants. The matrix product uses *lazy reduction* (12 raw 128-bit products summed with carry counting, $2^{128}\equiv p-2^{32}$), which made hashing ~2.7× faster.

### 2.2 AIR for "I know a Rescue-Prime preimage"

Trace: 8 rows × 12 columns, row $r$ = sponge state before round $r$. The inverse S-box is checked *backwards*, so each round is one degree-7 constraint per lane:
$$P_i(\mathbf s, \mathbf s') = \Big(\big(M^{-1}\mathbf s' - M^{-1}\mathbf c_{2r+1}\big)_i\Big)^{7} - \big(M\,\mathbf s^{7} + \mathbf c_{2r}\big)_i = 0 .$$
Boundary constraints fix the length tag and padding lanes of row 0 and the digest lanes of row 7; the 4 preimage lanes are free (secret).

**Hash chains** $y = H^k(w)$ stack $k$ permutation blocks ($n = 8k$ rows). A periodic selector $s$ (1 on round rows, 0 on the last row of each block) switches between the round constraint and a *link* constraint that copies the previous digest into the next block's rate and resets capacity/padding:
$$\mathrm{out}_i = s\cdot P_i(\mathbf s, \mathbf s') + (1-s)\cdot L_i(\mathbf s, \mathbf s'),\qquad \deg = 8 .$$

### 2.3 DEEP-ALI composition

<p align="center">
  <img src="assets/stark-pipeline.svg" alt="zk-STARK pipeline: execution trace, randomisation and low-degree extension, Merkle commitment, composition, DEEP out-of-domain check, FRI folding, grinding, queries, then the verifier" width="100%">
</p>

Let $H=\langle g\rangle$, $|H| = n$, and $D = s\cdot\langle\omega\rangle$, $|D| = M = \rho^{-1}N$. With transcript challenges $\alpha_k,\beta_b$:
$$C(X) = \sum_k \alpha_k\, P_k\big(\tilde t(X), \tilde t(gX)\big)\,\frac{X-g^{n-1}}{X^n-1} \;+\; \sum_b \beta_b\,\frac{\tilde t_{c_b}(X) - v_b}{X - g^{r_b}},$$
which is a polynomial of degree $< dN$ **iff** every constraint holds. It is committed as $C(X) = \sum_{i<d} X^{iN} H_i(X)$, checked at an out-of-domain point $z$, and the DEEP polynomial
$$f(X) = \sum_j \gamma_j\frac{\tilde t_j(X) - \tilde t_j(z)}{X - z} + \gamma'_j\frac{\tilde t_j(X) - \tilde t_j(gz)}{X - gz} + \sum_i \gamma''_i\frac{H_i(X) - H_i(z)}{X - z} + \gamma_R R(X)$$
must have degree $< N$, which FRI proves.

**Extension-field challenges.** The trace stays in $\mathbb F_p$, but $\alpha_k, \beta_b, z, \gamma$ and every FRI $\beta_i$ are drawn from $\mathbb F_{p^2} = \mathbb F_p[u]/(u^2-7)$ ($7$ is a non-residue, $|\mathbb F_{p^2}|\approx 2^{128}$). AIR constraints are written once, generically over a `FieldElement` trait, and evaluated over $\mathbb F_p$ by the prover and over $\mathbb F_{p^2}$ at $z$ by the verifier. Each $H_i$ is committed as two base-field columns (re, im).

**Zero knowledge.** $\tilde t_j = t_j + Z_H\cdot r_j$ with $Z_H = X^n - 1$ and random $r_j$ of degree $\ge 2Q+4$, so the $2Q$ opened LDE values plus the two $\mathbb F_{p^2}$ OOD values (4 base-field functionals) of every column are uniformly random; the random mask $R$ (degree $<N$) hides the FRI codeword.

### 2.4 FRI and its soundness

Split $f = f_E(X^2) + X f_O(X^2)$ and fold with $\beta_i$:
$$f^{(i+1)}(x^2) = f_E(x^2) + \beta_i f_O(x^2) = \frac{f(x)+f(-x)}{2} + \beta_i\frac{f(x)-f(-x)}{2x}.$$
Equivalently $(x, f(x))$, $(-x, f(-x))$ and $(\beta_i, f^{(i+1)}(x^2))$ are **collinear** — the verifier's check. After $\log_2 N$ folds a degree-$<N$ polynomial is a constant.

*Soundness of the query phase.* If $f$ is $\delta$-far from $\mathrm{RS}[\mathbb F, D, \rho]$, each query catches the prover with probability $\approx\delta$, so

$$\varepsilon_{\text{query}} \le (1-\delta)^Q .$$

* Proven (BCIKS20, Johnson regime): $\delta \to 1-\sqrt\rho$, i.e. $\varepsilon \lesssim \rho^{Q/2}$ → with $\rho = 1/8$, $Q = 32$: $2^{-48}$.
* Conjectured (ethSTARK, "up to capacity"): $\delta \to 1-\rho$, i.e. $\varepsilon \approx \rho^{Q}$ → $2^{-96}$.

The tests measure exactly this: for a random (far) codeword a single query is rejected 224/256 times, matching $1-\rho = 7/8$.

*Grinding.* Before the query positions are drawn the prover must find a nonce whose transcript hash has `grinding_bits` trailing zeros (default 8), adding that many bits to the query-phase bound at a cost of $2^{8}$ hashes for the prover and one for the verifier.

<p align="center">
  <img src="assets/soundness.svg" alt="Conjectured and proven soundness in bits versus number of FRI queries for blowup factors 8, 16 and 32; the default (32 queries, blowup 8) gives 104 bits" width="100%">
</p>

*Field-size terms.* The DEEP-ALI check and the FRI commit phase add $\approx (dN + M)/|\mathbb F_{p^2}|$. For the Rescue statement ($d=7$, $N=128$, $M=1024$) this is $2^{-117}$, so the end-to-end conjectured soundness is
$$\min\big(Q\log_2\rho^{-1} + \text{grinding},\ 128-\lceil\log_2(dN+M)\rceil\big) = \min(96 + 8,\ 117) = \mathbf{104}\ \textbf{bits}$$
(v0.1, with base-field challenges, was capped at 53 bits). Details: [docs/STARK_PROTOCOL.md](docs/STARK_PROTOCOL.md).

### 2.5 Anonymous group membership and credentials

**Statement** (public $d$, $\mathsf{root}$, $\tau$ = topic, $\nu$ = nullifier, $\mu$ = message):
$$\exists\, w\in\mathbb F_p^4,\ i < 2^d,\ \pi:\quad \mathsf{MerkleVerify}\big(\mathsf{root}, i, H(w), \pi\big)\ \wedge\ \nu = \mathsf{merge}(w, \tau),$$
with $H$ = Rescue-Prime sponge and $\mathsf{merge}$ = its 2-to-1 compression (the same functions as the Merkle tree). $\mu$ is absorbed into the Fiat–Shamir transcript, turning the proof into a *signature of knowledge* on the message; neither $w$ nor $i$ is revealed.

**AIR** (`MembershipAir`, 17 columns: 12 state + 4 auxiliary + 1 path bit; $n = 2^{\lceil\log_2 8(d+2)\rceil}$ rows). Block 0 computes $\nu = \mathsf{merge}(w,\tau)$, block 1 the leaf $H(w)$, blocks $2..d+1$ the path. Public selector columns switch between
$$\underbrace{s_{\text{round}}\,P_i}_{\text{Rescue round}} + \underbrace{s_{\text{link}_0}\,(\mathbf s'_i - \mathrm{SpongeIn}(\mathbf a)_i)}_{\text{leaf input}=w} + \underbrace{s_{\text{link}_m}\,(\mathbf s'_i - \mathrm{MergeIn}_i)}_{\text{next tree level}},\qquad \mathrm{MergeIn} = \big[0,1,0,0 \,\Vert\, c + b(\mathbf a-c) \,\Vert\, \mathbf a + b(c-\mathbf a)\big],$$
where $c$ is the current digest, $\mathbf a$ the sibling and $b$ the path bit; plus $s_{\text{first}}(\mathbf a - w)$ and $s_{b_0}(\mathbf a' - \mathbf a)$ (the *same* $w$ feeds the nullifier and the leaf) and $s_{\text{link}_m}\, b(b-1)$ (booleanity). 21 constraints of degree 8. A depth-20 group ($2^{20}$ members) needs a 256-row trace.

The figure below is the **actual** trace of a depth-3 proof, rendered from `MembershipAir::build_trace` and validated with `Air::check_trace`. Amber cells are the secret (copied into the nullifier and leaf blocks), green cells are the Merkle siblings, and white cells are the path bits of index 5 = `101`₂. White outlines mark the boundary constraints: topic, nullifier and root.

<p align="center">
  <img src="assets/membership-trace.svg" alt="Heat map of the 64-row, 17-column membership execution trace with its five public selector columns, secret cells, Merkle siblings, path bits and boundary constraints highlighted" width="100%">
</p>

**Credentials** (`credential` module). The issuer signs $\texttt{"LATTICE-STARK/group-root/v1"} \Vert \mathsf{root} \Vert d \Vert \mathsf{epoch}$ with ML-DSA-65 (context `lattice-stark-group`). A presentation is $(\nu, \text{proof})$; the verifier checks the root signature, the STARK and that $\nu$ is fresh in its `NullifierRegistry`. Since $\nu$ is deterministic per (member, topic), a second signal on the same topic is detected (`DoubleSignal`) while signals on different topics are unlinkable. Every component is plausibly post-quantum: Module-LWE/SIS for the signature and only hash collision-resistance for the STARK.

### 2.6 Proof encoding

`StarkProof::to_bytes` / `from_bytes` use a versioned little-endian format (`"LSTK"`, version 2). The parser rejects non-canonical field elements ($\ge p$), impossible length prefixes (before allocating), wrong magic/version and trailing bytes, so every proof has exactly one encoding; together with the non-malleable batch Merkle verifier, any modified byte makes the proof invalid (fuzz-tested with random bit flips).

---

## 3. Verification results

Measured on the development machine (Windows 11, x86-64 with AVX2/BMI2/AES-NI, Rust 1.98.1, `--release`):

| Check | Result |
|---|---|
| Unit + integration + doc tests | **112 / 112 pass** (release and debug-with-overflow-checks) |
| `cargo clippy --all-targets -- -D warnings` | clean |
| `no_std` build for `thumbv7em-none-eabihf` | clean |
| ML-KEM ACVP (each of 512 / 768 / 1024) | 5 keyGen, 5 encaps, 10 decaps (incl. implicit rejections), 20 key checks |
| ML-DSA ACVP (each of 44 / 65 / 87) | 5 keyGen, 12 sigGen (det/hedged × internal/external), 7 sigVer (valid + invalid) |
| NTT product vs. schoolbook negacyclic convolution | 1,000 random pairs for each $q$ |
| dudect Welch $t$ — ML-KEM decaps valid vs. invalid | $\lvert t\rvert \approx 0.2$ (threshold 10) |
| dudect Welch $t$ — `ct_eq` | $\lvert t\rvert \approx 0.04$; positive control (early-exit `==`) $\lvert t\rvert \approx 800$ |
| STARK proof (Rescue preimage, ZK, 104-bit) | 74,913 bytes, prove ≈ 100 ms, **verify ≈ 15–30 ms** |
| STARK proof (hash chain $H^{16}$, 128-row trace) | 88,401 bytes, prove ≈ 200 ms, verify ≈ 20 ms |
| Membership proof (depth 6, 64 members) | 91,121 bytes, prove ≈ 280 ms, verify ≈ 25 ms |
| Membership proof (depth 20, $2^{20}$ members) | prove ≈ 450 ms, verify ≈ 25 ms |
| Credential soundness | wrong root / topic / nullifier / message / depth, non-member, wrong index, non-boolean path bit, tampered secret copy / sibling / bit / root lane (cheating prover), other member's nullifier, wrong issuer, tampered root / epoch / signature, double signal: all rejected |
| STARK soundness | tampered trace cell (preimage and chain), digest, chain length, trace/comp/FRI openings, Merkle siblings, roots, OOD values, final value, PoW nonce, 300 random bit flips of the encoding: all rejected |

<p align="center">
  <img src="assets/benchmarks.svg" alt="Benchmark bar chart on a log scale: ML-KEM-768, ML-DSA-65, Rescue-Prime and zk-STARK prove and verify timings" width="100%">
</p>

| Primitive | Time |
|---|---|
| ML-KEM-512 / 768 / 1024 keygen | ≈ 26 / 50 / 77 µs |
| ML-KEM-512 / 768 / 1024 encaps | ≈ 30 / 48 / 86 µs |
| ML-KEM-512 / 768 / 1024 decaps | ≈ 39 / 57 / 99 µs |
| ML-DSA-44 / 65 / 87 keygen | ≈ 110 / 200 / 320 µs |
| ML-DSA-44 / 65 / 87 sign (median, rejection loop) | ≈ 0.41 / 0.67 / 0.85 ms |
| ML-DSA-44 / 65 / 87 verify | ≈ 107 / 174 / 297 µs |
| Rescue-Prime 2-to-1 hash | ≈ 13–19 µs |

---

## 4. Repository layout

```text
src/
  lib.rs            crate root (no_std + alloc), CryptoRng trait, Error
  main.rs           CLI: --demo, --bench, prove, verify (OS RNG via BCryptGenRandom / /dev/urandom)
  ct/subtle.rs      Choice, ct_eq, ct_lt, ct_select, conditional_swap, Zeroize/Zeroizing
  hash/keccak.rs    Keccak-f[1600], SHA3-256/512, SHAKE128/256, ShakeDrbg
  hash/rescue_prime.rs
  lattice/ring_kyber.rs, ring_dilithium.rs
  lattice/ml_kem.rs     ML-KEM-512/768/1024 modules  (shared body: ml_kem_impl.rs via include!)
  lattice/ml_dsa.rs     ML-DSA-44/65/87 modules      (shared body: ml_dsa_impl.rs via include!)
  stark/field.rs, extension.rs, poly.rs, merkle.rs, transcript.rs, air.rs, fri.rs, prover.rs
  stark/membership.rs  anonymous Merkle-group membership AIR with nullifiers
  credential.rs     ML-DSA-65 signed roots, presentations, nullifier registry
tests/
  test_constant_time.rs  test_ml_kem_768.rs  test_ml_dsa_65.rs  test_zk_stark.rs  test_credentials.rs
  test_fips_parameter_sets.rs   ACVP + functional battery for all six parameter sets
  data/*.kat             NIST ACVP-Server vectors (subset)
examples/visuals.rs      generates assets/{membership-trace,benchmarks,soundness,demo}.svg from real data
assets/                  logo and figures (architecture.svg, stark-pipeline.svg are hand-drawn)
docs/LATTICE_MATH.md, docs/STARK_PROTOCOL.md
```

## License

MIT — see [LICENSE](LICENSE). The ML-KEM/ML-DSA test vectors in `tests/data/` are from the public-domain NIST [ACVP-Server](https://github.com/usnistgov/ACVP-Server) repository. The supplemental [FIPS 202 boundary vectors](tests/data/fips202_boundary.kat) use synthetic byte messages and Python's [hashlib](https://docs.python.org/3/library/hashlib.html) as an independent reference. Regenerate with `python3 scripts/generate_fips202_vectors.py > tests/data/fips202_boundary.kat`; verify the checked-in bytes without rewriting them with `python3 scripts/generate_fips202_vectors.py --check` (also run in CI). The 56 vectors preserve the original 24 and cover empty input, lengths 1, 7, 8 and 9 bytes, and one byte before, at and after each of the first three absorb rate boundaries. The Rust tests check every two-part absorb split (9,372 splits), every two-part SHAKE output split (8,568 splits), every fresh SHAKE output prefix up to the reference length (8,568 sizes, including zero), bytewise absorb/squeeze with empty fragments and guarded output subslices, and 64 deterministic multi-fragment schedules per vector (3,584 total). SHAKE also checks its fragmented one-shot digest and independently partitioned incremental output against the known answer, with each output call using a separate guarded scratch slice. The separate [long-stream fixtures](tests/data/fips202_long_stream.kat) cover all four functions with 65,537- and 1,000,000-byte synthetic messages and 4,097-byte SHAKE outputs. Regenerate with `python3 scripts/generate_fips202_vectors.py --long > tests/data/fips202_long_stream.kat`; the same `--check` verifies both files. Two further Rust tests compare 32 deterministic long-message fragment layouts (four per vector), full one-shot values and independently partitioned SHAKE output calls into reused guarded scratch storage. The original boundary fixtures remain byte-for-byte unchanged. The checker reports all unreadable or mismatching inventories, with the first differing zero-based byte offset and separate diagnostics for truncation and trailing content. Reads are bounded to the expected length plus one byte, including short reads. The read-only checker rejects nonregular fixture entries and final symlinks, opens without following a replacement final symlink or blocking on a replacement pipe where the platform supports those flags, and compares observed file identity, mode, size and timestamps before and after the descriptor read. It also observes the complete requested inventory before the first read and rechecks every matching entry after the last read, so a change to an earlier file while a later file is being checked prevents an overall success. This detects observed replacement and mutation, not an atomic filesystem snapshot or an authenticity guarantee. Neither output mode rewrites a file unless the caller redirects its stdout. For automation, `python3 scripts/generate_fips202_vectors.py --check --json` emits one compact schema-version-1 JSON object on stdout, including on mismatch: `matched`, and `entries` in inventory order with fixture basename, expected byte length, status and zero-based first-difference offset (null when no byte comparison determines one). The stable status strings are `match`, `different_byte`, `truncated`, `trailing`, `read_error` and `inventory_changed` (an earlier byte match invalidated by the final inventory recheck). The report contains neither fixture contents nor absolute paths; the ordinary diagnostics remain on stderr and exit status is unchanged (0 match, 1 failure, 2 invalid CLI). JSON requires `--check` and does not change generator output. The optional `--fingerprint` flag requires `--check --json` and adds `expected_sha256` for the generated reference and `matched_sha256` only for entries that still exactly match after the inventory recheck (null otherwise). These comparison fingerprints do not imply an atomic snapshot, provenance or authenticity, and require no additional fixture reads. Without this flag the JSON schema and fields are unchanged. Run the independent file-handling regressions with `python3 -m unittest discover -s scripts -p "test_*.py"` (also run in CI). Rust tests need no Python or extra dependencies. These checks are not a certification.
