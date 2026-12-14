# Lattice mathematics behind ML-KEM and ML-DSA (all FIPS 203 / 204 parameter sets)

This note explains the algebra implemented in `src/lattice/`, with pointers to the
code. Notation: $R_q = \mathbb Z_q[X]/(X^{256}+1)$, bold lower-case letters are vectors
over $R_q$, bold upper-case letters are matrices, $\Vert\cdot\Vert_\infty$ is the
infinity norm of centered representatives.

## 1. Hardness assumptions

**Module-LWE** (decision, rank $k$, noise distribution $\chi$): given
$\mathbf A \xleftarrow{\$} R_q^{k\times k}$, distinguish $(\mathbf A, \mathbf A\mathbf s + \mathbf e)$,
$\mathbf s,\mathbf e \leftarrow \chi^k$, from uniform. ML-KEM-768 uses $k=3$ and
$\chi = \mathrm{CBD}_2$ (centered binomial, support $[-2,2]$, variance $1$), giving a
lattice of dimension $3\cdot256 = 768$. The best known attacks (primal/dual BKZ, core-SVP)
put ML-KEM-768 in NIST security category 3. ML-KEM-512 ($k=2$, $\eta_1 = 3$: wider
secret/noise to compensate the smaller dimension 512) targets category 1 and ML-KEM-1024
($k = 4$, finer ciphertext compression $(d_u, d_v) = (11, 5)$) category 5.

**Module-SIS** (rank $k\times\ell$, bound $\beta$): given $\mathbf A$, find short
$\mathbf z \neq 0$ with $[\mathbf A \mid \mathbf I]\mathbf z = 0$ and
$\Vert\mathbf z\Vert_\infty \le \beta$. ML-DSA's EUF-CMA security reduces (in the
QROM) to MLWE (key indistinguishability) and **SelfTargetMSIS** (a Fiat–Shamir variant
of MSIS): $(k,\ell)=(4,4)$ for ML-DSA-44 (category 2), $(6,5)$ for ML-DSA-65 (category 3)
and $(8,7)$ for ML-DSA-87 (category 5).

### Parameter sets

| ML-KEM | $k$ | $\eta_1$ | $\eta_2$ | $d_u$ | $d_v$ | ek | dk | ct |
|---|---|---|---|---|---|---|---|---|
| 512  | 2 | 3 | 2 | 10 | 4 |  800 | 1632 |  768 |
| 768  | 3 | 2 | 2 | 10 | 4 | 1184 | 2400 | 1088 |
| 1024 | 4 | 2 | 2 | 11 | 5 | 1568 | 3168 | 1568 |

| ML-DSA | $(k,\ell)$ | $\eta$ | $\tau$ | $\beta=\tau\eta$ | $\gamma_1$ | $\gamma_2$ | $\omega$ | $\lambda$ | pk | sk | sig |
|---|---|---|---|---|---|---|---|---|---|---|---|
| 44 | (4,4) | 2 | 39 |  78 | $2^{17}$ | $(q-1)/88$ | 80 | 128 | 1312 | 2560 | 2420 |
| 65 | (6,5) | 4 | 49 | 196 | $2^{19}$ | $(q-1)/32$ | 55 | 192 | 1952 | 4032 | 3309 |
| 87 | (8,7) | 2 | 60 | 120 | $2^{19}$ | $(q-1)/32$ | 75 | 256 | 2592 | 4896 | 4627 |

**Implementation.** `src/lattice/ml_kem.rs` and `ml_dsa.rs` declare one module per set
that defines these constants and then `include!`s the shared body
(`ml_kem_impl.rs` / `ml_dsa_impl.rs`). Every array length is therefore a compile-time
constant of its module: no const-generic expressions, no heap, and each set compiles to
its own monomorphic code. The ML-DSA-44 module additionally imports the
$\gamma_2 = (q-1)/88$ rounding functions (`decompose_88`, `make_hint_88`, `use_hint_88`)
under the generic names used by the shared body.

## 2. The negacyclic NTT

$X^{256}+1$ is the 512-th cyclotomic polynomial. If $\zeta$ is a primitive $2^{j+1}$-th root
of unity modulo $q$, then for every split level

$$X^{2m} - \zeta^{2a} = (X^m - \zeta^{a})(X^m + \zeta^{a}) ,$$

and $-\zeta^a = \zeta^{a + 2^j}$, so a single Cooley–Tukey butterfly maps
$a(X) \bmod (X^{2m}-\zeta^{2a})$, written $a_{lo} + X^m a_{hi}$, to

$$\big(a_{lo} + \zeta^{a} a_{hi},\ \ a_{lo} - \zeta^{a} a_{hi}\big).$$

Iterating from $X^{256}+1 = X^{256} - \zeta^{256}$ gives the twiddle sequence
$\zeta^{\mathrm{brv}(1)}, \zeta^{\mathrm{brv}(2)}, \dots$ (bit-reversed exponents). The
tables `ZETAS` are generated at compile time:

| scheme | $q$ | root | layers | leaves | `ZETAS[i]` |
|---|---|---|---|---|---|
| ML-KEM | 3329 | $\zeta = 17$, order 256 | 7 | 128 quadratics $X^2-\zeta^{2\mathrm{brv}_7(i)+1}$ | $17^{\mathrm{brv}_7(i)}\cdot 2^{16} \bmod q$ |
| ML-DSA | 8380417 | $\zeta = 1753$, order 512 | 8 | 256 linears $X - \zeta^{2\mathrm{brv}_8(i)+1}$ | $1753^{\mathrm{brv}_8(i)}\cdot 2^{32} \bmod q$ |

The inverse transform uses Gentleman–Sande butterflies
$(a,b)\mapsto(a+b,\ \zeta^{-1}(a-b))$; since $\zeta^{-1} = -\zeta^{\,N-1-\cdot}$ the code
walks the same table backwards with a sign flip, and folds the final $1/256$ (or
$1/128$) scaling together with the Montgomery correction into one constant
(`F = 1441` for ML-KEM $= 2^{32}/128 \bmod q$; `F = 41978` for ML-DSA $= 2^{64}/256 \bmod q$).

**Coefficient growth.** Without intermediate reduction, each forward layer adds at most
$q$ in absolute value (the Montgomery product is $< q$), so after 7 (8) layers
$|a| < 8q$ ($9q$) — inside `i16` ($8\cdot3329 = 26632$) and `i32`. The inverse transform
doubles the first operand per layer, hence the code Barrett-reduces it (ML-KEM) or requires
$|a|<q$ on input (ML-DSA: $2^8 q < 2^{31}$). These bounds are exercised by the test-suite
in debug mode, where Rust traps on integer overflow.

## 3. Montgomery and Barrett reduction

For odd $q$ and $R = 2^{16}$ or $2^{32}$, with $q' = q^{-1} \bmod R$:

$$\mathrm{REDC}(a) = \frac{a - \big((a\,q') \bmod^{\pm} R\big)\,q}{R} \equiv a R^{-1} \pmod q,$$

exact division by $R$ is an arithmetic right shift; for $|a| < qR/2$ the output is in
$(-q, q)$. Values are kept in Montgomery form only where it saves work: the NTT
twiddles carry $R$ so `fqmul(ζR, b) = ζb`; NTT-domain products carry $R^{-1}$, which
`invntt_tomont` cancels.

Barrett (ML-KEM): $t = \lfloor (v a + 2^{25}) / 2^{26}\rfloor$, $v = 20159$, returns the
centered representative $a - tq \in [-(q-1)/2, (q-1)/2]$.

ML-DSA uses `reduce32`: $t = \lfloor (a + 2^{22})/2^{23} \rfloor$, $a - tq$, valid for
$a \le 2^{31} - 2^{22} - 1$, and `caddq` ($a + (a \gg 31 \,\&\, q)$) to reach $[0,q)$.

## 4. Sampling

* **CBD$_2$** (FIPS 203 Alg. 8): for each coefficient two pairs of PRF bits,
  $\sum a_i - \sum b_i$, computed with SWAR popcount on 32-bit words — branch-free.
* **CBD$_3$** (ML-KEM-512, $\eta_1 = 3$): 24-bit words, mask `0x249249` and two shifted
  copies sum each 3-bit group; 4 coefficients $(a_0{+}a_1{+}a_2) - (b_0{+}b_1{+}b_2)$ per word.
* **SampleNTT / RejNTTPoly** (public): 12-bit (ML-KEM) or 23-bit (ML-DSA) candidates from
  SHAKE128, rejected if $\ge q$.
* **RejBoundedPoly** (ML-DSA): for $\eta = 4$ nibbles $<9$ map to $4 - b$; for $\eta = 2$
  nibbles $<15$ map to $2 - (b \bmod 5)$ with $b \bmod 5 = b - 5\lfloor 205 b / 2^{10}\rfloor$
  (exact for $b < 15$; no division; the $\eta$ choice is a compile-time mask).
  Rejection reveals only *discarded* nibbles, which are independent of the accepted
  coefficients.
* **SampleInBall**: Fisher–Yates-style placement of $\tau \in \{39, 49, 60\}$ signs driven by
  $H(\tilde c)$ (public).

## 5. Rounding (ML-DSA)

* `Power2Round`: $r = r_1 2^{13} + r_0$, $r_0 \in (-2^{12}, 2^{12}]$.
* `Decompose` with $\alpha = 2\gamma_2 = (q-1)/16$: $r_1 = \lfloor(\lceil r/128\rceil \cdot 1025 + 2^{21}) / 2^{22}\rfloor \bmod 16$
  (a multiply-shift replacement for division by $\alpha$), $r_0 = r - r_1\alpha$, then
  subtract $q$ if $r_0 > (q-1)/2$ — giving FIPS 204's special case $r - r_0 = q - 1 \Rightarrow (0, r_0 - 1)$
  automatically. Verified against the definition on 490k inputs.
* `Decompose` with $\alpha = 2\gamma_2 = (q-1)/44$ (ML-DSA-44): $r_1 = \lfloor(\lceil r/128\rceil \cdot 11275 + 2^{23}) / 2^{24}\rfloor$,
  then $r_1 \leftarrow 0$ if $r_1 = 44$ via `r1 ^= ((43 - r1) >> 31) & r1`. Checked exhaustively
  on all $q$ inputs (range and $r \equiv r_1\alpha + r_0$) and against the definition.
* `MakeHint(a_0, a_1)` (reference form): $1$ iff $a_0 > \gamma_2$, $a_0 < -\gamma_2$, or
  $a_0 = -\gamma_2 \wedge a_1 \ne 0$ — evaluated with sign-bit masks.
* `UseHint`: $(r_1 \pm 1) \bmod 16$ (or $\bmod 44$ for ML-DSA-44, wrap-around done with sign
  masks) depending on the sign of $r_0$, selected by masks.
  Property-tested: $\mathrm{UseHint}(\mathrm{MakeHint}(z,r), r) = \mathrm{HighBits}(r+z)$
  for $\Vert z\Vert_\infty \le \gamma_2$.

## 6. FIPS 203 / 204 bit-packing

All encoders are little-endian bit streams: value $i$ occupies bits
$[d\,i, d\,(i+1))$ of the output.

| object | width $d$ | bytes per poly | notes |
|---|---|---|---|
| ML-KEM $\hat t$, $\hat s$ (`ByteEncode_12`) | 12 | 384 | `ek` must satisfy the modulus check (re-encoding is identity) |
| ML-KEM $u$ (`Compress_{d_u}`) | 10 / 11 | 320 / 352 | $k$ polys ($d_u = 11$ for ML-KEM-1024) |
| ML-KEM $v$ (`Compress_{d_v}`) | 4 / 5 | 128 / 160 | ($d_v = 5$ for ML-KEM-1024) |
| ML-KEM message (`Compress_1`) | 1 | 32 | |
| ML-DSA $t_1$ | 10 | 320 | `SimpleBitPack` |
| ML-DSA $t_0$ | 13 | 416 | stores $2^{12} - t_0$ |
| ML-DSA $s_1, s_2$ | 3 / 4 | 96 / 128 | stores $\eta - s$ (3 bits for $\eta = 2$) |
| ML-DSA $z$ | 18 / 20 | 576 / 640 | stores $\gamma_1 - z$ (18 bits for $\gamma_1 = 2^{17}$) |
| ML-DSA $w_1$ | 6 / 4 | 192 / 128 | hashed, not transmitted (6 bits for $\gamma_2 = (q-1)/88$) |
| ML-DSA hint | — | $\omega + k$ = 84 / 61 / 83 | positions + cumulative counts; strict decoding |

Resulting sizes: see the parameter tables in §1.

## 7. Constant-time engineering

* No `if`/`match`/`%`/`/` on secret data in the arithmetic kernels; this is enforced by
  a source-level audit test (`tests/test_constant_time.rs`).
* `Compress_d` divides by $q$ via multiplication with $\lceil 2^{35}/q \rceil$ — exact for
  all inputs (exhaustive test).
* ML-KEM decapsulation always re-encrypts and selects the key with
  `ct_eq` + `conditional_assign`; a dudect Welch t-test on valid vs. invalid ciphertexts
  gives $|t| \approx 0.2$.
* ML-DSA evaluates *all* rejection conditions of an iteration before deciding (the
  number of iterations is public by design of the scheme).
* Secret keys, seeds, PRF outputs and intermediate secret polynomials are wiped with
  volatile writes (`Zeroize`, `Zeroizing<T>`, `Drop` impls).
