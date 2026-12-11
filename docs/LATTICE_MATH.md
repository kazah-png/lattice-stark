# Lattice mathematics behind ML-KEM-768 and ML-DSA-65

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
put ML-KEM-768 in NIST security category 3.

**Module-SIS** (rank $k\times\ell$, bound $\beta$): given $\mathbf A$, find short
$\mathbf z \neq 0$ with $[\mathbf A \mid \mathbf I]\mathbf z = 0$ and
$\Vert\mathbf z\Vert_\infty \le \beta$. ML-DSA's EUF-CMA security reduces (in the
QROM) to MLWE (key indistinguishability) and **SelfTargetMSIS** (a Fiat–Shamir variant
of MSIS) with $(k,\ell)=(6,5)$, category 3.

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
* **SampleNTT / RejNTTPoly** (public): 12-bit (ML-KEM) or 23-bit (ML-DSA) candidates from
  SHAKE128, rejected if $\ge q$.
* **RejBoundedPoly** (ML-DSA, $\eta = 4$): nibbles $<9$ map to $4 - b$.
  Rejection reveals only *discarded* nibbles, which are independent of the accepted
  coefficients.
* **SampleInBall**: Fisher–Yates-style placement of $\tau = 49$ signs driven by
  $H(\tilde c)$ (public).

## 5. Rounding (ML-DSA)

* `Power2Round`: $r = r_1 2^{13} + r_0$, $r_0 \in (-2^{12}, 2^{12}]$.
* `Decompose` with $\alpha = 2\gamma_2 = (q-1)/16$: $r_1 = \lfloor(\lceil r/128\rceil \cdot 1025 + 2^{21}) / 2^{22}\rfloor \bmod 16$
  (a multiply-shift replacement for division by $\alpha$), $r_0 = r - r_1\alpha$, then
  subtract $q$ if $r_0 > (q-1)/2$ — giving FIPS 204's special case $r - r_0 = q - 1 \Rightarrow (0, r_0 - 1)$
  automatically. Verified against the definition on 490k inputs.
* `MakeHint(a_0, a_1)` (reference form): $1$ iff $a_0 > \gamma_2$, $a_0 < -\gamma_2$, or
  $a_0 = -\gamma_2 \wedge a_1 \ne 0$ — evaluated with sign-bit masks.
* `UseHint`: $(r_1 \pm 1) \bmod 16$ depending on the sign of $r_0$, selected by masks.
  Property-tested: $\mathrm{UseHint}(\mathrm{MakeHint}(z,r), r) = \mathrm{HighBits}(r+z)$
  for $\Vert z\Vert_\infty \le \gamma_2$.

## 6. FIPS 203 / 204 bit-packing

All encoders are little-endian bit streams: value $i$ occupies bits
$[d\,i, d\,(i+1))$ of the output.

| object | width $d$ | bytes per poly | notes |
|---|---|---|---|
| ML-KEM $\hat t$, $\hat s$ (`ByteEncode_12`) | 12 | 384 | `ek` must satisfy the modulus check (re-encoding is identity) |
| ML-KEM $u$ (`Compress_10`) | 10 | 320 | $3$ polys |
| ML-KEM $v$ (`Compress_4`) | 4 | 128 | |
| ML-KEM message (`Compress_1`) | 1 | 32 | |
| ML-DSA $t_1$ | 10 | 320 | `SimpleBitPack` |
| ML-DSA $t_0$ | 13 | 416 | stores $2^{12} - t_0$ |
| ML-DSA $s_1, s_2$ | 4 | 128 | stores $\eta - s$ |
| ML-DSA $z$ | 20 | 640 | stores $\gamma_1 - z$ |
| ML-DSA $w_1$ | 4 | 128 | hashed, not transmitted |
| ML-DSA hint | — | $\omega + k = 61$ | positions + cumulative counts; strict decoding |

Resulting sizes: ML-KEM-768 `ek` 1184 B, `dk` 2400 B, `ct` 1088 B; ML-DSA-65 `pk` 1952 B,
`sk` 4032 B, `σ` 3309 B.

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
