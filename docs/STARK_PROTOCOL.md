# The LATTICE-STARK zk-STARK protocol

Implementation: `src/stark/`. Field $\mathbb F = \mathbb F_p$, $p = 2^{64}-2^{32}+1$.

## 1. Parameters

| symbol | meaning | Rescue-preimage instance |
|---|---|---|
| $w$ | trace width | 12 |
| $n$ | trace length (power of 2) | 8 |
| $d$ | max transition degree | 7 |
| $\rho^{-1}$ | Reed–Solomon blowup | 8 |
| $Q$ | FRI queries | 32 |
| $h$ | hiding evaluations per column $= 2Q+2$ (ZK only) | 66 |
| $N$ | trace-polynomial degree bound $=2^{\lceil\log_2(n+h)\rceil}$ | 128 |
| $M$ | LDE domain size $=\rho^{-1}N$ | 1024 |
| $L$ | FRI folds $=\log_2 N$ | 7 |

Domains: $H = \langle g\rangle$, $|H| = n$ (trace rows); $D = s\langle\omega\rangle$, $|D|=M$, with
$s = 7$ (a generator of $\mathbb F^\*$, so $D\cap H=\varnothing$).

## 2. Arithmetization (AIR)

A trace $T\in\mathbb F^{n\times w}$ satisfies the AIR iff

* transition: $P_k(T_i, T_{i+1}, \pi_i) = 0$ for $0 \le i < n-1$, where $\pi_i$ are public
  *periodic* values (Rescue round constants);
* boundary: $T_{r_b, c_b} = v_b$.

Interpolating $t_j(g^i) = T_{i,j}$ turns this into divisibility:
$Z_T(X) = \prod_{i<n-1}(X - g^i) = \frac{X^n - 1}{X - g^{n-1}}$ divides $P_k(t(X), t(gX), \pi(X))$,
and $(X - g^{r_b})$ divides $t_{c_b}(X) - v_b$.

**Rescue-Prime preimage.** Row $r$ is the state before round $r$. Since
$\mathbf s_{r+1} = M\big(M\mathbf s_r^{7} + \mathbf c_{2r}\big)^{1/7} + \mathbf c_{2r+1}$, the constraint
$(M^{-1}\mathbf s_{r+1} - M^{-1}\mathbf c_{2r+1})^{7} = M\mathbf s_r^{7} + \mathbf c_{2r}$ is
degree 7 and needs no auxiliary columns. Periodic columns carry $\mathbf c_{2r}$ and
$M^{-1}\mathbf c_{2r+1}$; the verifier evaluates them at $z$ by barycentric interpolation
over $H$.

## 3. Protocol (interactive view; made non-interactive by Fiat–Shamir)

1. **P**: interpolate each column, randomise $\tilde t_j = t_j + (X^n-1) r_j$ (ZK), evaluate on
   $D$, commit rows pairwise $\{x, -x\}$ in a Rescue-Prime Merkle tree. → root$_T$
2. **V**: $\alpha_1..\alpha_K$, $\beta_1..\beta_B$.
3. **P**: compute $C$ on $D$ (§4), interpolate, split into $d$ segments $H_i$ of degree $<N$;
   add random mask $R$ (ZK); commit. → root$_C$
4. **V**: out-of-domain point $z$ with $z\notin H$, $z, gz \notin D$.
5. **P**: $\tilde t_j(z), \tilde t_j(gz), H_i(z)$. **V** checks $C(z) = \sum_i z^{iN}H_i(z)$.
6. **V**: DEEP coefficients $\gamma$.
7. **P/V**: FRI on the DEEP polynomial $f$ (§5).
8. **V**: $Q$ query positions; for each, check Merkle openings of $\tilde t$ and $H, R$ at $\pm x$,
   recompute $f(\pm x)$, and run the FRI folding chain.

The transcript (`transcript.rs`) absorbs a protocol label, the AIR label, all
parameters and the public inputs before anything else, and every prover message before
the challenge that depends on it.

## 4. Composition polynomial

$$C(X) = \frac{X-g^{n-1}}{X^n-1}\sum_k \alpha_k P_k\big(\tilde t(X), \tilde t(gX), \pi(X)\big) + \sum_b \beta_b\frac{\tilde t_{c_b}(X) - v_b}{X-g^{r_b}} .$$

On $D$, $\tilde t(gx)$ is the LDE value at index $i + M/n$; $(x^n-1)^{-1}$ and
$(x - g^{r})^{-1}$ are batch-inverted. If all constraints hold, $\deg C < dN$ (numerator
degree $\le d(N-1)$, minus $n-1$ for $Z_T$); otherwise $C$ is a rational function and its
truncated interpolant disagrees with the AIR at a random $z$ except with probability
$\lesssim dN/|\mathbb F|$ — this is the `ConstraintMismatch` error the soundness tests
observe for a single tampered trace cell.

## 5. DEEP + FRI

$$f(X) = \sum_j\left[\gamma_j\frac{\tilde t_j(X) - \tilde t_j(z)}{X-z} + \gamma'_j\frac{\tilde t_j(X) - \tilde t_j(gz)}{X-gz}\right] + \sum_i\gamma''_i\frac{H_i(X)-H_i(z)}{X-z} + \gamma_R R(X),\qquad \deg f < N.$$

FRI layer $i$ lives on $D_i = s^{2^i}\langle\omega^{2^i}\rangle$, $|D_i| = M/2^i$:

$$f^{(i+1)}(x^2) = \frac{f^{(i)}(x)+f^{(i)}(-x)}{2} + \beta_i\frac{f^{(i)}(x)-f^{(i)}(-x)}{2x} .$$

* Layer 0 is not committed — the verifier recomputes $f(\pm x)$ from the trace and
  composition openings.
* Layers $1..L-1$ are committed with leaf $i$ = $(f(y_i), f(-y_i))$, so a query uses one
  path per layer; the verifier's `BatchVerifier` memoises authenticated nodes *and*
  siblings, so shared upper levels are hashed once and proofs stay non-malleable.
* Layer $L$ is a constant sent in the clear.

## 6. Soundness accounting

Let $\delta$ be the relative distance of $f$ from $\mathrm{RS}[\mathbb F, D, \rho]$.

| source | bound | value here |
|---|---|---|
| FRI query phase, proven (Johnson radius, BCIKS20) | $(\sqrt\rho + \eta)^{Q}$ | $\approx 2^{-48}$ |
| FRI query phase, conjectured (ethSTARK) | $\rho^{Q}$ | $2^{-96}$ |
| DEEP-ALI out-of-domain check | $\approx dN/|\mathbb F|$ | $\approx 2^{-54}$ |
| FRI commit phase / batching (64-bit field) | $\approx M/|\mathbb F|$ | $\approx 2^{-54}$ |
| Fiat–Shamir grinding | $\#\text{hash queries}\times\varepsilon$ | — |

`stark::estimated_security_bits` reports $\min(Q\log_2\rho^{-1},\ 64-\lceil\log_2(dN+M)\rceil)$,
i.e. **53 bits** for the default instance. Raising this requires sampling $\alpha,\beta,z,\gamma$
and the FRI $\beta_i$ from a degree-2 extension $\mathbb F_{p^2}$ (planned), plus optional
proof-of-work grinding.

The test-suite checks the query-phase behaviour empirically: a random codeword folded
honestly is rejected by 224 of 256 single queries, matching $1-\rho = 7/8$.

## 7. Zero knowledge

* Trace: $\tilde t_j = t_j + (X^n - 1)r_j$ with $\deg r_j = N - n - 1 \ge h - 1$. Any $h$
  evaluations outside $H$ are uniformly distributed and independent of the trace, and
  the verifier sees exactly $2Q$ (queries at $\pm x$) $+ 2$ (OOD) per column.
* Composition: the segments $H_i$ are deterministic functions of the randomised trace;
  the extra random column $R$ enters $f$ with a verifier coefficient, masking every FRI
  layer.
* Fiat–Shamir randomness for the masks comes from a caller-supplied 32-byte seed
  (`ShakeDrbg`); the CLI draws it from the OS CSPRNG.

This follows the standard ethSTARK-style hiding argument (honest-verifier, statistical,
conditioned on distinct query positions); it has not been formally verified for this
code base.
