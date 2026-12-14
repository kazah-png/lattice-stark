# The LATTICE-STARK zk-STARK protocol (v2)

Implementation: `src/stark/`. Base field $\mathbb F_p$, $p = 2^{64}-2^{32}+1$; challenge
field $\mathbb K = \mathbb F_{p^2} = \mathbb F_p[u]/(u^2 - 7)$ (`extension.rs`; $7$ is a
quadratic non-residue, verified by Euler's criterion in the tests).

## 1. Parameters

| symbol | meaning | Rescue-preimage instance | hash chain $k=16$ |
|---|---|---|---|
| $w$ | trace width | 12 | 12 |
| $n$ | trace length (power of 2) | 8 | 128 |
| $d$ | max transition degree | 7 | 8 |
| $\rho^{-1}$ | Reed–Solomon blowup | 8 | 8 |
| $Q$ | FRI queries | 32 | 32 |
| $G$ | grinding bits | 8 | 8 |
| $h$ | hiding evaluations per column $= 2Q+4$ (ZK only) | 68 | 68 |
| $N$ | trace-polynomial degree bound $=2^{\lceil\log_2(n+h)\rceil}$ | 128 | 256 |
| $M$ | LDE domain size $=\rho^{-1}N$ | 1024 | 2048 |
| $L$ | FRI folds $=\log_2 N$ | 7 | 8 |

Domains: $H = \langle g\rangle$, $|H| = n$ (trace rows); $D = s\langle\omega\rangle$, $|D|=M$, with
$s = 7$ (a generator of $\mathbb F_p^\*$, so $D\cap H=\varnothing$).

## 2. Arithmetization (AIR)

A trace $T\in\mathbb F_p^{n\times w}$ satisfies the AIR iff

* transition: $P_k(T_i, T_{i+1}, \pi_i) = 0$ for $0 \le i < n-1$, where $\pi_i$ are public
  *periodic* values (round constants, selectors);
* boundary: $T_{r_b, c_b} = v_b$.

Interpolating $t_j(g^i) = T_{i,j}$ turns this into divisibility:
$Z_T(X) = \prod_{i<n-1}(X - g^i) = \frac{X^n - 1}{X - g^{n-1}}$ divides $P_k(t(X), t(gX), \pi(X))$,
and $(X - g^{r_b})$ divides $t_{c_b}(X) - v_b$.

Constraints are implemented once, generically over the `FieldElement` trait: the prover
evaluates them over $\mathbb F_p$ on $D$, the verifier over $\mathbb K$ at the
out-of-domain point.

**Rescue-Prime preimage.** Row $r$ is the state before round $r$. Since
$\mathbf s_{r+1} = M\big(M\mathbf s_r^{7} + \mathbf c_{2r}\big)^{1/7} + \mathbf c_{2r+1}$, the constraint
$(M^{-1}\mathbf s_{r+1} - M^{-1}\mathbf c_{2r+1})^{7} = M\mathbf s_r^{7} + \mathbf c_{2r}$ is
degree 7 and needs no auxiliary columns. Periodic columns carry $\mathbf c_{2r}$ and
$M^{-1}\mathbf c_{2r+1}$; the verifier evaluates them at $z$ by barycentric interpolation
over $H$.

**Rescue-Prime hash chain** $y = H^k(w)$. $k$ blocks of 8 rows; a periodic selector
$s_i = [\,i \bmod 8 \ne 7\,]$ gives
$$\mathrm{out}_\ell = s\cdot P_\ell(\mathbf s,\mathbf s') + (1-s)\cdot L_\ell(\mathbf s,\mathbf s'),$$
where the link constraint $L$ forces the next block's input to be
$[4,0,0,0 \mid \mathbf s_{4..8} \mid 1,0,0,0]$ (length tag, previous digest, padding).
Counting periodic columns as degree-1 variables (valid because $\deg \pi \le n-1 \le N-1$),
the total degree is 8.

**Anonymous group membership** (`stark/membership.rs`). Public $(d, \mathsf{root}, \tau, \nu, \mu)$;
witness $(w, i, \pi)$ with $\pi$ the authentication path of leaf $H(w)$ at index $i$. The trace has
17 columns — Rescue state $\mathbf s$ (12), auxiliary $\mathbf a$ (4) and path bit $b$ (1) — and
$n = 2^{\lceil\log_2 8(d+2)\rceil}$ rows of 8-row permutation blocks:

| block | input state | output lanes 4..8 |
|---|---|---|
| 0 | $[0,1,0,0 \mid w \mid \tau]$ | $\nu = \mathsf{merge}(w,\tau)$ (boundary, row 7) |
| 1 | $[4,0,0,0 \mid w \mid 1,0,0,0]$ | leaf $H(w)$ |
| $2 \le j \le d+1$ | $[0,1,0,0 \mid \ell_j \mid r_j]$ | level-$(j-1)$ node; block $d+1$ = root (boundary) |

with $(\ell_j, r_j) = (c + b(\mathbf a - c),\ \mathbf a + b(c - \mathbf a))$, $c$ the previous block's digest and
$(\mathbf a, b)$ = (sibling, bit) stored on the previous block's last ("link") row. Five public
selector columns $s_{\text{round}}, s_{\text{first}}, s_{b_0}, s_{\text{link}_0}, s_{\text{link}_m}$ give 21 constraints:

$$\begin{aligned}
\mathrm{out}_{\ell<12} &= s_{\text{round}} P_\ell + s_{\text{link}_0}\big(\mathbf s'_\ell - [4,0,0,0\mid\mathbf a\mid 1,0,0,0]_\ell\big) + s_{\text{link}_m}\big(\mathbf s'_\ell - [0,1,0,0\mid \ell\mid r]_\ell\big),\\
\mathrm{out}_{12+k} &= s_{\text{first}}\,(\mathbf a_k - \mathbf s_{4+k}), \qquad \mathrm{out}_{16+k} = s_{b_0}\,(\mathbf a'_k - \mathbf a_k), \qquad \mathrm{out}_{20} = s_{\text{link}_m}\, b(b-1).
\end{aligned}$$

$s_{\text{first}}$ (row 0) and $s_{b_0}$ (rows 0..6) pin $\mathbf a = w$ through block 0, so the leaf block
hashes the *same* $w$ as the nullifier. Booleanity matters: with $b = 2$ the merge inputs become
$(2\mathbf a - c, 2c - \mathbf a)$, which would let a prover reach roots that are not Merkle roots
(tested in `non_boolean_bit_is_rejected`). Total degree 8; padding rows have all selectors 0 and
are unconstrained. The message digest $\mu$ only enters the transcript (public inputs), which
makes the proof a signature of knowledge on $\mu$ (simulation-extractability is heuristic under
Fiat–Shamir in the ROM).

## 3. Protocol (interactive view; made non-interactive by Fiat–Shamir)

1. **P**: interpolate each column, randomise $\tilde t_j = t_j + (X^n-1) r_j$ (ZK), evaluate on
   $D$, commit rows pairwise $\{x, -x\}$ in a Rescue-Prime Merkle tree. → root$_T$
2. **V**: $\alpha_1..\alpha_K$, $\beta_1..\beta_B \in \mathbb K$.
3. **P**: compute $C$ on $D$ (§4, values in $\mathbb K$), interpolate the real and imaginary
   parts, split into $d$ segments $H_i$ of degree $<N$; add a random mask $R$ (ZK); commit
   each as two base-field columns. → root$_C$
4. **V**: out-of-domain point $z \in \mathbb K$ with $z\notin H$, $z, gz \notin D$.
5. **P**: $\tilde t_j(z), \tilde t_j(gz), H_i(z) \in \mathbb K$. **V** checks $C(z) = \sum_i z^{iN}H_i(z)$.
6. **V**: DEEP coefficients $\gamma \in \mathbb K$.
7. **P/V**: FRI over $\mathbb K$ on the DEEP polynomial $f$ (§5).
8. **P**: proof-of-work nonce $\nu$ with $H(\text{state}\,\Vert\,\nu)$ having $G$ trailing zero bits.
9. **V**: $Q$ query positions; for each, check Merkle openings of $\tilde t$ and $H, R$ at $\pm x$,
   recompute $f(\pm x)$, and run the FRI folding chain.

The transcript (`transcript.rs`) absorbs a protocol label, the AIR label, all
parameters and the public inputs before anything else, and every prover message before
the challenge that depends on it.

## 4. Composition polynomial

$$C(X) = \frac{X-g^{n-1}}{X^n-1}\sum_k \alpha_k P_k\big(\tilde t(X), \tilde t(gX), \pi(X)\big) + \sum_b \beta_b\frac{\tilde t_{c_b}(X) - v_b}{X-g^{r_b}} .$$

On $D$, $\tilde t(gx)$ is the LDE value at index $i + M/n$; $(x^n-1)^{-1}$ and
$(x - g^{r})^{-1}$ are batch-inverted. Since $P_k$ takes base-field values on $D$, each
term is a base value times a $\mathbb K$ coefficient (`mul_base`, 2 multiplications).
If all constraints hold, $\deg C < dN$; otherwise $C$ is a rational function and its
truncated interpolant disagrees with the AIR at a random $z$ except with probability
$\lesssim dN/|\mathbb K|$ — the `ConstraintMismatch` error the soundness tests observe
for a single tampered trace cell.

## 5. DEEP + FRI

$$f(X) = \sum_j\left[\gamma_j\frac{\tilde t_j(X) - \tilde t_j(z)}{X-z} + \gamma'_j\frac{\tilde t_j(X) - \tilde t_j(gz)}{X-gz}\right] + \sum_i\gamma''_i\frac{H_i(X)-H_i(z)}{X-z} + \gamma_R R(X),\qquad \deg f < N.$$

The constant parts $\sum\gamma_j\tilde t_j(z) + \sum\gamma''_i H_i(z)$ and
$\sum\gamma'_j\tilde t_j(gz)$ are precomputed once, so each point costs $2w$ `mul_base`
operations plus $d+3$ full $\mathbb K$ multiplications.

FRI layer $i$ lives on $D_i = s^{2^i}\langle\omega^{2^i}\rangle \subset \mathbb F_p$, $|D_i| = M/2^i$, with
values in $\mathbb K$ and $\beta_i \in \mathbb K$:

$$f^{(i+1)}(x^2) = \frac{f^{(i)}(x)+f^{(i)}(-x)}{2} + \beta_i\frac{f^{(i)}(x)-f^{(i)}(-x)}{2x} .$$

* Layer 0 is not committed — the verifier recomputes $f(\pm x)$ from the trace and
  composition openings.
* Layers $1..L-1$ are committed with leaf $i$ = $(f(y_i), f(-y_i))$ (4 base elements), so a
  query uses one path per layer; the verifier's `BatchVerifier` memoises authenticated
  nodes *and* siblings, so shared upper levels are hashed once and proofs stay
  non-malleable.
* Layer $L$ is a constant sent in the clear.

## 6. Soundness accounting

Let $\delta$ be the relative distance of $f$ from $\mathrm{RS}[\mathbb K, D, \rho]$.

| source | bound | Rescue preimage |
|---|---|---|
| FRI query phase, proven (Johnson radius, BCIKS20) | $(\sqrt\rho + \eta)^{Q}\cdot 2^{-G}$ | $\approx 2^{-56}$ |
| FRI query phase, conjectured (ethSTARK) | $\rho^{Q}\cdot 2^{-G}$ | $2^{-104}$ |
| DEEP-ALI out-of-domain check | $\approx dN/|\mathbb K|$ | $\approx 2^{-118}$ |
| FRI commit phase / batching | $\approx M/|\mathbb K|$ | $\approx 2^{-118}$ |

`stark::estimated_security_bits` reports
$\min(Q\log_2\rho^{-1} + G,\ 128-\lceil\log_2(dN+M)\rceil)$ = **104 bits** for the default
instance (v1 used base-field challenges and was capped at 53 bits).

Grinding: an adversary needs $2^{G}$ hash evaluations per attempt at a favourable
transcript, which multiplies the cost of the query-phase attack by $2^G$; the honest
prover pays $2^G$ hashes once ($\approx$ 4 ms for $G = 8$), the verifier one hash.

The test-suite checks the query-phase behaviour empirically: a random codeword folded
honestly is rejected by 224 of 256 single queries, matching $1-\rho = 7/8$.

## 7. Zero knowledge

* Trace: $\tilde t_j = t_j + (X^n - 1)r_j$ with $\deg r_j = N - n - 1 \ge h - 1$. The verifier
  sees $2Q$ base-field evaluations (queries at $\pm x$) and two $\mathbb K$-evaluations
  ($z$, $gz$) — i.e. $2Q + 4$ $\mathbb F_p$-linear functionals of the coefficients — per
  column, all uniformly distributed and independent of the trace.
* Composition: the segments $H_i$ are deterministic functions of the randomised trace;
  the extra random column $R \in \mathbb K[X]$ enters $f$ with a verifier coefficient,
  masking every FRI layer.
* Mask randomness comes from a caller-supplied 32-byte seed (`ShakeDrbg`); the CLI draws
  it from the OS CSPRNG.

This follows the standard ethSTARK-style hiding argument (honest-verifier, statistical,
conditioned on distinct query positions); it has not been formally verified for this
code base.

## 8. Proof encoding

`StarkProof::to_bytes` emits

```text
"LSTK" ‖ 0x02 ‖ trace_root ‖ comp_root ‖ [t̃(z)] ‖ [t̃(gz)] ‖ [H(z)] ‖ [fri_roots] ‖ fri_final ‖ pow_nonce
       ‖ [ query: [trace_values] ‖ [trace_path] ‖ [comp_values] ‖ [comp_path] ‖ [ (f(y), f(−y)) ‖ [path] ] ]
```

with `[…]` a `u32` little-endian length prefix, field elements as 8-byte little-endian
canonical integers and $\mathbb K$ elements as two of them. `from_bytes` rejects:
wrong magic/version, values $\ge p$, length prefixes that exceed the remaining input
(checked *before* allocating) and trailing bytes. Hence the encoding is a bijection on
valid proofs.
