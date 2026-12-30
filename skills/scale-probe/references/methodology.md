# Methodology & Mathematical Foundations

`scale-probe` avoids heuristic prose guessing by combining deterministic static analysis with statistical empirical measurement — implemented entirely in the Python 3.9+ standard library.

## 1. Empirical Big-O Model Selection (`core/models.py`)

Given paired observations $(N_1, y_1), \dots, (N_k, y_k)$ where $y_i$ is median runtime (seconds) or peak traced heap memory (bytes):

1. **Relative-Error Weighted Least Squares (WLS)**
   Standard unweighted OLS over geometrically spaced sizes ($32, 64, \dots, 8192$) lets the single largest $N$ dominate residuals by orders of magnitude. `scale-probe` weights each point by $w_i = 1 / \max(y_i, \epsilon)^2$, minimizing relative squared error across every scale:
   $$\min_{a \ge 0,\; b \ge 0} \sum_{i=1}^{k} w_i \left(y_i - (a + b \cdot g_m(N_i))\right)^2$$
   Enforcing $a \ge 0, b \ge 0$ via exact KKT boundary checking prevents higher-order models from using negative intercepts to fake lower-order curves.

2. **Candidate Complexity Classes & BIC Selection**
   Eight canonical models are evaluated:
   `O(1)`, `O(log N)`, `O(N)`, `O(N log N)`, `O(N^2)`, `O(N^2 log N)`, `O(N^3)`, and general exponential `O(c^N)` (mapped to `O(2^N)` with empirical base $\hat{c}$ displayed, e.g., `O(1.62^N)` for unmemoized Fibonacci).
   Models are ranked using Gaussian relative-residual Bayesian Information Criterion:
   $$\text{BIC}_m = k \ln(\text{rMSE}_m + 10^{-12}) + p_m \ln(k)$$

3. **`O(N)` vs `O(N log N)` Quotient Disambiguation**
   Over modest ranges of $N$, $N \ln N$ is nearly linear. To separate genuine $O(N \log N)$ from noisy $O(N)$, `scale-probe` inspects the normalized per-element cost $q_i = y_i / N_i$ on the upper 65% of sizes and computes its Spearman rank correlation $\rho(q_i, \ln N_i)$ and relative growth ratio against $\ln(N_{\max}) / \ln(N_{\text{tail}})$.

4. **SLA Cliff Extrapolation**
   Using the winning model $\hat{y}(N)$, `scale-probe` projects runtime/memory at $N \in \{10^3, 10^4, 10^5, 10^6\}$ and binary-searches the maximum input size staying under `100 ms` and `1 s` SLAs.

## 2. Adversarial Worst-Case Topology Probing (`core/distributions.py`)

Average-case random benchmarks miss catastrophic algorithmic cliffs. `--adversarial` evaluates 6 deterministic topologies:

| Topology | Pattern | Typical Algorithms Exposed |
| :--- | :--- | :--- |
| `random` | Uniform seeded pseudo-random | Baseline average-case reference |
| `sorted` | Strictly ascending `0..N-1` | Naive quicksort (last/first pivot), unbalanced BSTs |
| `reverse` | Strictly descending `N-1..0` | Insertion-sort hybrids, asymmetric partitions |
| `all_equal` | 100% duplicate elements | 2-way Lomuto/Hoare quicksort without 3-way Dutch partitioning |
| `pipe_organ` | `0..N/2..0` mountain shape | Median-of-three pivot selection traps |
| `sawtooth` | Repeated ascending runs of length $\sqrt{N}$ | Merge/run-detection edge cases |

## 3. Regex AST & 128-Bit Charset ReDoS Analysis (`core/redos.py`)

`scale-probe` parses regular expressions via a recursive-descent parser into a typed AST (`SequenceNode`, `AlternationNode`, `QuantifierNode`, `GroupNode`, `CharSetNode`, `AnchorNode`, `BackrefNode`).

- Each character class or literal carries a **128-bit ASCII bitmask**, making set intersection (`mask_a & mask_b`) and non-matching sentinel synthesis exact and instantaneous.
- Atomic groups `(?>...)` and possessive quantifiers (`++`, `*+`, `?+`) are recognized as backtracking barriers to avoid false positives.
- Detected ambiguities automatically synthesize an attack payload `prefix + pump * k + sentinel` and execute it in a **timeout-bounded isolated child subprocess** when `--verify` is enabled, fitting the empirical blowup curve without risking host hangs.

## 4. Interleaved A/B Statistical Proof (`core/comparator.py`)

To eliminate CPU turbo-boost decay and background scheduling bias:
- **Behavioral Equivalence**: Both variants are tested on empty, singleton, edge, random, and all 6 adversarial topologies before benchmarking (supporting both return values and in-place mutations returning `None`).
- **Symmetrically Interleaved Trials**: Even rounds execute `A -> B`; odd rounds execute `B -> A`, with GC paused during timed windows and inputs pre-cloned outside the timer.
- **Hypothesis Tests**:
  - **Welch's t-test**: Exact two-tailed $p$-value computed via the regularized incomplete beta function $I_{\nu / (\nu + t^2)}(\nu/2, 1/2)$ using modified Lentz continued fractions.
  - **Mann-Whitney U test**: Non-parametric rank-sum test with tie variance correction and continuity correction via `math.erfc`.
