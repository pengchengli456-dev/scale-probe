---
name: scale-probe
description: >-
  Measure algorithmic Big-O time and memory complexity empirically, fuzz functions
  across 6 adversarial input topologies to catch worst-case complexity cliffs,
  detect and empirically verify ReDoS catastrophic regex backtracking, and prove
  optimizations with equivalence-checked interleaved A/B benchmarks. Use when
  auditing performance, checking Big-O scaling, optimizing slow functions,
  reviewing regexes for ReDoS, catching hidden O(N^2) loops or N+1 patterns, or
  verifying before/after speedups with statistical rigor.
license: MIT
compatibility: >-
  Python 3.9+ (zero external dependencies; optional Node.js for JS/TS runtime
  profiling and arbitrary CLI binaries via --cmd)
metadata:
  author: pengchengli456-dev
  version: "1.0.0"
  repository: https://github.com/pengchengli456-dev/scale-probe
---

# scale-probe — Empirical Big-O, Adversarial Worst-Case & ReDoS Lab

Never guess Big-O complexity from prose, and never claim an optimization is
faster without proving both **behavioral equivalence** and **statistical
significance**. Run the zero-dependency engine bundled in
[scripts/scale_probe.py](./scripts/scale_probe.py) to produce deterministic,
reproducible evidence.

> **Path Note:** Resolve `<skill-dir>` to the directory containing this
> `SKILL.md` file when running commands below.

## Core Workflow

Follow this 4-stage loop whenever auditing or optimizing code for scale:

### 1. Scan for Static Algorithmic Time Bombs & ReDoS

Run a static scan across Python (deep AST with container-type inference),
JS/TS, Java, Go, Rust, and C/C++:

```bash
python <skill-dir>/scripts/scale_probe.py scan <target_path> --verify-redos
```

- Use `--format markdown` for PR comments, `--format sarif --output report.sarif`
  for GitHub Code Scanning, or `--html report.html` for an interactive visual
  dashboard.
- For an individual regex pattern, run the dedicated AST + sandboxed PoC prover:

```bash
python <skill-dir>/scripts/scale_probe.py redos --pattern "<regex>" --verify
```

### 2. Empirically Measure Time & Space Big-O (and Worst-Case Cliffs)

Profile a Python function (`file.py:func`), Node.js export (`file.js:func`), or
any compiled binary/CLI (`--cmd "./bench {n}"`):

```bash
python <skill-dir>/scripts/scale_probe.py profile path/to/module.py:target_fn
```

To expose **average-case vs worst-case cliffs** (such as algorithms that run in
`O(N log N)` on random input but collapse to `O(N^2)` on `sorted`, `reverse`,
`all_equal`, `pipe_organ`, or `sawtooth` inputs), add `--adversarial`:

```bash
python <skill-dir>/scripts/scale_probe.py profile path/to/module.py:target_fn --adversarial
```

To enforce a complexity budget (exits with code `2` on violation):

```bash
python <skill-dir>/scripts/scale_probe.py profile path/to/module.py:target_fn --max-complexity "O(N log N)"
```

Useful profiling options:
- `--input-kind auto|list_int|list_str|string|dict|records|matrix|graph|int`
- `--input-factory path/to/gen.py:make_input` for domain-specific payloads
- `--sizes 64,128,256,512,1024,2048` to override the adaptive schedule
- `--html report.html` to emit a self-contained Linear + Log-Log SVG dashboard

### 3. Refactor Root Causes

Prioritize fixes by asymptotic impact first (`O(2^N)` -> `O(N^3)` -> `O(N^2)` ->
`O(N log N)` -> `O(N)`), then constant factors and peak memory. Consult
[references/anti-patterns.md](./references/anti-patterns.md) for cross-language
remediation patterns.

### 4. Prove the Fix with Equivalence-Verified Interleaved A/B Benchmarking

Before reporting any optimization as complete, run `compare`:

```bash
python <skill-dir>/scripts/scale_probe.py compare \
  --before path/to/module.py:old_fn \
  --after path/to/module.py:new_fn \
  --html speedup-report.html
```

**Mandatory Gates before claiming success:**
1. **Equivalence PASS**: `compare` exits `3` if outputs (or in-place mutations)
   diverge on any empty, singleton, random, or adversarial test case. Fix the
   correctness bug before celebrating speed.
2. **Statistical Significance**: Check Welch's t-test and Mann-Whitney U
   `p < 0.05` (interleaved A-B-A-B execution eliminates thermal/CPU drift).
3. **Worst-Case Check**: If the algorithm is input-sensitive (sorting, trees,
   hashing, partitioning), re-run `--adversarial` on the optimized function.

## References (Load On Demand)

- [references/methodology.md](./references/methodology.md) — Statistical Big-O
  classification (WLS + BIC + log-log alpha + `T(N)/N` disambiguator), 128-bit
  Regex AST ReDoS proofs, and Welch/Mann-Whitney math.
- [references/anti-patterns.md](./references/anti-patterns.md) — Idiomatic
  complexity & ReDoS fixes across Python, JS/TS, Java, Go, Rust, and C/C++.
- [references/ci-integration.md](./references/ci-integration.md) — Wiring
  complexity-budget gates and SARIF uploads into GitHub Actions.
