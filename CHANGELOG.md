# Changelog

All notable changes to `scale-probe` are documented in this file.
This project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html) and [Keep a Changelog](https://keepachangelog.com/en/1.1.0/).

## [1.0.1] - 2026-12-30

### Fixed
- Hardened `O(1)` vs high-order polynomial guards against single-point shared-VM preemption spikes on sub-microsecond microbenchmarks.
- Increased read-only microbenchmark batch ceiling (`25,000` iterations) for rock-solid sub-microsecond timer precision.
- Strengthened `O(N^2)` vs `O(N^2 log N)` quotient disambiguation so L1-to-L2 cache drift on quadratic code no longer causes false `O(N^2 log N)` classifications.

## [1.0.0] - 2026-12-30

### Added
- **Agent Skill (`skills/scale-probe/SKILL.md`)** compliant with the `agentskills.io` open specification, `gh skill install`, `npx skills add`, Antigravity plugins, and Claude Code plugin marketplaces.
- **Empirical Big-O Profiler (`profile`)**: Adaptive time-budgeted runtime & peak memory (`tracemalloc`) profiling across geometric input sizes for Python callables, Node.js functions, and arbitrary CLI commands.
- **Statistical Complexity Classifier**: Relative-error weighted least squares + BIC model selection across 8 asymptotic classes (`O(1)` through `O(2^N)`), log-log power-law exponent ($\alpha$), $T(N)/N$-vs-$\ln N$ disambiguation, and SLA cliff extrapolation.
- **Adversarial Worst-Case Input Fuzzer (`--adversarial`)**: Automatically probes 6 input topologies (`random`, `sorted`, `reverse`, `all_equal`, `pipe_organ`, `sawtooth`) to uncover hidden average-vs-worst-case complexity cliffs (e.g., `O(N log N)` → `O(N²)`).
- **Multi-Language Static Complexity Scanner (`scan`)**: Deep Python AST analysis + structural scanners for JavaScript/TypeScript, Java, Go, Rust, and C/C++ covering nested loops, hidden linear lookups in loops, quadratic string/array concatenation, front-of-list shifts, sorting/regex compilation inside loops, and unmemoized branching recursion.
- **ReDoS Static AST Analyzer & Empirical PoC Verifier (`redos`)**: Recursive-descent regex parser with 128-bit ASCII charset bitmask overlap detection, automatic adversarial exploit synthesis, and timeout-guarded subprocess verification.
- **Equivalence-Verified A/B Speedup Prover (`compare`)**: Behavioral equivalence verification across edge and random inputs, interleaved A/B execution, Welch's t-test (exact Student-t CDF via regularized incomplete beta), Mann-Whitney U test, and extrapolated speedup projections.
- **Multi-Format Reporters**: ASCII terminal charts & sparklines, Markdown PR summaries, JSON, SARIF 2.1.0 (GitHub Code Scanning compatible), and self-contained interactive HTML dashboards.
- **CI Complexity Budget Gate (`--max-complexity`)**: Non-zero exit code when empirical or worst-case complexity breaches a declared asymptotic budget.
