<p align="center">
  <img src="assets/banner.svg" alt="scale-probe — Empirical Big-O, Adversarial Worst-Case and ReDoS Lab for AI Coding Agents" width="100%" />
</p>

<p align="center">
  <strong>English</strong> · <a href="README_zh.md">简体中文</a>
</p>

<p align="center">
  <a href="https://github.com/pengchengli456-dev/scale-probe/actions/workflows/ci.yml"><img src="https://github.com/pengchengli456-dev/scale-probe/actions/workflows/ci.yml/badge.svg" alt="CI Status" /></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-MIT-blue.svg" alt="MIT License" /></a>
  <img src="https://img.shields.io/badge/python-3.9%2B-3776ab.svg" alt="Python 3.9+" />
  <img src="https://img.shields.io/badge/dependencies-zero-10b981.svg" alt="Zero Dependencies" />
  <img src="https://img.shields.io/badge/spec-agentskills.io-818cf8.svg" alt="Agent Skills Open Spec" />
  <a href="https://www.agensi.io/skills/scale-probe-empirical-big-o-worst-case-redos-lab"><img src="https://img.shields.io/badge/Agensi.io-Free%20Skill-0ea5e9.svg" alt="Available Free on Agensi.io" /></a>
</p>

> **AI coding agents write code that passes every unit test at `N = 10` — and silently melts production at `N = 100,000`.**
>
> **`scale-probe`** is a **zero-dependency Agent Skill & CLI** that gives AI coding agents (Antigravity, Claude Code, Cursor, GitHub Copilot, Codex, Gemini CLI) a real computer-science complexity lab: empirical Time & Space Big-O curve fitting, 6-topology adversarial worst-case fuzzing, AST-powered ReDoS exploit proofs, and equivalence-verified A/B speedup benchmarks.

---

## Why `scale-probe`?

Most "Big-O skills" on GitHub are plain Markdown checklists that ask an LLM to *guess* time complexity by reading source code. LLMs routinely miss hidden linear lookups (`x in list`, `.includes()`, `List.contains()`), front-of-list shifts (`pop(0)`), average-vs-worst-case input cliffs, catastrophic regex backtracking, and "optimizations" that silently break edge cases.

**`scale-probe` never guesses — it measures, fuzzes, proves, and gates.**

| Capability | Prompt-Only Skill | **`scale-probe`** |
| :--- | :---: | :---: |
| Empirical Time & Space Big-O (`O(1)` → `O(2^N)`) via WLS + BIC | No | **Yes** (Python, Node.js, Any CLI) |
| **6-Topology Adversarial Worst-Case Fuzzer** (`random` vs `sorted`/`all_equal`/...) | No | **Yes** (catches hidden `O(N log N) → O(N²)` cliffs) |
| **Regex AST + 128-bit Charset ReDoS Proof** in timeout-guarded subprocess | No | **Yes** (auto-synthesizes minimal exploit!) |
| **Equivalence-Verified A/B Speedup Proof** (Welch t-test + Mann-Whitney U) | No | **Yes** (blocks broken refactors with exit code `3`) |
| Multi-language static complexity scanner (Python, JS/TS, Java, Go, Rust, C/C++) | Prose only | **Yes** (AST + structural + SARIF 2.1.0) |
| Interactive HTML Dashboard + CI `--max-complexity` Gate | No | **Yes** (100% zero external dependencies) |

<p align="center">
  <img src="assets/architecture.svg" alt="scale-probe 5-stage deterministic pipeline" width="100%" />
</p>

---

## Live Empirical Preview

<p align="center">
  <img src="assets/demo-report-preview.svg" alt="Real measured output from scale-probe" width="100%" />
</p>

### 1. Catch Average-Case vs. Adversarial Worst-Case Cliffs (`--adversarial`)

A classic naive quicksort looks great on random input (`O(N log N)`), then collapses to `O(N²)` on sorted or duplicate inputs. One command exposes it:

```bash
python skills/scale-probe/scripts/scale_probe.py profile \
  examples/quicksort_cliff.py:quicksort_naive_pivot --adversarial --sizes 64,128,256,512,1024
```

```text
=== scale-probe | Adversarial Worst-Case Probe: quicksort_cliff.py:quicksort_naive_pivot ===
Verdict: WORST-CASE CLIFF DETECTED: 'random' fits O(N log N) (alpha=1.17),
         but 'all_equal' degrades to O(N^2) (alpha=2.00) — 44.7x slower at N=1,024!

+--------------------+--------------+-------+----------------+-------------+--------------------+
| Topology           | Fitted Big-O | Alpha | Time @ N=1,024 | Proj @ 100K | Relative Cost      |
+--------------------+--------------+-------+----------------+-------------+--------------------+
| random             | O(N log N)   |  1.17 |      963.10 us |   148.03 ms | ------------------ |
| sorted             | O(N^2)       |  1.99 |       42.36 ms |     6.6 min | ################## |
| reverse            | O(N^2)       |  2.02 |       29.06 ms |     4.5 min | ############------ |
| all_equal << WORST | O(N^2)       |  2.00 |       43.02 ms |     6.6 min | ################## |
| pipe_organ         | O(N^2)       |  1.93 |        7.94 ms |     1.3 min | ###--------------- |
| sawtooth           | O(N^2)       |  1.45 |        3.11 ms |     32.23 s | #----------------- |
+--------------------+--------------+-------+----------------+-------------+--------------------+
```

Switch to 3-way randomized partitioning (`quicksort_hardened`) and enforce the CI gate:

```bash
python skills/scale-probe/scripts/scale_probe.py profile \
  examples/quicksort_cliff.py:quicksort_hardened --adversarial --max-complexity "O(N log N)"
# -> Verdict: Consistent scaling across 6 topologies (all_equal drops to O(N)!)
# -> Gate: BUDGET PASSED: measured O(N log N) is within limit O(N log N).
```

### 2. Regex AST ReDoS Detection + Sandboxed Exploit Proof (`redos --verify`)

`scale-probe` parses regular expressions into a typed AST with **128-bit ASCII charset bitmasks**, synthesizes a minimal adversarial attack string, and verifies the blowup inside a **timeout-guarded child subprocess**:

```bash
python skills/scale-probe/scripts/scale_probe.py redos examples/redos_traps.py --verify
```

```text
[1] Pattern : /^([a-zA-Z0-9]+)+@example\.com$/
    Risk    : CRITICAL  |  Worst-Case: O(2^N)  |  Rules: REDOS-001
    Exploit : '' + 'a' * k + '!'
    Verify  : [timed_out_blowup] CONFIRMED ReDoS: exceeded 0.85s hard timeout at k=25 (len=26)
    Timings : k=10:2.30 us, k=14:569.70 us, k=18:9.25 ms, k=22:149.76 ms, k=25:850.00 ms

[2] Pattern : /^(a|aa)+$/
    Risk    : CRITICAL  |  Worst-Case: O(2^N)  |  Rules: REDOS-002
    Exploit : '' + 'a' * k + '!'
    Verify  : [confirmed_exponential] CONFIRMED EXPONENTIAL ReDoS (O(1.62^N) [exponential]):
              16.20 us @ k=10 -> 62.74 ms @ k=28 (projected 20.16 s @ k=40)
```

*(Yes — it empirically recovered the exact golden-ratio Fibonacci backtracking base $1.62^N$ for `(a|aa)+$`!)*

### 3. Equivalence-Verified Interleaved A/B Speedup Proof (`compare`)

Before celebrating an optimization, `compare` asserts output equality across **11 edge + adversarial test cases** (blocking silent regressions like `dedupe_broken` with exit code `3`), runs symmetrically interleaved `A-B-A-B` trials, and computes exact **Welch's t-test** and **Mann-Whitney U** $p$-values:

```bash
python skills/scale-probe/scripts/scale_probe.py compare \
  --before examples/naive_dedupe.py:dedupe_slow \
  --after  examples/naive_dedupe.py:dedupe_fast \
  --sizes 64,128,256,512,1024,2048 \
  --html examples/sample-report.html
```

```text
Before      : naive_dedupe.py:dedupe_slow  (O(N^2))
After       : naive_dedupe.py:dedupe_fast  (O(N))
Equivalence : PASS (11 edge + adversarial cases matched)
Verdict     : VERIFIED SPEEDUP: 65.94x faster at N=2,048 (O(N^2) -> O(N), Welch p=2.50e-20).
Extrapolated: 41.8 min -> 70.49 ms at N=1,000,000 (35,596.7x speedup)
```

---

## Installation

`scale-probe` follows the open [Agent Skills Specification (`agentskills.io`)](https://agentskills.io/specification) and requires **Python 3.9+ with zero third-party packages**.

### GitHub CLI (`gh skill`) — Recommended

```bash
gh skill install pengchengli456-dev/scale-probe scale-probe
```

### Vercel Skills CLI (`npx skills`) — 70+ Agents (Cursor, Codex, Copilot, Claude Code, Antigravity, Cline)

```bash
npx skills add pengchengli456-dev/scale-probe
```

### Antigravity Native Plugin

```bash
agy plugin install https://github.com/pengchengli456-dev/scale-probe.git
```

### Claude Code Marketplace

```text
/plugin marketplace add https://github.com/pengchengli456-dev/scale-probe.git
/plugin install scale-probe@scale-probe-marketplace
```

### Agensi.io Marketplace (Free)

Install directly from the **[Scale Probe page on Agensi.io](https://www.agensi.io/skills/scale-probe-empirical-big-o-worst-case-redos-lab)** (free, 8-point security scanned, works across 30+ AI coding agents) or visit the [creator storefront](https://www.agensi.io/creators/pengchengli456-dev).

### Standalone CLI (No AI Agent Needed)

```bash
git clone https://github.com/pengchengli456-dev/scale-probe.git
cd scale-probe
python skills/scale-probe/scripts/scale_probe.py --help
```

---

## CLI Reference

| Command | What It Does | Example |
| :--- | :--- | :--- |
| `scan <path>` | Multi-language static complexity & ReDoS scanner (Python, JS/TS, Java, Go, Rust, C/C++) | `scale_probe.py scan src/ --verify-redos --format sarif --output report.sarif` |
| `profile <target>` | Empirical Time + Space Big-O profiler (`file.py:fn`, `file.js:fn`, or `--cmd "bin {n}"`) | `scale_probe.py profile app.py:rank --adversarial --max-complexity "O(N log N)"` |
| `compare` | Equivalence-verified interleaved A/B benchmark with Welch t-test & Mann-Whitney U | `scale_probe.py compare --before a.py:old --after b.py:new --html report.html` |
| `redos` | Regex AST analyzer & timeout-guarded subprocess PoC verifier | `scale_probe.py redos --pattern "^(a+)+$" --verify` |
| `audit <path>` | Combined static scan + ReDoS proof + optional target profile + HTML dashboard | `scale_probe.py audit src/ --target src/core.py:run --adversarial --html audit.html` |

### Supported Input Kinds (`--input-kind`)

`auto` (inspects type annotations & parameter names) · `list_int` · `list_str` · `string` · `dict` · `records` · `matrix` · `graph` · `int` · or bring your own domain payload generator via `--input-factory gen.py:make_input`.

### Supported Runtimes for `profile`

- **Python** (`module.py:func_name` or `module.py:ClassName.method`): wall-time + `tracemalloc` peak memory Big-O + 6 adversarial topologies.
- **Node.js** (`module.js:exportName`): nanosecond `process.hrtime.bigint()` scaling curves.
- **Any Language / Compiled Binary** (`--cmd "./target/release/my_bench {n}"`): benchmarks Rust, Go, C++, Java, or shell pipelines seamlessly!

---

## CI Complexity Budget Gate (GitHub Actions)

Drop [`scale-gate-example.yml`](.github/workflows/scale-gate-example.yml) into your repo to fail pull requests when complexity exceeds your budget (`exit 2`) or when a refactor breaks behavioral equivalence (`exit 3`):

```yaml
- name: Enforce O(N log N) worst-case budget
  run: |
    python skills/scale-probe/scripts/scale_probe.py profile src/search.py:rank \
      --adversarial \
      --max-complexity "O(N log N)" \
      --html scale-probe-report.html
```

---

## Project Structure

```text
scale-probe/
├── skills/scale-probe/
│   ├── SKILL.md                   # agentskills.io compliant skill definition
│   ├── references/
│   │   ├── methodology.md         # WLS + BIC, alpha, 128-bit Regex AST, Welch/MWU math
│   │   ├── anti-patterns.md       # Cross-language O(N^2)->O(N) & ReDoS remediation guide
│   │   └── ci-integration.md      # GitHub Actions & SARIF 2.1.0 setup
│   └── scripts/
│       ├── scale_probe.py         # Unified zero-dep CLI entrypoint
│       └── core/                  # models, distributions, profiler, scanner, redos, comparator, reporter
├── examples/                      # Runnable Python, Node.js, TS, Java, Go demos + sample-report.html
├── tests/                         # Comprehensive unittest suite (models, scanner, redos, profiler, compare, CLI)
├── plugin.json                    # Antigravity / universal agent plugin manifest
└── .claude-plugin/                # Claude Code plugin & marketplace manifests
```

---

## Running Tests

```bash
python -m unittest discover -s tests -v
```

---

## License

MIT © [pengchengli456-dev](https://github.com/pengchengli456-dev)

If `scale-probe` saved your production server from a hidden `O(N²)` cliff or ReDoS bomb, consider giving it a ⭐ on GitHub!
