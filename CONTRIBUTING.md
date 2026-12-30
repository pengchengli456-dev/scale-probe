# Contributing to `scale-probe`

Thank you for your interest in improving `scale-probe`!

## Guiding Principles

- **Zero external dependencies** in `skills/scale-probe/scripts/` — pure Python 3.9+ stdlib only, so the skill works immediately after `gh skill install` or `npx skills add` on any machine.
- **Deterministic & evidence-backed** — prefer mathematical rigor (WLS + BIC, statistical hypothesis testing, AST analysis, sandboxed empirical PoCs) over heuristics that guess.
- **Cross-platform** — test on Windows, macOS, and Linux (GitHub Actions CI verifies all three).

## Development Setup

```bash
git clone https://github.com/pengchengli456-dev/scale-probe.git
cd scale-probe
python -m unittest discover -s tests -v
```

## Validating the Skill Specification

If you have GitHub CLI (`gh >= 2.90`) installed:

```bash
gh skill publish --dry-run
```

## Ideas for Contributions

- Additional static AST/structural anti-pattern detectors (e.g., Ruby, PHP, C#, Kotlin, SQL query-in-loop patterns)
- New adversarial input topologies (e.g., hash-collision strings, skewed graph topologies, worst-case regex engines)
- Additional runtime harnesses (Go `go test -bench`, Rust `cargo bench`, Java JMH bridge)
- Improved HTML report visualizations and SARIF metadata

## Pull Request Checklist

- [ ] Zero third-party imports added under `skills/scale-probe/scripts/`
- [ ] Unit tests added or updated under `tests/`
- [ ] `python -m unittest discover -s tests -v` passes with 0 failures
- [ ] `SKILL.md` remains concise and compliant with `agentskills.io`
