# CI / Pre-Merge Complexity Budget Integration

Use `scale-probe` in GitHub Actions to block algorithmic regressions and ReDoS vulnerabilities before they reach production.

## Exit Code Contract

| Exit Code | Meaning |
| :---: | :--- |
| `0` | Passed all checks and budgets |
| `1` | CLI usage error or target execution failure |
| `2` | Complexity budget violated (`--max-complexity`), static severity threshold hit (`--fail-on`), or vulnerable regex (`--fail-on-vulnerable`) |
| `3` | A/B `compare` detected behavioral equivalence failure |

## Example GitHub Actions Workflow

```yaml
name: Scale & Complexity Gate
on: [pull_request]

jobs:
  scale-gate:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: actions/setup-python@v5
        with:
          python-version: "3.12"

      # 1. Static scan with SARIF upload to GitHub Security tab
      - name: Scan for complexity traps & ReDoS
        run: |
          python .agents/skills/scale-probe/scripts/scale_probe.py scan src/ \
            --verify-redos \
            --format sarif \
            --output scale-probe.sarif \
            --fail-on critical

      # 2. Enforce Big-O ceiling across all 6 adversarial topologies
      - name: Enforce O(N log N) budget on hot path
        run: |
          python .agents/skills/scale-probe/scripts/scale_probe.py profile src/ranker.py:rank_items \
            --adversarial \
            --max-complexity "O(N log N)" \
            --html scale-probe-report.html

      - name: Upload HTML Dashboard
        if: always()
        uses: actions/upload-artifact@v4
        with:
          name: scale-probe-report
          path: scale-probe-report.html
```

## PR Comment Markdown Generation

Generate compact Markdown directly for PR review comments:

```bash
python .agents/skills/scale-probe/scripts/scale_probe.py compare \
  --before old_impl.py:process \
  --after new_impl.py:process \
  --format markdown
```
