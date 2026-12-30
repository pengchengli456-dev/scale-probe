"""Multi-format reporters: ASCII terminal charts, Markdown, JSON, SARIF 2.1.0, and Interactive HTML Dashboard.

Zero external dependencies: HTML dashboard is 100% self-contained with inline CSS, inline SVG charts
(Linear & Log-Log interactive toggle!), and zero CDN calls.
"""

from __future__ import annotations

import html
import json
import math
from typing import Any, Dict, List, Optional, Sequence, Tuple

from . import __version__
from .comparator import CompareResult
from .models import ComplexityAnalysis, format_bytes, format_duration
from .profiler import AdversarialResult, ProfileResult
from .redos import RedosReport
from .scanner import ScanFinding, ScanSummary


# ---------------------------------------------------------------------------
# ASCII Bar & Sparkline Renderers (Cross-platform Windows/Unix safe)
# ---------------------------------------------------------------------------

def _ascii_bar(ratio: float, width: int = 24) -> str:
    clamped = max(0.0, min(1.0, ratio))
    filled = int(round(clamped * width))
    return "#" * filled + "-" * (width - filled)


def _table(headers: Sequence[str], rows: Sequence[Sequence[str]], align_right: Sequence[bool] = ()) -> str:
    widths = [len(h) for h in headers]
    for row in rows:
        for i, cell in enumerate(row):
            widths[i] = max(widths[i], len(cell))
    sep = "+-" + "-+-".join("-" * w for w in widths) + "-+"

    def _fmt_row(cells: Sequence[str]) -> str:
        parts = []
        for i, c in enumerate(cells):
            right = align_right[i] if i < len(align_right) else False
            parts.append(c.rjust(widths[i]) if right else c.ljust(widths[i]))
        return "| " + " | ".join(parts) + " |"

    lines = [sep, _fmt_row(headers), sep]
    for row in rows:
        lines.append(_fmt_row(row))
    lines.append(sep)
    return "\n".join(lines)


# ---------------------------------------------------------------------------
# Text / Terminal Renderers
# ---------------------------------------------------------------------------

def render_profile_text(result: ProfileResult, budget_msg: Optional[str] = None) -> str:
    ta = result.time_analysis
    sa = result.space_analysis
    lines: List[str] = []
    lines.append(f"=== scale-probe | Empirical Big-O Profile: {result.target} ===")
    lines.append(
        f"Runtime: {result.runtime} | Input: {result.input_kind} ({result.topology}) | Points: {len(result.samples)}"
    )
    lines.append("")
    lines.append(
        f"  TIME COMPLEXITY : {ta.display_label}  (alpha={ta.empirical_alpha:.2f}, R^2={ta.r_squared:.4f}, "
        f"relRMSE={ta.rel_rmse:.3f}, confidence={ta.confidence})"
    )
    if ta.doubling_ratio is not None:
        lines.append(f"  DOUBLING RATIO  : {ta.doubling_ratio:.2f}x per 2x input  (1x=O(1), 2x=O(N), 4x=O(N^2), 8x=O(N^3))")
    if sa is not None:
        lines.append(
            f"  SPACE COMPLEXITY: {sa.display_label}  (alpha={sa.empirical_alpha:.2f}, R^2={sa.r_squared:.4f})"
        )
    if ta.max_n_sla_100ms is not None:
        lines.append(
            f"  SLA HEADROOM    : <=100ms up to N={ta.max_n_sla_100ms:,} | <=1s up to N={ta.max_n_sla_1s:,}"
        )
    if budget_msg:
        lines.append(f"  COMPLEXITY GATE : {budget_msg}")
    lines.append("")

    max_t = max(s.median_s for s in result.samples) or 1e-12
    rows = []
    for s in result.samples:
        bar = _ascii_bar(s.median_s / max_t, width=22)
        mem = format_bytes(s.peak_bytes) if s.peak_bytes is not None else "-"
        rows.append([f"{s.n:,}", format_duration(s.median_s), format_duration(s.iqr_s), mem, bar])
    lines.append(_table(["N", "Median Time", "IQR", "Peak Mem", "Scaling Curve"], rows, (True, True, True, True, False)))

    lines.append("")
    lines.append("Extrapolated Production Cliff:")
    proj_rows = [
        [f"{n:,}", format_duration(ta.projections[n]), format_bytes(sa.projections[n]) if sa else "-"]
        for n in (1_000, 10_000, 100_000, 1_000_000)
    ]
    lines.append(_table(["Projected N", "Est. Wall Time", "Est. Peak Memory"], proj_rows, (True, True, True)))

    if result.stopped_early_reason:
        lines.append(f"\nNote: {result.stopped_early_reason}")
    for note in ta.notes:
        lines.append(f"Note: {note}")
    return "\n".join(lines)


def render_adversarial_text(result: AdversarialResult, budget_msg: Optional[str] = None) -> str:
    lines: List[str] = []
    lines.append(f"=== scale-probe | Adversarial Worst-Case Probe: {result.target} ===")
    lines.append(f"Input kind: {result.input_kind} | Topologies tested: {len(result.profiles)}")
    lines.append(f"Verdict: {result.cliff_summary}")
    if budget_msg:
        lines.append(f"Gate   : {budget_msg}")
    lines.append("")

    def _t_common(p: ProfileResult) -> float:
        for s in p.samples:
            if s.n == result.common_n:
                return s.median_s
        return p.time_analysis.fits[0].predict(float(result.common_n))

    max_t = max(_t_common(p) for p in result.profiles.values()) or 1e-12
    rows = []
    for topo, prof in result.profiles.items():
        ta = prof.time_analysis
        tc = _t_common(prof)
        marker = " << WORST" if topo == result.worst_topology else ""
        rows.append(
            [
                topo + marker,
                ta.display_label,
                f"{ta.empirical_alpha:.2f}",
                format_duration(tc),
                format_duration(ta.projections[100_000]),
                _ascii_bar(tc / max_t, width=18),
            ]
        )
    lines.append(
        _table(
            ["Topology", "Fitted Big-O", "Alpha", f"Time @ N={result.common_n:,}", "Proj @ 100K", "Relative Cost"],
            rows,
            (False, False, True, True, True, False),
        )
    )
    return "\n".join(lines)


def render_compare_text(result: CompareResult) -> str:
    lines: List[str] = []
    lines.append(f"=== scale-probe | Equivalence-Verified A/B Proof ===")
    lines.append(f"Before: {result.before_target}  ({result.before_profile.time_analysis.display_label})")
    lines.append(f"After : {result.after_target}  ({result.after_profile.time_analysis.display_label})")
    eq_status = (
        f"PASS ({result.equivalence.cases_run} edge + adversarial cases matched)"
        if result.equivalence.passed
        else f"FAIL ({result.equivalence.failure_case})"
    )
    if not result.equivalence.checked:
        eq_status = "SKIPPED"
    lines.append(f"Equivalence : {eq_status}")
    lines.append(f"Verdict     : {result.verdict}")
    lines.append(
        f"Statistics  : Welch t={result.welch_t['t_stat']:.2f} (p={result.welch_t['p_value']:.2e}) | "
        f"Mann-Whitney p={result.mann_whitney['p_value']:.2e}"
    )
    if result.memory_ratio is not None:
        lines.append(f"Peak Memory : {result.memory_ratio:.2f}x of baseline at N={result.largest_common_n:,}")
    lines.append("")

    rows = []
    for sa, sb in zip(result.before_profile.samples, result.after_profile.samples):
        sp = sa.median_s / max(sb.median_s, 1e-12)
        rows.append(
            [
                f"{sa.n:,}",
                format_duration(sa.median_s),
                format_duration(sb.median_s),
                f"{sp:.2f}x",
                format_bytes(sa.peak_bytes),
                format_bytes(sb.peak_bytes),
            ]
        )
    lines.append(
        _table(
            ["N", "Before", "After", "Speedup", "Before Mem", "After Mem"],
            rows,
            (True, True, True, True, True, True),
        )
    )

    lines.append("")
    lines.append("Extrapolated Impact:")
    p_rows = []
    for n in (1_000, 10_000, 100_000, 1_000_000):
        pa = result.before_profile.time_analysis.projections[n]
        pb = result.after_profile.time_analysis.projections[n]
        sp = result.extrapolated_speedups.get(n)
        sp_str = "inf" if (sp is not None and not math.isfinite(sp)) else (f"{sp:,.1f}x" if sp else "-")
        p_rows.append([f"{n:,}", format_duration(pa), format_duration(pb), sp_str])
    lines.append(_table(["Projected N", "Before", "After", "Projected Speedup"], p_rows, (True, True, True, True)))
    return "\n".join(lines)


def render_scan_text(summary: ScanSummary) -> str:
    c = summary.counts_by_severity
    lines: List[str] = []
    lines.append("=== scale-probe | Static Algorithmic Time-Bomb & ReDoS Scan ===")
    lang_str = ", ".join(f"{k}:{v}" for k, v in sorted(summary.languages.items())) or "none"
    lines.append(f"Files scanned: {summary.scanned_files} ({lang_str})")
    lines.append(
        f"Findings: {len(summary.findings)} total "
        f"[CRITICAL: {c['critical']} | HIGH: {c['high']} | MEDIUM: {c['medium']} | LOW: {c['low']}]"
    )
    if not summary.findings:
        lines.append("\nNo algorithmic complexity traps or ReDoS vulnerabilities detected.")
        return "\n".join(lines)

    lines.append("")
    rows = []
    for f in summary.findings:
        rows.append([f.severity.upper(), f.rule_id, f.estimated_complexity, f"{f.file}:{f.line}", f.title])
    lines.append(_table(["Severity", "Rule", "Est. Big-O", "Location", "Finding"], rows))

    lines.append("\nDetailed Findings & Remediations:")
    for idx, f in enumerate(summary.findings, 1):
        lines.append(f"\n[{idx}] [{f.severity.upper()}] {f.rule_id} ({f.estimated_complexity}) - {f.file}:{f.line} in `{f.function}`")
        lines.append(f"    Title  : {f.title}")
        if f.snippet:
            lines.append(f"    Code   : {f.snippet}")
        lines.append(f"    Why    : {f.explanation}")
        lines.append(f"    Fix    : {f.remediation}")
        if f.redos_report and f.redos_report.verification:
            lines.append(f"    PoC    : {f.redos_report.verification.notes}")
            if f.redos_report.verification.exploit_preview:
                lines.append(f"    Payload: {f.redos_report.verification.exploit_preview}")
    return "\n".join(lines)


def render_redos_text(reports: Sequence[RedosReport]) -> str:
    lines: List[str] = ["=== scale-probe | Regex AST ReDoS Analyzer ==="]
    for idx, r in enumerate(reports, 1):
        lines.append(f"\n[{idx}] Pattern : /{r.pattern}/")
        lines.append(f"    Risk    : {r.risk_level.upper()}  |  Worst-Case: {r.worst_case_class}")
        if r.rule_ids:
            lines.append(f"    Rules   : {', '.join(r.rule_ids)}")
        for reason in r.reasons:
            lines.append(f"    Reason  : {reason}")
        if r.vulnerable:
            lines.append(f"    Exploit : {r.attack_prefix!r} + {r.attack_pump!r} * k + {r.attack_suffix!r}")
        for rem in r.remediations:
            lines.append(f"    Fix     : {rem}")
        if r.verification:
            lines.append(f"    Verify  : [{r.verification.status}] {r.verification.notes}")
            if r.verification.samples:
                pts = ", ".join(f"k={k}:{format_duration(t)}" for k, t in r.verification.samples)
                lines.append(f"    Timings : {pts}")
    return "\n".join(lines)


# ---------------------------------------------------------------------------
# Markdown Renderers (PR Comments & Agent Briefings)
# ---------------------------------------------------------------------------

def render_profile_markdown(result: ProfileResult, budget_msg: Optional[str] = None) -> str:
    ta = result.time_analysis
    sa = result.space_analysis
    out = [
        f"## `scale-probe` Empirical Profile: `{result.target}`",
        "",
        f"- **Time Complexity:** `{ta.display_label}` (`alpha = {ta.empirical_alpha:.2f}`, `R^2 = {ta.r_squared:.4f}`, confidence: **{ta.confidence}**)",
    ]
    if sa:
        out.append(f"- **Space Complexity:** `{sa.display_label}` (`alpha = {sa.empirical_alpha:.2f}`, `R^2 = {sa.r_squared:.4f}`)")
    if ta.max_n_sla_100ms is not None:
        out.append(f"- **SLA Headroom:** `<=100ms` up to `N = {ta.max_n_sla_100ms:,}` | `<=1s` up to `N = {ta.max_n_sla_1s:,}`")
    if budget_msg:
        out.append(f"- **Complexity Gate:** {budget_msg}")
    out.extend(
        [
            "",
            "| N | Median Time | IQR | Peak Memory |",
            "|---:|---:|---:|---:|",
        ]
    )
    for s in result.samples:
        mem = format_bytes(s.peak_bytes) if s.peak_bytes is not None else "-"
        out.append(f"| {s.n:,} | {format_duration(s.median_s)} | {format_duration(s.iqr_s)} | {mem} |")
    out.extend(
        [
            "",
            "### Projected Production Cliff",
            "",
            "| Projected N | Est. Wall Time | Est. Peak Memory |",
            "|---:|---:|---:|",
        ]
    )
    for n in (1_000, 10_000, 100_000, 1_000_000):
        out.append(
            f"| {n:,} | {format_duration(ta.projections[n])} | {format_bytes(sa.projections[n]) if sa else '-'} |"
        )
    return "\n".join(out)


def render_adversarial_markdown(result: AdversarialResult, budget_msg: Optional[str] = None) -> str:
    out = [
        f"## `scale-probe` Adversarial Worst-Case Probe: `{result.target}`",
        "",
        f"> **{result.cliff_summary}**",
        "",
    ]
    if budget_msg:
        out.append(f"- **Gate:** {budget_msg}\n")
    out.extend(
        [
            f"| Topology | Fitted Big-O | Alpha | Time @ N={result.common_n:,} | Projected @ 100K |",
            "|---|---|---:|---:|---:|",
        ]
    )
    for topo, prof in result.profiles.items():
        ta = prof.time_analysis
        tc = next((s.median_s for s in prof.samples if s.n == result.common_n), ta.fits[0].predict(float(result.common_n)))
        badge = " **(WORST)**" if topo == result.worst_topology else ""
        out.append(
            f"| `{topo}`{badge} | `{ta.display_label}` | {ta.empirical_alpha:.2f} | {format_duration(tc)} | {format_duration(ta.projections[100_000])} |"
        )
    return "\n".join(out)


def render_compare_markdown(result: CompareResult) -> str:
    eq = (
        f"PASS ({result.equivalence.cases_run} cases)"
        if result.equivalence.passed
        else f"FAIL (`{result.equivalence.failure_case}`)"
    )
    out = [
        "## `scale-probe` Equivalence-Verified A/B Speedup Proof",
        "",
        f"- **Before:** `{result.before_target}` -> `{result.before_profile.time_analysis.display_label}`",
        f"- **After:** `{result.after_target}` -> `{result.after_profile.time_analysis.display_label}`",
        f"- **Equivalence Check:** {eq}",
        f"- **Verdict:** {result.verdict}",
        f"- **Significance:** Welch `p = {result.welch_t['p_value']:.2e}` | Mann-Whitney `p = {result.mann_whitney['p_value']:.2e}`",
        "",
        "| N | Before | After | Speedup |",
        "|---:|---:|---:|---:|",
    ]
    for sa, sb in zip(result.before_profile.samples, result.after_profile.samples):
        out.append(
            f"| {sa.n:,} | {format_duration(sa.median_s)} | {format_duration(sb.median_s)} | **{sa.median_s / max(sb.median_s, 1e-12):.2f}x** |"
        )
    return "\n".join(out)


def render_scan_markdown(summary: ScanSummary) -> str:
    c = summary.counts_by_severity
    out = [
        "## `scale-probe` Static Complexity & ReDoS Scan",
        "",
        f"- **Files scanned:** {summary.scanned_files}",
        f"- **Findings:** {len(summary.findings)} (Critical: {c['critical']}, High: {c['high']}, Medium: {c['medium']}, Low: {c['low']})",
        "",
    ]
    if not summary.findings:
        out.append("No algorithmic scaling traps or ReDoS vulnerabilities found.")
        return "\n".join(out)
    out.extend(
        [
            "| Severity | Rule | Est. Big-O | Location | Issue | Remediation |",
            "|---|---|---|---|---|---|",
        ]
    )
    for f in summary.findings:
        out.append(
            f"| **{f.severity.upper()}** | `{f.rule_id}` | `{f.estimated_complexity}` | `{f.file}:{f.line}` | {f.title} | {f.remediation} |"
        )
    return "\n".join(out)


# ---------------------------------------------------------------------------
# SARIF 2.1.0 Renderer (GitHub Code Scanning Native!)
# ---------------------------------------------------------------------------

def render_scan_sarif(summary: ScanSummary) -> str:
    level_map = {"critical": "error", "high": "error", "medium": "warning", "low": "note"}
    rules_seen: Dict[str, Dict[str, Any]] = {}
    results: List[Dict[str, Any]] = []

    for f in summary.findings:
        if f.rule_id not in rules_seen:
            rules_seen[f.rule_id] = {
                "id": f.rule_id,
                "name": f.rule_id,
                "shortDescription": {"text": f.title},
                "fullDescription": {"text": f.explanation},
                "help": {"text": f.remediation},
                "properties": {"tags": ["performance", "complexity", f.estimated_complexity]},
            }
        results.append(
            {
                "ruleId": f.rule_id,
                "level": level_map.get(f.severity, "warning"),
                "message": {"text": f"{f.title} ({f.estimated_complexity}). {f.explanation} Fix: {f.remediation}"},
                "locations": [
                    {
                        "physicalLocation": {
                            "artifactLocation": {"uri": f.file.replace("\\", "/")},
                            "region": {"startLine": max(1, f.line)},
                        }
                    }
                ],
            }
        )

    sarif = {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "scale-probe",
                        "version": __version__,
                        "informationUri": "https://github.com/pengchengli456-dev/scale-probe",
                        "rules": list(rules_seen.values()),
                    }
                },
                "results": results,
            }
        ],
    }
    return json.dumps(sarif, indent=2)


# ---------------------------------------------------------------------------
# Self-Contained Interactive HTML Dashboard (Zero External Dependencies)
# ---------------------------------------------------------------------------

def _svg_line_chart(
    series: Sequence[Tuple[str, str, Sequence[Tuple[float, float]]]],
    *,
    title: str,
    y_label: str,
    log_scale: bool = False,
    width: int = 680,
    height: int = 290,
) -> str:
    """Render a crisp inline SVG scaling curve chart (linear or log-log)."""
    pad_l, pad_r, pad_t, pad_b = 72, 24, 34, 44
    plot_w = width - pad_l - pad_r
    plot_h = height - pad_t - pad_b

    all_pts = [(x, y) for _, _, pts in series for x, y in pts if x > 0 and y >= 0]
    if not all_pts:
        return "<p class='muted'>No chart data available.</p>"

    def _tx(x: float) -> float:
        return math.log10(max(x, 1e-12)) if log_scale else x

    def _ty(y: float) -> float:
        return math.log10(max(y, 1e-9)) if log_scale else y

    xs = [_tx(x) for x, _ in all_pts]
    ys = [_ty(y) for _, y in all_pts]
    min_x, max_x = min(xs), max(xs)
    min_y, max_y = (min(ys), max(ys)) if log_scale else (0.0, max(ys))
    if max_x <= min_x:
        max_x = min_x + 1.0
    if max_y <= min_y:
        max_y = min_y + 1.0

    def _px(x: float) -> float:
        return pad_l + ((_tx(x) - min_x) / (max_x - min_x)) * plot_w

    def _py(y: float) -> float:
        return pad_t + plot_h - ((_ty(y) - min_y) / (max_y - min_y)) * plot_h

    svg: List[str] = [
        f'<svg viewBox="0 0 {width} {height}" class="chart-svg" role="img" aria-label="{html.escape(title)}">',
        f'<text x="{pad_l}" y="20" class="chart-title">{html.escape(title)}</text>',
    ]

    # Grid lines (5 horizontal)
    for i in range(5):
        frac = i / 4.0
        gy = pad_t + plot_h - frac * plot_h
        val = min_y + frac * (max_y - min_y)
        display_y = format_duration(10 ** val) if (log_scale and "Time" in y_label) else (
            format_duration(val) if "Time" in y_label else format_bytes(10 ** val if log_scale else val)
        )
        svg.append(f'<line x1="{pad_l}" y1="{gy:.1f}" x2="{width - pad_r}" y2="{gy:.1f}" class="grid-line"/>')
        svg.append(f'<text x="{pad_l - 8}" y="{gy + 4:.1f}" text-anchor="end" class="axis-label">{html.escape(display_y)}</text>')

    # X axis ticks from first series
    ref_xs = sorted({x for _, _, pts in series for x, _ in pts})
    step = max(1, len(ref_xs) // 6)
    for idx in range(0, len(ref_xs), step):
        xv = ref_xs[idx]
        gx = _px(xv)
        svg.append(f'<line x1="{gx:.1f}" y1="{pad_t}" x2="{gx:.1f}" y2="{pad_t + plot_h}" class="grid-line"/>')
        svg.append(f'<text x="{gx:.1f}" y="{height - 14}" text-anchor="middle" class="axis-label">{int(xv):,}</text>')

    # Plot series
    for name, color, pts in series:
        clean_pts = sorted(pts, key=lambda p: p[0])
        if not clean_pts:
            continue
        poly = " ".join(f"{_px(x):.1f},{_py(y):.1f}" for x, y in clean_pts)
        svg.append(f'<polyline fill="none" stroke="{color}" stroke-width="2.6" points="{poly}"/>')
        for x, y in clean_pts:
            cx, cy = _px(x), _py(y)
            tip = f"{name}: N={int(x):,}, {format_duration(y) if 'Time' in y_label else format_bytes(y)}"
            svg.append(f'<circle cx="{cx:.1f}" cy="{cy:.1f}" r="4.2" fill="{color}"><title>{html.escape(tip)}</title></circle>')

    # Legend
    lx = width - pad_r - 10
    for idx, (name, color, _) in enumerate(reversed(series)):
        y_leg = 18 + idx * 16
        svg.append(f'<rect x="{lx - 135}" y="{y_leg - 9}" width="10" height="10" rx="2" fill="{color}"/>')
        svg.append(f'<text x="{lx - 120}" y="{y_leg}" class="legend-label">{html.escape(name[:22])}</text>')

    svg.append("</svg>")
    return "\n".join(svg)


def render_html_dashboard(
    *,
    title: str = "scale-probe Report",
    profile: Optional[ProfileResult] = None,
    adversarial: Optional[AdversarialResult] = None,
    compare: Optional[CompareResult] = None,
    scan: Optional[ScanSummary] = None,
    redos_reports: Optional[Sequence[RedosReport]] = None,
) -> str:
    """Generate a polished, self-contained interactive HTML report (zero external CDN/JS)."""
    sections: List[str] = []

    if compare is not None:
        eq_cls = "badge-ok" if compare.equivalence.passed else "badge-crit"
        eq_txt = f"EQUIVALENT ({compare.equivalence.cases_run} cases)" if compare.equivalence.passed else f"MISMATCH: {compare.equivalence.failure_case}"
        sp_100k = compare.extrapolated_speedups.get(100_000)
        sp_100k_txt = "inf" if (sp_100k is not None and not math.isfinite(sp_100k)) else (f"{sp_100k:,.1f}x" if sp_100k else "-")
        lin_svg = _svg_line_chart(
            [
                (f"Before ({compare.before_profile.time_analysis.display_label})", "#f43f5e", [(s.n, s.median_s) for s in compare.before_profile.samples]),
                (f"After ({compare.after_profile.time_analysis.display_label})", "#10b981", [(s.n, s.median_s) for s in compare.after_profile.samples]),
            ],
            title="A/B Scaling Curve — Linear Scale (Time vs N)",
            y_label="Time",
            log_scale=False,
        )
        log_svg = _svg_line_chart(
            [
                (f"Before ({compare.before_profile.time_analysis.display_label})", "#f43f5e", [(s.n, s.median_s) for s in compare.before_profile.samples]),
                (f"After ({compare.after_profile.time_analysis.display_label})", "#10b981", [(s.n, s.median_s) for s in compare.after_profile.samples]),
            ],
            title="A/B Scaling Curve — Log-Log Scale (Slope = Big-O Exponent)",
            y_label="Time",
            log_scale=True,
        )
        sections.append(
            f"""
        <section class="card">
          <div class="card-header">
            <h2>Equivalence-Verified A/B Speedup Proof</h2>
            <span class="badge {eq_cls}">{html.escape(eq_txt)}</span>
          </div>
          <p class="verdict">{html.escape(compare.verdict)}</p>
          <div class="kpi-grid">
            <div class="kpi"><div class="kpi-label">Before Big-O</div><div class="kpi-val danger">{html.escape(compare.before_profile.time_analysis.display_label)}</div></div>
            <div class="kpi"><div class="kpi-label">After Big-O</div><div class="kpi-val ok">{html.escape(compare.after_profile.time_analysis.display_label)}</div></div>
            <div class="kpi"><div class="kpi-label">Measured Speedup (N={compare.largest_common_n:,})</div><div class="kpi-val accent">{compare.measured_speedup:.2f}x</div></div>
            <div class="kpi"><div class="kpi-label">Projected @ N=100,000</div><div class="kpi-val ok">{html.escape(sp_100k_txt)}</div></div>
            <div class="kpi"><div class="kpi-label">Welch p-value</div><div class="kpi-val">{compare.welch_t['p_value']:.2e}</div></div>
          </div>
          <div class="chart-toggle">
            <button class="btn active" onclick="toggleScale(this,'ab-lin','ab-log')">Linear Scale</button>
            <button class="btn" onclick="toggleScale(this,'ab-log','ab-lin')">Log-Log Scale</button>
          </div>
          <div id="ab-lin">{lin_svg}</div>
          <div id="ab-log" style="display:none">{log_svg}</div>
        </section>
        """
        )

    if profile is not None:
        ta = profile.time_analysis
        sa = profile.space_analysis
        lin_svg = _svg_line_chart(
            [
                ("Measured Median", "#38bdf8", [(s.n, s.median_s) for s in profile.samples]),
                (f"Fitted {ta.display_label}", "#f59e0b", [(s.n, ta.fits[0].predict(float(s.n))) for s in profile.samples]),
            ],
            title=f"Empirical Runtime Scaling — {profile.target} (Linear)",
            y_label="Time",
            log_scale=False,
        )
        log_svg = _svg_line_chart(
            [
                ("Measured Median", "#38bdf8", [(s.n, s.median_s) for s in profile.samples]),
                (f"Fitted {ta.display_label}", "#f59e0b", [(s.n, ta.fits[0].predict(float(s.n))) for s in profile.samples]),
            ],
            title=f"Empirical Runtime Scaling — {profile.target} (Log-Log)",
            y_label="Time",
            log_scale=True,
        )
        mem_html = ""
        if sa is not None and any(s.peak_bytes for s in profile.samples):
            mem_svg = _svg_line_chart(
                [("Peak Traced Heap", "#a78bfa", [(s.n, float(s.peak_bytes or 0)) for s in profile.samples])],
                title=f"Peak Heap Memory Scaling — {sa.display_label}",
                y_label="Memory",
                log_scale=False,
            )
            mem_html = f'<div style="margin-top:16px">{mem_svg}</div>'
        proj_rows = "".join(
            f"<tr><td>{n:,}</td><td><strong>{html.escape(format_duration(ta.projections[n]))}</strong></td>"
            f"<td>{html.escape(format_bytes(sa.projections[n]) if sa else '-')}</td></tr>"
            for n in (1_000, 10_000, 100_000, 1_000_000)
        )
        max_sla_txt = f"{ta.max_n_sla_100ms:,}" if ta.max_n_sla_100ms is not None else "n/a"
        sections.append(
            f"""
        <section class="card">
          <div class="card-header">
            <h2>Empirical Big-O Profile: <code>{html.escape(profile.target)}</code></h2>
            <span class="badge badge-accent">{html.escape(ta.display_label)}</span>
          </div>
          <div class="kpi-grid">
            <div class="kpi"><div class="kpi-label">Time Complexity</div><div class="kpi-val accent">{html.escape(ta.display_label)}</div></div>
            <div class="kpi"><div class="kpi-label">Power-Law Alpha</div><div class="kpi-val">{ta.empirical_alpha:.2f}</div></div>
            <div class="kpi"><div class="kpi-label">Fit R^2</div><div class="kpi-val">{ta.r_squared:.4f}</div></div>
            <div class="kpi"><div class="kpi-label">Space Complexity</div><div class="kpi-val">{html.escape(sa.display_label if sa else 'n/a')}</div></div>
            <div class="kpi"><div class="kpi-label">Max N (&lt;=100ms SLA)</div><div class="kpi-val">{max_sla_txt}</div></div>
          </div>
          <div class="chart-toggle">
            <button class="btn active" onclick="toggleScale(this,'prof-lin','prof-log')">Linear Scale</button>
            <button class="btn" onclick="toggleScale(this,'prof-log','prof-lin')">Log-Log Scale</button>
          </div>
          <div id="prof-lin">{lin_svg}</div>
          <div id="prof-log" style="display:none">{log_svg}</div>
          {mem_html}
          <h3>Production Cliff Extrapolation</h3>
          <table><thead><tr><th>Projected N</th><th>Estimated Wall Time</th><th>Estimated Peak Memory</th></tr></thead><tbody>{proj_rows}</tbody></table>
        </section>
        """
        )

    if adversarial is not None:
        palette = ["#38bdf8", "#f43f5e", "#f59e0b", "#a78bfa", "#10b981", "#ec4899"]
        adv_series = [
            (f"{topo} ({p.time_analysis.display_label})", palette[i % len(palette)], [(s.n, s.median_s) for s in p.samples])
            for i, (topo, p) in enumerate(adversarial.profiles.items())
        ]
        adv_svg = _svg_line_chart(
            adv_series,
            title=f"Adversarial Topology Stress Matrix — {adversarial.target}",
            y_label="Time",
            log_scale=False,
        )
        badge_cls = "badge-crit" if adversarial.cliff_detected else "badge-ok"
        badge_txt = "WORST-CASE CLIFF" if adversarial.cliff_detected else "CONSISTENT"
        rows_html = []
        for topo, prof in adversarial.profiles.items():
            ta = prof.time_analysis
            tc = next((s.median_s for s in prof.samples if s.n == adversarial.common_n), ta.fits[0].predict(float(adversarial.common_n)))
            cls = "row-highlight" if topo == adversarial.worst_topology and adversarial.cliff_detected else ""
            rows_html.append(
                f"<tr class='{cls}'><td><code>{html.escape(topo)}</code></td><td><strong>{html.escape(ta.display_label)}</strong></td>"
                f"<td>{ta.empirical_alpha:.2f}</td><td>{html.escape(format_duration(tc))}</td>"
                f"<td>{html.escape(format_duration(ta.projections[100_000]))}</td></tr>"
            )
        sections.append(
            f"""
        <section class="card">
          <div class="card-header">
            <h2>Adversarial Worst-Case Input Probe: <code>{html.escape(adversarial.target)}</code></h2>
            <span class="badge {badge_cls}">{badge_txt}</span>
          </div>
          <p class="verdict">{html.escape(adversarial.cliff_summary)}</p>
          {adv_svg}
          <table><thead><tr><th>Input Topology</th><th>Fitted Big-O</th><th>Alpha</th><th>Time @ N={adversarial.common_n:,}</th><th>Projected @ 100K</th></tr></thead><tbody>{''.join(rows_html)}</tbody></table>
        </section>
        """
        )

    if scan is not None:
        c = scan.counts_by_severity
        rows_html = []
        for f in scan.findings:
            sev_cls = f"sev-{f.severity}"
            rows_html.append(
                f"<tr><td><span class='badge {sev_cls}'>{html.escape(f.severity.upper())}</span></td>"
                f"<td><code>{html.escape(f.rule_id)}</code></td><td><code>{html.escape(f.estimated_complexity)}</code></td>"
                f"<td><code>{html.escape(f.file)}:{f.line}</code></td>"
                f"<td><strong>{html.escape(f.title)}</strong><div class='muted'>{html.escape(f.remediation)}</div></td></tr>"
            )
        table_body = "".join(rows_html) or "<tr><td colspan='5' class='muted'>No findings detected.</td></tr>"
        sections.append(
            f"""
        <section class="card">
          <div class="card-header">
            <h2>Static Complexity &amp; ReDoS Scan</h2>
            <span class="badge badge-accent">{scan.scanned_files} files</span>
          </div>
          <div class="kpi-grid">
            <div class="kpi"><div class="kpi-label">Critical</div><div class="kpi-val danger">{c['critical']}</div></div>
            <div class="kpi"><div class="kpi-label">High</div><div class="kpi-val warn">{c['high']}</div></div>
            <div class="kpi"><div class="kpi-label">Medium</div><div class="kpi-val accent">{c['medium']}</div></div>
            <div class="kpi"><div class="kpi-label">Low</div><div class="kpi-val">{c['low']}</div></div>
          </div>
          <table><thead><tr><th>Severity</th><th>Rule</th><th>Est. Big-O</th><th>Location</th><th>Issue &amp; Fix</th></tr></thead><tbody>{table_body}</tbody></table>
        </section>
        """
        )

    if redos_reports:
        cards = []
        for r in redos_reports:
            bcls = "badge-ok" if not r.vulnerable else ("badge-crit" if r.risk_level == "critical" else "badge-warn")
            ver_html = (
                f"<div class='poc-box'><strong>Empirical Verification ({html.escape(r.verification.status)}):</strong> "
                f"{html.escape(r.verification.notes)}<br/><code>{html.escape(r.verification.exploit_preview)}</code></div>"
                if r.verification
                else ""
            )
            fix_html = (
                f"<p class='muted'>Fix: {html.escape(' '.join(r.remediations))}</p>"
                if r.remediations
                else ""
            )
            cards.append(
                f"<div class='subcard'><div class='card-header'><code>/{html.escape(r.pattern)}/</code>"
                f"<span class='badge {bcls}'>{html.escape(r.risk_level.upper())} · {html.escape(r.worst_case_class)}</span></div>"
                f"<p>{html.escape(' '.join(r.reasons))}</p>"
                f"{fix_html}"
                f"{ver_html}</div>"
            )
        sections.append(f"<section class='card'><h2>Regex AST ReDoS Proofs</h2>{''.join(cards)}</section>")

    body_html = "\n".join(sections)
    return f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8"/>
<meta name="viewport" content="width=device-width, initial-scale=1"/>
<title>{html.escape(title)}</title>
<style>
  :root {{
    --bg: #0b1120; --card: #111827; --sub: #1e293b; --border: #1f2937;
    --text: #e2e8f0; --muted: #94a3b8; --accent: #38bdf8;
    --ok: #10b981; --warn: #f59e0b; --danger: #f43f5e;
  }}
  body {{ margin:0; font-family: ui-sans-serif, system-ui, -apple-system, Segoe UI, Roboto, sans-serif; background:var(--bg); color:var(--text); line-height:1.55; }}
  .container {{ max-width: 1020px; margin: 0 auto; padding: 32px 20px 64px; }}
  header {{ display:flex; justify-content:space-between; align-items:center; margin-bottom:28px; border-bottom:1px solid var(--border); padding-bottom:16px; }}
  header h1 {{ margin:0; font-size:1.55rem; letter-spacing:-0.02em; }}
  header .sub {{ color:var(--muted); font-size:0.9rem; }}
  .card {{ background:var(--card); border:1px solid var(--border); border-radius:14px; padding:22px 24px; margin-bottom:22px; box-shadow:0 8px 28px rgba(0,0,0,0.28); }}
  .subcard {{ background:var(--sub); border-radius:10px; padding:14px 16px; margin-top:12px; }}
  .card-header {{ display:flex; justify-content:space-between; align-items:center; gap:12px; flex-wrap:wrap; margin-bottom:12px; }}
  h2 {{ margin:0; font-size:1.15rem; }}
  h3 {{ margin:18px 0 8px; font-size:0.95rem; color:var(--muted); text-transform:uppercase; letter-spacing:0.06em; }}
  .kpi-grid {{ display:grid; grid-template-columns:repeat(auto-fit, minmax(150px, 1fr)); gap:12px; margin:14px 0 18px; }}
  .kpi {{ background:var(--sub); border-radius:10px; padding:12px 14px; }}
  .kpi-label {{ font-size:0.76rem; color:var(--muted); text-transform:uppercase; letter-spacing:0.05em; }}
  .kpi-val {{ font-size:1.25rem; font-weight:700; margin-top:4px; }}
  .accent {{ color:var(--accent); }} .ok {{ color:var(--ok); }} .warn {{ color:var(--warn); }} .danger {{ color:var(--danger); }}
  .badge {{ display:inline-block; padding:3px 10px; border-radius:999px; font-size:0.75rem; font-weight:700; letter-spacing:0.04em; }}
  .badge-accent {{ background:rgba(56,189,248,0.16); color:var(--accent); }}
  .badge-ok {{ background:rgba(16,185,129,0.16); color:var(--ok); }}
  .badge-warn, .sev-high, .sev-medium {{ background:rgba(245,158,11,0.18); color:var(--warn); }}
  .badge-crit, .sev-critical {{ background:rgba(244,63,94,0.2); color:var(--danger); }}
  .sev-low {{ background:rgba(148,163,184,0.18); color:var(--muted); }}
  .verdict {{ background:rgba(56,189,248,0.08); border-left:3px solid var(--accent); padding:10px 14px; border-radius:6px; font-weight:500; }}
  .poc-box {{ background:rgba(244,63,94,0.1); border-left:3px solid var(--danger); padding:10px 12px; border-radius:6px; margin-top:8px; font-size:0.88rem; }}
  .chart-toggle {{ display:flex; gap:8px; margin-bottom:10px; }}
  .btn {{ background:var(--sub); color:var(--muted); border:1px solid var(--border); padding:6px 12px; border-radius:8px; cursor:pointer; font-size:0.82rem; font-weight:600; }}
  .btn.active {{ background:var(--accent); color:#0b1120; border-color:var(--accent); }}
  .chart-svg {{ width:100%; height:auto; background:#0f172a; border-radius:10px; border:1px solid var(--border); }}
  .chart-title {{ fill:#e2e8f0; font-size:13px; font-weight:700; }}
  .axis-label {{ fill:#94a3b8; font-size:11px; }}
  .legend-label {{ fill:#cbd5e1; font-size:11px; }}
  .grid-line {{ stroke:#1e293b; stroke-width:1; stroke-dasharray:3 3; }}
  table {{ width:100%; border-collapse:collapse; margin-top:12px; font-size:0.88rem; }}
  th, td {{ text-align:left; padding:9px 10px; border-bottom:1px solid var(--border); vertical-align:top; }}
  th {{ color:var(--muted); font-size:0.78rem; text-transform:uppercase; letter-spacing:0.05em; }}
  tr.row-highlight {{ background:rgba(244,63,94,0.12); }}
  code {{ font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace; font-size:0.86em; background:rgba(148,163,184,0.12); padding:1px 5px; border-radius:4px; }}
  .muted {{ color:var(--muted); font-size:0.84rem; }}
  footer {{ text-align:center; color:var(--muted); font-size:0.82rem; margin-top:24px; }}
</style>
</head>
<body>
<div class="container">
  <header>
    <div>
      <h1>scale-probe</h1>
      <div class="sub">Empirical Big-O, Adversarial Worst-Case &amp; ReDoS Lab</div>
    </div>
    <span class="badge badge-accent">Zero-Dependency Report</span>
  </header>
  {body_html}
  <footer>Generated by <strong>scale-probe v{html.escape(__version__)}</strong> — Measure complexity empirically, never guess.</footer>
</div>
<script>
function toggleScale(btn, showId, hideId) {{
  document.getElementById(showId).style.display = 'block';
  document.getElementById(hideId).style.display = 'none';
  btn.parentElement.querySelectorAll('.btn').forEach(b => b.classList.remove('active'));
  btn.classList.add('active');
}}
</script>
</body>
</html>
"""
