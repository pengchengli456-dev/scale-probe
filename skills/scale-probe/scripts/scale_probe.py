#!/usr/bin/env python3
"""scale-probe — Empirical Big-O, Worst-Case Adversarial Fuzzer & ReDoS Lab CLI.

Zero external dependencies (Python 3.9+ standard library only).

Subcommands:
  scan     Static multi-language algorithmic time-bomb & ReDoS scanner
  profile  Empirical Time & Space Big-O profiler + 6-topology adversarial cliff detector
  compare  Equivalence-verified interleaved A/B speedup prover (Welch t-test + Mann-Whitney U)
  redos    Regex AST ReDoS analyzer + timeout-guarded subprocess empirical PoC verifier
  audit    All-in-one scan + ReDoS verification + optional target profiling + HTML dashboard
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import List, Optional, Sequence

# Ensure local scripts directory is importable regardless of current working directory
_SCRIPTS_DIR = Path(__file__).resolve().parent
if str(_SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(_SCRIPTS_DIR))

from core import __version__
from core.comparator import compare_python_callables
from core.distributions import ADVERSARIAL_TOPOLOGIES, SUPPORTED_KINDS
from core.profiler import (
    check_complexity_budget,
    load_python_callable,
    profile_adversarial_python,
    profile_cli_command,
    profile_node_callable,
    profile_python_callable,
)
from core.redos import RedosReport, analyze_regex
from core.reporter import (
    render_adversarial_markdown,
    render_adversarial_text,
    render_compare_markdown,
    render_compare_text,
    render_html_dashboard,
    render_profile_markdown,
    render_profile_text,
    render_redos_text,
    render_scan_markdown,
    render_scan_sarif,
    render_scan_text,
)
from core.scanner import SEVERITY_RANK, scan_path


def _parse_sizes(raw: Optional[str]) -> Optional[List[int]]:
    if not raw:
        return None
    parts = [p.strip() for p in raw.split(",") if p.strip()]
    sizes = [int(p) for p in parts]
    if len(sizes) < 3:
        raise ValueError("--sizes requires at least 3 comma-separated positive integers (e.g. 64,128,256,512).")
    return sizes


def _write_or_print(content: str, output_path: Optional[str]) -> None:
    if output_path:
        Path(output_path).write_text(content, encoding="utf-8")
    else:
        # Handle Windows consoles gracefully when UTF-8 isn't default
        try:
            sys.stdout.write(content + ("\n" if not content.endswith("\n") else ""))
        except UnicodeEncodeError:
            sys.stdout.write(content.encode("ascii", errors="replace").decode("ascii") + "\n")


def _cmd_scan(args: argparse.Namespace) -> int:
    summary = scan_path(
        args.path,
        verify_redos=args.verify_redos,
        min_severity=args.min_severity,
    )
    if args.format == "json":
        out = json.dumps(summary.to_dict(), indent=2)
    elif args.format == "markdown":
        out = render_scan_markdown(summary)
    elif args.format == "sarif":
        out = render_scan_sarif(summary)
    else:
        out = render_scan_text(summary)

    _write_or_print(out, args.output)

    if args.html:
        redos_reps = [f.redos_report for f in summary.findings if f.redos_report is not None]
        html_doc = render_html_dashboard(
            title=f"scale-probe Scan: {args.path}",
            scan=summary,
            redos_reports=redos_reps or None,
        )
        Path(args.html).write_text(html_doc, encoding="utf-8")

    if args.fail_on:
        threshold = SEVERITY_RANK[args.fail_on.lower()]
        if any(SEVERITY_RANK.get(f.severity, 0) >= threshold for f in summary.findings):
            return 2
    return 0


def _cmd_profile(args: argparse.Namespace) -> int:
    sizes = _parse_sizes(args.sizes)
    budget_passed = True
    budget_msg: Optional[str] = None

    if args.cmd:
        result = profile_cli_command(
            args.cmd,
            sizes=sizes,
            repeats=args.repeats,
            per_step_budget_s=args.step_budget,
            total_budget_s=args.total_budget,
        )
        if args.max_complexity:
            budget_passed, budget_msg = check_complexity_budget(result.time_analysis, args.max_complexity)
        if args.format == "json":
            payload = result.to_dict()
            if budget_msg:
                payload["budget"] = {"passed": budget_passed, "message": budget_msg}
            out = json.dumps(payload, indent=2)
        elif args.format == "markdown":
            out = render_profile_markdown(result, budget_msg=budget_msg)
        else:
            out = render_profile_text(result, budget_msg=budget_msg)
        _write_or_print(out, args.output)
        if args.html:
            Path(args.html).write_text(
                render_html_dashboard(title=f"scale-probe Profile: {args.cmd}", profile=result),
                encoding="utf-8",
            )
        return 0 if budget_passed else 2

    if not args.target:
        raise ValueError("Provide a target like `file.py:func`, `file.js:func`, or `--cmd 'prog {n}'`.")

    file_part = args.target.rsplit(":", 1)[0] if ":" in args.target else ""
    is_node = file_part.lower().endswith((".js", ".mjs", ".cjs"))

    if is_node:
        result = profile_node_callable(
            args.target,
            input_kind=args.input_kind,
            topology=args.topology,
            sizes=sizes,
            repeats=args.repeats,
            per_step_budget_s=args.step_budget,
            total_budget_s=args.total_budget,
        )
        if args.max_complexity:
            budget_passed, budget_msg = check_complexity_budget(result.time_analysis, args.max_complexity)
        if args.format == "json":
            payload = result.to_dict()
            if budget_msg:
                payload["budget"] = {"passed": budget_passed, "message": budget_msg}
            out = json.dumps(payload, indent=2)
        elif args.format == "markdown":
            out = render_profile_markdown(result, budget_msg=budget_msg)
        else:
            out = render_profile_text(result, budget_msg=budget_msg)
        _write_or_print(out, args.output)
        if args.html:
            Path(args.html).write_text(
                render_html_dashboard(title=f"scale-probe Profile: {result.target}", profile=result),
                encoding="utf-8",
            )
        return 0 if budget_passed else 2

    fn, display_name = load_python_callable(args.target)
    input_factory = None
    if args.input_factory:
        input_factory, _ = load_python_callable(args.input_factory)

    if args.adversarial:
        topos = [t.strip() for t in args.topologies.split(",")] if args.topologies else list(ADVERSARIAL_TOPOLOGIES)
        adv = profile_adversarial_python(
            fn,
            target_name=display_name,
            input_kind=args.input_kind,
            topologies=topos,
            sizes=sizes,
            repeats=args.repeats,
            per_step_budget_s=args.step_budget,
            total_budget_per_topo_s=args.total_budget,
            seed=args.seed,
        )
        worst_analysis = adv.profiles[adv.worst_topology].time_analysis
        if args.max_complexity:
            budget_passed, budget_msg = check_complexity_budget(worst_analysis, args.max_complexity)
        if args.format == "json":
            payload = adv.to_dict()
            if budget_msg:
                payload["budget"] = {"passed": budget_passed, "message": budget_msg}
            out = json.dumps(payload, indent=2)
        elif args.format == "markdown":
            out = render_adversarial_markdown(adv, budget_msg=budget_msg)
        else:
            out = render_adversarial_text(adv, budget_msg=budget_msg)
        _write_or_print(out, args.output)
        if args.html:
            Path(args.html).write_text(
                render_html_dashboard(title=f"scale-probe Adversarial: {display_name}", adversarial=adv),
                encoding="utf-8",
            )
        return 0 if budget_passed else 2

    result = profile_python_callable(
        fn,
        target_name=display_name,
        input_kind=args.input_kind,
        topology=args.topology,
        sizes=sizes,
        input_factory=input_factory,
        repeats=args.repeats,
        per_step_budget_s=args.step_budget,
        total_budget_s=args.total_budget,
        seed=args.seed,
        measure_memory=not args.no_memory,
    )
    if args.max_complexity:
        budget_passed, budget_msg = check_complexity_budget(result.time_analysis, args.max_complexity)
    if args.format == "json":
        payload = result.to_dict()
        if budget_msg:
            payload["budget"] = {"passed": budget_passed, "message": budget_msg}
        out = json.dumps(payload, indent=2)
    elif args.format == "markdown":
        out = render_profile_markdown(result, budget_msg=budget_msg)
    else:
        out = render_profile_text(result, budget_msg=budget_msg)
    _write_or_print(out, args.output)
    if args.html:
        Path(args.html).write_text(
            render_html_dashboard(title=f"scale-probe Profile: {display_name}", profile=result),
            encoding="utf-8",
        )
    return 0 if budget_passed else 2


def _cmd_compare(args: argparse.Namespace) -> int:
    sizes = _parse_sizes(args.sizes)
    fn_before, before_name = load_python_callable(args.before)
    fn_after, after_name = load_python_callable(args.after)
    result = compare_python_callables(
        fn_before,
        fn_after,
        before_name=before_name,
        after_name=after_name,
        input_kind=args.input_kind,
        topology=args.topology,
        sizes=sizes,
        repeats=args.repeats,
        per_step_budget_s=args.step_budget,
        total_budget_s=args.total_budget,
        seed=args.seed,
        check_equivalence=not args.skip_equivalence,
    )
    if args.format == "json":
        out = json.dumps(result.to_dict(), indent=2)
    elif args.format == "markdown":
        out = render_compare_markdown(result)
    else:
        out = render_compare_text(result)
    _write_or_print(out, args.output)

    if args.html:
        Path(args.html).write_text(
            render_html_dashboard(
                title=f"scale-probe Compare: {before_name} vs {after_name}",
                compare=result,
            ),
            encoding="utf-8",
        )
    if result.equivalence.checked and not result.equivalence.passed:
        return 3
    return 0


def _cmd_redos(args: argparse.Namespace) -> int:
    reports: List[RedosReport] = []
    if args.pattern:
        reports.append(analyze_regex(args.pattern, verify=args.verify, timeout_per_step_s=args.timeout))
    elif args.path:
        summary = scan_path(args.path, verify_redos=args.verify)
        for f in summary.findings:
            if f.redos_report is not None:
                reports.append(f.redos_report)
    else:
        raise ValueError("Provide either `--pattern '<regex>'` or a file/directory path.")

    if args.format == "json":
        out = json.dumps([r.to_dict() for r in reports], indent=2)
    else:
        out = render_redos_text(reports)
    _write_or_print(out, args.output)

    if args.html:
        Path(args.html).write_text(
            render_html_dashboard(title="scale-probe ReDoS Report", redos_reports=reports),
            encoding="utf-8",
        )
    if args.fail_on_vulnerable and any(r.vulnerable for r in reports):
        return 2
    return 0


def _cmd_audit(args: argparse.Namespace) -> int:
    summary = scan_path(args.path, verify_redos=args.verify_redos)
    prof = None
    adv = None
    if args.target:
        fn, display_name = load_python_callable(args.target)
        if args.adversarial:
            adv = profile_adversarial_python(fn, target_name=display_name, input_kind=args.input_kind)
        else:
            prof = profile_python_callable(fn, target_name=display_name, input_kind=args.input_kind)

    redos_reps = [f.redos_report for f in summary.findings if f.redos_report is not None]
    if args.html:
        html_doc = render_html_dashboard(
            title=f"scale-probe Full Audit: {args.path}",
            profile=prof,
            adversarial=adv,
            scan=summary,
            redos_reports=redos_reps or None,
        )
        Path(args.html).write_text(html_doc, encoding="utf-8")

    parts = [render_scan_text(summary)]
    if prof:
        parts.append("\n" + render_profile_text(prof))
    if adv:
        parts.append("\n" + render_adversarial_text(adv))
    _write_or_print("\n".join(parts), args.output)
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="scale-probe",
        description="Empirical Big-O complexity profiler, worst-case adversarial input fuzzer, ReDoS PoC detector, and A/B speedup prover.",
    )
    parser.add_argument("--version", action="version", version=f"scale-probe {__version__}")
    sub = parser.add_subparsers(dest="command", required=True)

    # scan
    p_scan = sub.add_parser("scan", help="Scan files/directories for algorithmic time bombs and ReDoS")
    p_scan.add_argument("path", help="File or directory to scan")
    p_scan.add_argument("--verify-redos", action="store_true", help="Empirically verify detected ReDoS in sandboxed subprocess")
    p_scan.add_argument("--min-severity", choices=["low", "medium", "high", "critical"], default="low")
    p_scan.add_argument("--format", choices=["text", "markdown", "json", "sarif"], default="text")
    p_scan.add_argument("--output", help="Write report to file instead of stdout")
    p_scan.add_argument("--html", help="Also write interactive HTML dashboard to path")
    p_scan.add_argument("--fail-on", choices=["low", "medium", "high", "critical"], help="Exit code 2 if finding >= severity")
    p_scan.set_defaults(func=_cmd_scan)

    # profile
    p_prof = sub.add_parser("profile", help="Empirically profile Time & Space Big-O and/or adversarial worst cases")
    p_prof.add_argument("target", nargs="?", help="Target callable `path/to/file.py:func` or `file.js:func`")
    p_prof.add_argument("--cmd", help="Arbitrary CLI command with `{n}` placeholder (e.g. './bench {n}')")
    p_prof.add_argument("--input-kind", choices=list(SUPPORTED_KINDS), default="auto")
    p_prof.add_argument("--input-factory", help="Custom Python input generator `path/to/gen.py:make_input` taking N")
    p_prof.add_argument("--topology", choices=list(ADVERSARIAL_TOPOLOGIES), default="random")
    p_prof.add_argument("--adversarial", action="store_true", help="Probe across 6 adversarial topologies to detect worst-case cliffs")
    p_prof.add_argument("--topologies", help="Comma-separated subset of topologies for --adversarial")
    p_prof.add_argument("--sizes", help="Comma-separated input sizes N (e.g. 64,128,256,512,1024)")
    p_prof.add_argument("--repeats", type=int, default=9)
    p_prof.add_argument("--step-budget", type=float, default=0.35, help="Max seconds per size step")
    p_prof.add_argument("--total-budget", type=float, default=4.0, help="Max total seconds")
    p_prof.add_argument("--seed", type=int, default=42)
    p_prof.add_argument("--no-memory", action="store_true", help="Skip tracemalloc peak memory profiling")
    p_prof.add_argument("--max-complexity", help="CI gate budget (e.g. 'O(N log N)'); exits 2 if exceeded")
    p_prof.add_argument("--format", choices=["text", "markdown", "json"], default="text")
    p_prof.add_argument("--output", help="Write output to file")
    p_prof.add_argument("--html", help="Write interactive HTML dashboard to path")
    p_prof.set_defaults(func=_cmd_profile)

    # compare
    p_cmp = sub.add_parser("compare", help="Equivalence-verified interleaved A/B benchmark & statistical speedup proof")
    p_cmp.add_argument("--before", required=True, help="Baseline target `file.py:old_func`")
    p_cmp.add_argument("--after", required=True, help="Optimized target `file.py:new_func`")
    p_cmp.add_argument("--input-kind", choices=list(SUPPORTED_KINDS), default="auto")
    p_cmp.add_argument("--topology", choices=list(ADVERSARIAL_TOPOLOGIES), default="random")
    p_cmp.add_argument("--sizes", help="Comma-separated input sizes N")
    p_cmp.add_argument("--repeats", type=int, default=11)
    p_cmp.add_argument("--step-budget", type=float, default=0.45)
    p_cmp.add_argument("--total-budget", type=float, default=5.0)
    p_cmp.add_argument("--seed", type=int, default=42)
    p_cmp.add_argument("--skip-equivalence", action="store_true", help="Skip output equivalence assertions")
    p_cmp.add_argument("--format", choices=["text", "markdown", "json"], default="text")
    p_cmp.add_argument("--output", help="Write output to file")
    p_cmp.add_argument("--html", help="Write interactive HTML dashboard to path")
    p_cmp.set_defaults(func=_cmd_compare)

    # redos
    p_redos = sub.add_parser("redos", help="Analyze regex pattern(s) for catastrophic backtracking (ReDoS)")
    p_redos.add_argument("path", nargs="?", help="Optional file/directory to scan for regexes")
    p_redos.add_argument("--pattern", help="Single regex pattern to analyze")
    p_redos.add_argument("--verify", action="store_true", help="Synthesize exploit and verify in timeout-bounded subprocess")
    p_redos.add_argument("--timeout", type=float, default=0.85, help="Per-step subprocess timeout in seconds")
    p_redos.add_argument("--fail-on-vulnerable", action="store_true", help="Exit 2 if any vulnerable regex found")
    p_redos.add_argument("--format", choices=["text", "json"], default="text")
    p_redos.add_argument("--output", help="Write output to file")
    p_redos.add_argument("--html", help="Write interactive HTML report to path")
    p_redos.set_defaults(func=_cmd_redos)

    # audit
    p_aud = sub.add_parser("audit", help="Full audit: static scan + ReDoS + optional profiling + HTML dashboard")
    p_aud.add_argument("path", help="File or directory to audit")
    p_aud.add_argument("--target", help="Optional callable `file.py:func` to profile")
    p_aud.add_argument("--input-kind", choices=list(SUPPORTED_KINDS), default="auto")
    p_aud.add_argument("--adversarial", action="store_true")
    p_aud.add_argument("--verify-redos", action="store_true")
    p_aud.add_argument("--output", help="Write text report to file")
    p_aud.add_argument("--html", help="Write interactive HTML dashboard to path")
    p_aud.set_defaults(func=_cmd_audit)

    return parser


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        return int(args.func(args))
    except Exception as exc:
        sys.stderr.write(f"scale-probe error: {exc}\n")
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
