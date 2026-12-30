"""Equivalence-verified interleaved A/B speedup prover.

Prevents the #1 AI optimization failure mode ("made it 100x faster by breaking edge cases")
and the #2 benchmarking failure mode (non-interleaved thermal/CPU-frequency drift):
1. Verifies behavioral equivalence across empty, tiny, adversarial, and random suites
   (handles both return values and in-place mutating functions returning None).
2. Runs strictly interleaved A-B-A-B trials with GC stabilization & IQR outlier trimming.
3. Computes exact Welch's t-test and Mann-Whitney U significance p-values.
4. Fits Time & Space Big-O for both variants and extrapolates speedup at N=1K..1M.
"""

from __future__ import annotations

import gc
import math
import statistics
import time
import tracemalloc
from dataclasses import dataclass, field
from typing import Any, Callable, Dict, List, Optional, Sequence, Tuple

from .distributions import (
    clone_input,
    generate_equivalence_suite,
    generate_input,
    probe_compatible_kind,
)
from .models import (
    ComplexityAnalysis,
    fit_complexity,
    mann_whitney_u_test,
    welch_t_test,
)
from .profiler import ProfileResult, SizeSample, _default_size_schedule, _detect_mutates, _trim_iqr


@dataclass
class EquivalenceReport:
    checked: bool
    passed: bool
    cases_run: int
    failure_case: Optional[str] = None
    before_preview: Optional[str] = None
    after_preview: Optional[str] = None

    def to_dict(self) -> Dict[str, object]:
        return {
            "checked": self.checked,
            "passed": self.passed,
            "cases_run": self.cases_run,
            "failure_case": self.failure_case,
            "before_preview": self.before_preview,
            "after_preview": self.after_preview,
        }


@dataclass
class CompareResult:
    before_target: str
    after_target: str
    input_kind: str
    topology: str
    equivalence: EquivalenceReport
    before_profile: ProfileResult
    after_profile: ProfileResult
    largest_common_n: int
    measured_speedup: float
    memory_ratio: Optional[float]  # after_bytes / before_bytes (<1 means reduction)
    welch_t: Dict[str, float]
    mann_whitney: Dict[str, float]
    statistically_significant: bool
    extrapolated_speedups: Dict[int, Optional[float]] = field(default_factory=dict)
    verdict: str = ""

    def to_dict(self) -> Dict[str, object]:
        return {
            "before_target": self.before_target,
            "after_target": self.after_target,
            "input_kind": self.input_kind,
            "topology": self.topology,
            "equivalence": self.equivalence.to_dict(),
            "before_profile": self.before_profile.to_dict(),
            "after_profile": self.after_profile.to_dict(),
            "largest_common_n": self.largest_common_n,
            "measured_speedup": round(self.measured_speedup, 4),
            "memory_ratio": round(self.memory_ratio, 4) if self.memory_ratio is not None else None,
            "welch_t": {k: round(v, 8) for k, v in self.welch_t.items()},
            "mann_whitney": {k: round(v, 8) for k, v in self.mann_whitney.items()},
            "statistically_significant": self.statistically_significant,
            "extrapolated_speedups": {
                str(k): (None if v is None or not math.isfinite(v) else round(v, 2))
                for k, v in self.extrapolated_speedups.items()
            },
            "verdict": self.verdict,
        }


def _outputs_equal(a: Any, b: Any) -> bool:
    if type(a) is float and type(b) is float:
        if math.isnan(a) and math.isnan(b):
            return True
        return math.isclose(a, b, rel_tol=1e-9, abs_tol=1e-12)
    return a == b


def verify_equivalence(
    fn_before: Callable[..., Any],
    fn_after: Callable[..., Any],
    input_kind: str,
    *,
    seed: int = 42,
) -> EquivalenceReport:
    """Verify fn_before and fn_after produce identical outputs (or identical in-place mutations)."""
    suite = generate_equivalence_suite(input_kind, seed=seed)
    for case_name, sample in suite:
        inp_a = clone_input(sample)
        inp_b = clone_input(sample)
        try:
            out_a = fn_before(inp_a)
            out_b = fn_after(inp_b)
        except Exception as exc:
            return EquivalenceReport(
                checked=True,
                passed=False,
                cases_run=len(suite),
                failure_case=f"{case_name} (exception: {type(exc).__name__}: {exc})",
            )
        # Support both pure return values and in-place mutating functions (returning None)
        if out_a is None and out_b is None:
            same = _outputs_equal(inp_a, inp_b)
            lhs, rhs = inp_a, inp_b
        else:
            same = _outputs_equal(out_a, out_b)
            lhs, rhs = out_a, out_b
        if not same:
            return EquivalenceReport(
                checked=True,
                passed=False,
                cases_run=len(suite),
                failure_case=case_name,
                before_preview=repr(lhs)[:160],
                after_preview=repr(rhs)[:160],
            )
    return EquivalenceReport(checked=True, passed=True, cases_run=len(suite))


def _measure_peak_bytes(fn: Callable[..., Any], base_input: Any) -> int:
    inp = clone_input(base_input)
    gc.collect()
    was_tracing = tracemalloc.is_tracing()
    if not was_tracing:
        tracemalloc.start()
    tracemalloc.reset_peak()
    fn(inp)
    _, peak = tracemalloc.get_traced_memory()
    if not was_tracing:
        tracemalloc.stop()
    return int(peak)


def _interleaved_measure_at_n(
    fn_a: Callable[..., Any],
    fn_b: Callable[..., Any],
    base_input: Any,
    *,
    repeats: int = 11,
    per_step_budget_s: float = 0.45,
    mutates_a: Optional[bool] = None,
    mutates_b: Optional[bool] = None,
) -> Tuple[SizeSample, SizeSample]:
    """Run strictly interleaved A, B, A, B... timings to eliminate CPU thermal/turbo drift."""
    if mutates_a is None:
        mutates_a = _detect_mutates(fn_a, base_input)
    if mutates_b is None:
        mutates_b = _detect_mutates(fn_b, base_input)

    # Warmup both (clone OUTSIDE timer so clone cost never skews warmup estimates!)
    warm_inp_a = clone_input(base_input) if mutates_a else base_input
    t0 = time.perf_counter_ns()
    fn_a(warm_inp_a)
    warm_a = (time.perf_counter_ns() - t0) / 1e9

    warm_inp_b = clone_input(base_input) if mutates_b else base_input
    t0 = time.perf_counter_ns()
    fn_b(warm_inp_b)
    warm_b = (time.perf_counter_ns() - t0) / 1e9

    # Batch separately if either is sub-millisecond so resolution is sharp
    def _iters_for(w: float, mutates: bool) -> int:
        cap = 80 if mutates else 5000
        if w < 1e-7:
            return cap
        if w < 0.002:
            return max(1, min(cap, int(0.002 / max(w, 1e-8))))
        return 1

    iters_a = _iters_for(warm_a, mutates_a)
    iters_b = _iters_for(warm_b, mutates_b)

    peak_a = _measure_peak_bytes(fn_a, base_input)
    peak_b = _measure_peak_bytes(fn_b, base_input)

    eff_repeats = repeats
    if max(warm_a, warm_b) > 0.08:
        eff_repeats = min(repeats, 5)
    if max(warm_a, warm_b) > 0.20:
        eff_repeats = min(repeats, 3)

    times_a: List[float] = []
    times_b: List[float] = []
    step_start = time.perf_counter()

    gc_was_enabled = gc.isenabled()
    try:
        gc.collect()
        gc.disable()
        for r in range(eff_repeats):
            if r >= 4 and (time.perf_counter() - step_start) > per_step_budget_s:
                break
            # Alternate order (A then B on even rounds, B then A on odd rounds) for true symmetry
            order = (
                ("a", fn_a, iters_a, mutates_a, times_a),
                ("b", fn_b, iters_b, mutates_b, times_b),
            )
            if r % 2 == 1:
                order = (order[1], order[0])
            for _, fn, iters, mutates, bucket in order:
                if not mutates:
                    if iters == 1:
                        ts = time.perf_counter_ns()
                        fn(base_input)
                        dt = (time.perf_counter_ns() - ts) / 1e9
                    else:
                        ts = time.perf_counter_ns()
                        for _ in range(iters):
                            fn(base_input)
                        dt = ((time.perf_counter_ns() - ts) / 1e9) / iters
                elif iters == 1:
                    inp = clone_input(base_input)
                    ts = time.perf_counter_ns()
                    fn(inp)
                    dt = (time.perf_counter_ns() - ts) / 1e9
                else:
                    copies = [clone_input(base_input) for _ in range(iters)]
                    ts = time.perf_counter_ns()
                    for inp in copies:
                        fn(inp)
                    dt = ((time.perf_counter_ns() - ts) / 1e9) / iters
                bucket.append(dt)
    finally:
        if gc_was_enabled:
            gc.enable()

    def _pack(raw: List[float], peak: int, iters: int) -> SizeSample:
        trimmed = _trim_iqr(raw)
        s = sorted(trimmed)
        return SizeSample(
            n=0,
            median_s=statistics.median(trimmed),
            mean_s=statistics.fmean(trimmed),
            min_s=min(trimmed),
            max_s=max(trimmed),
            iqr_s=max(0.0, s[(3 * len(s)) // 4] - s[len(s) // 4]),
            peak_bytes=peak,
            raw_times_s=raw,
            iters_per_sample=iters,
        )

    return _pack(times_a, peak_a, iters_a), _pack(times_b, peak_b, iters_b)


def compare_python_callables(
    fn_before: Callable[..., Any],
    fn_after: Callable[..., Any],
    *,
    before_name: str = "before",
    after_name: str = "after",
    input_kind: str = "auto",
    topology: str = "random",
    sizes: Optional[Sequence[int]] = None,
    repeats: int = 11,
    per_step_budget_s: float = 0.45,
    total_budget_s: float = 5.0,
    seed: int = 42,
    check_equivalence: bool = True,
) -> CompareResult:
    """Compare before vs after Python callables with equivalence check + statistical significance."""
    resolved_kind, probe_err = probe_compatible_kind(fn_before, input_kind)
    if probe_err and input_kind == "auto":
        raise RuntimeError(f"Could not auto-detect input kind for '{before_name}': {probe_err}")

    if check_equivalence:
        equiv = verify_equivalence(fn_before, fn_after, resolved_kind, seed=seed)
    else:
        equiv = EquivalenceReport(checked=False, passed=True, cases_run=0)

    schedule = list(sizes) if sizes else _default_size_schedule(resolved_kind)
    samples_a: List[SizeSample] = []
    samples_b: List[SizeSample] = []
    stopped_reason: Optional[str] = None
    t_global = time.perf_counter()
    mutates_a: Optional[bool] = None
    mutates_b: Optional[bool] = None

    for n in schedule:
        if len(samples_a) >= 5 and (time.perf_counter() - t_global) > total_budget_s:
            stopped_reason = f"Total budget ({total_budget_s:.1f}s) reached at N={samples_a[-1].n}."
            break
        base_inp = generate_input(resolved_kind, n, topology, seed)
        if mutates_a is None:
            mutates_a = _detect_mutates(fn_before, base_inp)
            mutates_b = _detect_mutates(fn_after, base_inp)
        sa, sb = _interleaved_measure_at_n(
            fn_before,
            fn_after,
            base_inp,
            repeats=repeats,
            per_step_budget_s=per_step_budget_s,
            mutates_a=mutates_a,
            mutates_b=mutates_b,
        )
        sa.n = n
        sb.n = n
        samples_a.append(sa)
        samples_b.append(sb)
        if len(samples_a) >= 5 and max(sa.median_s, sb.median_s) > per_step_budget_s:
            stopped_reason = f"Per-step budget ({per_step_budget_s:.2f}s) reached at N={n}."
            break

    if len(samples_a) < 3:
        raise RuntimeError("Need at least 3 size points to compare complexity curves.")

    ns = [s.n for s in samples_a]
    time_a = fit_complexity(ns, [s.median_s for s in samples_a], is_time=True)
    time_b = fit_complexity(ns, [s.median_s for s in samples_b], is_time=True)
    space_a = fit_complexity(ns, [float(s.peak_bytes or 0) for s in samples_a], is_time=False)
    space_b = fit_complexity(ns, [float(s.peak_bytes or 0) for s in samples_b], is_time=False)

    prof_a = ProfileResult(
        target=before_name,
        runtime="python",
        input_kind=resolved_kind,
        topology=topology,
        samples=samples_a,
        time_analysis=time_a,
        space_analysis=space_a,
        stopped_early_reason=stopped_reason,
    )
    prof_b = ProfileResult(
        target=after_name,
        runtime="python",
        input_kind=resolved_kind,
        topology=topology,
        samples=samples_b,
        time_analysis=time_b,
        space_analysis=space_b,
        stopped_early_reason=stopped_reason,
    )

    last_a = samples_a[-1]
    last_b = samples_b[-1]
    speedup = last_a.median_s / max(last_b.median_s, 1e-12)
    mem_ratio = (
        (last_b.peak_bytes / last_a.peak_bytes)
        if (last_a.peak_bytes and last_b.peak_bytes is not None)
        else None
    )

    welch = welch_t_test(last_a.raw_times_s, last_b.raw_times_s)
    mwu = mann_whitney_u_test(last_a.raw_times_s, last_b.raw_times_s)
    significant = (welch["p_value"] < 0.05) or (mwu["p_value"] < 0.05)

    extrapolated: Dict[int, Optional[float]] = {}
    for proj_n in (1_000, 10_000, 100_000, 1_000_000):
        pa = time_a.projections.get(proj_n)
        pb = time_b.projections.get(proj_n)
        if pa is not None and pb is not None and math.isfinite(pa) and math.isfinite(pb) and pb > 1e-12:
            extrapolated[proj_n] = pa / pb
        elif pa is not None and not math.isfinite(pa) and pb is not None and math.isfinite(pb):
            extrapolated[proj_n] = float("inf")
        else:
            extrapolated[proj_n] = None

    if equiv.checked and not equiv.passed:
        verdict = (
            f"EQUIVALENCE FAILED on {equiv.failure_case} — DO NOT SHIP optimization until outputs match!"
        )
    elif speedup >= 1.15 and significant:
        verdict = (
            f"VERIFIED SPEEDUP: {speedup:.2f}x faster at N={last_a.n:,} "
            f"({time_a.display_label} -> {time_b.display_label}, Welch p={welch['p_value']:.2e})."
        )
    elif speedup <= 0.87 and significant:
        verdict = (
            f"REGRESSION DETECTED: {1.0 / max(speedup, 1e-12):.2f}x SLOWER at N={last_a.n:,} "
            f"({time_a.display_label} -> {time_b.display_label}, Welch p={welch['p_value']:.2e})."
        )
    else:
        verdict = (
            f"NO SIGNIFICANT DIFFERENCE: {speedup:.2f}x at N={last_a.n:,} "
            f"(Welch p={welch['p_value']:.3f}, MWU p={mwu['p_value']:.3f})."
        )

    return CompareResult(
        before_target=before_name,
        after_target=after_name,
        input_kind=resolved_kind,
        topology=topology,
        equivalence=equiv,
        before_profile=prof_a,
        after_profile=prof_b,
        largest_common_n=last_a.n,
        measured_speedup=speedup,
        memory_ratio=mem_ratio,
        welch_t=welch,
        mann_whitney=mwu,
        statistically_significant=significant,
        extrapolated_speedups=extrapolated,
        verdict=verdict,
    )
