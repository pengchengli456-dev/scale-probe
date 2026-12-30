"""Adaptive empirical Big-O time & memory profiler (Python, Node.js, and arbitrary CLI commands).

Key engineering features:
- Adaptive geometric scaling with per-step and total time budgets (never hangs on O(2^N) / O(N^3))
- Warmup runs, GC stabilization, high-resolution perf_counter_ns, and IQR outlier trimming
- Pre-cloned batch execution for ultra-fast functions (<50 us) to isolate target cost from copy cost
- Peak heap memory tracking via tracemalloc (outputs empirical Space Big-O alongside Time Big-O!)
- 6-topology Adversarial Worst-Case Probing to uncover hidden O(N log N) -> O(N^2) cliffs
- Optional Node.js function profiling and arbitrary shell-command profiling (`--cmd "prog {n}"`)
"""

from __future__ import annotations

import gc
import importlib.util
import json
import math
import statistics
import subprocess
import sys
import time
import tracemalloc
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, Sequence, Tuple

from .distributions import (
    ADVERSARIAL_TOPOLOGIES,
    clone_input,
    generate_input,
    probe_compatible_kind,
)
from .models import (
    COMPLEXITY_RANK,
    ComplexityAnalysis,
    complexity_exceeds,
    fit_complexity,
    normalize_complexity_label,
)


@dataclass
class SizeSample:
    n: int
    median_s: float
    mean_s: float
    min_s: float
    max_s: float
    iqr_s: float
    peak_bytes: Optional[int]
    raw_times_s: List[float] = field(default_factory=list)
    iters_per_sample: int = 1

    def to_dict(self) -> Dict[str, object]:
        return {
            "n": self.n,
            "median_s": self.median_s,
            "mean_s": self.mean_s,
            "min_s": self.min_s,
            "max_s": self.max_s,
            "iqr_s": self.iqr_s,
            "peak_bytes": self.peak_bytes,
            "iters_per_sample": self.iters_per_sample,
        }


@dataclass
class ProfileResult:
    target: str
    runtime: str  # "python", "node", "cmd"
    input_kind: str
    topology: str
    samples: List[SizeSample]
    time_analysis: ComplexityAnalysis
    space_analysis: Optional[ComplexityAnalysis]
    stopped_early_reason: Optional[str] = None

    def to_dict(self) -> Dict[str, object]:
        return {
            "target": self.target,
            "runtime": self.runtime,
            "input_kind": self.input_kind,
            "topology": self.topology,
            "stopped_early_reason": self.stopped_early_reason,
            "samples": [s.to_dict() for s in self.samples],
            "time_analysis": self.time_analysis.to_dict(),
            "space_analysis": self.space_analysis.to_dict() if self.space_analysis else None,
        }


@dataclass
class AdversarialResult:
    target: str
    input_kind: str
    profiles: Dict[str, ProfileResult]
    average_topology: str
    worst_topology: str
    cliff_detected: bool
    cliff_summary: str
    slowdown_ratio_at_common_n: float
    common_n: int

    def to_dict(self) -> Dict[str, object]:
        return {
            "target": self.target,
            "input_kind": self.input_kind,
            "average_topology": self.average_topology,
            "worst_topology": self.worst_topology,
            "cliff_detected": self.cliff_detected,
            "cliff_summary": self.cliff_summary,
            "slowdown_ratio_at_common_n": round(self.slowdown_ratio_at_common_n, 3),
            "common_n": self.common_n,
            "profiles": {k: v.to_dict() for k, v in self.profiles.items()},
        }


def load_python_callable(spec: str) -> Tuple[Callable[..., Any], str]:
    """Load `path/to/file.py:func_name` (or dotted class.method) cleanly."""
    if ":" not in spec:
        raise ValueError(f"Target '{spec}' must use format 'path/to/file.py:function_name'.")
    file_part, attr_part = spec.rsplit(":", 1)
    file_path = Path(file_part).resolve()
    if not file_path.is_file():
        raise FileNotFoundError(f"Target file not found: {file_path}")

    parent_str = str(file_path.parent)
    added_sys_path = False
    if parent_str not in sys.path:
        sys.path.insert(0, parent_str)
        added_sys_path = True

    module_name = f"_scale_probe_target_{abs(hash(str(file_path)))}"
    spec_obj = importlib.util.spec_from_file_location(module_name, str(file_path))
    if spec_obj is None or spec_obj.loader is None:
        raise ImportError(f"Could not load module from {file_path}")

    module = importlib.util.module_from_spec(spec_obj)
    try:
        spec_obj.loader.exec_module(module)
    finally:
        if added_sys_path and parent_str in sys.path:
            # Keep parent path only if module imported local siblings lazily? Safer to keep clean.
            pass

    obj: Any = module
    for part in attr_part.split("."):
        if not hasattr(obj, part):
            raise AttributeError(f"'{attr_part}' not found in {file_path}")
        obj = getattr(obj, part)
    if not callable(obj):
        raise TypeError(f"Target '{spec}' is not callable.")
    return obj, f"{file_path.name}:{attr_part}"


def _trim_iqr(values: Sequence[float]) -> List[float]:
    """Remove extreme high/low measurement jitter using 1.5*IQR fence."""
    if len(values) < 5:
        return list(values)
    s = sorted(values)
    q1 = s[len(s) // 4]
    q3 = s[(3 * len(s)) // 4]
    iqr = q3 - q1
    if iqr <= 0.0:
        return s
    lo = q1 - 1.5 * iqr
    hi = q3 + 1.5 * iqr
    trimmed = [v for v in s if lo <= v <= hi]
    return trimmed if len(trimmed) >= 3 else s


def _detect_mutates(fn: Callable[..., Any], base_input: Any) -> bool:
    """Safely detect whether `fn` mutates its input container in-place."""
    if isinstance(base_input, (int, float, str, bytes, tuple, frozenset, bool)) or base_input is None:
        return False
    probe_inp = clone_input(base_input)
    fn(probe_inp)
    try:
        return bool(probe_inp != base_input)
    except Exception:
        return True


def _measure_python_at_n(
    fn: Callable[..., Any],
    base_input: Any,
    *,
    repeats: int = 9,
    min_batch_s: float = 0.002,
    per_step_budget_s: float = 0.35,
    measure_memory: bool = True,
    mutates_input: Optional[bool] = None,
) -> SizeSample:
    """Measure median execution time and peak traced heap bytes at a single N."""
    if mutates_input is None:
        mutates_input = _detect_mutates(fn, base_input)

    # Warmup call (clone OUTSIDE timer so clone cost never biases warmup_s!)
    warm_inp = clone_input(base_input) if mutates_input else base_input
    t0 = time.perf_counter_ns()
    fn(warm_inp)
    warmup_s = (time.perf_counter_ns() - t0) / 1e9

    # For ultra-fast read-only functions, refine warmup timing over 25 calls to avoid tick noise
    if not mutates_input and warmup_s < 1e-4:
        t0 = time.perf_counter_ns()
        for _ in range(25):
            fn(base_input)
        warmup_s = ((time.perf_counter_ns() - t0) / 1e9) / 25.0

    # Determine inner batching so timer resolution is sharp (~2ms window) without excessive cloning
    max_iters = 25_000 if not mutates_input else 80
    if warmup_s < 1e-7:
        iters = max_iters
    elif warmup_s < min_batch_s:
        iters = max(1, min(max_iters, int(min_batch_s / max(warmup_s, 1e-8))))
    else:
        iters = 1

    # Reduce repeats if a single call is already heavy
    eff_repeats = repeats
    if warmup_s > 0.05:
        eff_repeats = min(repeats, 5)
    if warmup_s > 0.15:
        eff_repeats = min(repeats, 3)

    # Measure peak memory cleanly in one dedicated pass
    peak_bytes: Optional[int] = None
    if measure_memory:
        mem_input = clone_input(base_input) if mutates_input else base_input
        gc.collect()
        was_tracing = tracemalloc.is_tracing()
        if not was_tracing:
            tracemalloc.start()
        tracemalloc.reset_peak()
        fn(mem_input)
        _, peak = tracemalloc.get_traced_memory()
        if not was_tracing:
            tracemalloc.stop()
        peak_bytes = int(peak)

    raw_times: List[float] = []
    step_start = time.perf_counter()
    gc_was_enabled = gc.isenabled()
    try:
        gc.collect()
        gc.disable()
        for r in range(eff_repeats):
            if r >= 3 and (time.perf_counter() - step_start) > per_step_budget_s:
                break
            if not mutates_input:
                if iters == 1:
                    t_start = time.perf_counter_ns()
                    fn(base_input)
                    elapsed = (time.perf_counter_ns() - t_start) / 1e9
                else:
                    t_start = time.perf_counter_ns()
                    for _ in range(iters):
                        fn(base_input)
                    elapsed = ((time.perf_counter_ns() - t_start) / 1e9) / iters
            elif iters == 1:
                inp = clone_input(base_input)
                t_start = time.perf_counter_ns()
                fn(inp)
                elapsed = (time.perf_counter_ns() - t_start) / 1e9
            else:
                # Pre-clone outside timer so clone cost is NEVER counted!
                copies = [clone_input(base_input) for _ in range(iters)]
                t_start = time.perf_counter_ns()
                for inp in copies:
                    fn(inp)
                elapsed = ((time.perf_counter_ns() - t_start) / 1e9) / iters
            raw_times.append(elapsed)
    finally:
        if gc_was_enabled:
            gc.enable()

    if not raw_times:
        raw_times = [warmup_s]

    trimmed = _trim_iqr(raw_times)
    s = sorted(trimmed)
    q1 = s[len(s) // 4]
    q3 = s[(3 * len(s)) // 4]
    return SizeSample(
        n=0,  # filled by caller
        median_s=statistics.median(trimmed),
        mean_s=statistics.fmean(trimmed),
        min_s=min(trimmed),
        max_s=max(trimmed),
        iqr_s=max(0.0, q3 - q1),
        peak_bytes=peak_bytes,
        raw_times_s=raw_times,
        iters_per_sample=iters,
    )


def _default_size_schedule(kind: str) -> List[int]:
    if kind == "int":
        # Safe progressive ladder that probes both exponential (N<=32) and polynomial (N up to 65536)
        return [8, 12, 16, 20, 24, 28, 32, 48, 64, 128, 256, 512, 1024, 2048, 4096, 8192, 16384]
    if kind == "matrix":
        return [8, 12, 16, 24, 32, 48, 64, 96, 128]
    return [32, 64, 128, 256, 512, 1024, 2048, 4096, 8192, 16384, 32768]


def profile_python_callable(
    fn: Callable[..., Any],
    *,
    target_name: str = "<callable>",
    input_kind: str = "auto",
    topology: str = "random",
    sizes: Optional[Sequence[int]] = None,
    input_factory: Optional[Callable[[int], Any]] = None,
    repeats: int = 9,
    per_step_budget_s: float = 0.35,
    total_budget_s: float = 4.0,
    seed: int = 42,
    measure_memory: bool = True,
) -> ProfileResult:
    """Empirically profile a Python callable across scaling sizes N."""
    if input_factory is not None:
        resolved_kind = input_kind if input_kind != "auto" else "custom"
    else:
        resolved_kind, probe_err = probe_compatible_kind(fn, input_kind)
        if probe_err and input_kind == "auto":
            raise RuntimeError(
                f"Could not auto-detect compatible input for '{target_name}'. Last error: {probe_err}. "
                "Specify --input-kind or --input-factory explicitly."
            )

    schedule = list(sizes) if sizes else _default_size_schedule(resolved_kind)
    samples: List[SizeSample] = []
    stopped_reason: Optional[str] = None
    t_global = time.perf_counter()
    mutates_flag: Optional[bool] = None

    for idx, n in enumerate(schedule):
        if len(samples) >= 5 and (time.perf_counter() - t_global) > total_budget_s:
            stopped_reason = f"Total time budget ({total_budget_s:.1f}s) reached after N={samples[-1].n}."
            break

        # Predict if next step would blow up catastrophically (e.g. exponential jump)
        if len(samples) >= 4:
            prev_n, prev_t = samples[-1].n, samples[-1].median_s
            prev2_n, prev2_t = samples[-2].n, samples[-2].median_s
            if prev_t > 0.04 and prev2_t > 0 and prev_n > prev2_n:
                growth = prev_t / prev2_t
                step_ratio = (n - prev_n) / max(prev_n - prev2_n, 1)
                est_next = prev_t * (growth ** max(step_ratio, 1.0))
                if est_next > per_step_budget_s * 3.0 and len(samples) >= 5:
                    stopped_reason = (
                        f"Adaptive guard stopped before N={n} (projected {est_next:.2f}s > budget)."
                    )
                    break

        inp = input_factory(n) if input_factory is not None else generate_input(resolved_kind, n, topology, seed)
        if mutates_flag is None:
            mutates_flag = _detect_mutates(fn, inp)
        sample = _measure_python_at_n(
            fn,
            inp,
            repeats=repeats,
            per_step_budget_s=per_step_budget_s,
            measure_memory=measure_memory,
            mutates_input=mutates_flag,
        )
        sample.n = n
        samples.append(sample)

        # If we already got a wide, clean scaling curve (>256x range in N) and calls are substantial, stop cleanly
        if (
            sizes is None
            and len(samples) >= 7
            and (samples[-1].n / max(samples[0].n, 1)) >= 64
            and samples[-1].median_s >= 0.02
            and (time.perf_counter() - t_global) > total_budget_s * 0.45
        ):
            break

        if len(samples) >= 5 and sample.median_s > per_step_budget_s:
            stopped_reason = f"Per-step budget ({per_step_budget_s:.2f}s) reached at N={n}."
            break

    if len(samples) < 3:
        raise RuntimeError(
            f"Only collected {len(samples)} valid data points for '{target_name}'; need at least 3."
        )

    ns = [s.n for s in samples]
    ts = [s.median_s for s in samples]
    time_analysis = fit_complexity(ns, ts, is_time=True)

    space_analysis: Optional[ComplexityAnalysis] = None
    if measure_memory and all(s.peak_bytes is not None for s in samples):
        mem_vals = [float(s.peak_bytes or 0) for s in samples]
        space_analysis = fit_complexity(ns, mem_vals, is_time=False)

    return ProfileResult(
        target=target_name,
        runtime="python",
        input_kind=resolved_kind,
        topology=topology,
        samples=samples,
        time_analysis=time_analysis,
        space_analysis=space_analysis,
        stopped_early_reason=stopped_reason,
    )


def profile_adversarial_python(
    fn: Callable[..., Any],
    *,
    target_name: str = "<callable>",
    input_kind: str = "auto",
    topologies: Sequence[str] = ADVERSARIAL_TOPOLOGIES,
    sizes: Optional[Sequence[int]] = None,
    repeats: int = 7,
    per_step_budget_s: float = 0.20,
    total_budget_per_topo_s: float = 1.6,
    seed: int = 42,
) -> AdversarialResult:
    """Probe a Python callable across multiple adversarial input topologies to catch worst-case cliffs."""
    resolved_kind, probe_err = probe_compatible_kind(fn, input_kind)
    if probe_err and input_kind == "auto":
        raise RuntimeError(f"Could not auto-detect input kind for '{target_name}': {probe_err}")

    if resolved_kind == "int":
        topos_to_run: Tuple[str, ...] = ("random",)
    else:
        topos_to_run = tuple(topologies)

    profiles: Dict[str, ProfileResult] = {}
    for topo in topos_to_run:
        profiles[topo] = profile_python_callable(
            fn,
            target_name=target_name,
            input_kind=resolved_kind,
            topology=topo,
            sizes=sizes,
            repeats=repeats,
            per_step_budget_s=per_step_budget_s,
            total_budget_s=total_budget_per_topo_s,
            seed=seed,
            measure_memory=False,
        )

    avg_topo = "random" if "random" in profiles else next(iter(profiles))
    avg_prof = profiles[avg_topo]

    # Find largest common N across topologies for direct slowdown ratio comparison
    common_ns = set(s.n for s in avg_prof.samples)
    for prof in profiles.values():
        common_ns &= set(s.n for s in prof.samples)
    common_n = max(common_ns) if common_ns else avg_prof.samples[-1].n

    def _time_at(prof: ProfileResult, n_val: int) -> float:
        for s in prof.samples:
            if s.n == n_val:
                return s.median_s
        return prof.time_analysis.fits[0].predict(float(n_val))

    avg_time = max(_time_at(avg_prof, common_n), 1e-12)

    # Worst topology: highest complexity rank, tie-broken by actual runtime at common_n then alpha
    def _severity(item: Tuple[str, ProfileResult]) -> Tuple[int, float, float]:
        _, p = item
        rank = COMPLEXITY_RANK.get(p.time_analysis.best_label, 0)
        return (rank, _time_at(p, common_n), p.time_analysis.empirical_alpha)

    worst_topo, worst_prof = max(profiles.items(), key=_severity)
    worst_time = _time_at(worst_prof, common_n)
    slowdown = worst_time / avg_time

    avg_rank = COMPLEXITY_RANK.get(avg_prof.time_analysis.best_label, 0)
    worst_rank = COMPLEXITY_RANK.get(worst_prof.time_analysis.best_label, 0)
    alpha_gap = worst_prof.time_analysis.empirical_alpha - avg_prof.time_analysis.empirical_alpha

    cliff_detected = (
        (worst_rank > avg_rank and slowdown >= 2.0)
        or (alpha_gap >= 0.45 and slowdown >= 3.0)
        or (slowdown >= 8.0 and worst_rank >= COMPLEXITY_RANK["O(N^2)"])
    )

    if cliff_detected:
        cliff_summary = (
            f"WORST-CASE CLIFF DETECTED: '{avg_topo}' fits {avg_prof.time_analysis.display_label} "
            f"(alpha={avg_prof.time_analysis.empirical_alpha:.2f}), but '{worst_topo}' degrades to "
            f"{worst_prof.time_analysis.display_label} (alpha={worst_prof.time_analysis.empirical_alpha:.2f}) "
            f"— {slowdown:.1f}x slower at N={common_n:,}!"
        )
    else:
        cliff_summary = (
            f"Consistent scaling across {len(profiles)} topologies: worst='{worst_topo}' "
            f"({worst_prof.time_analysis.display_label}, {slowdown:.2f}x vs '{avg_topo}' at N={common_n:,})."
        )

    return AdversarialResult(
        target=target_name,
        input_kind=resolved_kind,
        profiles=profiles,
        average_topology=avg_topo,
        worst_topology=worst_topo,
        cliff_detected=cliff_detected,
        cliff_summary=cliff_summary,
        slowdown_ratio_at_common_n=slowdown,
        common_n=common_n,
    )


# ---------------------------------------------------------------------------
# Node.js & Generic CLI Command Profilers
# ---------------------------------------------------------------------------

_NODE_HARNESS = r"""
const fs = require('fs');
const path = require('path');
const { performance } = require('perf_hooks');

async function main() {
  const cfg = JSON.parse(fs.readFileSync(0, 'utf8'));
  const modPath = path.resolve(cfg.file);
  let mod;
  try {
    mod = require(modPath);
  } catch (e) {
    mod = await import('file://' + modPath.replace(/\\/g, '/'));
  }
  const fn = mod[cfg.func] || (mod.default && mod.default[cfg.func]);
  if (typeof fn !== 'function') {
    throw new Error(`Exported function '${cfg.func}' not found in ${cfg.file}`);
  }

  function makeInput(kind, n, topology) {
    if (kind === 'int') return n;
    if (kind === 'string') {
      if (topology === 'all_equal') return 'a'.repeat(n);
      if (topology === 'pipe_organ') return 'a'.repeat(Math.max(0, n - 1)) + '!';
      let s = '';
      for (let i = 0; i < n; i++) s += String.fromCharCode(97 + ((i * 17 + 3) % 26));
      return s;
    }
    const arr = new Array(n);
    if (topology === 'sorted') { for (let i = 0; i < n; i++) arr[i] = i; }
    else if (topology === 'reverse') { for (let i = 0; i < n; i++) arr[i] = n - 1 - i; }
    else if (topology === 'all_equal') { arr.fill(42); }
    else if (topology === 'pipe_organ') {
      const h = Math.floor(n / 2);
      for (let i = 0; i < h; i++) arr[i] = i;
      for (let i = h; i < n; i++) arr[i] = n - 1 - i;
    } else {
      let seed = 42 + n;
      for (let i = 0; i < n; i++) {
        seed = (seed * 1664525 + 1013904223) >>> 0;
        arr[i] = seed % Math.max(n * 2, 16);
      }
    }
    if (kind === 'list_str') return arr.map(v => 'tok_' + v);
    return arr;
  }

  function clone(v) { return Array.isArray(v) ? v.slice() : v; }

  // Pre-warm V8 Sparkplug/TurboFan JIT before recording N_0 so mid-run tier-up never flattens slope
  const jitN = Math.min(cfg.sizes[0] || 64, 64);
  const jitBase = makeInput(cfg.input_kind, jitN, cfg.topology);
  const jitStart = performance.now();
  for (let w = 0; w < 400 && (performance.now() - jitStart) < 80; w++) {
    fn(clone(jitBase));
  }

  const samples = [];
  const tGlobal = performance.now();
  let stoppedReason = null;

  for (const n of cfg.sizes) {
    if (samples.length >= 5 && (performance.now() - tGlobal) / 1000 > cfg.total_budget_s) {
      stoppedReason = `Total time budget (${cfg.total_budget_s}s) reached.`;
      break;
    }
    const base = makeInput(cfg.input_kind, n, cfg.topology);
    const w0 = performance.now();
    fn(clone(base));
    const warmMs = performance.now() - w0;
    const iters = warmMs < 1.0 ? Math.max(1, Math.min(50, Math.floor(2.0 / Math.max(warmMs, 0.01)))) : 1;
    const times = [];
    for (let r = 0; r < cfg.repeats; r++) {
      const copies = Array.from({ length: iters }, () => clone(base));
      const t0 = process.hrtime.bigint();
      for (let k = 0; k < iters; k++) fn(copies[k]);
      const dt = Number(process.hrtime.bigint() - t0) / 1e9 / iters;
      times.push(dt);
      if (r >= 3 && dt * (r + 1) > cfg.per_step_budget_s) break;
    }
    times.sort((a, b) => a - b);
    const med = times[Math.floor(times.length / 2)];
    samples.push({
      n,
      median_s: med,
      mean_s: times.reduce((a, b) => a + b, 0) / times.length,
      min_s: times[0],
      max_s: times[times.length - 1],
      iqr_s: times[Math.floor((3 * times.length) / 4)] - times[Math.floor(times.length / 4)],
      peak_bytes: null,
      raw_times_s: times,
      iters_per_sample: iters,
    });
    if (samples.length >= 5 && med > cfg.per_step_budget_s) {
      stoppedReason = `Per-step budget (${cfg.per_step_budget_s}s) reached at N=${n}.`;
      break;
    }
  }
  process.stdout.write(JSON.stringify({ samples, stopped_reason: stoppedReason }));
}
main().catch(err => { console.error(err.stack || String(err)); process.exit(1); });
"""


def profile_node_callable(
    spec: str,
    *,
    input_kind: str = "list_int",
    topology: str = "random",
    sizes: Optional[Sequence[int]] = None,
    repeats: int = 7,
    per_step_budget_s: float = 0.35,
    total_budget_s: float = 4.0,
) -> ProfileResult:
    """Profile an exported JavaScript function (`file.js:funcName`) via local Node.js runtime."""
    if ":" not in spec:
        raise ValueError(f"Node target '{spec}' must use format 'path/to/file.js:exportName'.")
    file_part, func_name = spec.rsplit(":", 1)
    file_path = Path(file_part).resolve()
    if not file_path.is_file():
        raise FileNotFoundError(f"Node target file not found: {file_path}")

    resolved_kind = "list_int" if input_kind == "auto" else input_kind
    schedule = list(sizes) if sizes else _default_size_schedule(resolved_kind)
    payload = json.dumps(
        {
            "file": str(file_path),
            "func": func_name,
            "input_kind": resolved_kind,
            "topology": topology,
            "sizes": schedule,
            "repeats": repeats,
            "per_step_budget_s": per_step_budget_s,
            "total_budget_s": total_budget_s,
        }
    )
    proc = subprocess.run(
        ["node", "-e", _NODE_HARNESS],
        input=payload,
        capture_output=True,
        text=True,
        timeout=max(10.0, total_budget_s * 3.0),
    )
    if proc.returncode != 0:
        raise RuntimeError(f"Node.js profiler failed: {proc.stderr.strip()}")
    data = json.loads(proc.stdout)
    samples = [SizeSample(**s) for s in data["samples"]]
    if len(samples) < 3:
        raise RuntimeError(f"Only collected {len(samples)} Node.js samples; need at least 3.")
    time_analysis = fit_complexity([s.n for s in samples], [s.median_s for s in samples], is_time=True)
    return ProfileResult(
        target=f"{file_path.name}:{func_name}",
        runtime="node",
        input_kind=resolved_kind,
        topology=topology,
        samples=samples,
        time_analysis=time_analysis,
        space_analysis=None,
        stopped_early_reason=data.get("stopped_reason"),
    )


def profile_cli_command(
    cmd_template: str,
    *,
    sizes: Optional[Sequence[int]] = None,
    repeats: int = 5,
    per_step_budget_s: float = 1.0,
    total_budget_s: float = 10.0,
) -> ProfileResult:
    """Profile any external binary or script command containing `{n}` placeholder."""
    if "{n}" not in cmd_template:
        raise ValueError("CLI command template must include '{n}' placeholder, e.g. './bench {n}'.")
    schedule = list(sizes) if sizes else [64, 128, 256, 512, 1024, 2048, 4096]
    samples: List[SizeSample] = []
    stopped_reason: Optional[str] = None
    t_global = time.perf_counter()

    for n in schedule:
        if len(samples) >= 4 and (time.perf_counter() - t_global) > total_budget_s:
            stopped_reason = f"Total budget ({total_budget_s:.1f}s) reached."
            break
        cmd = cmd_template.replace("{n}", str(n))
        # Warmup
        res = subprocess.run(cmd, shell=True, capture_output=True, timeout=max(5.0, per_step_budget_s * 5))
        if res.returncode != 0:
            raise RuntimeError(
                f"Command failed at N={n} (exit {res.returncode}): {res.stderr.decode(errors='replace').strip()}"
            )
        times: List[float] = []
        for _ in range(repeats):
            t0 = time.perf_counter_ns()
            res = subprocess.run(cmd, shell=True, capture_output=True, timeout=max(5.0, per_step_budget_s * 5))
            dt = (time.perf_counter_ns() - t0) / 1e9
            if res.returncode != 0:
                raise RuntimeError(f"Command failed at N={n} (exit {res.returncode})")
            times.append(dt)
            if len(times) >= 3 and sum(times) > per_step_budget_s * 2:
                break
        trimmed = _trim_iqr(times)
        s = sorted(trimmed)
        samples.append(
            SizeSample(
                n=n,
                median_s=statistics.median(trimmed),
                mean_s=statistics.fmean(trimmed),
                min_s=min(trimmed),
                max_s=max(trimmed),
                iqr_s=s[(3 * len(s)) // 4] - s[len(s) // 4],
                peak_bytes=None,
                raw_times_s=times,
            )
        )
        if len(samples) >= 4 and samples[-1].median_s > per_step_budget_s:
            stopped_reason = f"Per-step budget ({per_step_budget_s:.2f}s) reached at N={n}."
            break

    if len(samples) < 3:
        raise RuntimeError(f"Only collected {len(samples)} CLI samples; need at least 3.")
    time_analysis = fit_complexity([s.n for s in samples], [s.median_s for s in samples], is_time=True)
    return ProfileResult(
        target=cmd_template,
        runtime="cmd",
        input_kind="cli_arg",
        topology="cli",
        samples=samples,
        time_analysis=time_analysis,
        space_analysis=None,
        stopped_early_reason=stopped_reason,
    )


def check_complexity_budget(
    analysis: ComplexityAnalysis, max_complexity: str
) -> Tuple[bool, str]:
    """Check whether empirical complexity satisfies a declared Big-O budget."""
    budget_norm = normalize_complexity_label(max_complexity)
    violated = complexity_exceeds(analysis.best_label, budget_norm)
    if violated:
        return (
            False,
            f"BUDGET VIOLATED: measured {analysis.display_label} exceeds limit {budget_norm}.",
        )
    return (
        True,
        f"BUDGET PASSED: measured {analysis.display_label} is within limit {budget_norm}.",
    )
