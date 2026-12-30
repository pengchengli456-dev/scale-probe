"""Statistical Big-O complexity modeling, SLA cliff extrapolation, and hypothesis testing.

Pure Python 3.9+ standard library implementation:
- Relative-error Weighted Least Squares (WLS) with non-negative constraints (a >= 0, b >= 0)
- Bayesian Information Criterion (BIC) across 8 asymptotic classes:
  O(1), O(log N), O(N), O(N log N), O(N^2), O(N^2 log N), O(N^3), O(2^N) [general c^N]
- Upper-tail log-log power-law exponent estimation (alpha)
- T(N)/N vs ln(N) quotient correlation disambiguator for O(N) vs O(N log N)
- SLA cliff extrapolation (projected wall-time at 1K/10K/100K/1M & max safe N)
- Exact Welch's t-test (via regularized incomplete beta continued fraction) & Mann-Whitney U
"""

from __future__ import annotations

import math
import statistics
from dataclasses import dataclass, field
from typing import Callable, Dict, List, Optional, Sequence, Tuple


COMPLEXITY_ORDER: Tuple[str, ...] = (
    "O(1)",
    "O(log N)",
    "O(N)",
    "O(N log N)",
    "O(N^2)",
    "O(N^2 log N)",
    "O(N^3)",
    "O(2^N)",
)

COMPLEXITY_RANK: Dict[str, int] = {label: idx for idx, label in enumerate(COMPLEXITY_ORDER)}

_ALIASES: Dict[str, str] = {
    "o(1)": "O(1)",
    "1": "O(1)",
    "constant": "O(1)",
    "o(logn)": "O(log N)",
    "o(log(n))": "O(log N)",
    "logn": "O(log N)",
    "log": "O(log N)",
    "logarithmic": "O(log N)",
    "o(n)": "O(N)",
    "n": "O(N)",
    "linear": "O(N)",
    "o(nlogn)": "O(N log N)",
    "o(n*logn)": "O(N log N)",
    "o(n*log(n))": "O(N log N)",
    "o(nlog(n))": "O(N log N)",
    "nlogn": "O(N log N)",
    "linearithmic": "O(N log N)",
    "o(n^2)": "O(N^2)",
    "o(n2)": "O(N^2)",
    "o(n²)": "O(N^2)",
    "n^2": "O(N^2)",
    "n2": "O(N^2)",
    "quadratic": "O(N^2)",
    "o(n^2logn)": "O(N^2 log N)",
    "o(n^2*logn)": "O(N^2 log N)",
    "o(n²logn)": "O(N^2 log N)",
    "n^2logn": "O(N^2 log N)",
    "o(n^3)": "O(N^3)",
    "o(n3)": "O(N^3)",
    "o(n³)": "O(N^3)",
    "n^3": "O(N^3)",
    "n3": "O(N^3)",
    "cubic": "O(N^3)",
    "o(2^n)": "O(2^N)",
    "o(c^n)": "O(2^N)",
    "2^n": "O(2^N)",
    "exponential": "O(2^N)",
    "exp": "O(2^N)",
}


def normalize_complexity_label(raw: str) -> str:
    """Normalize user-provided Big-O string to canonical label."""
    cleaned = raw.strip().lower().replace(" ", "").replace("·", "*")
    if cleaned in _ALIASES:
        return _ALIASES[cleaned]
    raise ValueError(
        f"Unrecognized complexity budget '{raw}'. Expected one of: {', '.join(COMPLEXITY_ORDER)}"
    )


def complexity_exceeds(actual: str, budget: str) -> bool:
    """Return True if actual complexity class is strictly worse than budget."""
    actual_norm = normalize_complexity_label(actual)
    budget_norm = normalize_complexity_label(budget)
    return COMPLEXITY_RANK[actual_norm] > COMPLEXITY_RANK[budget_norm]


@dataclass
class ModelFit:
    label: str
    a: float  # intercept (>= 0)
    b: float  # scale coefficient (>= 0)
    exp_base: Optional[float]  # only populated for O(2^N) general c^N
    r_squared: float
    log_r_squared: float
    rel_rmse: float
    bic: float
    predictions: List[float] = field(default_factory=list)

    def predict(self, n: float) -> float:
        if n <= 0:
            return max(0.0, self.a)
        if self.label == "O(1)":
            return max(0.0, self.a)
        if self.label == "O(2^N)":
            base = self.exp_base if self.exp_base and self.exp_base > 1.0 else 2.0
            log_val = n * math.log(base)
            if log_val > 700.0:
                return float("inf")
            return self.a + self.b * math.exp(log_val)
        basis = _BASIS_FUNCTIONS[self.label](n)
        return self.a + self.b * basis

    def to_dict(self) -> Dict[str, object]:
        return {
            "label": self.label,
            "a": self.a,
            "b": self.b,
            "exp_base": self.exp_base,
            "r_squared": round(self.r_squared, 6),
            "log_r_squared": round(self.log_r_squared, 6),
            "rel_rmse": round(self.rel_rmse, 6),
            "bic": round(self.bic, 4),
        }


@dataclass
class ComplexityAnalysis:
    best_label: str
    display_label: str  # e.g., "O(1.62^N) [O(2^N)]" for Fibonacci-like exponential
    confidence: str  # "high", "medium", "low"
    empirical_alpha: float  # power-law exponent T(N) ~ N^alpha
    r_squared: float
    rel_rmse: float
    doubling_ratio: Optional[float]  # median T(2N)/T(N)
    fits: List[ModelFit]
    projections: Dict[int, float]  # N -> projected value (seconds or bytes)
    max_n_sla_100ms: Optional[int]
    max_n_sla_1s: Optional[int]
    notes: List[str] = field(default_factory=list)

    def to_dict(self) -> Dict[str, object]:
        return {
            "best_label": self.best_label,
            "display_label": self.display_label,
            "confidence": self.confidence,
            "empirical_alpha": round(self.empirical_alpha, 4),
            "r_squared": round(self.r_squared, 6),
            "rel_rmse": round(self.rel_rmse, 6),
            "doubling_ratio": round(self.doubling_ratio, 4) if self.doubling_ratio is not None else None,
            "projections": {
                str(k): (None if not math.isfinite(v) else v) for k, v in self.projections.items()
            },
            "max_n_sla_100ms": self.max_n_sla_100ms,
            "max_n_sla_1s": self.max_n_sla_1s,
            "notes": self.notes,
            "candidates": [f.to_dict() for f in self.fits[:5]],
        }


def _safe_log(n: float) -> float:
    return math.log(max(n, 2.0))


_BASIS_FUNCTIONS: Dict[str, Callable[[float], float]] = {
    "O(log N)": lambda n: _safe_log(n),
    "O(N)": lambda n: float(n),
    "O(N log N)": lambda n: float(n) * _safe_log(n),
    "O(N^2)": lambda n: float(n) ** 2,
    "O(N^2 log N)": lambda n: (float(n) ** 2) * _safe_log(n),
    "O(N^3)": lambda n: float(n) ** 3,
}


def _spearman_corr(xs: Sequence[float], ys: Sequence[float]) -> float:
    """Compute Spearman rank correlation coefficient in pure Python."""
    n = len(xs)
    if n < 3:
        return 0.0

    def _ranks(vals: Sequence[float]) -> List[float]:
        indexed = sorted(enumerate(vals), key=lambda p: p[1])
        ranks = [0.0] * n
        i = 0
        while i < n:
            j = i
            while j + 1 < n and indexed[j + 1][1] == indexed[i][1]:
                j += 1
            avg_rank = (i + j) / 2.0 + 1.0
            for k in range(i, j + 1):
                ranks[indexed[k][0]] = avg_rank
            i = j + 1
        return ranks

    rx = _ranks(xs)
    ry = _ranks(ys)
    mx = sum(rx) / n
    my = sum(ry) / n
    num = sum((a - mx) * (b - my) for a, b in zip(rx, ry))
    den_x = math.sqrt(sum((a - mx) ** 2 for a in rx))
    den_y = math.sqrt(sum((b - my) ** 2 for b in ry))
    if den_x == 0.0 or den_y == 0.0:
        return 0.0
    return num / (den_x * den_y)


def _ols_slope_intercept(xs: Sequence[float], ys: Sequence[float]) -> Tuple[float, float, float]:
    """Unweighted OLS returning (slope, intercept, r_squared)."""
    n = len(xs)
    if n < 2:
        return 0.0, (ys[0] if ys else 0.0), 0.0
    mx = sum(xs) / n
    my = sum(ys) / n
    sxx = sum((x - mx) ** 2 for x in xs)
    if sxx <= 1e-30:
        return 0.0, my, 0.0
    sxy = sum((x - mx) * (y - my) for x, y in zip(xs, ys))
    slope = sxy / sxx
    intercept = my - slope * mx
    ss_tot = sum((y - my) ** 2 for y in ys)
    ss_res = sum((y - (intercept + slope * x)) ** 2 for x, y in zip(xs, ys))
    r2 = 1.0 - (ss_res / ss_tot) if ss_tot > 1e-30 else 1.0
    return slope, intercept, max(0.0, min(1.0, r2))


def _fit_nonneg_wls(
    fs: Sequence[float], ys: Sequence[float], weights: Sequence[float]
) -> Tuple[float, float]:
    """Solve min_{a >= 0, b >= 0} sum w_i * (y_i - (a + b * f_i))^2 exactly via KKT."""
    sw = sum(weights)
    if sw <= 0.0:
        return 0.0, 0.0
    sf = sum(w * f for w, f in zip(weights, fs))
    sy = sum(w * y for w, y in zip(weights, ys))
    sff = sum(w * f * f for w, f in zip(weights, fs))
    sfy = sum(w * f * y for w, f, y in zip(weights, fs, ys))

    det = sw * sff - sf * sf

    candidates: List[Tuple[float, float]] = []
    # Interior solution
    if abs(det) > 1e-30:
        a_u = (sff * sy - sf * sfy) / det
        b_u = (sw * sfy - sf * sy) / det
        if a_u >= 0.0 and b_u >= 0.0:
            candidates.append((a_u, b_u))

    # Boundary a = 0, b >= 0
    if sff > 1e-30:
        b0 = max(0.0, sfy / sff)
        candidates.append((0.0, b0))

    # Boundary b = 0, a >= 0
    a0 = max(0.0, sy / sw)
    candidates.append((a0, 0.0))

    # Origin
    candidates.append((0.0, 0.0))

    def _loss(ab: Tuple[float, float]) -> float:
        a, b = ab
        return sum(w * ((y - (a + b * f)) ** 2) for w, f, y in zip(weights, fs, ys))

    return min(candidates, key=_loss)


def _evaluate_fit(
    label: str,
    a: float,
    b: float,
    preds: List[float],
    ys: Sequence[float],
    num_params: int,
    exp_base: Optional[float] = None,
) -> ModelFit:
    k = len(ys)
    eps = max(min(y for y in ys if y > 0) * 1e-3, 1e-12) if any(y > 0 for y in ys) else 1e-12
    rel_sq_errors = [((y - p) / max(y, eps)) ** 2 for y, p in zip(ys, preds)]
    rel_mse = sum(rel_sq_errors) / max(k, 1)
    rel_rmse = math.sqrt(rel_mse)

    mean_y = sum(ys) / max(k, 1)
    ss_tot = sum((y - mean_y) ** 2 for y in ys)
    ss_res = sum((y - p) ** 2 for y, p in zip(ys, preds))
    r2 = 1.0 - (ss_res / ss_tot) if ss_tot > 1e-30 else (1.0 if ss_res < 1e-24 else 0.0)
    r2 = max(-1.0, min(1.0, r2))

    # Log-space R^2 (sensitive to multi-order-of-magnitude fidelity)
    log_y = [math.log(max(y, eps)) for y in ys]
    log_p = [math.log(max(p, eps)) for p in preds]
    mean_ly = sum(log_y) / max(k, 1)
    lss_tot = sum((ly - mean_ly) ** 2 for ly in log_y)
    lss_res = sum((ly - lp) ** 2 for ly, lp in zip(log_y, log_p))
    log_r2 = 1.0 - (lss_res / lss_tot) if lss_tot > 1e-30 else (1.0 if lss_res < 1e-24 else 0.0)
    log_r2 = max(-1.0, min(1.0, log_r2))

    # BIC over relative residual variance
    bic = k * math.log(rel_mse + 1e-12) + num_params * math.log(max(k, 2))
    return ModelFit(
        label=label,
        a=a,
        b=b,
        exp_base=exp_base,
        r_squared=r2,
        log_r_squared=log_r2,
        rel_rmse=rel_rmse,
        bic=bic,
        predictions=preds,
    )


def _compute_doubling_ratio(ns: Sequence[int], ys: Sequence[float]) -> Optional[float]:
    """Compute median normalized doubling factor T(2N)/T(N) from consecutive pairs."""
    ratios: List[float] = []
    for i in range(len(ns) - 1):
        n1, n2 = ns[i], ns[i + 1]
        y1, y2 = ys[i], ys[i + 1]
        if n1 <= 0 or n2 <= n1 or y1 <= 0 or y2 <= 0:
            continue
        step = n2 / n1
        # Normalize to equivalent 2x step via power-law interpolation: (y2/y1)^(log(2)/log(step))
        log_step = math.log(step)
        if log_step > 1e-9:
            exponent = math.log(y2 / y1) / log_step
            if -5.0 < exponent < 30.0:
                ratios.append(2.0 ** exponent)
    if not ratios:
        return None
    # Emphasize upper half where constant overhead has decayed
    tail = ratios[len(ratios) // 3 :] if len(ratios) >= 4 else ratios
    return statistics.median(tail)


def _estimate_upper_alpha(ns: Sequence[int], ys: Sequence[float]) -> float:
    """Estimate asymptotic power-law exponent alpha where y(N) ~ c * N^alpha."""
    pairs = [(n, y) for n, y in zip(ns, ys) if n > 0 and y > 0]
    if len(pairs) < 2:
        return 0.0
    # Use upper ~65% of points to reduce small-N startup overhead bias
    start = max(0, len(pairs) - max(3, int(math.ceil(len(pairs) * 0.65))))
    tail = pairs[start:]
    lx = [math.log(float(n)) for n, _ in tail]
    ly = [math.log(float(y)) for _, y in tail]
    slope, _, _ = _ols_slope_intercept(lx, ly)
    return slope


def _solve_max_n_for_target(fit: ModelFit, target_seconds: float, max_cap: int = 100_000_000) -> Optional[int]:
    """Binary search maximum N such that fit.predict(N) <= target_seconds."""
    if fit.label == "O(1)":
        return max_cap if fit.predict(1000) <= target_seconds else 0
    if fit.predict(1) > target_seconds:
        return 0
    if fit.predict(max_cap) <= target_seconds:
        return max_cap

    lo = 1
    hi = max_cap
    # For exponential, narrow hi rapidly to avoid huge numbers
    if fit.label == "O(2^N)":
        hi = min(hi, 1000)
        while lo < hi and fit.predict(hi) <= target_seconds:
            hi = min(max_cap, hi * 2)
    for _ in range(60):
        mid = (lo + hi + 1) // 2
        if fit.predict(mid) <= target_seconds:
            lo = mid
        else:
            hi = mid - 1
        if lo == hi:
            break
    return lo


def fit_complexity(
    ns: Sequence[int],
    ys: Sequence[float],
    *,
    is_time: bool = True,
) -> ComplexityAnalysis:
    """Fit 8 asymptotic Big-O models to empirical (N, metric) measurements.

    Args:
        ns: Input sizes (strictly increasing positive ints).
        ys: Measured values (median seconds or peak bytes), same length as ns.
        is_time: True for runtime (computes SLA cliffs), False for memory.
    """
    if len(ns) != len(ys) or len(ns) < 3:
        raise ValueError("fit_complexity requires at least 3 paired (N, y) observations.")

    paired = sorted(zip(ns, ys), key=lambda p: p[0])
    s_ns = [int(p[0]) for p in paired]
    s_ys = [max(float(p[1]), 0.0) for p in paired]

    # Guard against all-zero measurements (e.g., 0 traced bytes for O(1) space)
    if max(s_ys) <= 1e-12:
        const_fit = ModelFit("O(1)", 0.0, 0.0, None, 1.0, 1.0, 0.0, -100.0, [0.0] * len(s_ys))
        return ComplexityAnalysis(
            best_label="O(1)",
            display_label="O(1)",
            confidence="high",
            empirical_alpha=0.0,
            r_squared=1.0,
            rel_rmse=0.0,
            doubling_ratio=1.0,
            fits=[const_fit],
            projections={k: 0.0 for k in (1_000, 10_000, 100_000, 1_000_000)},
            max_n_sla_100ms=100_000_000 if is_time else None,
            max_n_sla_1s=100_000_000 if is_time else None,
            notes=["Zero measurable growth across all tested sizes."],
        )

    eps = max(min(y for y in s_ys if y > 0) * 1e-3, 1e-12)
    weights = [1.0 / (max(y, eps) ** 2) for y in s_ys]

    fits: List[ModelFit] = []
    notes: List[str] = []

    # 1. Constant O(1)
    # Optimal WLS constant for relative error minimizes sum ((y - a)/y)^2
    sw_inv_y = sum(1.0 / max(y, eps) for y in s_ys)
    sw_inv_y2 = sum(1.0 / (max(y, eps) ** 2) for y in s_ys)
    a_const = sw_inv_y / sw_inv_y2 if sw_inv_y2 > 0 else statistics.median(s_ys)
    fits.append(_evaluate_fit("O(1)", a_const, 0.0, [a_const] * len(s_ys), s_ys, num_params=1))

    # 2. Polynomial / Polylogarithmic classes
    for label, basis_fn in _BASIS_FUNCTIONS.items():
        fs = [basis_fn(float(n)) for n in s_ns]
        # Scale basis internally for numerical stability
        f_scale = max(fs) if max(fs) > 0 else 1.0
        fs_scaled = [f / f_scale for f in fs]
        a, b_scaled = _fit_nonneg_wls(fs_scaled, s_ys, weights)
        b = b_scaled / f_scale
        preds = [a + b * f for f in fs]
        fits.append(_evaluate_fit(label, a, b, preds, s_ys, num_params=2))

    # 3. General Exponential O(c^N) — only meaningful when max(N) is moderate or growth is explosive
    exp_fit: Optional[ModelFit] = None
    if max(s_ns) <= 200:
        pos_pairs = [(n, y) for n, y in zip(s_ns, s_ys) if y > 0]
        if len(pos_pairs) >= 4:
            # Estimate c from upper tail of ln(y) vs N
            tail_start = max(0, len(pos_pairs) - max(4, int(math.ceil(len(pos_pairs) * 0.65))))
            tail_ns = [float(p[0]) for p in pos_pairs[tail_start:]]
            tail_ly = [math.log(p[1]) for p in pos_pairs[tail_start:]]
            slope_exp, _, r2_exp = _ols_slope_intercept(tail_ns, tail_ly)
            # Require genuine exponential base > 1.08 and non-overflowing basis
            if 0.075 < slope_exp < 5.0 and slope_exp * max(s_ns) < 650.0:
                base = math.exp(slope_exp)
                fs_exp = [math.exp(slope_exp * n) for n in s_ns]
                f_scale = max(fs_exp)
                fs_scaled = [f / f_scale for f in fs_exp]
                a_e, b_scaled_e = _fit_nonneg_wls(fs_scaled, s_ys, weights)
                b_e = b_scaled_e / f_scale
                preds_e = [a_e + b_e * f for f in fs_exp]
                # Count 3 parameters (a, b, base) so exponential doesn't overfit low-N polynomials
                candidate_exp = _evaluate_fit(
                    "O(2^N)", a_e, b_e, preds_e, s_ys, num_params=3, exp_base=base
                )
                # Confirm super-polynomial acceleration before accepting exponential as competitive
                local_alphas: List[float] = []
                for i in range(len(pos_pairs) - 1):
                    n1, y1 = pos_pairs[i]
                    n2, y2 = pos_pairs[i + 1]
                    if n2 > n1 and y2 > y1:
                        local_alphas.append(math.log(y2 / y1) / math.log(n2 / n1))
                accelerating = (
                    len(local_alphas) >= 2 and local_alphas[-1] > max(2.2, local_alphas[0] * 1.25)
                )
                if r2_exp > 0.96 and (accelerating or max(local_alphas or [0.0]) > 3.5):
                    exp_fit = candidate_exp
                    fits.append(exp_fit)

    # Sort primarily by BIC (lower is better)
    fits.sort(key=lambda f: f.bic)

    alpha = _estimate_upper_alpha(s_ns, s_ys)
    doubling = _compute_doubling_ratio(s_ns, s_ys)
    rho = _spearman_corr([float(n) for n in s_ns], s_ys)
    span = max(s_ys) / max(min(s_ys), eps)

    best = fits[0]

    # Diagnostic 1: Flatness / Constant O(1) guard (protects against single-point VM preemption spikes
    # letting a + b*N^3 cheat on flat microbenchmarks)
    const_fit = next(f for f in fits if f.label == "O(1)")
    n_span = s_ns[-1] / max(s_ns[0], 1)
    if (
        (span < 1.45 and (alpha < 0.16 or rho < 0.72))
        or (span < 2.0 and n_span >= 8.0 and alpha < 0.22 and rho < 0.85)
        or (best.label in ("O(N^2)", "O(N^2 log N)", "O(N^3)") and span < 2.8 and alpha < 0.45)
    ):
        if const_fit.rel_rmse < 0.35:
            best = const_fit
            notes.append(f"Flat scaling across tested range (max/min={span:.2f}x, alpha={alpha:.2f}).")

    # Prevent high-order polynomials from winning via huge intercept `a` + noisy tail spike on shared VMs:
    # A genuine O(N^2) curve has upper-tail exponent ~2.0 (doubling ~4x); genuine O(N^3) has ~3.0 (~8x).
    if best.label == "O(N^3)" and alpha < 2.40 and (doubling is None or doubling < 5.3):
        lower = [f for f in fits if f.label in ("O(1)", "O(log N)", "O(N)", "O(N log N)", "O(N^2)", "O(N^2 log N)")]
        if lower:
            best = min(lower, key=lambda f: f.bic)
            notes.append(f"Upper-tail alpha={alpha:.2f} rules out cubic O(N^3).")

    if best.label in ("O(N^2)", "O(N^2 log N)") and alpha < 1.52 and (doubling is None or doubling < 2.85):
        lower = [f for f in fits if f.label in ("O(1)", "O(log N)", "O(N)", "O(N log N)")]
        if lower:
            best = min(lower, key=lambda f: f.bic)
            notes.append(f"Upper-tail alpha={alpha:.2f} rules out quadratic O(N^2).")

    if best.label in ("O(N)", "O(N log N)") and n_span >= 8.0 and alpha < 0.48 and span < 3.2:
        fit_log = next(f for f in fits if f.label == "O(log N)")
        if (
            rho >= 0.90
            and span >= 1.55
            and fit_log.rel_rmse <= 0.10
            and fit_log.r_squared >= 0.92
            and fit_log.rel_rmse < const_fit.rel_rmse * 0.65
        ):
            best = fit_log
        else:
            best = const_fit
        notes.append(
            f"Sub-linear growth (alpha={alpha:.2f}, span={span:.2f}x over {n_span:.0f}x N) rules out O(N)."
        )

    # Guard against noisy step-shifts (e.g., P-core/E-core frequency switch) mimicking O(log N)
    if best.label == "O(log N)" and span < 2.8 and (best.rel_rmse > 0.12 or best.r_squared < 0.90):
        best = const_fit
        notes.append(f"Step-like/noisy sub-linear profile (R^2={best.r_squared:.2f}) fell back to O(1).")

    # Diagnostic 2: Sharp O(N) vs O(N log N) disambiguator using T(N)/N vs ln(N)
    if best.label in ("O(N)", "O(N log N)"):
        fit_n = next(f for f in fits if f.label == "O(N)")
        fit_nlogn = next(f for f in fits if f.label == "O(N log N)")
        # Inspect upper 65% of points where intercept a has minimal distortion
        tail_idx = max(0, len(s_ns) - max(4, int(math.ceil(len(s_ns) * 0.65))))
        tail_ns = s_ns[tail_idx:]
        tail_ys = s_ys[tail_idx:]
        q_vals = [y / float(n) for n, y in zip(tail_ns, tail_ys)]
        ln_vals = [math.log(float(n)) for n in tail_ns]
        q_rho = _spearman_corr(ln_vals, q_vals)
        q_ratio = max(q_vals) / max(min(q_vals), 1e-18)
        expected_ln_ratio = ln_vals[-1] / max(ln_vals[0], 1e-9)
        if best.label == "O(N log N)":
            # Require genuine super-linear quotient growth to prefer O(N log N) over O(N)
            bic_gap = fit_n.bic - fit_nlogn.bic
            min_q_growth = 1.0 + 0.45 * (expected_ln_ratio - 1.0)
            narrow_span = n_span < 6.0
            if q_rho < 0.70 or (q_ratio < min_q_growth and (bic_gap < 6.0 or narrow_span or fit_n.rel_rmse < 0.06)):
                best = fit_n
                notes.append(
                    f"Normalized cost T(N)/N stayed flat (ratio={q_ratio:.2f}x vs ln-expected {expected_ln_ratio:.2f}x); selected O(N)."
                )
        elif best.label == "O(N)":
            bic_gap = fit_nlogn.bic - fit_n.bic
            if (
                q_rho > 0.88
                and q_ratio >= 1.0 + 0.60 * (expected_ln_ratio - 1.0)
                and fit_nlogn.rel_rmse < fit_n.rel_rmse * 0.85
                and bic_gap < 2.0
            ):
                best = fit_nlogn
                notes.append(
                    f"Normalized cost T(N)/N grew monotonically with ln(N) (ratio={q_ratio:.2f}x, rho={q_rho:.2f})."
                )

    # Diagnostic 3: O(N^2) vs O(N^2 log N) disambiguator using T(N)/N^2 vs ln(N)
    # Require strong statistical evidence to prefer O(N^2 log N) over O(N^2) so L1->L2 cache drift
    # on quadratic code never causes false O(N^2 log N) labels.
    if best.label in ("O(N^2)", "O(N^2 log N)"):
        fit_n2 = next(f for f in fits if f.label == "O(N^2)")
        fit_n2l = next(f for f in fits if f.label == "O(N^2 log N)")
        tail_idx = max(0, len(s_ns) - max(4, int(math.ceil(len(s_ns) * 0.65))))
        tail_ns = s_ns[tail_idx:]
        tail_ys = s_ys[tail_idx:]
        q2_vals = [y / float(n * n) for n, y in zip(tail_ns, tail_ys)]
        ln_vals = [math.log(float(n)) for n in tail_ns]
        q2_rho = _spearman_corr(ln_vals, q2_vals)
        q2_ratio = max(q2_vals) / max(min(q2_vals), 1e-18)
        expected_ln_ratio = ln_vals[-1] / max(ln_vals[0], 1e-9)
        min_q2_growth = 1.0 + 0.65 * (expected_ln_ratio - 1.0)
        if best.label == "O(N^2 log N)":
            strong_evidence = (
                q2_rho >= 0.88
                and q2_ratio >= min_q2_growth
                and fit_n2.rel_rmse > 0.08
                and fit_n2l.rel_rmse < fit_n2.rel_rmse * 0.68
            )
            if not strong_evidence:
                best = fit_n2
                notes.append(
                    f"Normalized cost T(N)/N^2 matched quadratic scaling (ratio={q2_ratio:.2f}x, relRMSE={fit_n2.rel_rmse:.3f}); selected O(N^2)."
                )

    # Diagnostic 4: Exponential sanity guard — if best is O(2^N), display exact empirical base
    display_label = best.label
    if best.label == "O(2^N)" and best.exp_base is not None:
        if abs(best.exp_base - 2.0) > 0.15:
            display_label = f"O({best.exp_base:.2f}^N) [exponential]"
        else:
            display_label = "O(2^N)"

    # Re-order fits so chosen best is first
    fits = [best] + [f for f in fits if f is not best]

    # Confidence grading
    second_bic = fits[1].bic if len(fits) > 1 else best.bic + 10.0
    bic_margin = second_bic - best.bic
    if best.rel_rmse <= 0.12 and (best.r_squared >= 0.96 or best.label == "O(1)") and bic_margin >= 2.0:
        confidence = "high"
    elif best.rel_rmse <= 0.25 and (best.r_squared >= 0.88 or best.label == "O(1)"):
        confidence = "medium"
    else:
        confidence = "low"
        notes.append("Noisy measurements or transition regime; consider widening --sizes or increasing --repeats.")

    # Extrapolations
    proj_ns = (1_000, 10_000, 100_000, 1_000_000)
    projections = {n: best.predict(float(n)) for n in proj_ns}

    max_100ms = _solve_max_n_for_target(best, 0.100) if is_time else None
    max_1s = _solve_max_n_for_target(best, 1.000) if is_time else None

    return ComplexityAnalysis(
        best_label=best.label,
        display_label=display_label,
        confidence=confidence,
        empirical_alpha=alpha,
        r_squared=best.r_squared,
        rel_rmse=best.rel_rmse,
        doubling_ratio=doubling,
        fits=fits,
        projections=projections,
        max_n_sla_100ms=max_100ms,
        max_n_sla_1s=max_1s,
        notes=notes,
    )


# ---------------------------------------------------------------------------
# Pure-Stdlib Statistical Hypothesis Tests (Welch's t-test & Mann-Whitney U)
# ---------------------------------------------------------------------------

def _betacf(a: float, b: float, x: float) -> float:
    """Modified Lentz's continued fraction for regularized incomplete beta I_x(a, b)."""
    max_iter = 200
    eps = 3e-12
    fpmin = 1e-300

    qab = a + b
    qap = a + 1.0
    qam = a - 1.0
    c = 1.0
    d = 1.0 - qab * x / qap
    if abs(d) < fpmin:
        d = fpmin
    d = 1.0 / d
    h = d

    for m in range(1, max_iter + 1):
        m2 = 2 * m
        # Even step
        aa = m * (b - m) * x / ((qam + m2) * (a + m2))
        d = 1.0 + aa * d
        if abs(d) < fpmin:
            d = fpmin
        c = 1.0 + aa / c
        if abs(c) < fpmin:
            c = fpmin
        d = 1.0 / d
        h *= d * c

        # Odd step
        aa = -(a + m) * (qab + m) * x / ((a + m2) * (qap + m2))
        d = 1.0 + aa * d
        if abs(d) < fpmin:
            d = fpmin
        c = 1.0 + aa / c
        if abs(c) < fpmin:
            c = fpmin
        d = 1.0 / d
        delta = d * c
        h *= delta
        if abs(delta - 1.0) < eps:
            break

    return h


def regularized_incomplete_beta(a: float, b: float, x: float) -> float:
    """Compute regularized incomplete beta function I_x(a, b) accurately."""
    if x <= 0.0:
        return 0.0
    if x >= 1.0:
        return 1.0
    log_bt = (
        math.lgamma(a + b)
        - math.lgamma(a)
        - math.lgamma(b)
        + a * math.log(x)
        + b * math.log(1.0 - x)
    )
    bt = math.exp(log_bt)
    if x < (a + 1.0) / (a + b + 2.0):
        return bt * _betacf(a, b, x) / a
    return 1.0 - bt * _betacf(b, a, 1.0 - x) / b


def welch_t_test(sample_a: Sequence[float], sample_b: Sequence[float]) -> Dict[str, float]:
    """Two-tailed Welch's t-test (unequal variances) in pure Python stdlib."""
    n1 = len(sample_a)
    n2 = len(sample_b)
    if n1 < 2 or n2 < 2:
        return {"t_stat": 0.0, "df": 0.0, "p_value": 1.0}

    m1 = statistics.fmean(sample_a)
    m2 = statistics.fmean(sample_b)
    v1 = statistics.variance(sample_a)
    v2 = statistics.variance(sample_b)

    se2 = v1 / n1 + v2 / n2
    if se2 <= 1e-30:
        if abs(m1 - m2) <= 1e-30:
            return {"t_stat": 0.0, "df": float(n1 + n2 - 2), "p_value": 1.0}
        return {"t_stat": math.copysign(1e9, m1 - m2), "df": float(n1 + n2 - 2), "p_value": 0.0}

    t_stat = (m1 - m2) / math.sqrt(se2)
    num = se2 * se2
    den = ((v1 / n1) ** 2) / (n1 - 1) + ((v2 / n2) ** 2) / (n2 - 1)
    df = num / den if den > 1e-30 else float(n1 + n2 - 2)
    x = df / (df + t_stat * t_stat)
    p_value = regularized_incomplete_beta(df / 2.0, 0.5, x)
    return {"t_stat": t_stat, "df": df, "p_value": max(0.0, min(1.0, p_value))}


def mann_whitney_u_test(sample_a: Sequence[float], sample_b: Sequence[float]) -> Dict[str, float]:
    """Two-tailed Mann-Whitney U test with tie correction in pure Python stdlib."""
    n1 = len(sample_a)
    n2 = len(sample_b)
    if n1 < 2 or n2 < 2:
        return {"u_stat": 0.0, "z_stat": 0.0, "p_value": 1.0}

    combined = [(v, 0) for v in sample_a] + [(v, 1) for v in sample_b]
    combined.sort(key=lambda item: item[0])

    n = n1 + n2
    r1 = 0.0
    tie_term = 0.0
    i = 0
    while i < n:
        j = i
        while j + 1 < n and combined[j + 1][0] == combined[i][0]:
            j += 1
        t = j - i + 1
        if t > 1:
            tie_term += (t ** 3) - t
        avg_rank = (i + j) / 2.0 + 1.0
        for k in range(i, j + 1):
            if combined[k][1] == 0:
                r1 += avg_rank
        i = j + 1

    u1 = r1 - n1 * (n1 + 1) / 2.0
    u2 = n1 * n2 - u1
    u = min(u1, u2)

    mu = n1 * n2 / 2.0
    denom_tie = n * (n - 1)
    var_factor = ((n + 1) - (tie_term / denom_tie)) if denom_tie > 0 else (n + 1)
    sigma2 = (n1 * n2 / 12.0) * var_factor
    if sigma2 <= 1e-30:
        return {"u_stat": u, "z_stat": 0.0, "p_value": 1.0}

    # Continuity correction
    z = (abs(u1 - mu) - 0.5) / math.sqrt(sigma2)
    z = max(0.0, z)
    p_value = math.erfc(z / math.sqrt(2.0))
    return {"u_stat": u, "z_stat": z, "p_value": max(0.0, min(1.0, p_value))}


def format_duration(seconds: Optional[float]) -> str:
    """Human-readable duration formatting with astronomical cliff protection."""
    if seconds is None or not math.isfinite(seconds):
        return "> heat death"
    if seconds < 0:
        return "0 ns"
    if seconds < 1e-6:
        return f"{seconds * 1e9:.1f} ns"
    if seconds < 1e-3:
        return f"{seconds * 1e6:.2f} us"
    if seconds < 1.0:
        return f"{seconds * 1e3:.2f} ms"
    if seconds < 60.0:
        return f"{seconds:.2f} s"
    if seconds < 3600.0:
        return f"{seconds / 60.0:.1f} min"
    if seconds < 86400.0:
        return f"{seconds / 3600.0:.1f} hr"
    if seconds < 86400.0 * 365.25:
        return f"{seconds / 86400.0:.1f} days"
    years = seconds / (86400.0 * 365.25)
    if years > 1e9:
        return f"{years:.2e} yr"
    return f"{years:,.1f} yr"


def format_bytes(num_bytes: Optional[float]) -> str:
    """Human-readable byte formatting."""
    if num_bytes is None or not math.isfinite(num_bytes):
        return "inf B"
    val = float(num_bytes)
    for unit in ("B", "KB", "MB", "GB", "TB"):
        if abs(val) < 1024.0:
            return f"{val:.1f} {unit}" if unit != "B" else f"{int(val)} B"
        val /= 1024.0
    return f"{val:.1f} PB"
