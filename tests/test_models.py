"""Unit tests for statistical Big-O modeling, SLA projections, and hypothesis tests."""

from __future__ import annotations

import math
import random
import sys
import unittest
from pathlib import Path

SCRIPTS_DIR = Path(__file__).resolve().parents[1] / "skills" / "scale-probe" / "scripts"
sys.path.insert(0, str(SCRIPTS_DIR))

from core.models import (
    complexity_exceeds,
    fit_complexity,
    format_bytes,
    format_duration,
    mann_whitney_u_test,
    normalize_complexity_label,
    regularized_incomplete_beta,
    welch_t_test,
)


class TestComplexityFitting(unittest.TestCase):
    def _noisy(self, values, rel_noise=0.025, seed=7):
        rng = random.Random(seed)
        return [v * (1.0 + rng.uniform(-rel_noise, rel_noise)) for v in values]

    def test_constant_o1(self):
        ns = [32, 64, 128, 256, 512, 1024, 2048]
        ys = self._noisy([5e-6] * len(ns), rel_noise=0.05)
        res = fit_complexity(ns, ys)
        self.assertEqual(res.best_label, "O(1)")

    def test_logarithmic_ologn(self):
        ns = [32, 128, 512, 2048, 8192, 32768, 131072]
        ys = self._noisy([1e-6 + 2e-6 * math.log(n) for n in ns], rel_noise=0.015)
        res = fit_complexity(ns, ys)
        self.assertEqual(res.best_label, "O(log N)")

    def test_linear_on(self):
        ns = [64, 128, 256, 512, 1024, 2048, 4096]
        ys = self._noisy([2e-6 + 3e-7 * n for n in ns], rel_noise=0.02)
        res = fit_complexity(ns, ys)
        self.assertEqual(res.best_label, "O(N)")
        self.assertAlmostEqual(res.empirical_alpha, 1.0, delta=0.12)

    def test_linearithmic_onlogn(self):
        ns = [64, 128, 256, 512, 1024, 2048, 4096, 8192]
        ys = self._noisy([1e-6 + 1.5e-7 * n * math.log(n) for n in ns], rel_noise=0.01)
        res = fit_complexity(ns, ys)
        self.assertEqual(res.best_label, "O(N log N)")

    def test_quadratic_on2(self):
        ns = [32, 64, 128, 256, 512, 1024]
        ys = self._noisy([3e-6 + 5e-9 * (n ** 2) for n in ns], rel_noise=0.02)
        res = fit_complexity(ns, ys)
        self.assertEqual(res.best_label, "O(N^2)")
        self.assertAlmostEqual(res.empirical_alpha, 2.0, delta=0.12)

    def test_quadratic_with_cache_drift_stays_on2(self):
        # Simulate +12% L1->L2 cache penalty on largest points — must not misclassify as O(N^2 log N)
        ns = [64, 128, 256, 512, 1024]
        drift = [1.0, 1.0, 1.03, 1.07, 1.12]
        ys = [d * 5e-9 * (n ** 2) for n, d in zip(ns, drift)]
        res = fit_complexity(ns, ys)
        self.assertEqual(res.best_label, "O(N^2)")

    def test_genuine_on2logn(self):
        ns = [32, 64, 128, 256, 512, 1024, 2048]
        ys = self._noisy([2e-9 * (n ** 2) * math.log(n) for n in ns], rel_noise=0.015)
        res = fit_complexity(ns, ys)
        self.assertEqual(res.best_label, "O(N^2 log N)")

    def test_constant_o1_with_last_point_vm_spike(self):
        # Simulate shared-VM preemption spike at N=2048 — must stay O(1), never O(N^3)
        ns = [64, 128, 256, 512, 1024, 2048]
        ys = [1.0e-7, 1.02e-7, 0.99e-7, 1.01e-7, 1.03e-7, 1.65e-7]
        res = fit_complexity(ns, ys)
        self.assertEqual(res.best_label, "O(1)")

    def test_constant_o1_with_pe_core_frequency_shift(self):
        # Simulate Apple Silicon P-core -> E-core clock shift (2.2x step) on O(1) microbenchmark
        ns = [64, 128, 256, 512, 1024, 2048]
        ys = [4.0e-8, 4.1e-8, 4.2e-8, 8.2e-8, 8.5e-8, 8.8e-8]
        res = fit_complexity(ns, ys)
        self.assertEqual(res.best_label, "O(1)")

    def test_cubic_on3(self):
        ns = [16, 32, 48, 64, 96, 128]
        ys = self._noisy([1e-6 + 2e-9 * (n ** 3) for n in ns], rel_noise=0.02)
        res = fit_complexity(ns, ys)
        self.assertEqual(res.best_label, "O(N^3)")
        self.assertAlmostEqual(res.empirical_alpha, 3.0, delta=0.15)

    def test_exponential_fibonacci_phi(self):
        phi = (1.0 + math.sqrt(5.0)) / 2.0
        ns = [12, 16, 20, 24, 28, 30]
        ys = self._noisy([1e-7 * (phi ** n) for n in ns], rel_noise=0.015)
        res = fit_complexity(ns, ys)
        self.assertEqual(res.best_label, "O(2^N)")
        self.assertIn("1.62", res.display_label)

    def test_exponential_2n(self):
        ns = [8, 10, 12, 14, 16, 18, 20]
        ys = self._noisy([5e-8 * (2.0 ** n) for n in ns], rel_noise=0.015)
        res = fit_complexity(ns, ys)
        self.assertEqual(res.best_label, "O(2^N)")
        self.assertEqual(res.display_label, "O(2^N)")

    def test_zero_measurements(self):
        res = fit_complexity([16, 32, 64, 128], [0.0, 0.0, 0.0, 0.0], is_time=False)
        self.assertEqual(res.best_label, "O(1)")

    def test_budget_comparison_and_normalization(self):
        self.assertEqual(normalize_complexity_label("o(n log n)"), "O(N log N)")
        self.assertEqual(normalize_complexity_label("O(n²)"), "O(N^2)")
        self.assertEqual(normalize_complexity_label("linear"), "O(N)")
        self.assertTrue(complexity_exceeds("O(N^2)", "O(N log N)"))
        self.assertFalse(complexity_exceeds("O(N)", "O(N log N)"))
        self.assertFalse(complexity_exceeds("O(N log N)", "O(N log N)"))
        with self.assertRaises(ValueError):
            normalize_complexity_label("O(banana)")

    def test_sla_headroom_monotonic(self):
        ns = [64, 128, 256, 512, 1024]
        ys = [1e-8 * (n ** 2) for n in ns]
        res = fit_complexity(ns, ys, is_time=True)
        self.assertIsNotNone(res.max_n_sla_100ms)
        self.assertIsNotNone(res.max_n_sla_1s)
        self.assertGreater(res.max_n_sla_1s, res.max_n_sla_100ms)


class TestStatisticsAndFormatters(unittest.TestCase):
    def test_regularized_incomplete_beta_known_values(self):
        # I_0.5(1, 1) == 0.5; I_0.5(2, 2) == 0.5; I_0.25(1, 2) == 1 - 0.75^2 = 0.4375
        self.assertAlmostEqual(regularized_incomplete_beta(1.0, 1.0, 0.5), 0.5, places=6)
        self.assertAlmostEqual(regularized_incomplete_beta(2.0, 2.0, 0.5), 0.5, places=6)
        self.assertAlmostEqual(regularized_incomplete_beta(1.0, 2.0, 0.25), 0.4375, places=6)

    def test_welch_t_test_identical_and_distinct(self):
        same = welch_t_test([1.0, 1.1, 0.9, 1.0, 1.05], [1.0, 1.1, 0.9, 1.0, 1.05])
        self.assertAlmostEqual(same["p_value"], 1.0, places=4)

        diff = welch_t_test([10.0, 10.2, 9.8, 10.1, 9.9, 10.0], [1.0, 1.1, 0.9, 1.05, 0.95, 1.0])
        self.assertLess(diff["p_value"], 1e-6)
        self.assertGreater(diff["t_stat"], 50.0)

    def test_mann_whitney_u(self):
        disjoint = mann_whitney_u_test([10, 11, 12, 13, 14, 15], [1, 2, 3, 4, 5, 6])
        self.assertEqual(disjoint["u_stat"], 0.0)
        self.assertLess(disjoint["p_value"], 0.01)

        identical = mann_whitney_u_test([5, 5, 5, 5], [5, 5, 5, 5])
        self.assertEqual(identical["p_value"], 1.0)

    def test_formatters(self):
        self.assertIn("ns", format_duration(2e-7))
        self.assertIn("us", format_duration(5e-5))
        self.assertIn("ms", format_duration(0.05))
        self.assertIn("min", format_duration(125.0))
        self.assertEqual(format_duration(float("inf")), "> heat death")
        self.assertEqual(format_bytes(512), "512 B")
        self.assertIn("KB", format_bytes(2048))
        self.assertIn("MB", format_bytes(5 * 1024 * 1024))


if __name__ == "__main__":
    unittest.main()
