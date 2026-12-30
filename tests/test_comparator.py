"""Unit tests for equivalence-verified interleaved A/B comparator."""

from __future__ import annotations

import sys
import unittest
from pathlib import Path

ROOT_DIR = Path(__file__).resolve().parents[1]
SCRIPTS_DIR = ROOT_DIR / "skills" / "scale-probe" / "scripts"
sys.path.insert(0, str(SCRIPTS_DIR))

from core.comparator import compare_python_callables, verify_equivalence
from core.profiler import load_python_callable


class TestComparator(unittest.TestCase):
    def test_verified_speedup_with_equivalence_pass(self):
        slow, _ = load_python_callable(str(ROOT_DIR / "examples" / "naive_dedupe.py") + ":dedupe_slow")
        fast, _ = load_python_callable(str(ROOT_DIR / "examples" / "naive_dedupe.py") + ":dedupe_fast")
        res = compare_python_callables(
            slow,
            fast,
            before_name="dedupe_slow",
            after_name="dedupe_fast",
            sizes=[64, 128, 256, 512, 1024],
            repeats=9,
        )
        self.assertTrue(res.equivalence.passed)
        self.assertEqual(res.before_profile.time_analysis.best_label, "O(N^2)")
        self.assertIn(res.after_profile.time_analysis.best_label, ("O(N)", "O(N log N)"))
        self.assertGreater(res.measured_speedup, 8.0)
        self.assertTrue(res.statistically_significant)
        self.assertLess(res.welch_t["p_value"], 0.01)

    def test_equivalence_guard_catches_broken_optimization(self):
        slow, _ = load_python_callable(str(ROOT_DIR / "examples" / "naive_dedupe.py") + ":dedupe_slow")
        broken, _ = load_python_callable(str(ROOT_DIR / "examples" / "naive_dedupe.py") + ":dedupe_broken")
        eq = verify_equivalence(slow, broken, "list_int")
        self.assertFalse(eq.passed)
        self.assertIsNotNone(eq.failure_case)

    def test_in_place_mutating_equivalence(self):
        def sort_a(xs):
            xs.sort()

        def sort_b(xs):
            xs[:] = sorted(xs)

        eq = verify_equivalence(sort_a, sort_b, "list_int")
        self.assertTrue(eq.passed)

        def broken_in_place(xs):
            xs.reverse()

        eq_bad = verify_equivalence(sort_a, broken_in_place, "list_int")
        self.assertFalse(eq_bad.passed)


if __name__ == "__main__":
    unittest.main()
