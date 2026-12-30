"""Unit and integration tests for empirical Python, Adversarial, Node.js, and CLI profilers."""

from __future__ import annotations

import shutil
import sys
import unittest
from pathlib import Path

ROOT_DIR = Path(__file__).resolve().parents[1]
SCRIPTS_DIR = ROOT_DIR / "skills" / "scale-probe" / "scripts"
sys.path.insert(0, str(SCRIPTS_DIR))

from core.profiler import (
    check_complexity_budget,
    load_python_callable,
    profile_adversarial_python,
    profile_cli_command,
    profile_node_callable,
    profile_python_callable,
)


class TestEmpiricalProfiler(unittest.TestCase):
    def test_profile_o1_dict_lookup(self):
        def lookup(d: dict) -> int:
            return len(d)

        res = profile_python_callable(
            lookup,
            target_name="lookup",
            input_kind="dict",
            sizes=[64, 128, 256, 512, 1024, 2048],
            repeats=7,
        )
        self.assertEqual(res.time_analysis.best_label, "O(1)")

    def test_profile_on2_dedupe_and_budget_violation(self):
        fn, name = load_python_callable(str(ROOT_DIR / "examples" / "naive_dedupe.py") + ":dedupe_slow")
        res = profile_python_callable(fn, target_name=name, sizes=[64, 128, 256, 512, 1024], repeats=7)
        self.assertEqual(res.time_analysis.best_label, "O(N^2)")
        self.assertIsNotNone(res.space_analysis)
        self.assertEqual(res.space_analysis.best_label, "O(N)")
        passed, _ = check_complexity_budget(res.time_analysis, "O(N log N)")
        self.assertFalse(passed)

    def test_profile_exponential_fib(self):
        fn, name = load_python_callable(str(ROOT_DIR / "examples" / "naive_dedupe.py") + ":fib_exponential")
        res = profile_python_callable(fn, target_name=name, sizes=[14, 18, 22, 25, 28], repeats=5)
        self.assertEqual(res.time_analysis.best_label, "O(2^N)")
        exp_base = res.time_analysis.fits[0].exp_base
        self.assertIsNotNone(exp_base)
        self.assertGreaterEqual(exp_base, 1.45)
        self.assertLessEqual(exp_base, 1.85)

    def test_adversarial_catches_naive_quicksort_cliff(self):
        fn, name = load_python_callable(str(ROOT_DIR / "examples" / "quicksort_cliff.py") + ":quicksort_naive_pivot")
        adv = profile_adversarial_python(
            fn,
            target_name=name,
            topologies=["random", "sorted", "all_equal"],
            sizes=[64, 128, 256, 512, 1024],
            repeats=5,
        )
        self.assertTrue(adv.cliff_detected)
        self.assertIn(adv.profiles["random"].time_analysis.best_label, ("O(N)", "O(N log N)"))
        self.assertEqual(adv.profiles["sorted"].time_analysis.best_label, "O(N^2)")
        self.assertEqual(adv.profiles["all_equal"].time_analysis.best_label, "O(N^2)")
        self.assertGreater(adv.slowdown_ratio_at_common_n, 10.0)

    def test_adversarial_passes_hardened_quicksort(self):
        fn, name = load_python_callable(str(ROOT_DIR / "examples" / "quicksort_cliff.py") + ":quicksort_hardened")
        adv = profile_adversarial_python(
            fn,
            target_name=name,
            topologies=["random", "sorted", "all_equal"],
            sizes=[64, 128, 256, 512, 1024, 2048],
            repeats=5,
        )
        self.assertFalse(adv.cliff_detected)
        passed, _ = check_complexity_budget(
            adv.profiles[adv.worst_topology].time_analysis, "O(N log N)"
        )
        self.assertTrue(passed)

    def test_custom_input_factory(self):
        def sum_pairs(pairs):
            return sum(a + b for a, b in pairs)

        res = profile_python_callable(
            sum_pairs,
            target_name="sum_pairs",
            input_factory=lambda n: [(i, i + 1) for i in range(n)],
            sizes=[128, 256, 512, 1024, 2048, 4096],
            repeats=7,
        )
        self.assertIn(res.time_analysis.best_label, ("O(N)", "O(N log N)"))

    @unittest.skipUnless(shutil.which("node"), "Node.js not available")
    def test_node_profiler(self):
        spec = str(ROOT_DIR / "examples" / "node_demo.js") + ":dedupeSlow"
        res = profile_node_callable(spec, sizes=[128, 256, 512, 1024, 2048, 4096], repeats=5)
        self.assertEqual(res.runtime, "node")
        self.assertEqual(res.time_analysis.best_label, "O(N^2)")

    def test_cli_command_profiler(self):
        # Measure a quadratic snippet via --cmd
        cmd = f'"{sys.executable}" -c "n={{n}}; s=0\nfor i in range(n):\n for j in range(n): s+=1"'
        res = profile_cli_command(cmd, sizes=[100, 200, 400, 800], repeats=3)
        self.assertEqual(res.runtime, "cmd")
        self.assertEqual(len(res.samples), 4)


if __name__ == "__main__":
    unittest.main()
