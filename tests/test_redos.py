"""Unit tests for Regex AST ReDoS static analyzer and sandboxed empirical PoC verifier."""

from __future__ import annotations

import sys
import unittest
from pathlib import Path

SCRIPTS_DIR = Path(__file__).resolve().parents[1] / "skills" / "scale-probe" / "scripts"
sys.path.insert(0, str(SCRIPTS_DIR))

from core.redos import analyze_regex


class TestRedosAnalyzer(unittest.TestCase):
    def test_redos_001_nested_quantifiers(self):
        rep = analyze_regex(r"^([a-zA-Z0-9]+)+@example\.com$", verify=False)
        self.assertTrue(rep.vulnerable)
        self.assertEqual(rep.risk_level, "critical")
        self.assertEqual(rep.worst_case_class, "O(2^N)")
        self.assertIn("REDOS-001", rep.rule_ids)
        exploit = rep.build_exploit(20)
        self.assertGreaterEqual(len(exploit), 20)

    def test_redos_002_overlapping_alternation(self):
        rep = analyze_regex(r"^(a|aa)+$", verify=False)
        self.assertTrue(rep.vulnerable)
        self.assertIn("REDOS-002", rep.rule_ids)
        self.assertEqual(rep.worst_case_class, "O(2^N)")

    def test_redos_003_adjacent_ambiguous_quantifiers(self):
        rep = analyze_regex(r"^\w+\w+$", verify=False)
        self.assertTrue(rep.vulnerable)
        self.assertIn("REDOS-003", rep.rule_ids)
        self.assertEqual(rep.worst_case_class, "O(N^2)")

    def test_redos_004_chained_wildcards(self):
        rep = analyze_regex(r"^.*a.*a.*b$", verify=False)
        self.assertTrue(rep.vulnerable)
        self.assertIn("REDOS-004", rep.rule_ids)
        self.assertIn(rep.worst_case_class, ("O(N^2)", "O(N^3)"))

    def test_redos_005_backref_under_quantifier(self):
        rep = analyze_regex(r"^(\w+\1)+$", verify=False)
        self.assertTrue(rep.vulnerable)
        self.assertIn("REDOS-005", rep.rule_ids)

    def test_safe_patterns_not_flagged(self):
        safe_patterns = [
            r"^[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}$",
            r"^a+$",
            r"^[^a]*a[^a]*a[^b]*b$",
            r"^\d{4}-\d{2}-\d{2}$",
            r"^(?>a+)+$",   # atomic group prevents backtracking
            r"^(a++)+$",    # possessive quantifier prevents backtracking
        ]
        for pat in safe_patterns:
            with self.subTest(pattern=pat):
                rep = analyze_regex(pat, verify=False)
                self.assertFalse(rep.vulnerable, f"Safe pattern falsely flagged: {pat} -> {rep.rule_ids}")

    def test_sandboxed_empirical_verification_confirms_exponential(self):
        rep = analyze_regex(r"^(a|aa)+$", verify=True, timeout_per_step_s=0.6)
        self.assertTrue(rep.vulnerable)
        self.assertIsNotNone(rep.verification)
        self.assertTrue(rep.verification.verified)
        self.assertIn(rep.verification.status, ("confirmed_exponential", "timed_out_blowup"))

    def test_sandboxed_empirical_timeout_does_not_hang(self):
        rep = analyze_regex(r"^(a+)+$", verify=True, timeout_per_step_s=0.35)
        self.assertTrue(rep.vulnerable)
        self.assertIsNotNone(rep.verification)
        self.assertTrue(rep.verification.verified)


if __name__ == "__main__":
    unittest.main()
