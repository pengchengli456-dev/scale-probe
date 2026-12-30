"""End-to-end CLI tests, reporter checks, and agentskills.io specification compliance tests."""

from __future__ import annotations

import ast
import json
import re
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT_DIR = Path(__file__).resolve().parents[1]
SKILL_DIR = ROOT_DIR / "skills" / "scale-probe"
CLI_PATH = SKILL_DIR / "scripts" / "scale_probe.py"


def _run_cli(*args: str) -> subprocess.CompletedProcess:
    return subprocess.run(
        [sys.executable, str(CLI_PATH), *args],
        cwd=str(ROOT_DIR),
        capture_output=True,
        text=True,
        timeout=30,
    )


class TestCLIEndToEnd(unittest.TestCase):
    def test_version(self):
        proc = _run_cli("--version")
        self.assertEqual(proc.returncode, 0)
        self.assertIn("scale-probe 1.0.1", proc.stdout)

    def test_scan_sarif_and_fail_on(self):
        proc = _run_cli("scan", "examples/", "--format", "sarif", "--fail-on", "critical")
        self.assertEqual(proc.returncode, 2)
        sarif = json.loads(proc.stdout)
        self.assertEqual(sarif["version"], "2.1.0")
        self.assertEqual(sarif["runs"][0]["tool"]["driver"]["name"], "scale-probe")
        self.assertGreater(len(sarif["runs"][0]["results"]), 5)

    def test_profile_budget_pass_and_fail_and_html(self):
        with tempfile.TemporaryDirectory() as tmp:
            html_out = Path(tmp) / "report.html"
            proc_fail = _run_cli(
                "profile",
                "examples/naive_dedupe.py:dedupe_slow",
                "--sizes",
                "64,128,256,512,1024",
                "--max-complexity",
                "O(N log N)",
                "--html",
                str(html_out),
            )
            self.assertEqual(proc_fail.returncode, 2)
            self.assertIn("BUDGET VIOLATED", proc_fail.stdout)
            self.assertTrue(html_out.is_file())
            html_text = html_out.read_text(encoding="utf-8")
            self.assertIn("<svg", html_text)
            self.assertIn("toggleScale", html_text)

            proc_pass = _run_cli(
                "profile",
                "examples/naive_dedupe.py:dedupe_fast",
                "--sizes",
                "128,256,512,1024,2048,4096",
                "--max-complexity",
                "O(N log N)",
                "--format",
                "json",
            )
            self.assertEqual(proc_pass.returncode, 0)
            payload = json.loads(proc_pass.stdout)
            self.assertTrue(payload["budget"]["passed"])

    def test_compare_exit_codes(self):
        proc_bad = _run_cli(
            "compare",
            "--before",
            "examples/naive_dedupe.py:dedupe_slow",
            "--after",
            "examples/naive_dedupe.py:dedupe_broken",
            "--sizes",
            "32,64,128",
        )
        self.assertEqual(proc_bad.returncode, 3)
        self.assertIn("EQUIVALENCE FAILED", proc_bad.stdout)

        proc_ok = _run_cli(
            "compare",
            "--before",
            "examples/naive_dedupe.py:dedupe_slow",
            "--after",
            "examples/naive_dedupe.py:dedupe_fast",
            "--sizes",
            "64,128,256,512",
            "--format",
            "markdown",
        )
        self.assertEqual(proc_ok.returncode, 0)
        self.assertIn("VERIFIED SPEEDUP", proc_ok.stdout)

    def test_redos_cli_pattern_and_fail_flag(self):
        proc = _run_cli("redos", "--pattern", "^(a+)+$", "--fail-on-vulnerable", "--format", "json")
        self.assertEqual(proc.returncode, 2)
        data = json.loads(proc.stdout)
        self.assertTrue(data[0]["vulnerable"])

    def test_audit_generates_combined_html(self):
        with tempfile.TemporaryDirectory() as tmp:
            html_out = Path(tmp) / "audit.html"
            proc = _run_cli(
                "audit",
                "examples/naive_dedupe.py",
                "--target",
                "examples/naive_dedupe.py:dedupe_slow",
                "--html",
                str(html_out),
            )
            self.assertEqual(proc.returncode, 0)
            text = html_out.read_text(encoding="utf-8")
            self.assertIn("Empirical Big-O Profile", text)
            self.assertIn("Static Complexity", text)


class TestAgentSkillsSpecCompliance(unittest.TestCase):
    def test_skill_md_frontmatter_and_links(self):
        skill_md = SKILL_DIR / "SKILL.md"
        self.assertTrue(skill_md.is_file())
        content = skill_md.read_text(encoding="utf-8")
        self.assertTrue(content.startswith("---\n"))
        parts = content.split("---", 2)
        self.assertEqual(len(parts), 3)
        frontmatter = parts[1]

        name_m = re.search(r"^name:\s*([a-z0-9-]+)\s*$", frontmatter, re.MULTILINE)
        self.assertIsNotNone(name_m)
        self.assertEqual(name_m.group(1), SKILL_DIR.name)
        self.assertLessEqual(len(name_m.group(1)), 64)
        self.assertIn("description:", frontmatter)
        # Ensure no install tracking metadata leaked into source
        self.assertNotIn("github-repo:", frontmatter)
        self.assertNotIn("github-tree-sha:", frontmatter)

        # Verify all relative markdown links inside SKILL.md exist on disk
        for rel in re.findall(r"\]\(\./([^)]+)\)", parts[2]):
            self.assertTrue((SKILL_DIR / rel).exists(), f"Broken link in SKILL.md: ./{rel}")

    def test_zero_external_dependencies_in_scripts(self):
        stdlib_names = set(getattr(sys, "stdlib_module_names", set())) | {"core"}
        for py_file in (SKILL_DIR / "scripts").rglob("*.py"):
            tree = ast.parse(py_file.read_text(encoding="utf-8"), filename=str(py_file))
            for node in ast.walk(tree):
                if isinstance(node, ast.Import):
                    for alias in node.names:
                        top = alias.name.split(".")[0]
                        self.assertIn(top, stdlib_names, f"Third-party import '{top}' in {py_file}")
                elif isinstance(node, ast.ImportFrom) and node.level == 0 and node.module:
                    top = node.module.split(".")[0]
                    self.assertIn(top, stdlib_names, f"Third-party import '{top}' in {py_file}")

    def test_plugin_manifests_valid_json(self):
        for rel in ("plugin.json", ".claude-plugin/plugin.json", ".claude-plugin/marketplace.json"):
            p = ROOT_DIR / rel
            self.assertTrue(p.is_file(), f"Missing manifest: {rel}")
            data = json.loads(p.read_text(encoding="utf-8"))
            self.assertIsInstance(data, dict)


if __name__ == "__main__":
    unittest.main()
