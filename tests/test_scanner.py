"""Unit tests for multi-language static algorithmic complexity & ReDoS scanner."""

from __future__ import annotations

import sys
import unittest
from pathlib import Path

SCRIPTS_DIR = Path(__file__).resolve().parents[1] / "skills" / "scale-probe" / "scripts"
sys.path.insert(0, str(SCRIPTS_DIR))

from core.scanner import scan_brace_language, scan_path, scan_python_source


class TestPythonScanner(unittest.TestCase):
    def test_detects_python_traps(self):
        src = '''
import re

def slow_all(items, db):
    out = ""
    seen_list = []
    for x in items:
        if x in seen_list:
            continue
        seen_list.append(x)
        out += str(x)
        items.pop(0)
        sorted(seen_list)
        re.compile(r"^(a+)+$")
        db.execute("SELECT 1")
    return out

def bad_fib(n):
    if n <= 1:
        return n
    return bad_fib(n - 1) + bad_fib(n - 2)
'''
        findings = scan_python_source("test.py", src, verify_redos=False)
        rules = {f.rule_id for f in findings}
        self.assertIn("SC-PY-002", rules)
        self.assertIn("SC-PY-003", rules)
        self.assertIn("SC-PY-004", rules)
        self.assertIn("SC-PY-005", rules)
        self.assertIn("SC-PY-006", rules)
        self.assertIn("SC-PY-007", rules)
        self.assertIn("SC-PY-009", rules)
        self.assertIn("REDOS-001", rules)

    def test_python_avoids_false_positives_on_sets_deques_memo_and_tiny_loops(self):
        src = '''
from collections import deque
from functools import lru_cache

def fast_clean(items: list[int], allowed: set[int]) -> list[int]:
    seen = set()
    q = deque(items)
    out = []
    while q:
        x = q.popleft()
        if x in seen or x in allowed:
            continue
        seen.add(x)
        for _ in range(3):
            out.append(x)
    return out

@lru_cache(maxsize=None)
def good_fib(n: int) -> int:
    if n <= 1:
        return n
    return good_fib(n - 1) + good_fib(n - 2)
'''
        findings = scan_python_source("clean.py", src, verify_redos=False)
        self.assertEqual(findings, [], f"Unexpected false positives: {[f.rule_id for f in findings]}")


class TestMultiLanguageScanner(unittest.TestCase):
    def test_typescript_traps_and_comments_ignored(self):
        src = '''
// for (let i = 0; i < n; i++) { arr.includes(i); }
export function slow(a: string[], b: string[]) {
  const r = /^([a-z]+)+$/;
  let acc: string[] = [];
  for (const x of a) {
    if (b.includes(x) && r.test(x)) {
      acc = [...acc, x];
    }
  }
  return acc;
}
'''
        findings = scan_brace_language("a.ts", src, "typescript")
        rules = {f.rule_id for f in findings}
        self.assertIn("REDOS-001", rules)
        self.assertIn("SC-JS-001", rules)
        self.assertIn("SC-JS-003", rules)
        # Commented line 2 must not produce a finding
        self.assertTrue(all(f.line > 2 for f in findings))

    def test_java_go_rust_cpp_traps(self):
        java_src = '''
class A {
  String f(List<String> xs, List<String> ys) {
    String res = "";
    for (String x : xs) {
      Pattern.compile("(a+)+$");
      if (ys.contains(x)) res += x;
    }
    return res;
  }
}
'''
        j_rules = {f.rule_id for f in scan_brace_language("A.java", java_src, "java")}
        self.assertTrue({"SC-JAVA-001", "SC-JAVA-002", "SC-JAVA-003", "REDOS-001"}.issubset(j_rules))

        cpp_src = '''
void bad(const char* s, std::vector<int>& v) {
  for (int i = 0; i < strlen(s); i++) {
    v.erase(v.begin());
  }
}
'''
        c_rules = {f.rule_id for f in scan_brace_language("bad.cpp", cpp_src, "cpp")}
        self.assertIn("SC-CPP-001", c_rules)
        self.assertIn("SC-CPP-002", c_rules)

        rust_src = '''
fn drain(mut v: Vec<i32>) {
  while !v.is_empty() {
    let _re = Regex::new("(a+)+$");
    v.remove(0);
  }
}
'''
        r_rules = {f.rule_id for f in scan_brace_language("lib.rs", rust_src, "rust")}
        self.assertTrue({"SC-RS-001", "SC-RS-002", "REDOS-001"}.issubset(r_rules))

    def test_scan_examples_directory(self):
        examples_dir = Path(__file__).resolve().parents[1] / "examples"
        summary = scan_path(examples_dir, verify_redos=False)
        self.assertGreaterEqual(summary.scanned_files, 5)
        self.assertGreater(summary.counts_by_severity["critical"], 0)
        self.assertGreater(summary.counts_by_severity["high"], 0)


if __name__ == "__main__":
    unittest.main()
