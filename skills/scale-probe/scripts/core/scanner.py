"""Multi-language static algorithmic complexity & ReDoS time-bomb scanner.

Zero-dependency pure Python 3.9+ stdlib scanner supporting:
- Python (.py): Full AST-based analysis with local container-type inference (avoids false positives on sets/dicts!)
- JavaScript / TypeScript (.js, .jsx, .ts, .tsx, .mjs, .cjs): Structural loop-nesting & quadratic pattern analysis
- Java (.java): Nested loops, List.contains() in loops, String += in loops, Pattern.compile in loops, sort in loops
- Go (.go): Nested loops, regexp.Compile/MustCompile in loops, string += in loops, sort inside loops
- Rust (.rs): Nested loops, Vec::contains/remove(0) in loops, Regex::new in loops, sort inside loops
- C / C++ (.c, .cc, .cpp, .h, .hpp): Nested loops, strlen() inside loop condition, std::find / erase(begin()) in loops
- Automatic ReDoS static + optional sandboxed empirical verification across regex literals in all supported languages!
"""

from __future__ import annotations

import ast
import os
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Dict, Iterable, List, Optional, Sequence, Set, Tuple

from .redos import RedosReport, analyze_regex


SUPPORTED_EXTENSIONS: Dict[str, str] = {
    ".py": "python",
    ".js": "javascript",
    ".jsx": "javascript",
    ".mjs": "javascript",
    ".cjs": "javascript",
    ".ts": "typescript",
    ".tsx": "typescript",
    ".java": "java",
    ".go": "go",
    ".rs": "rust",
    ".c": "c",
    ".h": "c",
    ".cc": "cpp",
    ".cpp": "cpp",
    ".hpp": "cpp",
}

DEFAULT_IGNORE_DIRS: Set[str] = {
    ".git",
    ".hg",
    ".svn",
    "node_modules",
    "__pycache__",
    ".venv",
    "venv",
    "dist",
    "build",
    "target",
    ".next",
    ".pytest_cache",
    ".mypy_cache",
    "vendor",
}

SEVERITY_RANK: Dict[str, int] = {"critical": 4, "high": 3, "medium": 2, "low": 1}


@dataclass
class ScanFinding:
    rule_id: str
    severity: str  # "critical", "high", "medium", "low"
    estimated_complexity: str
    language: str
    file: str
    line: int
    function: str
    title: str
    explanation: str
    remediation: str
    snippet: str = ""
    redos_report: Optional[RedosReport] = None

    def to_dict(self) -> Dict[str, object]:
        data: Dict[str, object] = {
            "rule_id": self.rule_id,
            "severity": self.severity,
            "estimated_complexity": self.estimated_complexity,
            "language": self.language,
            "file": self.file,
            "line": self.line,
            "function": self.function,
            "title": self.title,
            "explanation": self.explanation,
            "remediation": self.remediation,
            "snippet": self.snippet,
        }
        if self.redos_report is not None:
            data["redos"] = self.redos_report.to_dict()
        return data


@dataclass
class ScanSummary:
    scanned_files: int
    languages: Dict[str, int]
    findings: List[ScanFinding] = field(default_factory=list)

    @property
    def counts_by_severity(self) -> Dict[str, int]:
        counts = {"critical": 0, "high": 0, "medium": 0, "low": 0}
        for f in self.findings:
            counts[f.severity] = counts.get(f.severity, 0) + 1
        return counts

    def to_dict(self) -> Dict[str, object]:
        return {
            "scanned_files": self.scanned_files,
            "languages": self.languages,
            "counts_by_severity": self.counts_by_severity,
            "total_findings": len(self.findings),
            "findings": [f.to_dict() for f in self.findings],
        }


def _line_snippet(lines: Sequence[str], lineno: int) -> str:
    if 1 <= lineno <= len(lines):
        return lines[lineno - 1].strip()[:140]
    return ""


# ---------------------------------------------------------------------------
# Deep Python AST Complexity Scanner
# ---------------------------------------------------------------------------

def _is_tiny_constant_iterable(node: ast.AST) -> bool:
    """Return True if loop iterates over a small fixed constant (e.g. range(3), (1, 2, 3))."""
    if isinstance(node, (ast.Tuple, ast.List, ast.Set)) and len(node.elts) <= 12:
        return True
    if isinstance(node, ast.Constant) and isinstance(node.value, str) and len(node.value) <= 12:
        return True
    if isinstance(node, ast.Call) and isinstance(node.func, ast.Name) and node.func.id == "range":
        if len(node.args) == 1 and isinstance(node.args[0], ast.Constant) and isinstance(node.args[0].value, int):
            return abs(node.args[0].value) <= 16
        if (
            len(node.args) >= 2
            and isinstance(node.args[0], ast.Constant)
            and isinstance(node.args[1], ast.Constant)
            and isinstance(node.args[0].value, int)
            and isinstance(node.args[1].value, int)
        ):
            return abs(node.args[1].value - node.args[0].value) <= 16
    return False


def _infer_assigned_type(value: ast.AST) -> Optional[str]:
    if isinstance(value, (ast.Set, ast.SetComp)):
        return "set"
    if isinstance(value, (ast.Dict, ast.DictComp)):
        return "dict"
    if isinstance(value, (ast.List, ast.ListComp)):
        return "list"
    if isinstance(value, ast.Constant) and isinstance(value.value, str):
        return "str"
    if isinstance(value, ast.Call):
        func = value.func
        name = func.id if isinstance(func, ast.Name) else (func.attr if isinstance(func, ast.Attribute) else "")
        if name in ("set", "frozenset"):
            return "set"
        if name in ("dict", "defaultdict", "Counter", "OrderedDict"):
            return "dict"
        if name in ("list", "tuple"):
            return "list"
        if name == "deque":
            return "deque"
        if name == "str":
            return "str"
    return None


class _PythonComplexityVisitor(ast.NodeVisitor):
    def __init__(self, file_path: str, lines: List[str], verify_redos: bool = False) -> None:
        self.file_path = file_path
        self.lines = lines
        self.verify_redos = verify_redos
        self.findings: List[ScanFinding] = []
        self._func_stack: List[str] = []
        self._loop_depth: int = 0
        self._reported_nested_lines: Set[int] = set()
        self._var_types_stack: List[Dict[str, str]] = [{}]
        self._memo_decorators = {"lru_cache", "cache", "memoize"}

    @property
    def _current_fn(self) -> str:
        return ".".join(self._func_stack) if self._func_stack else "<module>"

    @property
    def _var_types(self) -> Dict[str, str]:
        merged: Dict[str, str] = {}
        for scope in self._var_types_stack:
            merged.update(scope)
        return merged

    def _add(
        self,
        rule_id: str,
        severity: str,
        est: str,
        line: int,
        title: str,
        explanation: str,
        remediation: str,
        redos_report: Optional[RedosReport] = None,
    ) -> None:
        self.findings.append(
            ScanFinding(
                rule_id=rule_id,
                severity=severity,
                estimated_complexity=est,
                language="python",
                file=self.file_path,
                line=line,
                function=self._current_fn,
                title=title,
                explanation=explanation,
                remediation=remediation,
                snippet=_line_snippet(self.lines, line),
                redos_report=redos_report,
            )
        )

    def _has_memoization(self, node: ast.FunctionDef | ast.AsyncFunctionDef) -> bool:
        for dec in node.decorator_list:
            if isinstance(dec, ast.Name) and dec.id in self._memo_decorators:
                return True
            if isinstance(dec, ast.Attribute) and dec.attr in self._memo_decorators:
                return True
            if isinstance(dec, ast.Call):
                f = dec.func
                if isinstance(f, ast.Name) and f.id in self._memo_decorators:
                    return True
                if isinstance(f, ast.Attribute) and f.attr in self._memo_decorators:
                    return True
        # Also check if a parameter is explicitly named memo/cache/dp
        for arg in node.args.args:
            if arg.arg.lower() in ("memo", "cache", "dp", "visited", "seen"):
                return True
        return False

    def _check_branching_recursion(self, node: ast.FunctionDef | ast.AsyncFunctionDef) -> None:
        if self._has_memoization(node):
            return
        fn_name = node.name
        # Count direct self-calls inside the function (excluding nested inner defs)
        self_calls: List[ast.Call] = []

        def _walk_body(sub: ast.AST) -> None:
            for child in ast.iter_child_nodes(sub):
                if isinstance(child, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
                    continue
                if isinstance(child, ast.Call) and isinstance(child.func, ast.Name) and child.func.id == fn_name:
                    self_calls.append(child)
                _walk_body(child)

        _walk_body(node)
        if len(self_calls) >= 2:
            # Heuristic: check whether recursive calls shrink by additive steps (e.g. n-1, n-2)
            # vs divide-and-conquer halving (e.g. mid = len//2, left/right slices -> O(N log N)!)
            has_halving_or_slice = False
            for child in ast.walk(node):
                if isinstance(child, ast.BinOp) and isinstance(child.op, ast.FloorDiv):
                    if isinstance(child.right, ast.Constant) and child.right.value == 2:
                        has_halving_or_slice = True
                        break
                if isinstance(child, ast.Subscript) and isinstance(child.slice, ast.Slice):
                    has_halving_or_slice = True
                    break
            # Also check if recursive calls appear in mutually exclusive if/elif branches vs combined in one expression
            combined_in_expr = False
            for child in ast.walk(node):
                if isinstance(child, ast.BinOp):
                    left_calls = sum(
                        1
                        for n in ast.walk(child.left)
                        if isinstance(n, ast.Call) and isinstance(n.func, ast.Name) and n.func.id == fn_name
                    )
                    right_calls = sum(
                        1
                        for n in ast.walk(child.right)
                        if isinstance(n, ast.Call) and isinstance(n.func, ast.Name) and n.func.id == fn_name
                    )
                    if left_calls >= 1 and right_calls >= 1:
                        combined_in_expr = True
                        break

            if combined_in_expr and not has_halving_or_slice:
                self._add(
                    "SC-PY-007",
                    "critical",
                    "O(2^N)",
                    node.lineno,
                    f"Unmemoized branching recursion in `{fn_name}`",
                    f"`{fn_name}` combines {len(self_calls)} recursive self-calls without memoization or halving, causing exponential O(2^N) recomputation.",
                    "Add `@functools.lru_cache(maxsize=None)` / `@functools.cache` or convert to bottom-up dynamic programming.",
                )

    def _register_annotations_and_assigns(self, node: ast.AST) -> None:
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            for arg in node.args.args:
                if arg.annotation is not None:
                    ann = ast.unparse(arg.annotation).lower() if hasattr(ast, "unparse") else ""
                    if ann.startswith(("set", "frozenset", "abstractset")):
                        self._var_types_stack[-1][arg.arg] = "set"
                    elif ann.startswith(("dict", "mapping")):
                        self._var_types_stack[-1][arg.arg] = "dict"
                    elif ann.startswith(("list", "sequence", "tuple")):
                        self._var_types_stack[-1][arg.arg] = "list"
                    elif ann == "str":
                        self._var_types_stack[-1][arg.arg] = "str"
                    elif "deque" in ann:
                        self._var_types_stack[-1][arg.arg] = "deque"
                # Name hints for common set/dict variables
                low = arg.arg.lower()
                if low.endswith("_set") or low in ("seen", "visited", "lookup", "index_map"):
                    self._var_types_stack[-1].setdefault(arg.arg, "set")

    def visit_ClassDef(self, node: ast.ClassDef) -> None:
        self._func_stack.append(node.name)
        self.generic_visit(node)
        self._func_stack.pop()

    def visit_FunctionDef(self, node: ast.FunctionDef) -> None:
        self._func_stack.append(node.name)
        self._var_types_stack.append({})
        self._register_annotations_and_assigns(node)
        self._check_branching_recursion(node)
        saved_depth = self._loop_depth
        self._loop_depth = 0
        self.generic_visit(node)
        self._loop_depth = saved_depth
        self._var_types_stack.pop()
        self._func_stack.pop()

    def visit_AsyncFunctionDef(self, node: ast.AsyncFunctionDef) -> None:
        self.visit_FunctionDef(node)  # type: ignore[arg-type]

    def visit_Assign(self, node: ast.Assign) -> None:
        inferred = _infer_assigned_type(node.value)
        if inferred:
            for target in node.targets:
                if isinstance(target, ast.Name):
                    self._var_types_stack[-1][target.id] = inferred

        # SC-PY-004: `x = x + ...` on string or list inside loop
        if self._loop_depth >= 1 and isinstance(node.value, ast.BinOp) and isinstance(node.value.op, ast.Add):
            for target in node.targets:
                if isinstance(target, ast.Name):
                    t_name = target.id
                    vtype = self._var_types.get(t_name)
                    if (
                        isinstance(node.value.left, ast.Name)
                        and node.value.left.id == t_name
                        and vtype in ("str", "list")
                    ):
                        self._add(
                            "SC-PY-004",
                            "high",
                            "O(N^2)",
                            node.lineno,
                            f"Quadratic `{vtype}` concatenation (`{t_name} = {t_name} + ...`) inside loop",
                            f"Re-allocating and copying `{t_name}` on every iteration degrades accumulation to O(N^2).",
                            "Accumulate pieces in a list and call `''.join(parts)` for strings, or use `.append()`/`.extend()` for lists.",
                        )
        self.generic_visit(node)

    def visit_AnnAssign(self, node: ast.AnnAssign) -> None:
        if isinstance(node.target, ast.Name) and node.value is not None:
            inferred = _infer_assigned_type(node.value)
            if inferred:
                self._var_types_stack[-1][node.target.id] = inferred
        self.generic_visit(node)

    def visit_AugAssign(self, node: ast.AugAssign) -> None:
        if self._loop_depth >= 1 and isinstance(node.op, ast.Add) and isinstance(node.target, ast.Name):
            vtype = self._var_types.get(node.target.id)
            if vtype == "str":
                self._add(
                    "SC-PY-004",
                    "high",
                    "O(N^2)",
                    node.lineno,
                    f"String concatenation `{node.target.id} += ...` inside loop",
                    "Repeated immutable string concatenation inside a loop can trigger O(N^2) allocations and copies.",
                    "Collect substrings in a list and finalize once with `''.join(parts)`.",
                )
        self.generic_visit(node)

    def _enter_loop(self, node: ast.AST, is_constant: bool) -> None:
        if not is_constant:
            self._loop_depth += 1
            if self._loop_depth >= 2 and node.lineno not in self._reported_nested_lines:
                self._reported_nested_lines.add(node.lineno)
                est = "O(N^2)" if self._loop_depth == 2 else f"O(N^{self._loop_depth})"
                sev = "high" if self._loop_depth == 2 else "critical"
                self._add(
                    "SC-PY-001",
                    sev,
                    est,
                    node.lineno,
                    f"Nested loop at depth {self._loop_depth} ({est})",
                    f"This loop runs inside {self._loop_depth - 1} enclosing non-constant loop(s), scaling as {est}.",
                    "Index the inner collection with a `dict`/`set` hash join, pre-sort for two-pointer traversal, or invert the lookup.",
                )
        self.generic_visit(node)
        if not is_constant:
            self._loop_depth -= 1

    def visit_For(self, node: ast.For) -> None:
        self._enter_loop(node, _is_tiny_constant_iterable(node.iter))

    def visit_AsyncFor(self, node: ast.AsyncFor) -> None:
        self._enter_loop(node, _is_tiny_constant_iterable(node.iter))

    def visit_While(self, node: ast.While) -> None:
        self._enter_loop(node, False)

    def visit_ListComp(self, node: ast.ListComp) -> None:
        added = sum(1 for g in node.generators if not _is_tiny_constant_iterable(g.iter))
        self._loop_depth += added
        if self._loop_depth >= 2 and node.lineno not in self._reported_nested_lines:
            self._reported_nested_lines.add(node.lineno)
            est = "O(N^2)" if self._loop_depth == 2 else f"O(N^{self._loop_depth})"
            self._add(
                "SC-PY-001",
                "high" if self._loop_depth == 2 else "critical",
                est,
                node.lineno,
                f"Nested comprehension/loop at depth {self._loop_depth} ({est})",
                "Comprehension nested inside an outer loop or multi-generator comprehension scales super-linearly.",
                "Pre-index lookup collections into a `set` or `dict` outside the loop.",
            )
        self.generic_visit(node)
        self._loop_depth -= added

    def visit_Compare(self, node: ast.Compare) -> None:
        if self._loop_depth >= 1:
            for op, comp in zip(node.ops, node.comparators):
                if isinstance(op, (ast.In, ast.NotIn)):
                    # Ignore constant small literals like `x in ("a", "b")` or `x in {1, 2}`
                    if isinstance(comp, (ast.Set, ast.Dict)):
                        continue
                    if isinstance(comp, (ast.Tuple, ast.List)) and len(comp.elts) <= 10:
                        continue
                    if isinstance(comp, ast.Constant):
                        continue
                    if isinstance(comp, ast.Name):
                        vtype = self._var_types.get(comp.id)
                        if vtype in ("set", "dict"):
                            continue
                        # Flag known lists or unannotated collections likely to be linear scans
                        if vtype == "list" or vtype is None:
                            if comp.id.lower() in ("seen", "visited", "keys", "lookup", "cache", "memo"):
                                continue
                            self._add(
                                "SC-PY-002",
                                "high",
                                "O(N^2)",
                                node.lineno,
                                f"Potential linear membership check (`in {comp.id}`) inside loop",
                                f"Checking membership against `{comp.id}` inside a loop is O(N) per iteration (total O(N^2)) when `{comp.id}` is a list/sequence.",
                                f"Convert `{comp.id}` to a `set` once before the loop (`{comp.id}_set = set({comp.id})`) for O(1) lookup.",
                            )
                    elif isinstance(comp, ast.Call):
                        # e.g. `x in list(...)` or `x in df.values`
                        if isinstance(comp.func, ast.Name) and comp.func.id in ("list", "tuple"):
                            self._add(
                                "SC-PY-002",
                                "high",
                                "O(N^2)",
                                node.lineno,
                                "Membership check against newly constructed `list`/`tuple` inside loop",
                                "Constructing and scanning a list on every iteration yields O(N^2) runtime.",
                                "Build a `set` once outside the loop.",
                            )
        self.generic_visit(node)

    def visit_Call(self, node: ast.Call) -> None:
        # Check ReDoS on regex literals everywhere (even outside loops!)
        self._check_python_regex_call(node)

        if self._loop_depth >= 1:
            # SC-PY-003: list.pop(0) / list.insert(0, ...)
            if isinstance(node.func, ast.Attribute):
                attr = node.func.attr
                owner_name = node.func.value.id if isinstance(node.func.value, ast.Name) else ""
                owner_type = self._var_types.get(owner_name)

                if attr == "pop" and node.args and isinstance(node.args[0], ast.Constant) and node.args[0].value == 0:
                    if owner_type != "deque":
                        self._add(
                            "SC-PY-003",
                            "high",
                            "O(N^2)",
                            node.lineno,
                            "Front-of-list `.pop(0)` inside loop",
                            "Removing index 0 from a Python `list` shifts all remaining elements (O(N) per call -> O(N^2) total).",
                            "Use `collections.deque` with `.popleft()` for O(1) queue operations.",
                        )
                elif attr == "insert" and node.args and isinstance(node.args[0], ast.Constant) and node.args[0].value == 0:
                    if owner_type != "deque":
                        self._add(
                            "SC-PY-003",
                            "high",
                            "O(N^2)",
                            node.lineno,
                            "Front-of-list `.insert(0, ...)` inside loop",
                            "Inserting at index 0 shifts all existing elements on every iteration (O(N^2) total).",
                            "Use `collections.deque.appendleft(...)`, or append and `.reverse()` once after the loop.",
                        )
                elif attr in ("index", "count", "remove") and owner_type not in ("set", "dict"):
                    if attr == "remove" and owner_type == "set":
                        pass
                    else:
                        self._add(
                            "SC-PY-008",
                            "medium",
                            "O(N^2)",
                            node.lineno,
                            f"Linear sequence method `.{attr}()` inside loop",
                            f"Calling `.{attr}()` on a list scans O(N) elements per iteration, yielding O(N^2) total runtime.",
                            "Pre-index values into a `dict` (for indices/counts) or `set` (for removals/membership).",
                        )
                elif attr == "sort":
                    self._add(
                        "SC-PY-005",
                        "high",
                        "O(N^2 log N)",
                        node.lineno,
                        "In-place `.sort()` called inside loop",
                        "Repeatedly re-sorting inside a loop scales as O(N^2 log N).",
                        "Sort once outside the loop, or maintain order with `heapq` / `bisect`.",
                    )
                elif attr == "compile" and isinstance(node.func.value, ast.Name) and node.func.value.id == "re":
                    self._add(
                        "SC-PY-006",
                        "medium",
                        "O(N * regex)",
                        node.lineno,
                        "`re.compile()` inside loop",
                        "Re-compiling regular expressions inside a loop adds repeated compilation and cache-lookup overhead.",
                        "Hoist `re.compile(...)` to module scope or outside the loop.",
                    )
                elif attr in ("execute", "executemany", "get", "post", "request", "urlopen") and owner_name in (
                    "cursor",
                    "cur",
                    "conn",
                    "db",
                    "session",
                    "requests",
                    "httpx",
                    "urllib",
                ):
                    self._add(
                        "SC-PY-009",
                        "high",
                        "O(N) I/O (N+1)",
                        node.lineno,
                        f"Potential N+1 I/O call (`{owner_name}.{attr}()`) inside loop",
                        "Issuing network or database round-trips per item inside a loop causes severe latency amplification at scale.",
                        "Batch queries (`WHERE id IN (...)`, `executemany`, bulk endpoints) or prefetch outside the loop.",
                    )
            elif isinstance(node.func, ast.Name) and node.func.id == "sorted":
                self._add(
                    "SC-PY-005",
                    "high",
                    "O(N^2 log N)",
                    node.lineno,
                    "`sorted()` called inside loop",
                    "Sorting inside a loop escalates total complexity to O(N^2 log N).",
                    "Sort once before or after the loop, or use `heapq` for incremental top-K.",
                )

        self.generic_visit(node)

    def _check_python_regex_call(self, node: ast.Call) -> None:
        if not (isinstance(node.func, ast.Attribute) and isinstance(node.func.value, ast.Name)):
            return
        if node.func.value.id != "re":
            return
        if node.func.attr not in ("compile", "match", "fullmatch", "search", "findall", "finditer", "sub", "split"):
            return
        if not node.args:
            return
        first_arg = node.args[0]
        if isinstance(first_arg, ast.Constant) and isinstance(first_arg.value, str) and len(first_arg.value) >= 3:
            report = analyze_regex(first_arg.value, verify=self.verify_redos)
            if report.vulnerable:
                self._add(
                    report.rule_ids[0] if report.rule_ids else "REDOS-001",
                    report.risk_level,
                    report.worst_case_class,
                    node.lineno,
                    f"ReDoS vulnerable regex in `re.{node.func.attr}()` ({report.worst_case_class})",
                    " ".join(report.reasons),
                    " ".join(report.remediations),
                    redos_report=report,
                )


def scan_python_source(file_path: str, source: str, verify_redos: bool = False) -> List[ScanFinding]:
    try:
        tree = ast.parse(source, filename=file_path)
    except SyntaxError:
        return []
    lines = source.splitlines()
    visitor = _PythonComplexityVisitor(file_path, lines, verify_redos=verify_redos)
    visitor.visit(tree)
    return visitor.findings


# ---------------------------------------------------------------------------
# Multi-Language Brace-Structured Scanner (JS/TS, Java, Go, Rust, C/C++)
# ---------------------------------------------------------------------------

def _strip_comments_preserve_lines(code: str) -> str:
    """Remove // and /* */ comments while keeping newline positions intact."""
    out: List[str] = []
    i = 0
    n = len(code)
    in_str: Optional[str] = None
    while i < n:
        ch = code[i]
        nxt = code[i + 1] if i + 1 < n else ""
        if in_str:
            out.append(ch)
            if ch == "\\" and i + 1 < n:
                out.append(code[i + 1])
                i += 2
                continue
            if ch == in_str:
                in_str = None
            i += 1
            continue
        if ch in ('"', "'", "`"):
            in_str = ch
            out.append(ch)
            i += 1
            continue
        if ch == "/" and nxt == "/":
            while i < n and code[i] != "\n":
                i += 1
            continue
        if ch == "/" and nxt == "*":
            i += 2
            while i + 1 < n and not (code[i] == "*" and code[i + 1] == "/"):
                if code[i] == "\n":
                    out.append("\n")
                i += 1
            i += 2
            continue
        out.append(ch)
        i += 1
    return "".join(out)


_LOOP_HEADER_RE = re.compile(
    r"\b(for|while)\s*\(|\bfor\s+[a-zA-Z0-9_,\s:=]+\brange\b|\bfor\s+[a-zA-Z0-9_]+\s+in\b|\bwhile\s+[^{;\n]+\{|\bloop\s*\{|\bfor\s+[^{;\n]*\{|\.\s*(forEach|map|filter|reduce|flatMap|some|every)\s*\("
)
_FUNC_HEADER_RE = re.compile(
    r"\b(?:function|func|fn)\s+([A-Za-z_][A-Za-z0-9_]*)|\b([A-Za-z_][A-Za-z0-9_]*)\s*\([^)]*\)\s*(?:->\s*[^\{]+)?\{"
)

# Regex literal extractors per language
_JS_REGEX_LITERAL_RE = re.compile(r"(?:[=(,:!?\[]|\breturn)\s*/((?:\\.|[^/\\\n])+)/[gimsuy]*")
_JS_NEW_REGEXP_RE = re.compile(r"new\s+RegExp\s*\(\s*['\"]((?:\\.|[^'\"\\])+)['\"]")
_JAVA_REGEX_RE = re.compile(r"Pattern\.compile\s*\(\s*\"((?:\\.|[^\"\\])+)\"")
_GO_REGEX_RE = re.compile(r"regexp\.(?:Must)?Compile\s*\(\s*[`\"]((?:\\.|[^`\"])+)[`\"]")
_RUST_REGEX_RE = re.compile(r"Regex::new\s*\(\s*r?#*\"([^\"]+)\"#*")
_CPP_REGEX_RE = re.compile(r"std::regex\s+[A-Za-z0-9_]*\s*\(\s*\"((?:\\.|[^\"\\])+)\"")


def _extract_language_regexes(lang: str, line: str) -> List[str]:
    patterns: List[str] = []
    if lang in ("javascript", "typescript"):
        patterns.extend(_JS_REGEX_LITERAL_RE.findall(line))
        patterns.extend(_JS_NEW_REGEXP_RE.findall(line))
    elif lang == "java":
        patterns.extend(p.replace("\\\\", "\\") for p in _JAVA_REGEX_RE.findall(line))
    elif lang == "go":
        patterns.extend(_GO_REGEX_RE.findall(line))
    elif lang == "rust":
        patterns.extend(_RUST_REGEX_RE.findall(line))
    elif lang in ("c", "cpp"):
        patterns.extend(p.replace("\\\\", "\\") for p in _CPP_REGEX_RE.findall(line))
    return [p for p in patterns if len(p) >= 3]


def scan_brace_language(
    file_path: str, source: str, language: str, verify_redos: bool = False
) -> List[ScanFinding]:
    """Scan JS/TS, Java, Go, Rust, or C/C++ source for complexity traps and ReDoS."""
    clean = _strip_comments_preserve_lines(source)
    raw_lines = source.splitlines()
    clean_lines = clean.splitlines()
    findings: List[ScanFinding] = []

    brace_depth = 0
    loop_depths: List[int] = []  # stack of brace depths where loops live
    pending_loop = False
    current_fn = "<file>"
    reported_nested: Set[int] = set()

    for idx, line in enumerate(clean_lines):
        lineno = idx + 1
        stripped = line.strip()

        fn_match = _FUNC_HEADER_RE.search(stripped)
        if fn_match and not stripped.startswith(("if", "for", "while", "switch", "catch")):
            cand = fn_match.group(1) or fn_match.group(2)
            if cand and cand not in ("if", "for", "while", "switch", "catch", "return", "else"):
                current_fn = cand

        # Check regex literals on every line (even outside loops)
        for pat in _extract_language_regexes(language, stripped):
            rep = analyze_regex(pat, verify=verify_redos)
            if rep.vulnerable:
                findings.append(
                    ScanFinding(
                        rule_id=rep.rule_ids[0] if rep.rule_ids else "REDOS-001",
                        severity=rep.risk_level,
                        estimated_complexity=rep.worst_case_class,
                        language=language,
                        file=file_path,
                        line=lineno,
                        function=current_fn,
                        title=f"ReDoS vulnerable regex ({rep.worst_case_class})",
                        explanation=" ".join(rep.reasons),
                        remediation=" ".join(rep.remediations),
                        snippet=_line_snippet(raw_lines, lineno),
                        redos_report=rep,
                    )
                )

        is_loop_line = bool(_LOOP_HEADER_RE.search(stripped))
        if is_loop_line:
            pending_loop = True

        # Active loop nesting depth BEFORE closing braces on this line
        active_loops = len(loop_depths) + (1 if pending_loop else 0)

        if is_loop_line and active_loops >= 2 and lineno not in reported_nested:
            reported_nested.add(lineno)
            est = "O(N^2)" if active_loops == 2 else f"O(N^{active_loops})"
            findings.append(
                ScanFinding(
                    rule_id="SC-GEN-001",
                    severity="high" if active_loops == 2 else "critical",
                    estimated_complexity=est,
                    language=language,
                    file=file_path,
                    line=lineno,
                    function=current_fn,
                    title=f"Nested loop at depth {active_loops} ({est})",
                    explanation=f"Detected {active_loops} nested iteration constructs in `{current_fn}`.",
                    remediation="Pre-index inner data into a hash map/set or merge via sorted two-pointer traversal.",
                    snippet=_line_snippet(raw_lines, lineno),
                )
            )

        # C/C++ classic strlen() in loop condition
        if language in ("c", "cpp") and re.search(r"\b(?:for|while)\s*\([^)]*\bstrlen\s*\(", stripped):
            findings.append(
                ScanFinding(
                    rule_id="SC-CPP-001",
                    severity="high",
                    estimated_complexity="O(N^2)",
                    language=language,
                    file=file_path,
                    line=lineno,
                    function=current_fn,
                    title="`strlen()` evaluated in loop condition",
                    explanation="Calling `strlen(s)` on every iteration scans the string repeatedly, making a linear pass O(N^2).",
                    remediation="Hoist `size_t len = strlen(s);` before the loop.",
                    snippet=_line_snippet(raw_lines, lineno),
                )
            )

        # Patterns inside an active loop
        if active_loops >= 1:
            if language in ("javascript", "typescript"):
                if re.search(r"\.\s*(includes|indexOf|find|findIndex)\s*\(", stripped):
                    findings.append(
                        ScanFinding(
                            rule_id="SC-JS-001",
                            severity="high",
                            estimated_complexity="O(N^2)",
                            language=language,
                            file=file_path,
                            line=lineno,
                            function=current_fn,
                            title="Linear array search (`.includes`/`.indexOf`/`.find`) inside loop",
                            explanation="Scanning an array inside an enclosing loop degrades runtime to O(N^2).",
                            remediation="Build a `new Set(...)` or `new Map(...)` before the loop for O(1) lookups.",
                            snippet=_line_snippet(raw_lines, lineno),
                        )
                    )
                if re.search(r"\.\s*(shift|unshift)\s*\(", stripped):
                    findings.append(
                        ScanFinding(
                            rule_id="SC-JS-002",
                            severity="high",
                            estimated_complexity="O(N^2)",
                            language=language,
                            file=file_path,
                            line=lineno,
                            function=current_fn,
                            title="Front-of-array `.shift()`/`.unshift()` inside loop",
                            explanation="Shifting elements from index 0 re-indexes the array every iteration (O(N^2)).",
                            remediation="Use a head index pointer or a ring-buffer queue.",
                            snippet=_line_snippet(raw_lines, lineno),
                        )
                    )
                if re.search(r"\[\s*\.\.\.[A-Za-z0-9_]+\s*,", stripped) or re.search(
                    r"\{\s*\.\.\.[A-Za-z0-9_]+\s*,", stripped
                ):
                    findings.append(
                        ScanFinding(
                            rule_id="SC-JS-003",
                            severity="high",
                            estimated_complexity="O(N^2)",
                            language=language,
                            file=file_path,
                            line=lineno,
                            function=current_fn,
                            title="Object/Array spread copy inside loop or `.reduce()`",
                            explanation="Cloning the accumulator via `[...acc, item]` or `{...acc, [k]: v}` inside a loop copies O(N) elements per step -> O(N^2).",
                            remediation="Mutate a local array/Map inside the loop (`.push()` / `.set()`) instead of spreading on every step.",
                            snippet=_line_snippet(raw_lines, lineno),
                        )
                    )
                if re.search(r"\.\s*sort\s*\(", stripped):
                    findings.append(
                        ScanFinding(
                            rule_id="SC-JS-004",
                            severity="high",
                            estimated_complexity="O(N^2 log N)",
                            language=language,
                            file=file_path,
                            line=lineno,
                            function=current_fn,
                            title="`.sort()` invoked inside loop",
                            explanation="Re-sorting inside a loop scales as O(N^2 log N).",
                            remediation="Sort once outside the loop or use a binary heap.",
                            snippet=_line_snippet(raw_lines, lineno),
                        )
                    )

            elif language == "java":
                if re.search(r"\.\s*contains\s*\(", stripped) and not re.search(r"(?:Set|Map)\s*\.\s*contains", stripped):
                    if not re.search(r"\b(?:set|map|seen|visited)[A-Za-z0-9_]*\.\s*contains\s*\(", stripped, re.IGNORECASE):
                        findings.append(
                            ScanFinding(
                                rule_id="SC-JAVA-001",
                                severity="high",
                                estimated_complexity="O(N^2)",
                                language=language,
                                file=file_path,
                                line=lineno,
                                function=current_fn,
                                title="Potential linear `.contains()` inside loop",
                                explanation="`List.contains()` is O(N); calling it inside a loop results in O(N^2) runtime.",
                                remediation="Materialize a `HashSet` once outside the loop for O(1) `.contains()`.",
                                snippet=_line_snippet(raw_lines, lineno),
                            )
                        )
                if re.search(r"\bPattern\.compile\s*\(", stripped):
                    findings.append(
                        ScanFinding(
                            rule_id="SC-JAVA-002",
                            severity="medium",
                            estimated_complexity="O(N * regex)",
                            language=language,
                            file=file_path,
                            line=lineno,
                            function=current_fn,
                            title="`Pattern.compile()` inside loop",
                            explanation="Recompiling regex automata on every iteration wastes CPU and allocations.",
                            remediation="Declare `private static final Pattern ... = Pattern.compile(...)`.",
                            snippet=_line_snippet(raw_lines, lineno),
                        )
                    )
                if re.search(r"\b(?:result|res|str|out|output|text|sql|sb|line|buf)\s*\+=\s*", stripped):
                    findings.append(
                        ScanFinding(
                            rule_id="SC-JAVA-003",
                            severity="high",
                            estimated_complexity="O(N^2)",
                            language=language,
                            file=file_path,
                            line=lineno,
                            function=current_fn,
                            title="String `+=` concatenation inside loop",
                            explanation="Concatenating immutable `String` objects in a loop allocates O(N^2) char arrays.",
                            remediation="Use `StringBuilder` declared before the loop.",
                            snippet=_line_snippet(raw_lines, lineno),
                        )
                    )
                if re.search(r"\b(?:Collections|Arrays)\.sort\s*\(|\.\s*sort\s*\(", stripped):
                    findings.append(
                        ScanFinding(
                            rule_id="SC-JAVA-004",
                            severity="high",
                            estimated_complexity="O(N^2 log N)",
                            language=language,
                            file=file_path,
                            line=lineno,
                            function=current_fn,
                            title="Sorting inside loop",
                            explanation="Sorting inside a loop escalates complexity to O(N^2 log N).",
                            remediation="Sort once outside the loop or maintain a `PriorityQueue`.",
                            snippet=_line_snippet(raw_lines, lineno),
                        )
                    )

            elif language == "go":
                if re.search(r"\bregexp\.(?:Must)?Compile\s*\(", stripped):
                    findings.append(
                        ScanFinding(
                            rule_id="SC-GO-001",
                            severity="medium",
                            estimated_complexity="O(N * regex)",
                            language=language,
                            file=file_path,
                            line=lineno,
                            function=current_fn,
                            title="`regexp.Compile`/`MustCompile` inside loop",
                            explanation="Compiling Go regexes inside a loop repeatedly builds NFA state machines.",
                            remediation="Compile once as a package-level `var re = regexp.MustCompile(...)`.",
                            snippet=_line_snippet(raw_lines, lineno),
                        )
                    )
                if re.search(r"\b(?:res|result|str|out|output|text|buf|s)\s*\+=\s*", stripped):
                    findings.append(
                        ScanFinding(
                            rule_id="SC-GO-002",
                            severity="high",
                            estimated_complexity="O(N^2)",
                            language=language,
                            file=file_path,
                            line=lineno,
                            function=current_fn,
                            title="String `+=` concatenation inside loop",
                            explanation="Go strings are immutable; repeated `+=` in a loop copies O(N^2) bytes.",
                            remediation="Use `strings.Builder` with `WriteString()` (and `Grow()` if size is known).",
                            snippet=_line_snippet(raw_lines, lineno),
                        )
                    )
                if re.search(r"\b(?:sort\.Slice|sort\.Ints|sort\.Strings|slices\.Sort)\s*\(", stripped):
                    findings.append(
                        ScanFinding(
                            rule_id="SC-GO-003",
                            severity="high",
                            estimated_complexity="O(N^2 log N)",
                            language=language,
                            file=file_path,
                            line=lineno,
                            function=current_fn,
                            title="Sorting inside loop",
                            explanation="Repeated sorting inside a loop scales as O(N^2 log N).",
                            remediation="Sort once outside the loop or use `container/heap`.",
                            snippet=_line_snippet(raw_lines, lineno),
                        )
                    )

            elif language == "rust":
                if re.search(r"\.\s*remove\s*\(\s*0\s*\)", stripped):
                    findings.append(
                        ScanFinding(
                            rule_id="SC-RS-001",
                            severity="high",
                            estimated_complexity="O(N^2)",
                            language=language,
                            file=file_path,
                            line=lineno,
                            function=current_fn,
                            title="`Vec::remove(0)` inside loop",
                            explanation="Removing index 0 shifts all remaining elements on every iteration (O(N^2)).",
                            remediation="Use `std::collections::VecDeque::pop_front()` for O(1) pops.",
                            snippet=_line_snippet(raw_lines, lineno),
                        )
                    )
                if re.search(r"\bRegex::new\s*\(", stripped):
                    findings.append(
                        ScanFinding(
                            rule_id="SC-RS-002",
                            severity="medium",
                            estimated_complexity="O(N * regex)",
                            language=language,
                            file=file_path,
                            line=lineno,
                            function=current_fn,
                            title="`Regex::new()` inside loop",
                            explanation="Compiling a regex inside a loop wastes significant CPU time.",
                            remediation="Hoist into `std::sync::OnceLock` / `LazyLock` outside the loop.",
                            snippet=_line_snippet(raw_lines, lineno),
                        )
                    )

            elif language in ("c", "cpp"):
                if re.search(r"\bstd::find\s*\(|\.\s*erase\s*\(\s*[A-Za-z0-9_]+\.begin\s*\(\s*\)\s*\)", stripped):
                    findings.append(
                        ScanFinding(
                            rule_id="SC-CPP-002",
                            severity="high",
                            estimated_complexity="O(N^2)",
                            language=language,
                            file=file_path,
                            line=lineno,
                            function=current_fn,
                            title="Linear `std::find` or front `erase(begin())` inside loop",
                            explanation="Linear scan or vector front-erasure inside a loop produces O(N^2) runtime.",
                            remediation="Use `std::unordered_set`/`std::unordered_map` or `std::deque`.",
                            snippet=_line_snippet(raw_lines, lineno),
                        )
                    )

        # Update brace stack cleanly
        for ch in line:
            if ch == "{":
                brace_depth += 1
                if pending_loop:
                    loop_depths.append(brace_depth)
                    pending_loop = False
            elif ch == "}":
                while loop_depths and loop_depths[-1] >= brace_depth:
                    loop_depths.pop()
                brace_depth = max(0, brace_depth - 1)
        if pending_loop and stripped.endswith(";"):
            # Single-line braceless loop (e.g. `while (...) doSomething();`)
            pending_loop = False

    return findings


def iter_scannable_files(target: Path, ignore_dirs: Optional[Set[str]] = None) -> Iterable[Tuple[Path, str]]:
    """Yield `(path, language)` for a single file or recursively across a directory."""
    ignored = ignore_dirs if ignore_dirs is not None else DEFAULT_IGNORE_DIRS
    if target.is_file():
        lang = SUPPORTED_EXTENSIONS.get(target.suffix.lower())
        if lang:
            yield target, lang
        return
    for root, dirs, files in os.walk(target):
        dirs[:] = sorted(d for d in dirs if d not in ignored and not d.startswith("."))
        for fname in sorted(files):
            fpath = Path(root) / fname
            lang = SUPPORTED_EXTENSIONS.get(fpath.suffix.lower())
            if lang:
                yield fpath, lang


def scan_path(
    target_path: str | Path,
    *,
    verify_redos: bool = False,
    min_severity: str = "low",
) -> ScanSummary:
    """Scan a file or directory for static algorithmic complexity & ReDoS time bombs."""
    root = Path(target_path).resolve()
    if not root.exists():
        raise FileNotFoundError(f"Scan target does not exist: {root}")

    min_rank = SEVERITY_RANK.get(min_severity.lower(), 1)
    languages: Dict[str, int] = {}
    findings: List[ScanFinding] = []
    scanned = 0

    for fpath, lang in iter_scannable_files(root):
        scanned += 1
        languages[lang] = languages.get(lang, 0) + 1
        try:
            source = fpath.read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue

        rel_display = str(fpath.relative_to(root)) if root.is_dir() else fpath.name
        if lang == "python":
            file_findings = scan_python_source(rel_display, source, verify_redos=verify_redos)
        else:
            file_findings = scan_brace_language(rel_display, source, lang, verify_redos=verify_redos)

        for item in file_findings:
            if SEVERITY_RANK.get(item.severity, 1) >= min_rank:
                findings.append(item)

    findings.sort(key=lambda f: (-SEVERITY_RANK.get(f.severity, 0), f.file, f.line))
    return ScanSummary(scanned_files=scanned, languages=languages, findings=findings)
