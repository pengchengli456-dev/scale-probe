"""Built-in & adversarial input synthesizers for empirical Big-O & worst-case probing.

Topologies for adversarial probing:
- random:      Uniform pseudo-random values (deterministic seed)
- sorted:      Strictly ascending (triggers naive quicksort / unbalanced BST O(N^2))
- reverse:     Strictly descending (triggers insertion-sort / worst-case partition)
- all_equal:   100% duplicate elements (triggers 2-way quicksort / naive dedupe extremes)
- pipe_organ:  0, 1, ..., N/2, ..., 1, 0 (classic median-of-3 quicksort killer)
- sawtooth:    Repeated sorted runs of length sqrt(N)
"""

from __future__ import annotations

import copy
import inspect
import math
import random
from typing import Any, Callable, Dict, List, Optional, Tuple


ADVERSARIAL_TOPOLOGIES: Tuple[str, ...] = (
    "random",
    "sorted",
    "reverse",
    "all_equal",
    "pipe_organ",
    "sawtooth",
)

SUPPORTED_KINDS: Tuple[str, ...] = (
    "auto",
    "list_int",
    "list_str",
    "string",
    "dict",
    "records",
    "matrix",
    "graph",
    "int",
)


# Offset above CPython's [-5, 256] immortal small-int cache so small-N and large-N
# benchmarks have identical PyLongObject comparison and allocation cost.
_INT_OFFSET = 10_000


def _make_list_int(n: int, topology: str, seed: int) -> List[int]:
    if n <= 0:
        return []
    if topology == "sorted":
        return [_INT_OFFSET + i for i in range(n)]
    if topology == "reverse":
        return [_INT_OFFSET + i for i in range(n - 1, -1, -1)]
    if topology == "all_equal":
        return [_INT_OFFSET + 42] * n
    if topology == "pipe_organ":
        half = n // 2
        asc = [_INT_OFFSET + i for i in range(half)]
        desc = [_INT_OFFSET + i for i in range(n - half - 1, -1, -1)]
        return asc + desc
    if topology == "sawtooth":
        period = max(2, int(math.sqrt(n)))
        return [_INT_OFFSET + (i % period) for i in range(n)]
    # Default: random (with moderate collisions so dedupe/lookup are realistic)
    rng = random.Random(seed + n)
    hi = max(n * 2, 16)
    return [rng.randint(_INT_OFFSET, _INT_OFFSET + hi) for _ in range(n)]


def _make_list_str(n: int, topology: str, seed: int) -> List[str]:
    if n <= 0:
        return []
    if topology == "sorted":
        return [f"item_{i:07d}" for i in range(n)]
    if topology == "reverse":
        return [f"item_{i:07d}" for i in range(n - 1, -1, -1)]
    if topology == "all_equal":
        return ["duplicate_token"] * n
    if topology == "pipe_organ":
        half = n // 2
        return [f"item_{i:07d}" for i in range(half)] + [
            f"item_{i:07d}" for i in range(n - half - 1, -1, -1)
        ]
    if topology == "sawtooth":
        period = max(2, int(math.sqrt(n)))
        return [f"item_{i % period:05d}" for i in range(n)]
    rng = random.Random(seed + n)
    return [f"tok_{rng.randint(0, max(n * 2, 16)):07d}" for _ in range(n)]


def _make_string(n: int, topology: str, seed: int) -> str:
    if n <= 0:
        return ""
    if topology == "all_equal":
        return "a" * n
    if topology == "sorted":
        alpha = "abcdefghijklmnopqrstuvwxyz"
        return "".join(alpha[(i * 26) // max(n, 1)] for i in range(n))
    if topology == "reverse":
        alpha = "zyxwvutsrqponmlkjihgfedcba"
        return "".join(alpha[(i * 26) // max(n, 1)] for i in range(n))
    if topology == "pipe_organ":
        # Pathological near-palindrome / repeated-prefix string ending with sentinel
        return ("a" * max(0, n - 1)) + "!"
    if topology == "sawtooth":
        unit = "abacaba "
        return (unit * ((n // len(unit)) + 1))[:n]
    rng = random.Random(seed + n)
    alphabet = "abcdefghijklmnopqrstuvwxyz0123456789 _-"
    return "".join(rng.choice(alphabet) for _ in range(n))


def _make_dict(n: int, topology: str, seed: int) -> Dict[str, int]:
    keys = _make_list_str(n, "sorted" if topology == "all_equal" else topology, seed)
    return {k: idx for idx, k in enumerate(keys)}


def _make_records(n: int, topology: str, seed: int) -> List[Dict[str, Any]]:
    ids = _make_list_int(n, topology, seed)
    return [
        {"id": val, "group": val % max(4, int(math.sqrt(max(n, 1)))), "name": f"rec_{val}", "score": (val * 7) % 1000}
        for val in ids
    ]


def _make_matrix(n: int, topology: str, seed: int) -> List[List[int]]:
    # Matrix size is N x N (keep callers aware N scales rows & cols!)
    rng = random.Random(seed + n)
    if topology == "all_equal":
        return [[1] * n for _ in range(n)]
    if topology == "sorted":
        return [[r * n + c for c in range(n)] for r in range(n)]
    return [[rng.randint(0, 100) for _ in range(n)] for _ in range(n)]


def _make_graph(n: int, topology: str, seed: int) -> Dict[int, List[int]]:
    """Adjacency list graph with N nodes."""
    adj: Dict[int, List[int]] = {i: [] for i in range(n)}
    if n <= 1:
        return adj
    if topology == "sorted":
        # Chain / path graph (worst case for recursion depth / naive traversal)
        for i in range(n - 1):
            adj[i].append(i + 1)
        return adj
    if topology == "all_equal":
        # Star graph (hub node 0 connects to everyone)
        adj[0] = list(range(1, n))
        return adj
    rng = random.Random(seed + n)
    for i in range(n):
        deg = min(n - 1, 3)
        neighbors = set()
        for _ in range(deg):
            v = rng.randrange(0, n)
            if v != i:
                neighbors.add(v)
        adj[i] = sorted(neighbors)
    return adj


def generate_input(kind: str, n: int, topology: str = "random", seed: int = 42) -> Any:
    """Synthesize a deterministic input of size `n` for the requested kind & topology."""
    if kind == "int":
        return int(n)
    if kind == "list_int":
        return _make_list_int(n, topology, seed)
    if kind == "list_str":
        return _make_list_str(n, topology, seed)
    if kind == "string":
        return _make_string(n, topology, seed)
    if kind == "dict":
        return _make_dict(n, topology, seed)
    if kind == "records":
        return _make_records(n, topology, seed)
    if kind == "matrix":
        return _make_matrix(n, topology, seed)
    if kind == "graph":
        return _make_graph(n, topology, seed)
    raise ValueError(f"Unsupported input kind '{kind}'. Supported: {', '.join(SUPPORTED_KINDS)}")


def clone_input(value: Any) -> Any:
    """Fast shallow/deep clone so in-place mutating targets never corrupt repeated trials."""
    if isinstance(value, (int, float, str, bytes, tuple, frozenset, bool)) or value is None:
        return value
    if isinstance(value, list):
        if not value or isinstance(value[0], (int, float, str, bool)):
            return value.copy()
        return copy.deepcopy(value)
    if isinstance(value, dict):
        return copy.deepcopy(value)
    return copy.deepcopy(value)


def infer_input_kind(fn: Callable[..., Any]) -> str:
    """Infer the most likely input kind from type annotations and parameter names."""
    try:
        sig = inspect.signature(fn)
    except (ValueError, TypeError):
        return "list_int"

    params = [
        p
        for p in sig.parameters.values()
        if p.default is inspect.Parameter.empty
        and p.kind in (inspect.Parameter.POSITIONAL_ONLY, inspect.Parameter.POSITIONAL_OR_KEYWORD)
    ]
    if not params:
        params = list(sig.parameters.values())
    if not params:
        return "int"

    first = params[0]
    ann_str = str(first.annotation).lower() if first.annotation is not inspect.Parameter.empty else ""
    name = first.name.lower()

    if "dict" in ann_str or "mapping" in ann_str:
        if "list" in ann_str and ("graph" in name or "adj" in name):
            return "graph"
        return "dict"
    if "list[dict" in ann_str or "sequence[dict" in ann_str or name in ("records", "rows", "users", "events"):
        return "records"
    if "list[list" in ann_str or name in ("matrix", "grid", "board"):
        return "matrix"
    if "list[str" in ann_str or "sequence[str" in ann_str or name in ("words", "strings", "lines", "tokens"):
        return "list_str"
    if "str" in ann_str and "list" not in ann_str:
        return "string"
    if ("int" in ann_str and "list" not in ann_str and "seq" not in ann_str) or name in (
        "n",
        "num",
        "count",
        "limit",
        "k",
        "depth",
    ):
        return "int"
    if name in ("text", "s", "string", "payload", "pattern", "line", "query"):
        return "string"
    if name in ("graph", "adj", "adjacency"):
        return "graph"
    if name in ("mapping", "table", "lookup", "d"):
        return "dict"
    return "list_int"


def probe_compatible_kind(fn: Callable[..., Any], requested_kind: str = "auto") -> Tuple[str, Optional[str]]:
    """Determine a working input kind by inspecting and smoke-testing `fn` on tiny inputs."""
    if requested_kind != "auto":
        return requested_kind, None

    inferred = infer_input_kind(fn)
    order = [inferred] + [k for k in ("list_int", "list_str", "string", "records", "dict", "int", "graph", "matrix") if k != inferred]
    last_err: Optional[str] = None
    for candidate in order:
        probe_n = 4 if candidate in ("matrix", "int") else 8
        try:
            sample = generate_input(candidate, probe_n, topology="random", seed=42)
            fn(clone_input(sample))
            return candidate, None
        except Exception as exc:
            last_err = f"{candidate}: {type(exc).__name__}: {exc}"
    return inferred, last_err


def generate_equivalence_suite(kind: str, seed: int = 42) -> List[Tuple[str, Any]]:
    """Generate a thorough edge-case + random suite for A/B equivalence verification."""
    suite: List[Tuple[str, Any]] = []
    if kind == "int":
        for val in (0, 1, 2, 3, 5, 8, 12):
            suite.append((f"n={val}", val))
        return suite
    if kind == "matrix":
        for n in (1, 2, 4, 6):
            suite.append((f"matrix_{n}x{n}", generate_input("matrix", n, "random", seed)))
        return suite

    # Empty, singleton, tiny edge cases + all adversarial topologies at moderate N
    for edge_n in (0, 1, 2, 5):
        suite.append((f"edge_n={edge_n}", generate_input(kind, edge_n, "random", seed)))
    for topo in ADVERSARIAL_TOPOLOGIES:
        suite.append((f"{topo}_n=32", generate_input(kind, 32, topo, seed)))
    suite.append(("random_n=128", generate_input(kind, 128, "random", seed + 99)))
    return suite
