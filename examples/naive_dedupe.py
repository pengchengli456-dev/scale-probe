"""Example 1: Classic hidden O(N^2) traps vs O(N) fixes (and a broken optimization!).

Try:
  python skills/scale-probe/scripts/scale_probe.py scan examples/naive_dedupe.py
  python skills/scale-probe/scripts/scale_probe.py compare --before examples/naive_dedupe.py:dedupe_slow --after examples/naive_dedupe.py:dedupe_fast
  python skills/scale-probe/scripts/scale_probe.py compare --before examples/naive_dedupe.py:dedupe_slow --after examples/naive_dedupe.py:dedupe_broken
"""

from __future__ import annotations

from collections import deque
from typing import List


def dedupe_slow(items: List[int]) -> List[int]:
    """O(N^2) time — hidden linear `x in result` membership check inside loop."""
    result: List[int] = []
    for x in items:
        if x not in result:
            result.append(x)
    return result


def dedupe_fast(items: List[int]) -> List[int]:
    """O(N) time — order-preserving deduplication via hash set."""
    seen = set()
    result: List[int] = []
    for x in items:
        if x not in seen:
            seen.add(x)
            result.append(x)
    return result


def dedupe_broken(items: List[int]) -> List[int]:
    """Fast O(N log N) trap that silently breaks original insertion order!

    Demonstrates scale-probe's behavioral equivalence guard catching broken refactors.
    """
    return sorted(set(items))


def queue_drain_slow(items: List[int]) -> int:
    """O(N^2) time — front-of-list pop(0) shifts all remaining elements on every step."""
    queue = list(items)
    total = 0
    while queue:
        total += queue.pop(0)
    return total


def queue_drain_fast(items: List[int]) -> int:
    """O(N) time — O(1) popleft via collections.deque."""
    queue = deque(items)
    total = 0
    while queue:
        total += queue.popleft()
    return total


def concat_slow(words: List[str]) -> str:
    """O(N^2) risk — repeated string += accumulation inside loop."""
    out = ""
    for w in words:
        out = out + w + ","
    return out


def concat_fast(words: List[str]) -> str:
    """O(N) time — single join pass."""
    return "".join(f"{w}," for w in words)


def fib_exponential(n: int) -> int:
    """O(1.62^N) exponential — unmemoized branching recursion."""
    if n <= 1:
        return n
    return fib_exponential(n - 1) + fib_exponential(n - 2)


def fib_linear(n: int) -> int:
    """O(N) time, O(1) space — iterative dynamic programming."""
    if n <= 1:
        return n
    a, b = 0, 1
    for _ in range(2, n + 1):
        a, b = b, a + b
    return b
