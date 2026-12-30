"""Example 2: Average-Case O(N log N) vs Adversarial Worst-Case O(N^2) Cliff!

`quicksort_naive_pivot` looks blazing fast on random data (O(N log N)),
but collapses to O(N^2) on `sorted`, `reverse`, and `all_equal` inputs.
`quicksort_hardened` uses randomized 3-way Dutch National Flag partitioning
and stays O(N log N) (even O(N) on `all_equal`) across ALL 6 adversarial topologies.

Try:
  python skills/scale-probe/scripts/scale_probe.py profile examples/quicksort_cliff.py:quicksort_naive_pivot --adversarial
  python skills/scale-probe/scripts/scale_probe.py profile examples/quicksort_cliff.py:quicksort_hardened --adversarial --max-complexity "O(N log N)"
"""

from __future__ import annotations

import random
from typing import List


def quicksort_naive_pivot(items: List[int]) -> List[int]:
    """Iterative quicksort choosing the last element as pivot (classic O(N^2) sorted/all_equal cliff)."""
    arr = list(items)
    if len(arr) <= 1:
        return arr
    stack = [(0, len(arr) - 1)]
    while stack:
        lo, hi = stack.pop()
        if lo >= hi:
            continue
        pivot = arr[hi]
        i = lo
        for j in range(lo, hi):
            if arr[j] <= pivot:
                arr[i], arr[j] = arr[j], arr[i]
                i += 1
        arr[i], arr[hi] = arr[hi], arr[i]
        stack.append((lo, i - 1))
        stack.append((i + 1, hi))
    return arr


def quicksort_hardened(items: List[int]) -> List[int]:
    """Iterative randomized 3-way quicksort — resilient against all 6 adversarial topologies."""
    arr = list(items)
    if len(arr) <= 1:
        return arr
    rng = random.Random(1337)
    stack = [(0, len(arr) - 1)]
    while stack:
        lo, hi = stack.pop()
        if lo >= hi:
            continue
        pivot = arr[rng.randint(lo, hi)]
        lt, i, gt = lo, lo, hi
        while i <= gt:
            if arr[i] < pivot:
                arr[lt], arr[i] = arr[i], arr[lt]
                lt += 1
                i += 1
            elif arr[i] > pivot:
                arr[i], arr[gt] = arr[gt], arr[i]
                gt -= 1
            else:
                i += 1
        if lt - 1 > lo:
            stack.append((lo, lt - 1))
        if gt + 1 < hi:
            stack.append((gt + 1, hi))
    return arr
