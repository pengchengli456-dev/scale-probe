# Cross-Language Complexity & ReDoS Remediation Guide

Quick reference for converting detected algorithmic time bombs into linear or near-linear solutions.

## 1. Hidden `O(N^2)` Membership & Lookups

| Language | Trap (`O(N^2)`) | Fix (`O(N)`) |
| :--- | :--- | :--- |
| **Python** | `if x in items_list:` inside loop | `items_set = set(items_list)` once before loop |
| **JS / TS** | `arr.includes(x)` / `arr.indexOf(x)` / `arr.find(...)` inside loop | `const seen = new Set(arr)` or `new Map(...)` |
| **Java** | `list.contains(x)` inside loop | `Set<T> set = new HashSet<>(list);` |
| **Rust** | `vec.contains(&x)` inside loop | `HashSet::from_iter(vec.iter())` |
| **C++** | `std::find(v.begin(), v.end(), x)` inside loop | `std::unordered_set<T>` |

## 2. Front-of-Sequence Queue Operations (`O(N^2)` -> `O(N)`)

- **Python**: Replace `list.pop(0)` / `list.insert(0, x)` with `collections.deque` (`popleft()` / `appendleft()`).
- **JS / TS**: Replace `arr.shift()` in BFS/queue loops with a head-index cursor (`let head = 0; while (head < q.length) { const x = q[head++]; }`) or ring buffer.
- **Rust**: Replace `Vec::remove(0)` with `std::collections::VecDeque::pop_front()`.
- **C++**: Replace `vec.erase(vec.begin())` with `std::deque::pop_front()`.

## 3. Quadratic Accumulation & Spread Copies (`O(N^2)` -> `O(N)`)

- **Python**: Replace `out += chunk` in a loop with `parts.append(chunk)` followed by `"".join(parts)`.
- **JS / TS**: Replace `arr.reduce((acc, x) => [...acc, f(x)], [])` or `{ ...acc, [k]: v }` inside loops with mutating a local array/Map (`.push()` / `.set()`).
- **Java**: Replace `String res = ""; for (...) res += s;` with `StringBuilder`.
- **Go**: Replace `s += part` in loops with `strings.Builder`.

## 4. Worst-Case Algorithmic Cliffs (`O(N log N)` avg -> `O(N^2)` worst)

- **Quicksort**: Never pick a deterministic first/last element pivot without randomization, and use **3-way Dutch National Flag partitioning** (`< pivot`, `== pivot`, `> pivot`) so `all_equal` inputs run in `O(N)` instead of `O(N^2)` — or use the language's battle-tested Timsort/pdqsort (`sorted()`, `slices.Sort`, `slice::sort`).
- **Hashing**: Avoid custom naive hash keys or predictable modulo bucketing on untrusted input.
- **C/C++ `strlen` in loop**: Hoist `const size_t n = strlen(s);` outside `for (size_t i = 0; i < n; ++i)`.

## 5. Unmemoized Branching Recursion (`O(2^N)` -> `O(N)`)

- **Python**: Add `@functools.cache` (or `@functools.lru_cache(maxsize=None)`) for pure overlapping subproblems, or rewrite iteratively with bottom-up DP for `O(1)`/`O(N)` stack safety.

## 6. Catastrophic Regex Backtracking (ReDoS `O(2^N)` / `O(N^2)` -> `O(N)`)

1. **Collapse nested quantifiers**: Change `(a+)+$` -> `a+$`; change `([a-zA-Z0-9]+)*@` -> `[a-zA-Z0-9]*@`.
2. **Make alternations disjoint**: Change `(a|aa)+$` -> `a+$`; change `(\w|[a-z])+` -> `\w+`.
3. **Replace greedy wildcard chains with negated character classes**: Change `^.+@.+\..+$` -> `^[^@\s]+@[^@\s.]+\.[^@\s]+$`.
4. **Use atomic groups / possessive quantifiers** (Python 3.11+, PCRE, Java, Ruby) or linear-time NFA engines (`re2`, Rust `regex`, Go `regexp`).
