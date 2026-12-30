"""Example 3: Catastrophic Regex Backtracking (ReDoS) traps vs Linear-Time Safe Patterns.

Try:
  python skills/scale-probe/scripts/scale_probe.py redos examples/redos_traps.py --verify
"""

import re

# VULNERABLE (REDOS-001): Nested unbounded quantifiers -> Exponential O(2^N)
VULNERABLE_EMAIL_RE = re.compile(r"^([a-zA-Z0-9]+)+@example\.com$")

# VULNERABLE (REDOS-002): Overlapping alternation inside repetition -> Exponential O(2^N)
VULNERABLE_TOKEN_RE = re.compile(r"^(a|aa)+$")

# VULNERABLE (REDOS-004): Chained overlapping wildcard separators -> Polynomial O(N^2)+
VULNERABLE_PATH_RE = re.compile(r"^.*a.*a.*b$")

# SAFE: Disjoint character classes & linear-time structure -> O(N)
SAFE_EMAIL_RE = re.compile(r"^[a-zA-Z0-9]+@example\.com$")
SAFE_TOKEN_RE = re.compile(r"^a+$")
SAFE_PATH_RE = re.compile(r"^[^a]*a[^a]*a[^b]*b$")
