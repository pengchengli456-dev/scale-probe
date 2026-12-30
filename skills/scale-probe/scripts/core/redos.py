"""Regex AST-based ReDoS (Catastrophic Backtracking) analyzer & sandboxed PoC verifier.

Pure Python 3.9+ standard library implementation:
- Recursive-descent regex parser into an AST (Sequence, Alternation, Quantifier, Group, CharSet, Anchor, Backref)
- Exact 128-bit ASCII character-set bitmasks for O(1) intersection and disjointness proofs
- Static detection of 5 ReDoS vulnerability classes:
  * REDOS-001: Nested unbounded quantifiers (star height > 1) -> Exponential O(2^N)
  * REDOS-002: Overlapping alternation inside repetition -> Exponential O(2^N)
  * REDOS-003: Adjacent ambiguous quantifiers -> Polynomial O(N^2)+
  * REDOS-004: Chained overlapping wildcard segments (e.g. .*a.*a.*b) -> Polynomial O(N^k)
  * REDOS-005: Backreference under backtracking quantifier -> Super-polynomial risk
- Automatic adversarial exploit payload synthesis from AST overlap bitmasks
- Timeout-guarded isolated child subprocess verification (never hangs host process!)
"""

from __future__ import annotations

import json
import math
import subprocess
import sys
from dataclasses import dataclass, field
from typing import Dict, List, Optional, Sequence, Tuple

from .models import fit_complexity, format_duration


# ---------------------------------------------------------------------------
# 128-bit ASCII Character-Set Bitmask Helpers
# ---------------------------------------------------------------------------

ALL_ASCII_MASK: int = (1 << 128) - 1
DOT_MASK: int = ALL_ASCII_MASK & ~(1 << ord("\n"))


def _mask_from_chars(chars: str) -> int:
    m = 0
    for ch in chars:
        code = ord(ch)
        if 0 <= code < 128:
            m |= 1 << code
    return m


def _mask_range(lo: int, hi: int) -> int:
    m = 0
    for c in range(max(0, lo), min(127, hi) + 1):
        m |= 1 << c
    return m


DIGIT_MASK: int = _mask_range(ord("0"), ord("9"))
WORD_MASK: int = (
    _mask_range(ord("a"), ord("z"))
    | _mask_range(ord("A"), ord("Z"))
    | DIGIT_MASK
    | (1 << ord("_"))
)
SPACE_MASK: int = _mask_from_chars(" \t\r\n\f\v")
PRINTABLE_PREF: str = "a0b1c2x_ -/.:@#"


def pick_char_from_mask(mask: int) -> str:
    """Pick a clean, readable printable ASCII char present in `mask`."""
    for ch in PRINTABLE_PREF:
        if mask & (1 << ord(ch)):
            return ch
    for code in range(33, 127):
        if mask & (1 << code):
            return chr(code)
    for code in range(0, 128):
        if mask & (1 << code):
            return chr(code)
    return "a"


def pick_non_matching_char(exclude_mask: int) -> str:
    """Pick a printable ASCII sentinel char NOT present in `exclude_mask`."""
    for ch in "!@#$%^&*?~|\n":
        if not (exclude_mask & (1 << ord(ch))):
            return ch
    for code in range(33, 127):
        if not (exclude_mask & (1 << code)):
            return chr(code)
    return "\x00"


# ---------------------------------------------------------------------------
# Regex AST Nodes
# ---------------------------------------------------------------------------

@dataclass
class RegexNode:
    pass


@dataclass
class EmptyNode(RegexNode):
    pass


@dataclass
class AnchorNode(RegexNode):
    kind: str  # ^, $, \b, \B, \A, \Z


@dataclass
class BackrefNode(RegexNode):
    group_num: int


@dataclass
class CharSetNode(RegexNode):
    mask: int
    raw: str = ""


@dataclass
class SequenceNode(RegexNode):
    items: List[RegexNode]


@dataclass
class AlternationNode(RegexNode):
    branches: List[RegexNode]


@dataclass
class GroupNode(RegexNode):
    child: RegexNode
    kind: str = "capturing"  # capturing, non_capturing, atomic, lookahead, neg_lookahead, lookbehind, neg_lookbehind


@dataclass
class QuantifierNode(RegexNode):
    child: RegexNode
    min_rep: int
    max_rep: Optional[int]  # None means unbounded infinity
    lazy: bool = False
    possessive: bool = False

    @property
    def is_unbounded(self) -> bool:
        return self.max_rep is None or self.max_rep >= 50


# ---------------------------------------------------------------------------
# Recursive-Descent Regex Parser
# ---------------------------------------------------------------------------

class RegexParser:
    def __init__(self, pattern: str) -> None:
        self.pattern = pattern
        self.pos = 0
        self.length = len(pattern)

    def parse(self) -> RegexNode:
        node = self._parse_alternation()
        return node

    def _peek(self, offset: int = 0) -> Optional[str]:
        idx = self.pos + offset
        return self.pattern[idx] if 0 <= idx < self.length else None

    def _parse_alternation(self) -> RegexNode:
        branches = [self._parse_sequence()]
        while self._peek() == "|":
            self.pos += 1
            branches.append(self._parse_sequence())
        if len(branches) == 1:
            return branches[0]
        return AlternationNode(branches)

    def _parse_sequence(self) -> RegexNode:
        items: List[RegexNode] = []
        while self.pos < self.length:
            ch = self._peek()
            if ch in (")", "|"):
                break
            atom = self._parse_atom()
            if atom is not None:
                atom = self._parse_quantifier_suffix(atom)
                items.append(atom)
        if not items:
            return EmptyNode()
        if len(items) == 1:
            return items[0]
        return SequenceNode(items)

    def _parse_atom(self) -> Optional[RegexNode]:
        ch = self._peek()
        if ch is None:
            return None
        if ch == "(":
            return self._parse_group()
        if ch == "[":
            return self._parse_char_class()
        if ch == "\\":
            return self._parse_escape()
        if ch == ".":
            self.pos += 1
            return CharSetNode(DOT_MASK, ".")
        if ch in ("^", "$"):
            self.pos += 1
            return AnchorNode(ch)
        if ch in ("*", "+", "?"):
            # Dangling quantifier — treat literally to stay resilient
            self.pos += 1
            return CharSetNode(_mask_from_chars(ch), ch)
        self.pos += 1
        code = ord(ch)
        mask = (1 << code) if code < 128 else ALL_ASCII_MASK
        return CharSetNode(mask, ch)

    def _parse_group(self) -> RegexNode:
        self.pos += 1  # consume '('
        kind = "capturing"
        if self._peek() == "?":
            self.pos += 1
            nxt = self._peek()
            if nxt == ":":
                self.pos += 1
                kind = "non_capturing"
            elif nxt == ">":
                self.pos += 1
                kind = "atomic"
            elif nxt == "=":
                self.pos += 1
                kind = "lookahead"
            elif nxt == "!":
                self.pos += 1
                kind = "neg_lookahead"
            elif nxt == "<":
                self.pos += 1
                nxt2 = self._peek()
                if nxt2 == "=":
                    self.pos += 1
                    kind = "lookbehind"
                elif nxt2 == "!":
                    self.pos += 1
                    kind = "neg_lookbehind"
                else:
                    # Named group (?<name>...)
                    while self.pos < self.length and self._peek() != ">":
                        self.pos += 1
                    if self._peek() == ">":
                        self.pos += 1
                    kind = "capturing"
            elif nxt == "P":
                self.pos += 1
                if self._peek() == "<":
                    while self.pos < self.length and self._peek() != ">":
                        self.pos += 1
                    if self._peek() == ">":
                        self.pos += 1
                elif self._peek() == "=":
                    self.pos += 1
                    while self.pos < self.length and self._peek() != ")":
                        self.pos += 1
                    if self._peek() == ")":
                        self.pos += 1
                    return BackrefNode(1)
            elif nxt == "#":
                # Comment (?#...)
                while self.pos < self.length and self._peek() != ")":
                    self.pos += 1
                if self._peek() == ")":
                    self.pos += 1
                return EmptyNode()
            else:
                # Inline flags like (?i) or (?imsx-u:...)
                while self.pos < self.length and self._peek() not in (":", ")"):
                    self.pos += 1
                if self._peek() == ":":
                    self.pos += 1
                    kind = "non_capturing"
                elif self._peek() == ")":
                    self.pos += 1
                    return EmptyNode()

        child = self._parse_alternation()
        if self._peek() == ")":
            self.pos += 1
        return GroupNode(child=child, kind=kind)

    def _parse_char_class(self) -> CharSetNode:
        start = self.pos
        self.pos += 1  # consume '['
        negated = False
        if self._peek() == "^":
            negated = True
            self.pos += 1

        mask = 0
        first = True
        while self.pos < self.length:
            ch = self._peek()
            if ch == "]" and not first:
                self.pos += 1
                break
            first = False
            item_mask, single_code = self._parse_class_item()
            if (
                single_code is not None
                and self._peek() == "-"
                and self._peek(1) is not None
                and self._peek(1) != "]"
            ):
                self.pos += 1  # consume '-'
                end_mask, end_code = self._parse_class_item()
                if end_code is not None and end_code >= single_code:
                    mask |= _mask_range(single_code, end_code)
                else:
                    mask |= item_mask | (1 << ord("-")) | end_mask
            else:
                mask |= item_mask

        if negated:
            mask = ALL_ASCII_MASK & ~mask
        return CharSetNode(mask=mask, raw=self.pattern[start : self.pos])

    def _parse_class_item(self) -> Tuple[int, Optional[int]]:
        ch = self._peek()
        if ch is None:
            return 0, None
        if ch == "\\":
            self.pos += 1
            esc = self._peek()
            if esc is None:
                return (1 << ord("\\")), ord("\\")
            self.pos += 1
            shorthand = self._shorthand_mask(esc)
            if shorthand is not None:
                return shorthand, None
            code = self._escape_char_code(esc)
            return ((1 << code) if code < 128 else ALL_ASCII_MASK), (code if code < 128 else None)
        self.pos += 1
        code = ord(ch)
        return ((1 << code) if code < 128 else ALL_ASCII_MASK), (code if code < 128 else None)

    def _shorthand_mask(self, ch: str) -> Optional[int]:
        if ch == "d":
            return DIGIT_MASK
        if ch == "D":
            return ALL_ASCII_MASK & ~DIGIT_MASK
        if ch == "w":
            return WORD_MASK
        if ch == "W":
            return ALL_ASCII_MASK & ~WORD_MASK
        if ch == "s":
            return SPACE_MASK
        if ch == "S":
            return ALL_ASCII_MASK & ~SPACE_MASK
        return None

    def _escape_char_code(self, ch: str) -> int:
        special = {"n": ord("\n"), "r": ord("\r"), "t": ord("\t"), "f": ord("\f"), "v": ord("\v")}
        return special.get(ch, ord(ch))

    def _parse_escape(self) -> RegexNode:
        self.pos += 1  # consume '\'
        ch = self._peek()
        if ch is None:
            return CharSetNode(1 << ord("\\"), "\\\\")
        self.pos += 1
        if ch in ("b", "B", "A", "Z", "z"):
            return AnchorNode("\\" + ch)
        if ch.isdigit() and ch != "0":
            return BackrefNode(int(ch))
        shorthand = self._shorthand_mask(ch)
        if shorthand is not None:
            return CharSetNode(shorthand, "\\" + ch)
        code = self._escape_char_code(ch)
        mask = (1 << code) if code < 128 else ALL_ASCII_MASK
        return CharSetNode(mask, "\\" + ch)

    def _parse_quantifier_suffix(self, atom: RegexNode) -> RegexNode:
        ch = self._peek()
        if ch is None:
            return atom
        min_rep = 0
        max_rep: Optional[int] = None
        matched = False

        if ch == "*":
            self.pos += 1
            min_rep, max_rep, matched = 0, None, True
        elif ch == "+":
            self.pos += 1
            min_rep, max_rep, matched = 1, None, True
        elif ch == "?":
            self.pos += 1
            min_rep, max_rep, matched = 0, 1, True
        elif ch == "{":
            saved = self.pos
            self.pos += 1
            num1 = self._read_digits()
            if num1 is not None:
                if self._peek() == "}":
                    self.pos += 1
                    min_rep, max_rep, matched = num1, num1, True
                elif self._peek() == ",":
                    self.pos += 1
                    num2 = self._read_digits()
                    if self._peek() == "}":
                        self.pos += 1
                        min_rep, max_rep, matched = num1, num2, True
            if not matched:
                self.pos = saved

        if not matched:
            return atom

        lazy = False
        possessive = False
        mod = self._peek()
        if mod == "?":
            lazy = True
            self.pos += 1
        elif mod == "+":
            possessive = True
            self.pos += 1

        qnode = QuantifierNode(
            child=atom, min_rep=min_rep, max_rep=max_rep, lazy=lazy, possessive=possessive
        )
        # Handle chained quantifiers like a++ or rarely (a+)+ without parens
        if self._peek() in ("*", "+", "?", "{"):
            return self._parse_quantifier_suffix(qnode)
        return qnode

    def _read_digits(self) -> Optional[int]:
        start = self.pos
        while self.pos < self.length and (self._peek() or "").isdigit():
            self.pos += 1
        if self.pos == start:
            return None
        return int(self.pattern[start : self.pos])


# ---------------------------------------------------------------------------
# AST Static Properties & Bitmask Analysis
# ---------------------------------------------------------------------------

def node_can_match_empty(node: RegexNode) -> bool:
    if isinstance(node, (EmptyNode, AnchorNode)):
        return True
    if isinstance(node, CharSetNode):
        return False
    if isinstance(node, BackrefNode):
        return True
    if isinstance(node, GroupNode):
        if node.kind in ("lookahead", "neg_lookahead", "lookbehind", "neg_lookbehind"):
            return True
        return node_can_match_empty(node.child)
    if isinstance(node, QuantifierNode):
        return node.min_rep == 0 or node_can_match_empty(node.child)
    if isinstance(node, SequenceNode):
        return all(node_can_match_empty(item) for item in node.items)
    if isinstance(node, AlternationNode):
        return any(node_can_match_empty(b) for b in node.branches)
    return False


def node_first_mask(node: RegexNode) -> int:
    """Bitmask of ASCII characters that can appear as the FIRST char matched by `node`."""
    if isinstance(node, CharSetNode):
        return node.mask
    if isinstance(node, (EmptyNode, AnchorNode)):
        return 0
    if isinstance(node, BackrefNode):
        return WORD_MASK
    if isinstance(node, GroupNode):
        if node.kind in ("lookahead", "neg_lookahead", "lookbehind", "neg_lookbehind"):
            return 0
        return node_first_mask(node.child)
    if isinstance(node, QuantifierNode):
        return node_first_mask(node.child)
    if isinstance(node, AlternationNode):
        m = 0
        for b in node.branches:
            m |= node_first_mask(b)
        return m
    if isinstance(node, SequenceNode):
        m = 0
        for item in node.items:
            m |= node_first_mask(item)
            if not node_can_match_empty(item):
                break
        return m
    return 0


def node_all_chars_mask(node: RegexNode) -> int:
    """Union of all ASCII char masks reachable inside `node`."""
    if isinstance(node, CharSetNode):
        return node.mask
    if isinstance(node, (EmptyNode, AnchorNode)):
        return 0
    if isinstance(node, BackrefNode):
        return WORD_MASK
    if isinstance(node, GroupNode):
        if node.kind in ("lookahead", "neg_lookahead", "lookbehind", "neg_lookbehind"):
            return 0
        return node_all_chars_mask(node.child)
    if isinstance(node, QuantifierNode):
        return node_all_chars_mask(node.child)
    if isinstance(node, AlternationNode):
        m = 0
        for b in node.branches:
            m |= node_all_chars_mask(b)
        return m
    if isinstance(node, SequenceNode):
        m = 0
        for item in node.items:
            m |= node_all_chars_mask(item)
        return m
    return 0


def synthesize_sample_match(node: RegexNode, prefer_mask: Optional[int] = None) -> str:
    """Synthesize a short concrete string matched by `node` (used for prefix & pump construction)."""
    if isinstance(node, (EmptyNode, AnchorNode)):
        return ""
    if isinstance(node, CharSetNode):
        m = node.mask & prefer_mask if (prefer_mask and (node.mask & prefer_mask)) else node.mask
        return pick_char_from_mask(m)
    if isinstance(node, BackrefNode):
        return "a"
    if isinstance(node, GroupNode):
        if node.kind in ("lookahead", "neg_lookahead", "lookbehind", "neg_lookbehind"):
            return ""
        return synthesize_sample_match(node.child, prefer_mask)
    if isinstance(node, QuantifierNode):
        reps = max(1, node.min_rep) if node.min_rep > 0 else 0
        if reps == 0:
            return ""
        return synthesize_sample_match(node.child, prefer_mask) * min(reps, 3)
    if isinstance(node, AlternationNode):
        # Prefer branch matching prefer_mask if provided, else shortest non-empty
        if prefer_mask:
            for b in node.branches:
                if node_first_mask(b) & prefer_mask:
                    return synthesize_sample_match(b, prefer_mask)
        return synthesize_sample_match(node.branches[0], prefer_mask)
    if isinstance(node, SequenceNode):
        return "".join(synthesize_sample_match(item, prefer_mask) for item in node.items)
    return ""


def _contains_unbounded_quantifier(node: RegexNode) -> Optional[QuantifierNode]:
    if isinstance(node, QuantifierNode):
        if node.possessive:
            return None
        if node.is_unbounded:
            return node
        return _contains_unbounded_quantifier(node.child)
    if isinstance(node, GroupNode):
        if node.kind in ("atomic", "lookahead", "neg_lookahead", "lookbehind", "neg_lookbehind"):
            return None
        return _contains_unbounded_quantifier(node.child)
    if isinstance(node, SequenceNode):
        for item in node.items:
            found = _contains_unbounded_quantifier(item)
            if found is not None:
                return found
    if isinstance(node, AlternationNode):
        for b in node.branches:
            found = _contains_unbounded_quantifier(b)
            if found is not None:
                return found
    return None


def _contains_backref(node: RegexNode) -> bool:
    if isinstance(node, BackrefNode):
        return True
    if isinstance(node, (GroupNode, QuantifierNode)):
        return _contains_backref(node.child)
    if isinstance(node, SequenceNode):
        return any(_contains_backref(i) for i in node.items)
    if isinstance(node, AlternationNode):
        return any(_contains_backref(b) for b in node.branches)
    return False


def _find_overlapping_alternation(node: RegexNode) -> Optional[Tuple[int, AlternationNode]]:
    """Return (overlap_mask, alt_node) if an alternation inside a repetition has overlapping branches."""
    if isinstance(node, AlternationNode):
        masks = [node_first_mask(b) for b in node.branches]
        for i in range(len(masks)):
            for j in range(i + 1, len(masks)):
                overlap = masks[i] & masks[j]
                if overlap:
                    return overlap, node
        for b in node.branches:
            nested = _find_overlapping_alternation(b)
            if nested is not None:
                return nested
    elif isinstance(node, GroupNode):
        if node.kind in ("atomic", "lookahead", "neg_lookahead", "lookbehind", "neg_lookbehind"):
            return None
        return _find_overlapping_alternation(node.child)
    elif isinstance(node, SequenceNode):
        for item in node.items:
            nested = _find_overlapping_alternation(item)
            if nested is not None:
                return nested
    elif isinstance(node, QuantifierNode):
        if not node.possessive:
            return _find_overlapping_alternation(node.child)
    return None


# ---------------------------------------------------------------------------
# ReDoS Finding & Analysis Data Structures
# ---------------------------------------------------------------------------

@dataclass
class RedosVerification:
    verified: bool
    status: str  # "confirmed_exponential", "confirmed_polynomial", "timed_out_blowup", "not_triggered", "skipped"
    empirical_class: Optional[str]
    samples: List[Tuple[int, float]] = field(default_factory=list)  # (length, seconds)
    exploit_preview: str = ""
    projected_at_40: Optional[float] = None
    projected_at_100: Optional[float] = None
    notes: str = ""

    def to_dict(self) -> Dict[str, object]:
        return {
            "verified": self.verified,
            "status": self.status,
            "empirical_class": self.empirical_class,
            "samples": [{"length": n, "seconds": round(t, 6)} for n, t in self.samples],
            "exploit_preview": self.exploit_preview,
            "projected_at_40": None if (self.projected_at_40 is None or not math.isfinite(self.projected_at_40)) else self.projected_at_40,
            "projected_at_100": None if (self.projected_at_100 is None or not math.isfinite(self.projected_at_100)) else self.projected_at_100,
            "notes": self.notes,
        }


@dataclass
class RedosReport:
    pattern: str
    vulnerable: bool
    risk_level: str  # "critical", "high", "medium", "safe"
    worst_case_class: str  # "O(2^N)", "O(N^2)", "O(N^3)", "O(N)"
    rule_ids: List[str]
    reasons: List[str]
    remediations: List[str]
    attack_prefix: str
    attack_pump: str
    attack_suffix: str
    verification: Optional[RedosVerification] = None

    def build_exploit(self, repeat_count: int) -> str:
        return f"{self.attack_prefix}{self.attack_pump * repeat_count}{self.attack_suffix}"

    def to_dict(self) -> Dict[str, object]:
        return {
            "pattern": self.pattern,
            "vulnerable": self.vulnerable,
            "risk_level": self.risk_level,
            "worst_case_class": self.worst_case_class,
            "rule_ids": self.rule_ids,
            "reasons": self.reasons,
            "remediations": self.remediations,
            "exploit_template": f"{self.attack_prefix!r} + {self.attack_pump!r} * k + {self.attack_suffix!r}",
            "verification": self.verification.to_dict() if self.verification else None,
        }


def _collect_vulnerabilities(
    node: RegexNode,
    prefix_so_far: str,
    rule_ids: List[str],
    reasons: List[str],
    remediations: List[str],
    attack_candidates: List[Tuple[int, str, str, str, str]],  # (priority, class, prefix, pump, suffix)
) -> None:
    """Walk Regex AST to detect exponential and polynomial ReDoS constructs."""
    if isinstance(node, GroupNode):
        if node.kind in ("atomic", "lookahead", "neg_lookahead", "lookbehind", "neg_lookbehind"):
            return
        _collect_vulnerabilities(node.child, prefix_so_far, rule_ids, reasons, remediations, attack_candidates)
        return

    if isinstance(node, AlternationNode):
        for branch in node.branches:
            _collect_vulnerabilities(branch, prefix_so_far, rule_ids, reasons, remediations, attack_candidates)
        return

    if isinstance(node, QuantifierNode):
        if node.possessive:
            return
        if node.is_unbounded:
            # REDOS-001: Nested unbounded quantifiers
            inner_q = _contains_unbounded_quantifier(node.child)
            if inner_q is not None:
                if "REDOS-001" not in rule_ids:
                    rule_ids.append("REDOS-001")
                    reasons.append(
                        "Nested unbounded quantifiers (star height > 1) create exponential O(2^N) backtracking paths on mismatch."
                    )
                    remediations.append(
                        "Collapse nested quantifiers into a single repetition, enforce a strict delimiter between iterations, or use atomic groups / possessive quantifiers (e.g., `(?>...)` or `++` in Python 3.11+)."
                    )
                inner_mask = node_all_chars_mask(inner_q.child) or WORD_MASK
                pump = synthesize_sample_match(inner_q.child, inner_mask) or pick_char_from_mask(inner_mask)
                # If outer body has required separator char (e.g. (\w+\.?)+), include minimal matching body if non-empty
                outer_mask = node_all_chars_mask(node.child) or inner_mask
                suffix = pick_non_matching_char(outer_mask)
                attack_candidates.append((100, "O(2^N)", prefix_so_far, pump, suffix))

            # REDOS-002: Overlapping alternation under unbounded repetition
            overlap_info = _find_overlapping_alternation(node.child)
            if overlap_info is not None:
                overlap_mask, _ = overlap_info
                if "REDOS-002" not in rule_ids:
                    rule_ids.append("REDOS-002")
                    reasons.append(
                        "Overlapping alternation branches inside an unbounded quantifier allow exponential O(2^N) ambiguous partitions."
                    )
                    remediations.append(
                        "Make alternation branches mutually disjoint (factor out common prefixes or tighten character classes)."
                    )
                pump = pick_char_from_mask(overlap_mask)
                suffix = pick_non_matching_char(node_all_chars_mask(node.child) | overlap_mask)
                attack_candidates.append((95, "O(2^N)", prefix_so_far, pump, suffix))

            # REDOS-005: Backreference under unbounded quantifier
            if _contains_backref(node.child):
                if "REDOS-005" not in rule_ids:
                    rule_ids.append("REDOS-005")
                    reasons.append(
                        "Backreference inside an unbounded repetition can trigger super-polynomial NFA backtracking."
                    )
                    remediations.append(
                        "Replace backreference matching with linear-time parser/string logic outside the regex engine."
                    )
                attack_candidates.append((70, "O(2^N)", prefix_so_far, "aa", "!"))

        _collect_vulnerabilities(node.child, prefix_so_far, rule_ids, reasons, remediations, attack_candidates)
        return

    if isinstance(node, SequenceNode):
        running_prefix = prefix_so_far
        items = node.items
        # Track unbounded quantifiers in sequence for adjacent / chained overlap checks
        unbounded_positions: List[Tuple[int, QuantifierNode, int, str]] = []

        for idx, item in enumerate(items):
            _collect_vulnerabilities(item, running_prefix, rule_ids, reasons, remediations, attack_candidates)

            if isinstance(item, QuantifierNode) and item.is_unbounded and not item.possessive:
                item_mask = node_all_chars_mask(item.child)
                unbounded_positions.append((idx, item, item_mask, running_prefix))

                # REDOS-003: Adjacent unbounded quantifiers with overlapping character sets
                # Also look past nullable items (like optional spaces/separators)
                j = idx + 1
                while j < len(items) and node_can_match_empty(items[j]) and not (
                    isinstance(items[j], QuantifierNode) and items[j].is_unbounded
                ):
                    j += 1
                if j < len(items):
                    nxt = items[j]
                    if isinstance(nxt, QuantifierNode) and nxt.is_unbounded and not nxt.possessive:
                        nxt_mask = node_all_chars_mask(nxt.child)
                        overlap = item_mask & nxt_mask
                        if overlap:
                            if "REDOS-003" not in rule_ids:
                                rule_ids.append("REDOS-003")
                                reasons.append(
                                    "Adjacent unbounded quantifiers share overlapping characters, causing quadratic O(N^2) boundary backtracking on mismatch."
                                )
                                remediations.append(
                                    "Merge adjacent overlapping quantifiers or separate them with a mandatory disjoint delimiter character."
                                )
                            pump = pick_char_from_mask(overlap)
                            suffix = pick_non_matching_char(item_mask | nxt_mask)
                            attack_candidates.append((60, "O(N^2)", running_prefix, pump, suffix))

            # Advance prefix sample for downstream vulnerabilities
            if not (isinstance(item, QuantifierNode) and item.min_rep == 0):
                running_prefix += synthesize_sample_match(item)

        # REDOS-004: Chained overlapping wildcards separated by tokens matched by the wildcard (e.g. .*a.*a.*b)
        if len(unbounded_positions) >= 2:
            for k in range(len(unbounded_positions) - 1):
                idx1, q1, m1, pref1 = unbounded_positions[k]
                idx2, q2, m2, _ = unbounded_positions[k + 1]
                if idx2 <= idx1 + 1:
                    continue
                between = items[idx1 + 1 : idx2]
                if not between or any(isinstance(b, AnchorNode) for b in between):
                    continue
                between_mask = 0
                for b in between:
                    between_mask |= node_all_chars_mask(b)
                # If both surrounding quantifiers can swallow the separator between them, polynomial backtracking occurs!
                if between_mask and (m1 & between_mask) == between_mask and (m2 & between_mask) == between_mask:
                    degree = min(len(unbounded_positions), 3)
                    poly_class = "O(N^3)" if degree >= 3 else "O(N^2)"
                    if "REDOS-004" not in rule_ids:
                        rule_ids.append("REDOS-004")
                        reasons.append(
                            f"Chained overlapping wildcards separated by matchable tokens cause polynomial {poly_class} backtracking."
                        )
                        remediations.append(
                            "Replace broad wildcards (`.*` / `.+`) with negated character classes excluding the delimiter (e.g., `[^@]+`)."
                        )
                    sep_sample = "".join(synthesize_sample_match(b) for b in between) or pick_char_from_mask(between_mask)
                    # Trailing sentinel that fails the end of pattern
                    tail_mask = m1 | m2
                    suffix = pick_non_matching_char(tail_mask)
                    attack_candidates.append((55 + degree * 2, poly_class, pref1, sep_sample, suffix))


# ---------------------------------------------------------------------------
# Timeout-Guarded Subprocess Empirical Verifier
# ---------------------------------------------------------------------------

_REDOS_WORKER = r"""
import json, re, sys, time
cfg = json.loads(sys.stdin.read())
pat = re.compile(cfg["pattern"])
payload = cfg["payload"]
t0 = time.perf_counter_ns()
matched = pat.search(payload) is not None
dt = (time.perf_counter_ns() - t0) / 1e9
print(json.dumps({"seconds": dt, "matched": matched}))
"""


def _verify_redos_subprocess(
    pattern: str,
    prefix: str,
    pump: str,
    suffix: str,
    suspected_class: str,
    *,
    timeout_per_step_s: float = 0.85,
) -> RedosVerification:
    """Safely verify ReDoS blowup inside timeout-bounded isolated child subprocesses."""
    is_exp = suspected_class == "O(2^N)"
    lengths = [10, 14, 18, 22, 26, 30, 34, 38] if is_exp else [150, 300, 600, 1200, 2400, 4800]

    samples: List[Tuple[int, float]] = []
    timed_out_at: Optional[int] = None
    last_payload = ""

    # Try multiple suffix/pump variants if needed (e.g., fullmatch vs search with trailing unmatched char)
    suffix_candidates = [suffix]
    if "\n" not in suffix:
        suffix_candidates.append(suffix + "!\n")

    chosen_suffix = suffix
    for cand_suffix in suffix_candidates:
        probe_samples: List[Tuple[int, float]] = []
        probe_timeout: Optional[int] = None
        for k in lengths:
            payload = prefix + (pump * k) + cand_suffix
            last_payload = payload
            cfg = json.dumps({"pattern": pattern, "payload": payload})
            try:
                proc = subprocess.run(
                    [sys.executable, "-c", _REDOS_WORKER],
                    input=cfg,
                    capture_output=True,
                    text=True,
                    timeout=timeout_per_step_s,
                )
                if proc.returncode != 0:
                    return RedosVerification(
                        verified=False,
                        status="not_triggered",
                        empirical_class=None,
                        notes=f"Regex compile/run error: {proc.stderr.strip()}",
                    )
                res = json.loads(proc.stdout)
                probe_samples.append((k, float(res["seconds"])))
                if res["seconds"] > timeout_per_step_s * 0.45 and len(probe_samples) >= 3:
                    break
            except subprocess.TimeoutExpired:
                probe_timeout = k
                probe_samples.append((k, timeout_per_step_s))
                break

        # Accept this suffix candidate if it triggered a timeout or superlinear growth
        if probe_timeout is not None or (
            len(probe_samples) >= 3 and probe_samples[-1][1] > max(probe_samples[0][1] * 8.0, 0.015)
        ):
            samples = probe_samples
            timed_out_at = probe_timeout
            chosen_suffix = cand_suffix
            break
        if not samples:
            samples = probe_samples
            chosen_suffix = cand_suffix

    preview_k = samples[-1][0] if samples else 24
    preview = repr(prefix + (pump * min(preview_k, 16)) + chosen_suffix)
    if preview_k > 16:
        preview = f"{prefix!r} + {pump!r} * {preview_k} + {chosen_suffix!r}"

    if timed_out_at is not None:
        # Fit non-timeout samples if >= 3 exist to estimate projection
        valid = [(n, t) for n, t in samples if t < timeout_per_step_s * 0.99]
        emp_class = suspected_class
        proj40 = None
        proj100 = None
        if len(valid) >= 3:
            try:
                fit = fit_complexity([n for n, _ in valid], [t for _, t in valid], is_time=True)
                emp_class = fit.display_label
                proj40 = fit.fits[0].predict(40.0)
                proj100 = fit.fits[0].predict(100.0)
            except Exception:
                pass
        return RedosVerification(
            verified=True,
            status="timed_out_blowup",
            empirical_class=emp_class,
            samples=samples,
            exploit_preview=preview,
            projected_at_40=proj40,
            projected_at_100=proj100,
            notes=(
                f"CONFIRMED ReDoS: subprocess exceeded {timeout_per_step_s:.2f}s hard timeout at repeat k={timed_out_at} "
                f"(input len={len(prefix) + len(pump) * timed_out_at + len(chosen_suffix)})."
            ),
        )

    if len(samples) >= 3:
        ns = [n for n, _ in samples]
        ts = [t for _, t in samples]
        ratio = ts[-1] / max(ts[0], 1e-9)
        if (ts[-1] >= 0.008 and ratio >= 8.0) or (ts[-1] >= 0.003 and ratio >= 25.0):
            analysis = fit_complexity(ns, ts, is_time=True)
            is_confirmed_exp = analysis.best_label == "O(2^N)" or analysis.empirical_alpha >= 2.8
            is_confirmed_poly = analysis.best_label in ("O(N^2)", "O(N^2 log N)", "O(N^3)") or analysis.empirical_alpha >= 1.65
            if is_confirmed_exp:
                p40 = analysis.fits[0].predict(40.0)
                p100 = analysis.fits[0].predict(100.0)
                return RedosVerification(
                    verified=True,
                    status="confirmed_exponential",
                    empirical_class=analysis.display_label,
                    samples=samples,
                    exploit_preview=preview,
                    projected_at_40=p40,
                    projected_at_100=p100,
                    notes=(
                        f"CONFIRMED EXPONENTIAL ReDoS ({analysis.display_label}): "
                        f"{format_duration(ts[0])} @ k={ns[0]} -> {format_duration(ts[-1])} @ k={ns[-1]} "
                        f"(projected {format_duration(p40)} @ k=40)."
                    ),
                )
            if is_confirmed_poly:
                p40 = analysis.fits[0].predict(40.0)
                p100 = analysis.fits[0].predict(10000.0)
                return RedosVerification(
                    verified=True,
                    status="confirmed_polynomial",
                    empirical_class=analysis.display_label,
                    samples=samples,
                    exploit_preview=preview,
                    projected_at_40=p40,
                    projected_at_100=p100,
                    notes=(
                        f"CONFIRMED POLYNOMIAL ReDoS ({analysis.display_label}, alpha={analysis.empirical_alpha:.2f}): "
                        f"{format_duration(ts[0])} @ k={ns[0]} -> {format_duration(ts[-1])} @ k={ns[-1]}."
                    ),
                )

    return RedosVerification(
        verified=False,
        status="not_triggered",
        empirical_class="O(N)",
        samples=samples,
        exploit_preview=preview,
        notes="Static ambiguity detected, though auto-synthesized payload did not exceed linear threshold in Python `re` (engine optimizations or prefix constraints may apply).",
    )


def analyze_regex(pattern: str, *, verify: bool = False, timeout_per_step_s: float = 0.85) -> RedosReport:
    """Analyze a regex pattern statically via AST + optionally verify with sandboxed PoC."""
    parser = RegexParser(pattern)
    ast_root = parser.parse()

    rule_ids: List[str] = []
    reasons: List[str] = []
    remediations: List[str] = []
    candidates: List[Tuple[int, str, str, str, str]] = []

    _collect_vulnerabilities(ast_root, "", rule_ids, reasons, remediations, candidates)

    if not candidates:
        return RedosReport(
            pattern=pattern,
            vulnerable=False,
            risk_level="safe",
            worst_case_class="O(N)",
            rule_ids=[],
            reasons=["No nested quantifiers, overlapping repetitions, or ambiguous wildcard chains detected."],
            remediations=[],
            attack_prefix="",
            attack_pump="",
            attack_suffix="",
            verification=RedosVerification(
                verified=False, status="skipped", empirical_class="O(N)", notes="Pattern appears linear-time safe."
            )
            if verify
            else None,
        )

    candidates.sort(key=lambda c: c[0], reverse=True)
    _, worst_class, prefix, pump, suffix = candidates[0]

    if worst_class == "O(2^N)":
        risk = "critical"
    elif worst_class == "O(N^3)":
        risk = "high"
    else:
        risk = "medium"

    verification: Optional[RedosVerification] = None
    if verify:
        verification = _verify_redos_subprocess(
            pattern, prefix, pump, suffix, worst_class, timeout_per_step_s=timeout_per_step_s
        )
        if verification.verified and verification.status in ("confirmed_exponential", "timed_out_blowup"):
            risk = "critical"
        elif verification.verified and verification.status == "confirmed_polynomial":
            risk = "high" if risk == "medium" else risk

    return RedosReport(
        pattern=pattern,
        vulnerable=True,
        risk_level=risk,
        worst_case_class=worst_class,
        rule_ids=rule_ids,
        reasons=reasons,
        remediations=remediations,
        attack_prefix=prefix,
        attack_pump=pump,
        attack_suffix=suffix,
        verification=verification,
    )
