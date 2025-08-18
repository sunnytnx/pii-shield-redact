"""Pattern-based PII and secret scanner with Luhn checksum verification."""

from __future__ import annotations

import re
from collections.abc import Sequence

from .models import Finding

_PATTERNS: list[tuple[str, re.Pattern[str]]] = [
    ("API_KEY", re.compile(r"\b(?:sk-[A-Za-z0-9]{16,}|ghp_[A-Za-z0-9]{16,}|AKIA[0-9A-Z]{16})\b")),
    ("EMAIL", re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")),
    ("SSN", re.compile(r"\b\d{3}-\d{2}-\d{4}\b")),
    ("PHONE", re.compile(r"(?<!\w)(?:\+?1[-.\s]?)?(?:\(\d{3}\)|\d{3})[-.\s]\d{3}[-.\s]\d{4}\b")),
    ("CARD", re.compile(r"\b(?:\d[ -]*?){13,16}\b")),
]


def luhn_valid(number_str: str) -> bool:
    digits = [int(c) for c in number_str if c.isdigit()]
    if not (13 <= len(digits) <= 19):
        return False
    checksum = 0
    for idx, d in enumerate(reversed(digits)):
        if idx % 2 == 1:
            d *= 2
            if d > 9:
                d -= 9
        checksum += d
    return checksum % 10 == 0


def detect_findings(
    text: str,
    categories: Sequence[str] | None = None,
) -> list[Finding]:
    """Scan text for non-overlapping PII and secret findings ordered by offset."""
    allowed = set(categories) if categories is not None else None
    raw_hits: list[Finding] = []
    for cat, regex in _PATTERNS:
        if allowed is not None and cat not in allowed:
            continue
        for m in regex.finditer(text):
            val = m.group(0)
            if cat == "CARD" and not luhn_valid(val):
                continue
            raw_hits.append(Finding(category=cat, value=val, start=m.start(), end=m.end()))
    raw_hits.sort(key=lambda f: (f.start, -(f.end - f.start)))
    filtered: list[Finding] = []
    last_end = -1
    for f in raw_hits:
        if f.start >= last_end:
            filtered.append(f)
            last_end = f.end
    return filtered
