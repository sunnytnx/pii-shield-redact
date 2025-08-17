"""PII finding and redaction result models."""

from __future__ import annotations

from dataclasses import dataclass, field


class PiiError(ValueError):
    """Raised on invalid redaction configuration or vault operations."""


@dataclass(frozen=True)
class Finding:
    category: str
    value: str
    start: int
    end: int


@dataclass(frozen=True)
class RedactionResult:
    redacted_text: str
    findings_count: int
    category_counts: dict[str, int] = field(default_factory=dict)
    token_map: dict[str, str] = field(default_factory=dict)
