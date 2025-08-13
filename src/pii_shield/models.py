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
