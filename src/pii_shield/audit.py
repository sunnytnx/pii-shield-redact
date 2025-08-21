"""Compliance audit report helpers without leaking raw matched values."""

from __future__ import annotations

from collections import Counter
from collections.abc import Sequence

from .models import RedactionResult


def summarize_redactions(results: Sequence[RedactionResult]) -> dict[str, object]:
    total = Counter()
    for r in results:
        total.update(r.category_counts)
    return {
        "documents_scanned": len(results),
        "total_findings": sum(total.values()),
        "by_category": dict(total),
    }
