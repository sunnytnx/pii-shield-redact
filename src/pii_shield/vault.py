"""Reversible token masking vault for safe LLM roundtrips."""

from __future__ import annotations

from collections import Counter
from collections.abc import Sequence

from .detector import detect_findings
from .models import RedactionResult


class RedactionVault:
    """Replace PII spans with deterministic placeholders and restore on demand."""

    def __init__(self) -> None:
        self._val_to_token: dict[tuple[str, str], str] = {}
        self._token_to_val: dict[str, str] = {}
        self._counters: Counter[str] = Counter()

    def redact(self, text: str, categories: Sequence[str] | None = None) -> RedactionResult:
        findings = detect_findings(text, categories=categories)
        if not findings:
            return RedactionResult(redacted_text=text, findings_count=0)
        parts: list[str] = []
        cursor = 0
        cat_counts: Counter[str] = Counter()
        local_map: dict[str, str] = {}
        for f in findings:
            parts.append(text[cursor : f.start])
            key = (f.category, f.value)
            if key not in self._val_to_token:
                self._counters[f.category] += 1
                token = f"<{f.category}_{self._counters[f.category]}>"
                self._val_to_token[key] = token
                self._token_to_val[token] = f.value
            token = self._val_to_token[key]
            parts.append(token)
            local_map[token] = f.value
            cat_counts[f.category] += 1
            cursor = f.end
        parts.append(text[cursor:])
        return RedactionResult(
            redacted_text="".join(parts),
            findings_count=len(findings),
            category_counts=dict(cat_counts),
            token_map=local_map,
        )

    def restore(self, text: str) -> str:
        restored = text
        for token, val in self._token_to_val.items():
            restored = restored.replace(token, val)
        return restored


def redact_text(text: str) -> RedactionResult:
    return RedactionVault().redact(text)
