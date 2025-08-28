"""Recursive PII redaction across nested JSON dicts and lists."""

from __future__ import annotations

from typing import Any

from .vault import RedactionVault


def redact_json_value(value: Any, vault: RedactionVault) -> Any:
    """Recursively mask string leaves inside nested JSON structures."""
    if isinstance(value, str):
        return vault.redact(value).redacted_text
    if isinstance(value, list):
        return [redact_json_value(item, vault) for item in value]
    if isinstance(value, dict):
        return {k: redact_json_value(v, vault) for k, v in value.items()}
    return value


def restore_json_value(value: Any, vault: RedactionVault) -> Any:
    """Recursively restore masked placeholders inside nested JSON structures."""
    if isinstance(value, str):
        return vault.restore(value)
    if isinstance(value, list):
        return [restore_json_value(item, vault) for item in value]
    if isinstance(value, dict):
        return {k: restore_json_value(v, vault) for k, v in value.items()}
    return value
