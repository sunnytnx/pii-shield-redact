from pathlib import Path

from pii_shield.vault import redact_text


def test_sample_log_redaction() -> None:
    raw = Path("examples/sample_log.txt").read_text(encoding="utf-8")
    res = redact_text(raw)
    assert "bob@company.io" not in res.redacted_text
    assert res.findings_count == 2
