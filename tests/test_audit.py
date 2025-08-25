from pii_shield.audit import summarize_redactions
from pii_shield.vault import redact_text


def test_summarize_redactions_aggregates_counts() -> None:
    r1 = redact_text("a@b.com")
    r2 = redact_text("c@d.org and 123-45-6789")
    summary = summarize_redactions([r1, r2])
    assert summary["documents_scanned"] == 2
    assert summary["total_findings"] == 3
    assert summary["by_category"]["EMAIL"] == 2
