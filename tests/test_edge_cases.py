from pii_shield.detector import detect_findings, luhn_valid


def test_rejects_short_digits_and_non_luhn_numbers() -> None:
    assert not luhn_valid("12345")
    hits = detect_findings("Order ID 4111-1111-1111-1112 is not a card")
    assert all(h.category != "CARD" for h in hits)


def test_aws_and_github_key_detection() -> None:
    hits = detect_findings("AKIAIOSFODNN7EXAMPLE and ghp_1234567890abcdef1234")
    assert len(hits) == 2
