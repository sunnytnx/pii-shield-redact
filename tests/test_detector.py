from pii_shield.detector import detect_findings, luhn_valid


def test_luhn_checksum_and_pii_detection() -> None:
    assert luhn_valid("4111 1111 1111 1111")
    assert not luhn_valid("4111 1111 1111 1112")

    txt = "Contact bob@acme.org, SSN 123-45-6789, key sk-1234567890abcdef, phone 415-555-1212"
    hits = detect_findings(txt)
    cats = [h.category for h in hits]
    assert set(cats) == {"EMAIL", "SSN", "API_KEY", "PHONE"}


