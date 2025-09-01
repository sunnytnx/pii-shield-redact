from pii_shield.structured import redact_json_value, restore_json_value
from pii_shield.vault import RedactionVault


def test_recursive_json_redaction_and_restore() -> None:
    vault = RedactionVault()
    payload = {"user": {"email": "jane@doe.io"}, "notes": ["call 415-555-0100", 42]}
    masked = redact_json_value(payload, vault)
    assert masked["user"]["email"] == "<EMAIL_1>"
    assert "<PHONE_1>" in masked["notes"][0]
    assert restore_json_value(masked, vault) == payload
