import json
import subprocess
import sys

from pii_shield.cli import main
from pii_shield.vault import RedactionVault, redact_text


def test_vault_redacts_and_restores_consistently() -> None:
    vault = RedactionVault()
    res = vault.redact("Ping alice@example.com and again alice@example.com")
    assert res.findings_count == 2
    assert res.redacted_text == "Ping <EMAIL_1> and again <EMAIL_1>"
    assert vault.restore("Replied to <EMAIL_1>") == "Replied to alice@example.com"


