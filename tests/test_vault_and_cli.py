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


def test_cli_and_quickstart(capsys) -> None:
    assert main(["Reach me at sam@test.io"]) == 0
    out = json.loads(capsys.readouterr().out)
    assert out["count"] == 1
    assert redact_text("clean text").findings_count == 0
    proc = subprocess.run([sys.executable, "examples/quickstart.py"], text=True, capture_output=True)
    assert proc.returncode == 0
