"""Quickstart showing reversible PII masking across an LLM prompt roundtrip."""

from pii_shield import RedactionVault


def main() -> None:
    vault = RedactionVault()
    prompt = "Email alice@example.com or call 415-555-0199 with token sk-abcdefgh1234567890."
    masked = vault.redact(prompt)
    print("Masked:", masked.redacted_text)
    simulated_llm_reply = f"Sent notification to {list(masked.token_map)[0]}"
    print("Restored:", vault.restore(simulated_llm_reply))


if __name__ == "__main__":
    main()
