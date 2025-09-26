# pii-shield-redact

Zero-dependency PII and API-secret redaction layer for AI engineering pipelines. Detects emails, phone numbers, SSNs, Luhn-verified credit cards, and provider API keys, replacing them with reversible deterministic vault tokens before prompts reach external LLMs.

## Features

- **Luhn-Validated Card Detection**: Distinguishes real payment card numbers from arbitrary 16-digit IDs.
- **Secret & PII Scanners**: Emails, US phones, SSNs, OpenAI/AWS/GitHub-style API tokens, and IPv4 addresses.
- **Reversible Vault**: Maps `<EMAIL_1>` placeholders back to original values after LLM post-processing.
- **Audit Summary**: Tracks counts per PII category for compliance logs without leaking raw secrets.
## Usage

```bash
python3 examples/quickstart.py
pytest -v
```
