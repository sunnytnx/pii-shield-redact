# PII Shield Policy

Sensitive literals are masked prior to outbound LLM API calls and restored only in trusted local boundaries.
Credit card numbers undergo Luhn validation to reduce false positives on numeric identifiers.
