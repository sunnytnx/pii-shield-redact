"""CLI utility for redacting PII from prompt strings or text files."""

from __future__ import annotations

import argparse
import json
import sys
from collections.abc import Sequence

from .vault import redact_text


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="pii-shield-redact")
    parser.add_argument("text", help="Input string to redact")
    args = parser.parse_args(list(argv) if argv is not None else None)
    res = redact_text(args.text)
    print(
        json.dumps(
            {
                "redacted": res.redacted_text,
                "count": res.findings_count,
                "categories": res.category_counts,
            }
        )
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
