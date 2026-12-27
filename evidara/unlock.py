"""Operator tool: python -m evidara.unlock REPORT_ID  (after you receive payment)."""

import sys
from uuid import UUID

from .paywall import unlock_code, unlock_secret


def main() -> int:
    if len(sys.argv) != 2:
        print("Usage: python -m evidara.unlock REPORT_ID", file=sys.stderr)
        return 2
    secret = unlock_secret()
    if not secret:
        print("Set EVIDARA_UNLOCK_SECRET (16+ characters) first.", file=sys.stderr)
        return 1
    try:
        report_id = str(UUID(sys.argv[1].strip()))
    except ValueError:
        print("That is not a valid report ID.", file=sys.stderr)
        return 2
    print(unlock_code(report_id, secret))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
