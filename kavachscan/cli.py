"""Permission-first CLI: python -m kavachscan.cli URL --consent."""

import argparse
import json
import sys
from datetime import UTC, datetime

from .checks import validate_target
from .execution import ScanDeadlineExceeded, run_checks
from .scoring import score_findings


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("url")
    parser.add_argument("--consent", action="store_true", help="Confirm ownership or explicit permission")
    parser.add_argument("--timeout", type=float, default=8, help="Per-operation timeout in seconds (1–30)")
    args = parser.parse_args()
    if not args.consent:
        parser.error("--consent is required; scan only sites you own or have explicit permission to assess")
    if not 1 <= args.timeout <= 30:
        parser.error("--timeout must be between 1 and 30 seconds")
    try:
        url = validate_target(args.url, resolve=False)
        findings = run_checks(url, args.timeout, "KavachScan/0.1 (authorized passive checks)")
    except (ValueError, OSError, RuntimeError, ScanDeadlineExceeded):
        print("The target could not be checked safely. Review the URL and network configuration.", file=sys.stderr)
        return 1
    score, grade = score_findings(findings)
    print(json.dumps({"url": url, "created_at": datetime.now(UTC).isoformat(),
                      "score": score, "grade": grade, "findings": findings}, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
