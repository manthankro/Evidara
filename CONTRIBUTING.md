# Contributing

KavachScan is a private product repository. Changes should preserve its core constraints: affirmative consent, passive checks, public-target validation, SSRF defenses, minimal data collection, and clear user-facing limitations.

## Local workflow

1. Use Python 3.11 or newer and create a virtual environment.
2. Install with pip install -e ".[dev]".
3. Run with uvicorn kavachscan.main:app --reload.
4. Add unit tests for scanner behavior and use local fixtures.

Never test a third-party domain without written authorization. Do not put real customer domains, secrets, or personal data in issues or sample data.
