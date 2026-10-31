# Contributing

KavachScan is a proprietary product repository. Public visibility or contribution instructions do not grant rights beyond the existing [LICENSE](LICENSE). Coordinate proposed work with the maintainer; no licensing change is implied.

## Before changing code

Read [AGENTS.md](AGENTS.md) and the product, design, architecture, database and API documents it identifies. Inspect the existing implementation and Git status; preserve unrelated work. Keep changes focused and avoid new frameworks or services without a defined requirement.

## Local workflow

Use Python 3.11+, create/activate a virtual environment, upgrade with `python -m pip install --upgrade 'pip>=26.2,<27'`, then install `python -m pip install -e '.[dev]'`. Start `uvicorn kavachscan.main:app --reload --no-access-log`. SQLite initializes automatically; use a temporary KAVACHSCAN_DATA_DIR for fixtures.

Run `ruff check .`, `pytest -q` and `python -m pip check`. Scanner changes need deterministic present/absent/error/unsafe-destination fixtures. Never scan arbitrary third-party sites in tests. Optional browser QA and container instructions are in the [operations runbook](docs/OPERATIONS.md).

## Review checklist

- Explain the concrete behavior change, relevant docs, tests and remaining limitations.
- Preserve strict consent, destination validation, pinned connections, redirect revalidation and bounded read-only behavior.
- Escape untrusted report text; do not add external resources to private report pages.
- Keep credentials, report UUIDs, customer domains, page bodies and local databases out of commits, examples and screenshots.
- Update API/database contracts before changing them; no silent schema migrations.
- For brand work, follow [brand guidelines](docs/BRAND_GUIDELINES.md), retain vector aspect ratios and verify relative links and dark/light artwork.
- Do not claim production readiness, measured precision, compliance, customers or deployment without evidence.

Security issues belong in the private process described by [SECURITY.md](SECURITY.md), never in public issues containing sensitive details.
