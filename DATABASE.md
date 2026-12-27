# Evidara Database Specification

**Status:** MVP data model source of truth  
**Database:** SQLite  
**Last reviewed:** 2026-10-28

## 1. Design goals

- Persist only what is required to provide a report and record scan consent.
- Keep each report and its findings atomic and linked by a foreign key.
- Use a random UUID as the MVP report identifier; it is a bearer secret, not user authentication.
- Do not store credentials, target page bodies, URL query parameters, request headers, or raw DNS responses.

## 2. Technology and access

The MVP uses SQLite through Python's standard `sqlite3` module. The database file is `evidara.db` under `EVIDARA_DATA_DIR` (default `./data`). Each connection enables SQLite foreign-key enforcement. Writes use a transaction; SQL statements use bound parameters.

SQLite is suitable for local use and a single app instance. A production multi-instance or higher-write deployment requires an approved migration to a managed relational database and a real schema migration tool; neither is part of MVP.

## 3. Entity relationship

```mermaid
erDiagram
    SCANS ||--o{ FINDINGS : contains
    SCANS {
        TEXT id PK
        TEXT url
        TEXT domain
        TEXT created_at
        TEXT consented_at
        TEXT disclosure_version
        INTEGER score
        TEXT grade
        INTEGER elapsed_ms
    }
    FINDINGS {
        INTEGER id PK
        TEXT scan_id FK
        TEXT check_id
        TEXT severity
        TEXT title
        TEXT explanation
        TEXT fix
        TEXT owner
        TEXT confidence
    }
```

One scan has zero or more findings. Findings are deleted with their parent scan by `ON DELETE CASCADE`.

## 4. Tables and columns

### `scans`

| Column | SQLite type | Null | Meaning |
| --- | --- | --- | --- |
| `id` | `TEXT` | No | UUID string primary key, generated server-side |
| `url` | `TEXT` | No | Normalized HTTP(S) URL; query parameters are rejected before storage |
| `domain` | `TEXT` | No | Normalized hostname used for report display and checks |
| `created_at` | `TEXT` | No | UTC ISO-8601 scan creation time |
| `consented_at` | `TEXT` | No | UTC ISO-8601 time consent was recorded; currently same instant as creation |
| `disclosure_version` | `TEXT` | No | Version identifier for consent/disclosure wording |
| `score` | `INTEGER` | No | Integer score clamped to 0–100 |
| `grade` | `TEXT` | No | Score band label (`A`, `B`, `C`, `D`, or `F`) |
| `elapsed_ms` | `INTEGER` | No | Scan duration in milliseconds |

### `findings`

| Column | SQLite type | Null | Meaning |
| --- | --- | --- | --- |
| `id` | `INTEGER` | No | Auto-increment primary key |
| `scan_id` | `TEXT` | No | Parent scan UUID; foreign key to `scans.id` with cascade delete |
| `check_id` | `TEXT` | No | Stable identifier for the check/finding category |
| `severity` | `TEXT` | No | `critical`, `high`, `medium`, `low`, or `info` |
| `title` | `TEXT` | No | Short user-facing finding title |
| `explanation` | `TEXT` | No | Plain-language finding detail |
| `fix` | `TEXT` | No | Remediation guidance |
| `owner` | `TEXT` | No | Suggested responsible role (not a user identity) |
| `confidence` | `TEXT` | No | `low`, `medium`, or `high` confidence label |

## 5. Keys, constraints, and validation

- `scans.id` is the primary key and must parse as a UUID at read time.
- `findings.id` is the generated integer primary key.
- `findings.scan_id` references `scans.id`; foreign keys are enabled per connection.
- Current DDL enforces `NOT NULL` but does not encode enum/range checks. Application validation must enforce score 0–100, valid grade, non-negative elapsed time, and allowed severity/confidence labels.
- `url` and `domain` are validated and normalized before persistence. Reject credentials, query parameters, unsupported schemes, private/non-global targets, and unsafe redirect destinations before any row is written.
- There is intentionally no uniqueness constraint on `findings(scan_id, check_id)` because a check may evolve to produce more than one finding; avoid adding uniqueness without a clear rule.
- The entire scan row and all findings must commit or roll back together.

## 6. Indexes and query patterns

The current schema defines `findings_scan_id` on `findings(scan_id)` to support report hydration and cascade/delete work. The `scans.id` primary key supports report reads. No other indexes are justified by MVP queries.

Current reads:

1. Fetch one scan by UUID.
2. Fetch its findings by `scan_id`, ordered by severity.

There is no list/search/pagination endpoint in MVP. Add indexes only when an implemented query requires them.

## 7. Ownership and authorization

There is no users, tenants, memberships, or ownership table. The scan submitter's consent is recorded but not attached to an authenticated identity. Anyone who possesses a report UUID can read and export the report.

SQLite has no row-level security. Authorization for the MVP is implemented at the application/API boundary by UUID possession. This is a known privacy limitation; do not represent it as identity-based access control. Before account or multi-tenant support, design ownership relationships and enforce server-side access on every report query.

## 8. Sensitive-data handling

- Treat report UUIDs as secrets. Do not include them in routine logs, analytics, screenshots, or public indexable pages.
- Persist only URL, domain, consent evidence, summary score, timing, and findings.
- Query parameters are rejected because they can contain private tokens or personal data.
- Do not persist the requested page body, authentication material, cookies, raw response headers, request IP, or raw DNS records.
- Request IP is currently used only for in-memory rate limiting. Avoid persisting it.
- The database is not encrypted by the application. Production hosting must restrict file access and use encrypted storage/backups as appropriate.

## 9. Retention, deletion, backup, recovery

- Reports expire after 90 days and are automatically deleted with associated findings. No user-facing early deletion API or scheduled off-machine backup service exists.
- The user approved 90-day retention and expiring bearer links. A user-request early deletion process and backup-retention policy remain operational decisions.
- Cleanup runs at startup, hourly, and before report reads/writes. Connections close after commit or rollback. See [operations](docs/OPERATIONS.md) for backup/restore guidance; a synthetic roundtrip is tested, but production backups are not configured.
- Before production, define encrypted backups, access restrictions, backup frequency, recovery point/time objectives, and a restore rehearsal. Do not claim backup coverage until restore is verified.

## 10. Migration and seed strategy

- The current application initializes tables and index idempotently with `CREATE TABLE IF NOT EXISTS` at startup. This creates a fresh schema but does not alter existing columns safely.
- No seed data is required; tests should create isolated temporary databases and fixtures.
- Before the first production database with retained customer reports, add versioned forward migrations and a tested backup/rollback plan. Back up existing data before any schema migration.
- Do not add sample business/customer data to a production database.

## Approved report lifecycle (2026-10-30)

Reports have a fixed 90-day lifetime calculated from the existing UTC `created_at` value. No schema change is required; existing reports use the same policy and old reports may be deleted on upgrade. `expires_at` is derived when serialized, not stored. Reads/exports enforce expiry with a `created_at` cutoff filter (no write lock on reads); startup and an hourly task physically purge expired records. Connections use WAL with a 10s busy timeout. Schema versioning uses `PRAGMA user_version` (v1 = current schema; newer-than-supported versions fail startup, and future changes must add a migration step in `storage._migrate`). Foreign-key cascade removes associated findings. Cleanup runs on the application instance; an offline instance purges at next startup. Operator backups and downloaded exports require separate handling.
