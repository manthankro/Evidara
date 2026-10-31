"""Small SQLite store for scan reports and recorded consent."""

from __future__ import annotations

import os
import sqlite3
from contextlib import contextmanager
from datetime import UTC, datetime, timedelta
from pathlib import Path
from uuid import UUID


def _path() -> Path:
    folder = Path(os.getenv("KAVACHSCAN_DATA_DIR", "./data"))
    folder.mkdir(parents=True, exist_ok=True)
    return folder / "kavachscan.db"


def connect() -> sqlite3.Connection:
    db = sqlite3.connect(_path())
    db.row_factory = sqlite3.Row
    db.execute("PRAGMA foreign_keys = ON")
    return db


@contextmanager
def connection():
    """Commit/rollback transactions and close connections on every exit path."""
    db = connect()
    try:
        with db:
            yield db
    finally:
        db.close()


def check_storage() -> None:
    """Check schema readability; not a write, backup, or network health guarantee."""
    with connection() as db:
        db.execute("SELECT id FROM scans LIMIT 1").fetchone()
        db.execute("SELECT check_id FROM findings LIMIT 1").fetchone()


def purge_expired() -> int:
    """Delete expired reports and their findings transactionally."""
    cutoff = (datetime.now(UTC) - timedelta(days=90)).isoformat()
    with connection() as db:
        return db.execute("DELETE FROM scans WHERE created_at <= ?", (cutoff,)).rowcount


def report_expiry(report: dict) -> dict:
    report["expires_at"] = (datetime.fromisoformat(report["created_at"]) + timedelta(days=90)).isoformat()
    return report


def initialize() -> None:
    with connection() as db:
        db.executescript("""
        CREATE TABLE IF NOT EXISTS scans (
          id TEXT PRIMARY KEY, url TEXT NOT NULL, domain TEXT NOT NULL,
          created_at TEXT NOT NULL, consented_at TEXT NOT NULL,
          disclosure_version TEXT NOT NULL, score INTEGER NOT NULL, grade TEXT NOT NULL,
          elapsed_ms INTEGER NOT NULL
        );
        CREATE TABLE IF NOT EXISTS findings (
          id INTEGER PRIMARY KEY AUTOINCREMENT, scan_id TEXT NOT NULL REFERENCES scans(id) ON DELETE CASCADE,
          check_id TEXT NOT NULL, severity TEXT NOT NULL, title TEXT NOT NULL,
          explanation TEXT NOT NULL, fix TEXT NOT NULL, owner TEXT NOT NULL, confidence TEXT NOT NULL
        );
        CREATE INDEX IF NOT EXISTS findings_scan_id ON findings(scan_id);
        """)


def save_report(report: dict) -> None:
    purge_expired()
    with connection() as db:
        db.execute("INSERT INTO scans VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)", (
            report["id"], report["url"], report["domain"], report["created_at"],
            report["consented_at"], report["disclosure_version"], report["score"],
            report["grade"], report["elapsed_ms"]))
        db.executemany("INSERT INTO findings(scan_id,check_id,severity,title,explanation,fix,owner,confidence) VALUES(?,?,?,?,?,?,?,?)", [
            (report["id"], f["check_id"], f["severity"], f["title"], f["explanation"], f["fix"], f["owner"], f["confidence"])
            for f in report["findings"]])


def get_report(scan_id: str) -> dict | None:
    try:
        scan_id = str(UUID(scan_id))
    except ValueError:
        return None
    purge_expired()
    with connection() as db:
        row = db.execute("SELECT * FROM scans WHERE id=?", (scan_id,)).fetchone()
        if row is None:
            return None
        report = dict(row)
        report["findings"] = [dict(item) for item in db.execute(
            "SELECT check_id,severity,title,explanation,fix,owner,confidence FROM findings WHERE scan_id=? ORDER BY CASE severity WHEN 'critical' THEN 0 WHEN 'high' THEN 1 WHEN 'medium' THEN 2 WHEN 'low' THEN 3 ELSE 4 END", (scan_id,))]
        return report_expiry(report)
