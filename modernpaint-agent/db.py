"""Opens (and initialises, if needed) the SQLite DB for a given target."""

from __future__ import annotations

import sqlite3

from config import SCHEMA_PATH, Target


def get_connection(target: Target) -> sqlite3.Connection:
    target.ensure_workspace_exists()
    conn = sqlite3.connect(target.db_path)
    conn.execute("PRAGMA foreign_keys = ON;")
    conn.executescript(SCHEMA_PATH.read_text(encoding="utf-8"))
    return conn


def record_detected(conn: sqlite3.Connection, finding: dict) -> None:
    """Insert a Detected finding, or refresh it while it is still Detected.

    A finding a human already confirmed or rejected is left untouched. The old
    INSERT OR REPLACE deleted the row first, which reset it to Detected and
    cascaded away its evidence and CVSS score on every phase re-run.
    """
    conn.execute(
        "INSERT INTO findings (finding_id, title, status, category, affected_location, "
        "cve, cwe, description, poc_steps) VALUES (:finding_id, :title, 'Detected', "
        ":category, :affected_location, :cve, :cwe, :description, :poc_steps) "
        "ON CONFLICT(finding_id) DO UPDATE SET title=excluded.title, "
        "category=excluded.category, affected_location=excluded.affected_location, "
        "cve=excluded.cve, cwe=excluded.cwe, description=excluded.description, "
        "poc_steps=excluded.poc_steps, updated_at=datetime('now') "
        "WHERE findings.status='Detected'",
        {"cve": "N/A", "cwe": "N/A", **finding},
    )
