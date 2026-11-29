"""Opens (and initialises, if needed) the DB for a given target.

Backend is chosen by the DATABASE_URL env var (PRODUCTION_HARDENING Stage B):
  - unset, or sqlite:... -> SQLite in the target workspace (default; dev + the exam).
  - postgres://... / postgresql://... -> Postgres via db_backend (an adapter that
    accepts the same `?` / `:name` queries, so no query is rewritten by hand).

SQLite stays the zero-risk default; the Postgres path is exercised only when DATABASE_URL
is set, and a live parity run must confirm it before switching a target to it."""

from __future__ import annotations

import json
import os
import sqlite3

from config import SCHEMA_PATH, Target


def get_connection(target: Target):
    target.ensure_workspace_exists()
    url = os.environ.get("DATABASE_URL", "").strip()
    if url and not url.startswith("sqlite"):
        from db_backend import connect_postgres  # imported lazily so SQLite needs no psycopg
        return connect_postgres(url, SCHEMA_PATH.read_text(encoding="utf-8"))
    conn = sqlite3.connect(target.db_path)
    conn.execute("PRAGMA foreign_keys = ON;")
    conn.executescript(SCHEMA_PATH.read_text(encoding="utf-8"))
    return conn


def record_audit(conn, actor: str, action: str, target_id: str | None = None,
                 detail: dict | None = None) -> None:
    """Append one immutable audit row. detail must NEVER contain a secret value -
    for a settings change, record only the field name. actor must be a named,
    authenticated principal (the caller enforces auth)."""
    if not actor or not actor.strip():
        raise ValueError("audit actor is required (no anonymous audit entries).")
    conn.execute(
        "INSERT INTO audit_log (actor, action, target_id, detail) VALUES (?, ?, ?, ?)",
        (actor.strip(), action, target_id, json.dumps(detail) if detail is not None else None),
    )
    conn.commit()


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
