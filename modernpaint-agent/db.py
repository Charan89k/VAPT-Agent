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
