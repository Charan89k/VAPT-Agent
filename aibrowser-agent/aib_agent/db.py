"""SQLite finding store. Zero-setup; swap for PostgreSQL by reimplementing Store."""
from __future__ import annotations

import json
import sqlite3
from pathlib import Path
from typing import Any

from .models import Evidence, Finding, Target, ToolRun
from .util import wp

_SCHEMA = """
CREATE TABLE IF NOT EXISTS targets (id TEXT PRIMARY KEY, data TEXT);
CREATE TABLE IF NOT EXISTS findings (id TEXT PRIMARY KEY, target_id TEXT, data TEXT);
CREATE TABLE IF NOT EXISTS evidence (id TEXT PRIMARY KEY, finding_id TEXT, data TEXT);
CREATE TABLE IF NOT EXISTS tool_runs (id TEXT PRIMARY KEY, data TEXT);
"""


class Store:
    def __init__(self, db_path: str | Path):
        self.path = Path(db_path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self.conn = sqlite3.connect(wp(self.path))
        self.conn.executescript(_SCHEMA)
        self.conn.commit()

    # --- writes -----------------------------------------------------------
    def save_target(self, t: Target) -> None:
        self._upsert("targets", t.id, t.to_dict(), extra={})

    def save_finding(self, f: Finding) -> None:
        self._upsert("findings", f.id, f.to_dict(), extra={"target_id": f.target_id})

    def save_evidence(self, e: Evidence) -> None:
        self._upsert("evidence", e.id, e.to_dict(), extra={"finding_id": e.finding_id})

    def save_tool_run(self, r: ToolRun) -> None:
        self._upsert("tool_runs", r.id, r.to_dict(), extra={})

    def _upsert(self, table: str, pk: str, data: dict[str, Any], extra: dict[str, Any]) -> None:
        cols = ["id", *extra.keys(), "data"]
        vals = [pk, *extra.values(), json.dumps(data)]
        ph = ",".join("?" * len(cols))
        self.conn.execute(
            f"INSERT OR REPLACE INTO {table} ({','.join(cols)}) VALUES ({ph})", vals
        )
        self.conn.commit()

    # --- reads ------------------------------------------------------------
    def findings(self) -> list[dict[str, Any]]:
        rows = self.conn.execute("SELECT data FROM findings").fetchall()
        return [json.loads(r[0]) for r in rows]

    def evidence_for(self, finding_id: str) -> list[dict[str, Any]]:
        rows = self.conn.execute(
            "SELECT data FROM evidence WHERE finding_id=?", (finding_id,)
        ).fetchall()
        return [json.loads(r[0]) for r in rows]

    def tool_runs(self) -> list[dict[str, Any]]:
        rows = self.conn.execute("SELECT data FROM tool_runs").fetchall()
        return [json.loads(r[0]) for r in rows]

    def close(self) -> None:
        self.conn.close()
