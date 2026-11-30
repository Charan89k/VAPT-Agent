"""Approvals queue (CLAUDE.md Section 14 stage 3).

A gated tool call (approval:true in tools.yaml) no longer just raises and stops
the run with nothing recorded: the phase enqueues it here, a human approves or
denies it from one place (the CLI now, a console POST endpoint later), and the
phase's next run consumes that approval once.

Approving records the decision; it does not run the tool on its own. Gated
tools only make sense inside their phase (a ProcMon capture started alone would
never be stopped or parsed), so the phase re-run is what executes it.

The gate is unchanged: an approval is an explicit, named human action, it is
single-use (bound to one tool_run), and nothing here approves by default.
"""

from __future__ import annotations

import json
import sqlite3
from datetime import datetime, timezone

from logging_setup import get_logger, log_event

_log = get_logger(__name__)


def _params_json(params: dict) -> str:
    return json.dumps(params, sort_keys=True)


def enqueue(db_conn: sqlite3.Connection, tool_name: str, params: dict, phase: str | None) -> int:
    """Record a pending approval and return its id. Re-requesting the same
    tool+params while one is still Pending reuses that row (no duplicates)."""
    params_json = _params_json(params)
    row = db_conn.execute(
        "SELECT approval_id FROM approvals WHERE status='Pending' AND tool_name=? AND params_json=?",
        (tool_name, params_json),
    ).fetchone()
    if row:
        return row[0]
    cur = db_conn.execute(
        "INSERT INTO approvals (tool_name, params_json, phase) VALUES (?, ?, ?)",
        (tool_name, params_json, phase),
    )
    db_conn.commit()
    return cur.lastrowid


def list_pending(db_conn: sqlite3.Connection) -> list[dict]:
    cur = db_conn.execute(
        "SELECT approval_id, tool_name, params_json, phase, requested_at "
        "FROM approvals WHERE status='Pending' ORDER BY approval_id"
    )
    cols = [c[0] for c in cur.description]
    return [dict(zip(cols, r)) for r in cur.fetchall()]


def decide(db_conn: sqlite3.Connection, approval_id: int, approve: bool, decided_by: str) -> str:
    """Approve or deny a Pending request; returns the new status.
    decided_by is required: an approval must name the human who gave it."""
    if not decided_by.strip():
        raise ValueError("decided_by is required: name the human approving or denying.")
    row = db_conn.execute(
        "SELECT status FROM approvals WHERE approval_id=?", (approval_id,)
    ).fetchone()
    if row is None:
        raise ValueError(f"No approval with id {approval_id}.")
    if row[0] != "Pending":
        raise ValueError(f"Approval {approval_id} is already {row[0]}.")
    status = "Approved" if approve else "Denied"
    db_conn.execute(
        "UPDATE approvals SET status=?, decided_at=?, decided_by=? WHERE approval_id=?",
        (status, datetime.now(timezone.utc).isoformat(), decided_by.strip(), approval_id),
    )
    db_conn.commit()
    log_event(_log, "approval_decision", approval_id=approval_id, status=status,
              decided_by=decided_by.strip())
    return status


def take_approved(db_conn: sqlite3.Connection, tool_name: str, params: dict) -> int | None:
    """Return the id of an Approved, not-yet-used approval for exactly this
    tool+params, or None. Params must match exactly: approving one capture
    path never authorises a different one."""
    row = db_conn.execute(
        "SELECT approval_id FROM approvals WHERE status='Approved' AND tool_run_id IS NULL "
        "AND tool_name=? AND params_json=? ORDER BY approval_id LIMIT 1",
        (tool_name, _params_json(params)),
    ).fetchone()
    return row[0] if row else None


def mark_used(db_conn: sqlite3.Connection, approval_id: int, tool_run_id: int) -> None:
    """Bind an approval to the tool_run it authorised, so it can't be reused."""
    db_conn.execute(
        "UPDATE approvals SET tool_run_id=? WHERE approval_id=? AND tool_run_id IS NULL",
        (tool_run_id, approval_id),
    )
    db_conn.commit()
