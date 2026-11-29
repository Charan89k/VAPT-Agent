"""Read-only assessment console (BUILD_TONIGHT.md Section 8).

A small FastAPI app over the assessment DB. Everything is READ-ONLY except the two
approval endpoints, which exist so a HUMAN can sign off a gated tool from the UI -
the same decision as `orchestrator.approvals_cli`. It never triggers a run, confirms
a finding, or sends anything to CERT-In (gates 1 and 2). A reviewer name is required
on every approve/deny; it is never defaulted.

    python -m api.console                 # serves http://127.0.0.1:8777

Build note: create_app(conn_factory) takes a callable returning a fresh sqlite
connection per request (sqlite connections are not thread-safe), so tests inject an
in-memory DB and production injects the target workspace DB.
"""

from __future__ import annotations

import sqlite3
from pathlib import Path

from fastapi import Body, FastAPI, HTTPException
from fastapi.responses import FileResponse, JSONResponse
from fastapi.staticfiles import StaticFiles

from broker.approvals import decide, list_pending

STATIC_DIR = Path(__file__).parent / "static"
PHASES = [  # the rail the dashboard shows, in handbook order
    ("1", "Discovery"), ("2", "Static"), ("3", "Dynamic"), ("4", "Win-Security"),
    ("5", "Storage"), ("6", "Network"), ("7", "Dependency"), ("DLL", "DLL-hijack"),
    ("8", "Validation"), ("9", "Report"),
]


def _rows(conn: sqlite3.Connection, sql: str, args: tuple = ()) -> list[dict]:
    cur = conn.execute(sql, args)
    cols = [c[0] for c in cur.description]
    return [dict(zip(cols, r)) for r in cur.fetchall()]


def create_app(conn_factory) -> FastAPI:
    app = FastAPI(title="VAPT Assessment Console (read-only)")

    def _conn() -> sqlite3.Connection:
        return conn_factory()

    @app.get("/api/status")
    def status():
        c = _conn()
        try:
            by_status = {r["status"]: r["n"] for r in _rows(
                c, "SELECT status, COUNT(*) n FROM findings GROUP BY status")}
            return {
                "tool_runs": c.execute("SELECT COUNT(*) FROM tool_runs").fetchone()[0],
                "findings_total": c.execute("SELECT COUNT(*) FROM findings").fetchone()[0],
                "findings_by_status": by_status,
                "evidence": c.execute("SELECT COUNT(*) FROM evidence").fetchone()[0],
                "approvals_pending": len(list_pending(c)),
                "phases": [{"id": p, "label": l} for p, l in PHASES],
            }
        finally:
            c.close()

    @app.get("/api/runs")
    def runs(limit: int = 50):
        c = _conn()
        try:
            return _rows(c, "SELECT run_id, tool_name, phase, exit_code, start_time, end_time "
                            "FROM tool_runs ORDER BY run_id DESC LIMIT ?", (min(limit, 500),))
        finally:
            c.close()

    @app.get("/api/findings")
    def findings():
        c = _conn()
        try:
            return _rows(c, "SELECT finding_id, title, status, category, cwe, affected_location "
                            "FROM findings ORDER BY finding_id")
        finally:
            c.close()

    @app.get("/api/findings/{finding_id}")
    def finding(finding_id: str):
        c = _conn()
        try:
            rows = _rows(c, "SELECT * FROM findings WHERE finding_id=?", (finding_id,))
            if not rows:
                raise HTTPException(404, f"No finding '{finding_id}'")
            evidence = _rows(c, "SELECT evidence_id, file_name, captured_at, url_or_ip, description "
                                "FROM evidence WHERE finding_id=? ORDER BY evidence_id", (finding_id,))
            proposals = _rows(c, "SELECT proposal_id, model, classification, evidence_demonstrates, "
                                 "reasoning, missing_evidence, cvss_vector, created_at "
                                 "FROM validation_proposals WHERE finding_id=? ORDER BY proposal_id DESC",
                              (finding_id,))
            cvss = _rows(c, "SELECT base_score, severity, vector_string FROM cvss_scores WHERE finding_id=?",
                         (finding_id,))
            return {"finding": rows[0], "evidence": evidence, "proposals": proposals, "cvss": cvss}
        finally:
            c.close()

    @app.get("/api/approvals/pending")
    def approvals_pending():
        c = _conn()
        try:
            return list_pending(c)
        finally:
            c.close()

    @app.post("/api/approvals/{approval_id}/approve")
    def approve(approval_id: int, reviewer: str = Body(..., embed=True)):
        return _decide(approval_id, True, reviewer)

    @app.post("/api/approvals/{approval_id}/deny")
    def deny(approval_id: int, reviewer: str = Body(..., embed=True)):
        return _decide(approval_id, False, reviewer)

    def _decide(approval_id: int, ok: bool, reviewer: str):
        if not reviewer or not reviewer.strip():
            raise HTTPException(400, "reviewer is required (no anonymous approvals)")
        c = _conn()
        try:
            status = decide(c, approval_id, ok, reviewer.strip())
            return {"approval_id": approval_id, "status": status, "decided_by": reviewer.strip()}
        except Exception as exc:  # unknown id / already decided -> 400, never a 500 stack
            raise HTTPException(400, str(exc))
        finally:
            c.close()

    @app.get("/")
    def index():
        idx = STATIC_DIR / "index.html"
        if idx.is_file():
            return FileResponse(idx)
        return JSONResponse({"console": "running", "see": "/api/status"})

    if STATIC_DIR.is_dir():
        app.mount("/static", StaticFiles(directory=str(STATIC_DIR)), name="static")
    return app


def _default_factory():
    from config import load_target
    from db import get_connection
    target = load_target()
    return lambda: get_connection(target)


def main() -> int:
    import uvicorn
    app = create_app(_default_factory())
    uvicorn.run(app, host="127.0.0.1", port=8777)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
