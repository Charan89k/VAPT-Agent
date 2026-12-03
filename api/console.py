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

import os
import sqlite3
from pathlib import Path

from fastapi import Body, Depends, FastAPI, Header, HTTPException
from fastapi.responses import FileResponse, HTMLResponse, JSONResponse
from fastapi.staticfiles import StaticFiles

from broker.approvals import decide, list_pending
from config import REPO_ROOT, has_api_key
from db import record_audit
from logging_setup import get_logger, log_event

_log = get_logger(__name__)
_ENV_PATH = REPO_ROOT / ".env"
# Secrets never written to the DB/log/git; only ever to the VM's .env (OS-side).
_SETTABLE = {"ANTHROPIC_API_KEY", "NVD_API_KEY", "DATABASE_URL"}


def require_approver(authorization: str = Header(default=None),
                     x_actor: str = Header(default=None)) -> str:
    """Fail-closed auth for write endpoints. Checks a shared bearer token against
    VAPT_APPROVER_TOKEN and requires a named actor (X-Actor) for the audit trail.
    Read endpoints stay open on the local network; approve/deny/run/settings do not."""
    expected = os.environ.get("VAPT_APPROVER_TOKEN", "").strip()
    if not expected:
        raise HTTPException(503, "approver auth is not configured (set VAPT_APPROVER_TOKEN).")
    token = (authorization or "").removeprefix("Bearer ").strip()
    if token != expected:
        raise HTTPException(401, "invalid or missing approver token.")
    if not (x_actor or "").strip():
        raise HTTPException(400, "X-Actor header (who is acting) is required for the audit log.")
    return x_actor.strip()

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


def _write_env(field: str, value: str) -> None:
    """Upsert one KEY=value into the VM's .env (the only place a secret lands:
    never the DB, never git). Other lines are preserved."""
    lines = _ENV_PATH.read_text(encoding="utf-8").splitlines() if _ENV_PATH.exists() else []
    out, done = [], False
    for line in lines:
        if line.strip().startswith(f"{field}=") or line.strip().startswith(f"{field} ="):
            out.append(f"{field}={value}"); done = True
        else:
            out.append(line)
    if not done:
        out.append(f"{field}={value}")
    _ENV_PATH.write_text("\n".join(out) + "\n", encoding="utf-8")


def _validate_anthropic_key(key: str) -> bool | None:
    """One cheap test call so the operator knows the key works, without SSHing in.
    Returns True/False, or None if the SDK isn't importable (can't check)."""
    try:
        import anthropic
    except ImportError:
        return None
    try:
        client = anthropic.Anthropic(api_key=key)
        client.messages.create(model="claude-haiku-5-5", max_tokens=1,
                               messages=[{"role": "user", "content": "hi"}])
        return True
    except anthropic.AuthenticationError:
        return False
    except Exception:  # network/other: don't block saving on a transient error
        return None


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
            return _rows(c, "SELECT f.finding_id, f.title, f.status, f.category, f.cwe, "
                            "f.affected_location, s.base_score, s.severity "
                            "FROM findings f LEFT JOIN cvss_scores s ON s.finding_id=f.finding_id "
                            "ORDER BY CASE s.severity WHEN 'Critical' THEN 0 WHEN 'High' THEN 1 "
                            "WHEN 'Medium' THEN 2 WHEN 'Low' THEN 3 ELSE 4 END, f.finding_id")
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
    def approve(approval_id: int, actor: str = Depends(require_approver)):
        return _decide(approval_id, True, actor)

    @app.post("/api/approvals/{approval_id}/deny")
    def deny(approval_id: int, actor: str = Depends(require_approver)):
        return _decide(approval_id, False, actor)

    def _decide(approval_id: int, ok: bool, actor: str):
        c = _conn()
        try:
            status = decide(c, approval_id, ok, actor)
            record_audit(c, actor=actor, action="approve" if ok else "deny",
                         detail={"approval_id": approval_id, "status": status})
            return {"approval_id": approval_id, "status": status, "decided_by": actor}
        except HTTPException:
            raise
        except Exception as exc:  # unknown id / already decided -> 400, never a 500 stack
            raise HTTPException(400, str(exc))
        finally:
            c.close()

    @app.get("/api/audit")
    def audit(limit: int = 100):
        c = _conn()
        try:
            return _rows(c, "SELECT audit_id, ts, actor, action, target_id, detail "
                            "FROM audit_log ORDER BY audit_id DESC LIMIT ?", (min(limit, 1000),))
        finally:
            c.close()

    @app.get("/api/settings")
    def get_settings():
        """Status only - never returns a secret value (write-only from the UI side)."""
        key = os.environ.get("ANTHROPIC_API_KEY", "")
        return {
            "anthropic_key": "set" if key else "unset",
            "last4": key[-4:] if len(key) >= 4 else None,
            "nvd_key": "set" if os.environ.get("NVD_API_KEY") else "unset",
            "database": "postgres" if os.environ.get("DATABASE_URL", "").strip()
                        and not os.environ["DATABASE_URL"].startswith("sqlite") else "sqlite",
        }

    @app.post("/api/settings")
    def set_settings(field: str = Body(..., embed=True), value: str = Body(..., embed=True),
                     actor: str = Depends(require_approver)):
        if field not in _SETTABLE:
            raise HTTPException(400, f"unknown setting '{field}'. Settable: {sorted(_SETTABLE)}")
        if not value.strip():
            raise HTTPException(400, "value is required")
        valid = None
        if field == "ANTHROPIC_API_KEY":
            valid = _validate_anthropic_key(value.strip())
            if valid is False:
                raise HTTPException(400, "the Anthropic key failed a test call; keeping the old key")
        _write_env(field, value.strip())
        os.environ[field] = value.strip()  # take effect for new runs without a restart
        c = _conn()
        try:  # audit records the FIELD only, never the value
            record_audit(c, actor=actor, action="settings_update", detail={"field": field})
        finally:
            c.close()
        log_event(_log, "settings_update", actor=actor, field=field)  # formatter redacts any value
        return {"field": field, "saved": True, "valid": valid}

    @app.get("/api/recommended_tools")
    def recommended_tools():
        """Tool Scout recommendations (from recommended_tools.yaml), each flagged with
        installed (binary on PATH) and integrated (present in the registry). Read-only:
        the human still installs + approves each before the wide-scan runs it."""
        import shutil
        import yaml as _yaml
        from broker.registry import ToolRegistry
        from config import load_target
        try:
            target = load_target()
            path = target.folders["findings"] / "recommended_tools.yaml"
        except Exception as exc:  # noqa: BLE001
            return {"tools": [], "note": f"no target: {exc}"}
        if not path.is_file():
            return {"tools": [], "note": "no recommendations yet — run `python -m agents.tool_scout`"}
        try:
            data = _yaml.safe_load(path.read_text(encoding="utf-8")) or {}
        except Exception as exc:  # noqa: BLE001
            return {"tools": [], "note": f"parse error: {exc}"}
        reg = ToolRegistry()
        reg_binaries = " ".join((reg.get(n).required_binary or "") + " " + reg.get(n).command_template
                                for n in reg.all_names()).lower()
        out = []
        for r in data.get("recommended_tools", []):
            rb = (r.get("required_binary") or "").split()[0] if r.get("required_binary") else ""
            out.append({
                "name": r.get("name"), "category": r.get("category"),
                "targets_weakness": r.get("targets_weakness"), "rationale": r.get("rationale"),
                "install": r.get("install"), "risk": r.get("risk"), "confidence": r.get("confidence"),
                "installed": bool(rb and shutil.which(rb)),
                "integrated": bool(rb and rb.lower() in reg_binaries),
            })
        return {"tools": out}

    @app.get("/api/tools_coverage")
    def tools_coverage():
        c = _conn()
        try:
            return _rows(c, "SELECT tool_name, phase, COUNT(*) runs, MAX(exit_code) last_exit, "
                            "MAX(start_time) last_run FROM tool_runs GROUP BY tool_name ORDER BY tool_name")
        finally:
            c.close()

    @app.get("/api/report/pdf")
    def report_pdf():
        from config import load_target
        target = load_target()
        folder = target.folders["final_report"]
        pdfs = sorted(folder.glob("*.pdf"), key=lambda p: p.stat().st_mtime, reverse=True) if folder.is_dir() else []
        if not pdfs:
            raise HTTPException(404, "No report PDF yet — run phases 8,9 after confirming findings.")
        return FileResponse(pdfs[0], media_type="application/pdf", filename=pdfs[0].name)

    @app.get("/report")
    def report_html():
        from reports.assessor_report import build_html
        from config import load_target
        target = load_target()
        c = _conn()
        try:
            return HTMLResponse(build_html(c, target))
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
