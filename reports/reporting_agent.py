"""Reporting Agent: Claude drafts the Section 10 report prose; a human reviews it.

Runs only once at least one finding is human-confirmed (in report_ready_findings).
Claude writes the Part 1 executive summary and, per confirmed finding, the name,
description, steps to reproduce and remediation, from the DB rows alone. IDs,
scores, CVE/CWE, locations and evidence are rendered from the DB, never from
Claude. The draft text is saved to 11_Final_Report/report_draft_fields.json and
rendered through Phase 9's PDF template. Then it stops: it never submits,
emails or copies anything to 12_PDF_Submission (CLAUDE.md Sections 10, 15).

    python -m reports.reporting_agent
"""

from __future__ import annotations

import argparse
import json
import sqlite3

import anthropic

from config import ORCHESTRATOR_MODEL, Target, api_client, load_target
from db import get_connection
from reports import phase9_report

SYSTEM = """You draft the prose sections of a CERT-In OFFPST vulnerability \
assessment report for a local Windows desktop application. A human reviewer \
edits and approves everything you write before submission.

Use ONLY the data provided. Never invent facts, findings, steps, versions, \
organisation details or impact. Write the steps to reproduce from the \
reviewer's own reproduction note, in numbered steps, adding no steps it does \
not contain. If a field needs information you were not given (for example \
details about the organisation), write "To be completed by the reviewer." \
Write plain, precise, professional English. Do not restate scores or IDs \
differently from the data; they are printed from the database."""

DRAFT_SCHEMA = {
    "type": "object",
    "properties": {
        "executive_summary": {
            "type": "object",
            "properties": {k: {"type": "string"} for k in
                           ("organisation_overview", "summary_of_findings", "key_risks", "methodology")},
            "required": ["organisation_overview", "summary_of_findings", "key_risks", "methodology"],
            "additionalProperties": False,
        },
        "findings": {
            "type": "array",
            "items": {
                "type": "object",
                "properties": {k: {"type": "string"} for k in
                               ("finding_id", "name_of_vulnerability", "description", "poc_steps", "remediation")},
                "required": ["finding_id", "name_of_vulnerability", "description", "poc_steps", "remediation"],
                "additionalProperties": False,
            },
        },
    },
    "required": ["executive_summary", "findings"],
    "additionalProperties": False,
}


def _rows(db: sqlite3.Connection, sql: str) -> list[dict]:
    cur = db.execute(sql)
    cols = [c[0] for c in cur.description]
    return [dict(zip(cols, r)) for r in cur.fetchall()]


def draft(db: sqlite3.Connection, target: Target, client, model: str) -> dict | None:
    """Return the drafted fields and render the PDF, or None if nothing is confirmed."""
    confirmed = _rows(db, "SELECT * FROM report_ready_findings")
    if not confirmed:
        print("[Report] No human-confirmed findings yet: nothing to draft. "
              "Confirm one with orchestrator.validation_cli first.")
        return None
    evidence = _rows(db, "SELECT finding_id, file_name, captured_at, description FROM evidence")
    tools = [r[0] for r in db.execute("SELECT DISTINCT tool_name FROM tool_runs ORDER BY tool_name")]
    payload = {
        "target": {"name": target.display_name, "project_id": target.project_id,
                   "offpst_testbed": target.offpst_testbed_number},
        "methodology_phases": "9-phase TLI ModernPaint handbook: discovery, static analysis, dynamic "
                              "testing, Windows security, local storage, network, dependencies, "
                              "validation with CVSS v4.0, reporting.",
        "tools_run": tools,
        "confirmed_findings": confirmed,
        "evidence": evidence,
    }
    response = client.beta.messages.create(
        model=model,
        max_tokens=16000,
        system=SYSTEM,
        output_config={"effort": "high", "format": {"type": "json_schema", "schema": DRAFT_SCHEMA}},
        betas=["server-side-fallback-2026-07-01"],
        fallbacks="default",
        messages=[{"role": "user", "content": "Draft the report fields for this data:\n"
                                              + json.dumps(payload, indent=2, default=str)}],
    )
    if response.stop_reason == "refusal":
        raise ValueError(f"Claude declined to draft (category={getattr(response.stop_details, 'category', None)}).")
    if response.stop_reason == "max_tokens":
        raise ValueError("Draft was cut off (max_tokens).")
    data = json.loads(next(b.text for b in response.content if b.type == "text"))

    known = {f["finding_id"] for f in confirmed}
    data["findings"] = [w for w in data["findings"] if w["finding_id"] in known]
    for fid in sorted(known - {w["finding_id"] for w in data["findings"]}):
        print(f"[Report] NOTE: no writeup drafted for {fid}; the DB text is used instead.")
    data["model"] = response.model

    out = target.folders["final_report"] / "report_draft_fields.json"
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(data, indent=2), encoding="utf-8")
    phase9_report.run(target, db, drafted=data)
    print(f"[Report] Draft text saved to {out}")
    print("[Report] draft ready for review")
    return data


def main() -> int:
    parser = argparse.ArgumentParser(description="Claude drafts the report prose; a human reviews it.")
    parser.add_argument("--target", default=None)
    args = parser.parse_args()
    target = load_target(args.target)
    db = get_connection(target)
    try:
        draft(db, target, api_client(), ORCHESTRATOR_MODEL)
    except (ValueError, anthropic.AnthropicError) as exc:
        print(f"[Report] Error: {exc}")
        return 1
    finally:
        db.close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
