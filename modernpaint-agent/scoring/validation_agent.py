r"""Validation Agent: Claude triages Detected findings, a human decides.

For each Detected finding this sends Claude the finding row, the tool runs it
cites ("tool_run_id=N") with their raw output, any workspace files it cites, and
its evidence rows (screenshots attached as images). Claude answers: does the
evidence show the vulnerability actually reproducing; a CLAUDE.md Section 9
classification; and, only if it reproduces, a CVSS v4.0 vector with per-metric
rationale (the score itself is computed by the cvss library at confirm time).

The answer goes to validation_proposals. findings.status is NEVER changed here:
a finding only becomes Reproduced when a named human reviews the proposal and
runs `validation_cli confirm` (Sections 9 and 15: no self-validation).

    python -m scoring.validation_agent                          # every Detected finding
    python -m scoring.validation_agent modernpaint-PROCMON-01   # just these
"""

from __future__ import annotations

import argparse
import base64
import json
import re
import sqlite3
from pathlib import Path

import anthropic
from cvss import CVSS4

from config import ORCHESTRATOR_MODEL, Target, api_client, load_target
from db import get_connection
from logging_setup import get_logger, log_event

_log = get_logger(__name__)

MAX_FILE_CHARS = 100_000            # per cited file; truncation is marked, never silent
MAX_IMAGE_BYTES = 5 * 1024 * 1024   # API limit per image
IMAGE_TYPES = {".png": "image/png", ".jpg": "image/jpeg", ".jpeg": "image/jpeg"}
CLASSIFICATIONS = ("Confirmed", "Suspected", "False positive", "Informational")

SYSTEM = """You are a senior VAPT reviewer checking findings from an automated \
assessment of a local Windows desktop application in an authorised CERT-In test \
environment. Your verdict is advisory: a human reviewer reads it before anything \
is confirmed, and the report is graded against a fixed answer key where a \
confident false positive costs points.

Judge ONLY from the evidence provided. Do not assume facts that are not shown.
- evidence_demonstrates is true only if the evidence shows the vulnerability \
actually reproducing with a security impact (e.g. a planted DLL being loaded, a \
real secret being readable). A scanner hit, a permissive ACL, or a failed file \
lookup on its own is a lead, not a reproduction.
- classification: "Confirmed" only when evidence_demonstrates is true; \
"Suspected" when it is plausible but unproven; "False positive" when the evidence \
shows it is not a vulnerability (including artefacts of how the test lab was set \
up); "Informational" for real but non-exploitable observations.
- If evidence_demonstrates is true, propose a full CVSS v4.0 base vector \
(CVSS:4.0/AV:_/AC:_/AT:_/PR:_/UI:_/VC:_/VI:_/VA:_/SC:_/SI:_/SA:_) and justify every \
metric. A local desktop app is usually AV:L. Otherwise leave cvss_vector and \
cvss_rationale empty.
- missing_evidence: the concrete steps and screenshots a human still needs to \
reproduce or rule it out. Empty if nothing is missing."""

OUTPUT_SCHEMA = {
    "type": "object",
    "properties": {
        "evidence_demonstrates": {"type": "boolean"},
        "classification": {"type": "string", "enum": list(CLASSIFICATIONS)},
        "reasoning": {"type": "string"},
        "missing_evidence": {"type": "string"},
        "cvss_vector": {"type": "string"},
        "cvss_rationale": {"type": "string"},
    },
    "required": ["evidence_demonstrates", "classification", "reasoning",
                 "missing_evidence", "cvss_vector", "cvss_rationale"],
    "additionalProperties": False,
}


def _rows(db: sqlite3.Connection, sql: str, args: tuple = ()) -> list[dict]:
    cur = db.execute(sql, args)
    cols = [c[0] for c in cur.description]
    return [dict(zip(cols, r)) for r in cur.fetchall()]


def _file_text(path: str) -> str:
    p = Path(path)
    if not p.is_file():
        return f"[file not found: {path}]"
    text = p.read_text(encoding="utf-8", errors="replace")
    if len(text) <= MAX_FILE_CHARS:
        return text
    print(f"[Validation] NOTE: {p.name} sent truncated ({MAX_FILE_CHARS} of {len(text)} chars)")
    return text[:MAX_FILE_CHARS] + f"\n[TRUNCATED: first {MAX_FILE_CHARS} of {len(text)} characters shown]"


def _cited_files(text: str, target: Target) -> list[str]:
    """Workspace files a finding's text points at (phase summaries, logs). Raw CSV
    exports are skipped: ProcMon's runs to ~100 MB of unfiltered events, and its
    filtered events are already in the phase summary JSON."""
    root = str(target.workspace_root).lower().rstrip("\\/")
    found = re.findall(r"[A-Za-z]:\\[^\s;,()'\"]+?\.(?:json|log|txt)\b", text)
    return sorted({f for f in found if f.lower().startswith(root)})


def gather(db: sqlite3.Connection, target: Target, finding_id: str) -> list[dict]:
    """Build the user-message content blocks for one finding."""
    finding = _rows(db, "SELECT * FROM findings WHERE finding_id=?", (finding_id,))[0]
    cites = f"{finding.get('poc_steps') or ''}\n{finding.get('description') or ''}"
    blocks = [{"type": "text", "text": "FINDING (database row):\n" + json.dumps(finding, indent=2)}]

    for run_id in sorted({int(n) for n in re.findall(r"tool_run_id=(\d+)", cites)}):
        for run in _rows(db, "SELECT run_id, tool_name, phase, command, exit_code, start_time, "
                             "raw_output_path FROM tool_runs WHERE run_id=?", (run_id,)):
            blocks.append({"type": "text", "text": f"TOOL RUN {run_id}:\n{json.dumps(run, indent=2)}\n"
                                                   f"RAW OUTPUT:\n{_file_text(run['raw_output_path'])}"})
    for path in _cited_files(cites, target):
        blocks.append({"type": "text", "text": f"CITED FILE {path}:\n{_file_text(path)}"})

    evidence = _rows(db, "SELECT file_name, file_path, captured_at, description FROM evidence "
                         "WHERE finding_id=? ORDER BY evidence_id", (finding_id,))
    for ev in evidence:
        blocks.append({"type": "text", "text": f"EVIDENCE {ev['file_name']} (captured {ev['captured_at']}): "
                                               f"{ev['description'] or ''}"})
        p = Path(ev["file_path"])
        media = IMAGE_TYPES.get(p.suffix.lower())
        if media and p.is_file() and p.stat().st_size <= MAX_IMAGE_BYTES:
            blocks.append({"type": "image", "source": {"type": "base64", "media_type": media,
                           "data": base64.standard_b64encode(p.read_bytes()).decode("ascii")}})
    if not evidence:
        blocks.append({"type": "text", "text": "EVIDENCE: none captured yet (no screenshots)."})
    blocks.append({"type": "text", "text": "Assess this finding as instructed."})
    return blocks


def store_proposal(db: sqlite3.Connection, finding_id: str, model: str, data: dict) -> dict:
    """Validate Claude's answer and record it. Never touches findings.status."""
    if data["classification"] not in CLASSIFICATIONS:
        raise ValueError(f"Unknown classification {data['classification']!r}")
    reasoning = data["reasoning"].strip()
    if data["classification"] == "Confirmed" and not data["evidence_demonstrates"]:
        data["classification"] = "Suspected"  # Section 9: no Confirmed without reproduction
        reasoning += "\n[Downgraded to Suspected: the evidence was not judged to show reproduction.]"
    vector = data["cvss_vector"].strip() or None
    rationale = data["cvss_rationale"].strip() or None
    if vector:
        try:
            CVSS4(vector)
        except Exception as exc:  # cvss raises its own CVSS4MalformedError
            reasoning += f"\n[Proposed vector dropped, malformed: {vector} ({exc})]"
            vector = rationale = None
    if vector and not data["evidence_demonstrates"]:
        vector = rationale = None  # a score only makes sense for a reproduced finding
    cur = db.execute(
        "INSERT INTO validation_proposals (finding_id, model, classification, evidence_demonstrates, "
        "reasoning, missing_evidence, cvss_vector, cvss_rationale) VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
        (finding_id, model, data["classification"], int(bool(data["evidence_demonstrates"])),
         reasoning, data["missing_evidence"].strip() or None, vector, rationale),
    )
    db.commit()
    return {"proposal_id": cur.lastrowid, "finding_id": finding_id,
            "classification": data["classification"], "cvss_vector": vector}


def propose(db: sqlite3.Connection, target: Target, finding_id: str, client, model: str) -> dict:
    status = db.execute("SELECT status FROM findings WHERE finding_id=?", (finding_id,)).fetchone()
    if status is None or status[0] != "Detected":
        raise ValueError(f"'{finding_id}' is not a Detected finding.")
    response = client.beta.messages.create(
        model=model,
        max_tokens=16000,
        system=SYSTEM,
        output_config={"effort": "high", "format": {"type": "json_schema", "schema": OUTPUT_SCHEMA}},
        betas=["server-side-fallback-2026-07-01"],
        fallbacks="default",  # on a safety-classifier decline, retry on the routed fallback model
        messages=[{"role": "user", "content": gather(db, target, finding_id)}],
    )
    log_event(_log, "agent_call", agent="validation", finding_id=finding_id,
              model=getattr(response, "model", model), stop_reason=response.stop_reason)
    if response.stop_reason == "refusal":
        category = getattr(response.stop_details, "category", None)
        raise ValueError(f"Claude declined to assess '{finding_id}' (category={category}).")
    if response.stop_reason == "max_tokens":
        raise ValueError(f"Answer for '{finding_id}' was cut off (max_tokens).")
    text = next(b.text for b in response.content if b.type == "text")
    return store_proposal(db, finding_id, response.model, json.loads(text))


def main() -> int:
    parser = argparse.ArgumentParser(description="Claude proposes a triage for Detected findings.")
    parser.add_argument("finding_ids", nargs="*", help="Default: every Detected finding")
    parser.add_argument("--target", default=None)
    args = parser.parse_args()

    target = load_target(args.target)
    db = get_connection(target)
    try:
        client = api_client()
    except ValueError as exc:
        print(f"Error: {exc}")
        return 1
    ids = args.finding_ids or [r[0] for r in db.execute(
        "SELECT finding_id FROM findings WHERE status='Detected' ORDER BY finding_id")]
    failed = 0
    for fid in ids:
        try:
            p = propose(db, target, fid, client, ORCHESTRATOR_MODEL)
        except (ValueError, anthropic.APIError) as exc:
            failed += 1
            print(f"[Validation] {fid}: FAILED - {exc}")
            continue
        print(f"[Validation] {fid}: proposed {p['classification']}"
              + (f", CVSS {p['cvss_vector']}" if p["cvss_vector"] else "")
              + f". Review: python -m orchestrator.validation_cli show {fid}")
    db.close()
    print("[Validation] Proposals only: nothing is confirmed until a human runs validation_cli confirm.")
    return 1 if failed else 0


if __name__ == "__main__":
    raise SystemExit(main())
