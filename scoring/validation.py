"""Human validation of findings (CLAUDE.md Sections 9 and 15).

A finding moves out of needs-review ONLY by an explicit, named human decision:

  confirm  -> Reproduced, scored, counted in the report. Requires a reviewer,
              a reproduction note (expected vs. actual + impact, so another
              consultant can repeat it), and an evidence file. No evidence =
              no completion (Section 6).
  reject   -> False positive, kept out of the count, with the reviewer's reason.

Nothing here confirms automatically. Against CERT-In's secret master list
(Section 15), an unverified finding reported with confidence is worse than none,
so this decision point must stay human. The same functions will back the
console's confirm/reject endpoints later (Section 14 stage 3).
"""

from __future__ import annotations

import json
import re
import sqlite3
from datetime import datetime, timezone
from pathlib import Path

from cvss import CVSS4

from config import Target
from evidence.evidence_writer import save_evidence
from scoring.phase8_validation import CVSS_PROFILES, score_finding

# A finding is confirmed/rejected ONLY by a named human (CLAUDE.md Section 9).
# This blocks the exact gate violation that happened once: an automated actor
# ("Claude (automated reproduction ...)") recording ITSELF as the reviewer.
# No AI/agent/script name may pass as a human reviewer.
_AUTOMATED_REVIEWER = re.compile(
    r"(claude|anthropic|opus|sonnet|haiku|\bgpt\b|\bllm\b|chatbot|\bbot\b|"
    r"automat|auto[-_ ]?repro|\bagent\b|\bscript\b|\bmachine\b|\bmodel\b|\bai\b)",
    re.IGNORECASE,
)


def _assert_human_reviewer(name: str) -> None:
    """Reject reviewer names that look automated. The human decision point
    (validation_cli confirm/reject) must be a person, never the agent itself."""
    if _AUTOMATED_REVIEWER.search(name or ""):
        raise ValueError(
            f"Reviewer '{name}' looks automated. A finding is confirmed or rejected ONLY by a "
            "named human running validation_cli (CLAUDE.md Section 9). No AI/agent/script may "
            "record itself as the reviewer. Pass a real person's name to --by."
        )


def _audit(db_conn: sqlite3.Connection, actor: str, action: str, target_id: str, detail: dict) -> None:
    """Write a human-decision audit row so every confirm/reject leaves a trail
    (and a Reproduced finding with no audit row is detectable as suspect)."""
    db_conn.execute(
        "INSERT INTO audit_log (actor, action, target_id, detail) VALUES (?, ?, ?, ?)",
        (actor, action, target_id, json.dumps(detail)),
    )


def list_for_review(db_conn: sqlite3.Connection) -> list[dict]:
    cur = db_conn.execute(
        "SELECT finding_id, title, category, affected_location FROM findings "
        "WHERE status='Detected' ORDER BY finding_id"
    )
    cols = [c[0] for c in cur.description]
    return [dict(zip(cols, r)) for r in cur.fetchall()]


def latest_proposal(db_conn: sqlite3.Connection, finding_id: str) -> dict | None:
    """The Validation Agent's most recent proposal for a finding (advisory only)."""
    cur = db_conn.execute(
        "SELECT * FROM validation_proposals WHERE finding_id=? ORDER BY proposal_id DESC LIMIT 1",
        (finding_id,),
    )
    row = cur.fetchone()
    return dict(zip([c[0] for c in cur.description], row)) if row else None


def _require(value: str | None, what: str) -> str:
    if not (value or "").strip():
        raise ValueError(f"{what} is required.")
    return value.strip()


def _detected_category(db_conn: sqlite3.Connection, finding_id: str) -> str:
    row = db_conn.execute(
        "SELECT status, category FROM findings WHERE finding_id=?", (finding_id,)
    ).fetchone()
    if row is None:
        raise ValueError(f"No finding '{finding_id}'.")
    if row[0] != "Detected":
        raise ValueError(f"Finding '{finding_id}' is already {row[0]}; only Detected findings are reviewed.")
    return row[1]


def _check_vector(category: str, vector: str | None, rationale: str | None) -> None:
    """Raise before anything is written if this finding can't get a justified score."""
    if vector is None:
        if category not in CVSS_PROFILES:
            raise ValueError(
                f"No CVSS profile for category '{category}'. Pass --cvss-vector and "
                f"--cvss-rationale when confirming this finding."
            )
        return
    if not (rationale or "").strip():
        raise ValueError("--cvss-vector needs --cvss-rationale (per-metric justification).")
    try:
        CVSS4(vector)
    except Exception as exc:  # cvss raises its own CVSS4MalformedError
        raise ValueError(f"Malformed CVSS v4.0 vector '{vector}': {exc}") from exc


def confirm(
    db_conn: sqlite3.Connection,
    target: Target,
    finding_id: str,
    reviewer: str,
    reproduction_note: str,
    evidence_path: Path | None = None,
    captured_at: datetime | None = None,
    cvss_vector: str | None = None,
    cvss_rationale: str | None = None,
    cvss_from_proposal: bool = False,
) -> dict:
    """Mark a Detected finding Reproduced on a human's evidence, then score it.

    evidence_path may be omitted when the finding already has evidence (e.g.
    captured with `python -m evidence.screenshot`). cvss_from_proposal takes the
    Validation Agent's proposed vector, which the reviewer is accepting by name.

    Everything that can fail (inputs, evidence file, CVSS vector) is checked
    before the status changes, so a confirm never half-applies and a finding is
    never left Reproduced without evidence or a score.
    """
    reviewer = _require(reviewer, "reviewer (the human confirming)")
    _assert_human_reviewer(reviewer)
    reproduction_note = _require(reproduction_note, "reproduction note (steps + expected vs. actual + impact)")
    category = _detected_category(db_conn, finding_id)
    if cvss_from_proposal:
        if cvss_vector:
            raise ValueError("Use either --cvss-vector or --cvss-from-proposal, not both.")
        proposal = latest_proposal(db_conn, finding_id)
        if not proposal or not proposal["cvss_vector"]:
            raise ValueError(f"No proposed CVSS vector for '{finding_id}'. Run scoring.validation_agent "
                             f"or pass --cvss-vector and --cvss-rationale.")
        cvss_vector = proposal["cvss_vector"]
        cvss_rationale = (f"Proposed by {proposal['model']} (proposal #{proposal['proposal_id']}), "
                          f"accepted by {reviewer}: {proposal['cvss_rationale']}")
    if evidence_path is None:
        if not db_conn.execute("SELECT 1 FROM evidence WHERE finding_id=?", (finding_id,)).fetchone():
            raise ValueError(f"'{finding_id}' has no evidence. Pass --evidence <file> or capture one with "
                             f"python -m evidence.screenshot {finding_id}. No evidence = no completion.")
    else:
        evidence_path = Path(evidence_path)
        if not evidence_path.is_file():
            raise ValueError(f"Evidence file not found: {evidence_path}. No evidence = no completion.")
    _check_vector(category, cvss_vector, cvss_rationale)

    evidence = None
    if evidence_path is not None:
        # shortcut: defaults captured_at to the evidence file's mtime; for a screenshot
        # the human should pass the exact time visible in the image (Section 7).
        when = captured_at or datetime.fromtimestamp(evidence_path.stat().st_mtime, tz=timezone.utc)
        evidence = save_evidence(
            db_conn, target, finding_id, evidence_path, captured_at=when,
            description=f"Human reproduction evidence ({reviewer})",
        )
    scored = score_finding(db_conn, finding_id, category, cvss_vector, cvss_rationale)
    db_conn.execute(
        "UPDATE findings SET status='Reproduced', reviewer=?, poc_steps=?, "
        "updated_at=datetime('now') WHERE finding_id=?",
        (reviewer, reproduction_note, finding_id),
    )
    _audit(db_conn, reviewer, "approve", finding_id,
           {"decision": "confirm", "status": "Reproduced",
            "cvss": scored.get("base_score"), "evidence": (evidence or {}).get("file_name")})
    db_conn.commit()
    return {"finding_id": finding_id, "status": "Reproduced", "evidence": evidence, "score": scored}


def reject(db_conn: sqlite3.Connection, finding_id: str, reviewer: str, reason: str) -> str:
    """Mark a Detected finding a False positive, recording who and why."""
    reviewer = _require(reviewer, "reviewer (the human rejecting)")
    _assert_human_reviewer(reviewer)
    reason = _require(reason, "reason")
    _detected_category(db_conn, finding_id)
    db_conn.execute(
        "UPDATE findings SET status='False positive', reviewer=?, "
        "description=COALESCE(description,'') || ?, updated_at=datetime('now') WHERE finding_id=?",
        (reviewer, f"\n\nRejected as false positive by {reviewer}: {reason}", finding_id),
    )
    _audit(db_conn, reviewer, "deny", finding_id, {"decision": "reject", "reason": reason})
    db_conn.commit()
    return "False positive"
