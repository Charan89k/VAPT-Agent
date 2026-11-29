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

import sqlite3
from datetime import datetime, timezone
from pathlib import Path

from cvss import CVSS4

from config import Target
from evidence.evidence_writer import save_evidence
from scoring.phase8_validation import CVSS_PROFILES, score_finding


def list_for_review(db_conn: sqlite3.Connection) -> list[dict]:
    cur = db_conn.execute(
        "SELECT finding_id, title, category, affected_location FROM findings "
        "WHERE status='Detected' ORDER BY finding_id"
    )
    cols = [c[0] for c in cur.description]
    return [dict(zip(cols, r)) for r in cur.fetchall()]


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
    evidence_path: Path,
    captured_at: datetime | None = None,
    cvss_vector: str | None = None,
    cvss_rationale: str | None = None,
) -> dict:
    """Mark a Detected finding Reproduced on a human's evidence, then score it.

    Everything that can fail (inputs, evidence file, CVSS vector) is checked
    before the status changes, so a confirm never half-applies and a finding is
    never left Reproduced without evidence or a score.
    """
    reviewer = _require(reviewer, "reviewer (the human confirming)")
    reproduction_note = _require(reproduction_note, "reproduction note (steps + expected vs. actual + impact)")
    category = _detected_category(db_conn, finding_id)
    evidence_path = Path(evidence_path)
    if not evidence_path.is_file():
        raise ValueError(f"Evidence file not found: {evidence_path}. No evidence = no completion.")
    _check_vector(category, cvss_vector, cvss_rationale)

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
    db_conn.commit()
    return {"finding_id": finding_id, "status": "Reproduced", "evidence": evidence, "score": scored}


def reject(db_conn: sqlite3.Connection, finding_id: str, reviewer: str, reason: str) -> str:
    """Mark a Detected finding a False positive, recording who and why."""
    reviewer = _require(reviewer, "reviewer (the human rejecting)")
    reason = _require(reason, "reason")
    _detected_category(db_conn, finding_id)
    db_conn.execute(
        "UPDATE findings SET status='False positive', reviewer=?, "
        "description=COALESCE(description,'') || ?, updated_at=datetime('now') WHERE finding_id=?",
        (reviewer, f"\n\nRejected as false positive by {reviewer}: {reason}", finding_id),
    )
    db_conn.commit()
    return "False positive"
