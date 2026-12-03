"""Phase 8 - Vulnerability Validation and CVSS v4.0 scoring (handbook Section 13).

The validation state machine, per CLAUDE.md Sections 9 and 15: a Detected
finding becomes Reproduced ONLY through an explicit, named human confirmation
that supplies a reproduction note and an evidence file (see scoring/validation.py
and `python -m orchestrator.validation_cli`). Nothing here self-confirms: against
a secret master answer key (Section 15), a false positive reported with
confidence costs points, so the human decision point is load-bearing, not
optional.

This module's `run()` is therefore read-mostly: it scores any finding a human
has already confirmed (Reproduced) but that isn't scored yet, and lists the rest
as needs-review. Only Reproduced/Validated findings are scored. Scores come from
the `cvss` library (CVSS v4.0), never hand-computed: an analyst supplies a
justified vector + per-metric rationale and the library returns the number.
"""

from __future__ import annotations

import json
import sqlite3

from cvss import CVSS4

from broker.registry import ToolRegistry
from config import Target

# Per-category CVSS v4.0 vectors with per-metric rationale, used when a human
# confirms a finding of that category without supplying their own vector. The
# vector is analyst judgement; CVSS4 computes the score. Extend as new
# categories appear, or override per finding at confirm time.
CVSS_PROFILES: dict[str, dict] = {
    "Insecure file permissions / binary planting": {
        "vector": "CVSS:4.0/AV:L/AC:L/AT:N/PR:L/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N",
        "rationale": (
            "AV:L local attacker; AC:L/AT:N trivially repeatable; PR:L any "
            "authenticated local user; UI:N no victim interaction; VC/VI/VA:H "
            "planting a DLL yields code execution in the app's context. "
            "Subsequent-system metrics N (impact stays in the app's scope)."
        ),
    },
}


def score_finding(
    db_conn: sqlite3.Connection,
    finding_id: str,
    category: str,
    vector: str | None = None,
    rationale: str | None = None,
) -> dict:
    """Compute and persist a CVSS v4.0 score for one confirmed finding.

    vector/rationale override the category default in CVSS_PROFILES. Exactly one
    source must exist, or this raises: a confirmed finding with no justified
    vector must not get a silent score. CVSS4 computes the number from the vector.
    """
    if vector is None:
        profile = CVSS_PROFILES.get(category)
        if profile is None:
            raise ValueError(
                f"No CVSS profile for category '{category}'. Pass an explicit "
                f"--cvss-vector (and --cvss-rationale) when confirming this finding."
            )
        vector, rationale = profile["vector"], profile["rationale"]
    if not (rationale or "").strip():
        raise ValueError("A CVSS vector needs a per-metric rationale, never a bare number.")

    c = CVSS4(vector)  # raises on a malformed vector
    severity = c.severities()[0]  # ('High',) -> 'High'
    db_conn.execute(
        "INSERT OR REPLACE INTO cvss_scores "
        "(finding_id, cvss_version, base_score, vector_string, severity, rationale) "
        "VALUES (?, '4.0', ?, ?, ?, ?)",
        (finding_id, c.base_score, vector, severity, rationale),
    )
    db_conn.commit()
    return {"finding_id": finding_id, "base_score": c.base_score,
            "severity": severity, "vector": vector}


def run(target: Target, db_conn: sqlite3.Connection, registry: ToolRegistry) -> dict:
    """Score any human-confirmed finding that isn't scored yet, and list the
    rest as needs-review. Never promotes a finding itself."""
    findings_dir = target.folders["findings"]
    results: dict = {"confirmed": [], "needs_review": [], "scored": []}

    cur = db_conn.execute("SELECT finding_id, category, status FROM findings")
    for finding_id, category, status in cur.fetchall():
        if status in ("Reproduced", "Validated"):
            results["confirmed"].append(finding_id)
            already = db_conn.execute(
                "SELECT 1 FROM cvss_scores WHERE finding_id=?", (finding_id,)
            ).fetchone()
            if not already:
                scored = score_finding(db_conn, finding_id, category)
                results["scored"].append(scored)
                print(f"[Phase 8] {finding_id}: scored {scored['base_score']} {scored['severity']}")
        elif status == "Detected":
            results["needs_review"].append(finding_id)
            print(f"[Phase 8] {finding_id}: Detected - needs human confirmation "
                  f"(python -m orchestrator.validation_cli confirm {finding_id} ...)")

    out_path = findings_dir / "phase8_validation_summary.json"
    out_path.write_text(json.dumps(results, indent=2), encoding="utf-8")
    print(f"[Phase 8] {len(results['confirmed'])} confirmed, "
          f"{len(results['needs_review'])} need review, "
          f"{len(results['scored'])} newly scored. Summary: {out_path}")
    return results
