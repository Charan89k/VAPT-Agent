r"""Validation CLI: a human confirms or rejects Detected findings (CLAUDE.md Sections 9, 15).

    python -m orchestrator.validation_cli list
    python -m orchestrator.validation_cli show modernpaint-PROCMON-01      # Claude's proposal + evidence
    python -m orchestrator.validation_cli confirm modernpaint-PROCMON-01 --by "Name" \
        --note "Steps... Expected: ... Actual: ... Impact: ..." \
        [--evidence C:\path\proof.png [--captured-at 2026-11-29T12:00:00+05:30]] \
        [--cvss-from-proposal | --cvss-vector ... --cvss-rationale ...]
    python -m orchestrator.validation_cli reject modernpaint-PROCMON-01 --by "Name" --reason "..."

--evidence can be left out when the finding already has evidence (python -m
evidence.screenshot <id>). --cvss-from-proposal accepts the Validation Agent's
proposed vector under your name. Only a confirmed (Reproduced) finding is scored
and counted in the report. Then re-run phases 8,9 to refresh the summary and draft.
"""

from __future__ import annotations

import argparse
from datetime import datetime

from config import load_target
from db import get_connection
from scoring import validation


def _show(conn, finding_id: str) -> int:
    row = conn.execute("SELECT status, title, category, affected_location FROM findings WHERE finding_id=?",
                       (finding_id,)).fetchone()
    if row is None:
        print(f"Error: no finding '{finding_id}'.")
        return 1
    print(f"{finding_id}  [{row[0]}]  {row[1]}\n  category: {row[2]}\n  location: {row[3]}")
    for name, captured, desc in conn.execute(
            "SELECT file_name, captured_at, description FROM evidence WHERE finding_id=?", (finding_id,)):
        print(f"  evidence: {name} (captured {captured}) {desc or ''}")
    p = validation.latest_proposal(conn, finding_id)
    if p is None:
        print("  No Validation Agent proposal yet (python -m scoring.validation_agent).")
        return 0
    print(f"\nProposal #{p['proposal_id']} by {p['model']} at {p['created_at']} (advisory, not a decision):")
    print(f"  classification: {p['classification']}  evidence shows reproduction: {bool(p['evidence_demonstrates'])}")
    print(f"  reasoning:\n    {p['reasoning']}")
    print(f"  still missing:\n    {p['missing_evidence'] or 'nothing stated'}")
    if p["cvss_vector"]:
        print(f"  proposed CVSS: {p['cvss_vector']}\n  rationale: {p['cvss_rationale']}")
    return 0


def main() -> int:
    parser = argparse.ArgumentParser(description="Confirm or reject Detected findings (human decision).")
    parser.add_argument("--target", default=None, help="Target id under targets/ (default: $VAPT_TARGET or 'modernpaint')")
    sub = parser.add_subparsers(dest="cmd", required=True)
    sub.add_parser("list", help="Show findings awaiting human review")
    s = sub.add_parser("show", help="Show a finding, its evidence, and Claude's latest proposal")
    s.add_argument("finding_id")

    c = sub.add_parser("confirm", help="Mark a finding Reproduced on your evidence, then score it")
    c.add_argument("finding_id")
    c.add_argument("--by", required=True, help="Your name: recorded as reviewer")
    c.add_argument("--note", required=True, help="Reproduction steps, expected vs. actual, impact")
    c.add_argument("--evidence", default=None, help="Evidence file; optional if the finding already has evidence")
    c.add_argument("--captured-at", default=None, help="ISO time shown in the screenshot (default: file mtime)")
    c.add_argument("--cvss-vector", default=None, help="CVSS:4.0/... vector, overrides the category default")
    c.add_argument("--cvss-rationale", default=None, help="Per-metric justification for --cvss-vector")
    c.add_argument("--cvss-from-proposal", action="store_true", help="Accept the Validation Agent's proposed vector")

    r = sub.add_parser("reject", help="Mark a finding a False positive")
    r.add_argument("finding_id")
    r.add_argument("--by", required=True, help="Your name: recorded as reviewer")
    r.add_argument("--reason", required=True, help="Why it is not a real vulnerability")
    args = parser.parse_args()

    target = load_target(args.target)
    conn = get_connection(target)
    try:
        if args.cmd == "list":
            rows = validation.list_for_review(conn)
            if not rows:
                print("No findings awaiting review.")
            for f in rows:
                p = validation.latest_proposal(conn, f["finding_id"])
                tag = f"  proposal: {p['classification']}" if p else ""
                print(f"{f['finding_id']}  [{f['category']}]  {f['title']}{tag}\n    at {f['affected_location']}")
            return 0
        if args.cmd == "show":
            return _show(conn, args.finding_id)
        if args.cmd == "confirm":
            when = datetime.fromisoformat(args.captured_at) if args.captured_at else None
            res = validation.confirm(
                conn, target, args.finding_id, args.by, args.note, args.evidence,
                captured_at=when, cvss_vector=args.cvss_vector, cvss_rationale=args.cvss_rationale,
                cvss_from_proposal=args.cvss_from_proposal,
            )
            s = res["score"]
            ev = res["evidence"]["file_name"] if res["evidence"] else "existing evidence"
            print(f"{args.finding_id}: Reproduced by {args.by}. CVSS {s['base_score']} {s['severity']}. "
                  f"Evidence: {ev}. Re-run phases 8,9 to refresh the report.")
            return 0
        validation.reject(conn, args.finding_id, args.by, args.reason)
        print(f"{args.finding_id}: False positive (by {args.by}).")
        return 0
    except ValueError as exc:
        print(f"Error: {exc}")
        return 1
    finally:
        conn.close()


if __name__ == "__main__":
    raise SystemExit(main())
