r"""Validation CLI: a human confirms or rejects Detected findings (CLAUDE.md Sections 9, 15).

    python -m orchestrator.validation_cli list
    python -m orchestrator.validation_cli confirm modernpaint-WINSEC-INSTALL --by "Name" \
        --note "Steps... Expected: ... Actual: ... Impact: ..." --evidence C:\path\proof.png \
        [--captured-at 2026-11-29T12:00:00+05:30] [--cvss-vector ... --cvss-rationale ...]
    python -m orchestrator.validation_cli reject modernpaint-PROCMON-01 --by "Name" --reason "..."

Only a confirmed (Reproduced) finding is scored and counted in the report. Then
re-run phases 8,9 to refresh the summary and draft report.
"""

from __future__ import annotations

import argparse
from datetime import datetime

from config import load_target
from db import get_connection
from scoring import validation


def main() -> int:
    parser = argparse.ArgumentParser(description="Confirm or reject Detected findings (human decision).")
    parser.add_argument("--target", default=None, help="Target id under targets/ (default: $VAPT_TARGET or 'modernpaint')")
    sub = parser.add_subparsers(dest="cmd", required=True)
    sub.add_parser("list", help="Show findings awaiting human review")

    c = sub.add_parser("confirm", help="Mark a finding Reproduced on your evidence, then score it")
    c.add_argument("finding_id")
    c.add_argument("--by", required=True, help="Your name: recorded as reviewer")
    c.add_argument("--note", required=True, help="Reproduction steps, expected vs. actual, impact")
    c.add_argument("--evidence", required=True, help="Path to the evidence file (screenshot/log)")
    c.add_argument("--captured-at", default=None, help="ISO time shown in the screenshot (default: file mtime)")
    c.add_argument("--cvss-vector", default=None, help="CVSS:4.0/... vector, overrides the category default")
    c.add_argument("--cvss-rationale", default=None, help="Per-metric justification for --cvss-vector")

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
                print(f"{f['finding_id']}  [{f['category']}]  {f['title']}\n    at {f['affected_location']}")
            return 0
        if args.cmd == "confirm":
            when = datetime.fromisoformat(args.captured_at) if args.captured_at else None
            res = validation.confirm(
                conn, target, args.finding_id, args.by, args.note, args.evidence,
                captured_at=when, cvss_vector=args.cvss_vector, cvss_rationale=args.cvss_rationale,
            )
            s = res["score"]
            print(f"{args.finding_id}: Reproduced by {args.by}. CVSS {s['base_score']} {s['severity']}. "
                  f"Evidence: {res['evidence']['file_name']}. Re-run phases 8,9 to refresh the report.")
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
