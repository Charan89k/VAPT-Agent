"""Approvals queue CLI: see and decide gated tool calls in one place.

    python -m orchestrator.approvals_cli list
    python -m orchestrator.approvals_cli approve 3 --by "Charan"
    python -m orchestrator.approvals_cli deny 3 --by "Charan"

Approving records a named human decision; the requesting phase consumes it
(once) on its next run. The same functions will back the console's
POST /approvals/{id}/approve|deny endpoints (CLAUDE.md Section 14 stage 3).
"""

from __future__ import annotations

import argparse
import json

from broker import approvals
from config import load_target
from db import get_connection


def main() -> int:
    parser = argparse.ArgumentParser(description="List, approve or deny queued gated tool calls.")
    parser.add_argument("--target", default=None, help="Target id under targets/ (default: $VAPT_TARGET or 'modernpaint')")
    sub = parser.add_subparsers(dest="cmd", required=True)
    sub.add_parser("list", help="Show pending approvals")
    for name in ("approve", "deny"):
        p = sub.add_parser(name, help=f"{name.capitalize()} a pending approval")
        p.add_argument("approval_id", type=int)
        p.add_argument("--by", required=True, help="Your name: recorded as who decided")
    args = parser.parse_args()

    conn = get_connection(load_target(args.target))
    try:
        if args.cmd == "list":
            pending = approvals.list_pending(conn)
            if not pending:
                print("No pending approvals.")
            for a in pending:
                print(f"#{a['approval_id']}  {a['tool_name']}  phase={a['phase']}  "
                      f"requested={a['requested_at']}\n    params={json.dumps(json.loads(a['params_json']))}")
            return 0
        status = approvals.decide(conn, args.approval_id, args.cmd == "approve", args.by)
        print(f"Approval #{args.approval_id}: {status} by {args.by}.")
        if status == "Approved":
            print("Re-run the requesting phase to use it (it is consumed once).")
        return 0
    except ValueError as exc:
        print(f"Error: {exc}")
        return 1
    finally:
        conn.close()


if __name__ == "__main__":
    raise SystemExit(main())
