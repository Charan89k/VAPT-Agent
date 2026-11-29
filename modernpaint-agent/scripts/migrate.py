"""Create/verify the schema on whichever backend DATABASE_URL selects (Stage B item 8).

    python -m scripts.migrate                 # current target, backend from DATABASE_URL
    python -m scripts.migrate --target modernpaint

SQLite (default) or Postgres - get_connection() creates the schema on either. This just
drives it and reports what landed, so a Postgres switch can be verified before a real run.
"""

from __future__ import annotations

import argparse
import os

from config import load_target
from db import get_connection

TABLES = ("tool_runs", "findings", "evidence", "cvss_scores", "approvals",
          "validation_proposals", "audit_log")


def main() -> int:
    ap = argparse.ArgumentParser(description="Create/verify the agent schema on the active backend.")
    ap.add_argument("--target", default=None)
    args = ap.parse_args()
    backend = "postgres" if os.environ.get("DATABASE_URL", "").strip() and \
        not os.environ["DATABASE_URL"].startswith("sqlite") else "sqlite"
    target = load_target(args.target)
    conn = get_connection(target)
    present = []
    for t in TABLES:
        try:
            conn.execute(f"SELECT 1 FROM {t} LIMIT 1").fetchone()
            present.append(t)
        except Exception as exc:  # noqa: BLE001 - report, don't crash the migration check
            print(f"[migrate] MISSING/ERROR table {t}: {exc}")
    conn.close()
    print(f"[migrate] backend={backend} target={target.target_id} tables_ok={len(present)}/{len(TABLES)}")
    return 0 if len(present) == len(TABLES) else 1


if __name__ == "__main__":
    raise SystemExit(main())
