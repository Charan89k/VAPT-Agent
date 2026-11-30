r"""Enqueue a timestamped screenshot request for the in-session capture watcher.

Headless and SSH-safe: this only drops a request file into the capture queue.
The watcher (scripts/capture_watcher.ps1, running in the VM desktop session) does the
actual grab via evidence.screenshot, so the PNG and the evidence DB row (with
captured_at) are produced in-session. SSH can't grab the screen itself (Windows
session 0), so this is how an automated run requests a capture of on-screen
evidence without an interactive shell.

    python -m scripts.enqueue_capture modernpaint-DLL-HIJACK --note "planted DLL loaded" --delay 5
"""

from __future__ import annotations

import argparse
import time
from config import load_target
from db import get_connection


def main() -> int:
    ap = argparse.ArgumentParser(description="Queue a screenshot for the in-session capture watcher.")
    ap.add_argument("finding_id")
    ap.add_argument("--target", default=None)
    ap.add_argument("--note", default="")
    ap.add_argument("--delay", type=int, default=5, help="Seconds the watcher waits before grabbing")
    args = ap.parse_args()

    target = load_target(args.target)
    conn = get_connection(target)
    # evidence.screenshot requires the finding to exist; fail here, not in-session.
    if conn.execute("SELECT 1 FROM findings WHERE finding_id=?", (args.finding_id,)).fetchone() is None:
        conn.close()
        print(f"No finding '{args.finding_id}'. Enqueue a capture only for an existing finding.")
        return 1
    conn.close()

    queue = target.folders["screenshots"] / "_queue"
    queue.mkdir(parents=True, exist_ok=True)
    req = queue / f"cap_{int(time.time() * 1000)}.req"
    # line 1 finding_id, line 2 note, line 3 delay — the watcher parses these.
    req.write_text(f"{args.finding_id}\n{args.note}\n{args.delay}\n", encoding="utf-8")
    print(f"[enqueue] {req} -> watcher captures for {args.finding_id} "
          f"(needs the watcher running in the desktop session)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
