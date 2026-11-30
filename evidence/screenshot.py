r"""Capture the desktop as evidence for one finding (CERT-In screenshot rule).

Run it from the VM's own desktop session, NOT over SSH: an SSH session has no
screen (Windows session 0), so the grab fails there.

    python -m evidence.screenshot modernpaint-PROCMON-01 --delay 5 --note "DLL planted, app loaded it"

It waits --delay seconds (time to bring the proof window to the front), grabs
every screen including the taskbar clock, and stores it through save_evidence
(<project>_Evidence_NN.png in 09_POC_Screenshots + an evidence row) with
captured_at = the moment of capture. Keep the taskbar visible: CERT-In does not
count a screenshot without a visible date/time.
"""

from __future__ import annotations

import argparse
import tempfile
import time
from datetime import datetime
from pathlib import Path

from config import load_target
from db import get_connection
from evidence.evidence_writer import save_evidence


def capture(db_conn, target, finding_id: str, note: str = "", delay: float = 0) -> dict:
    if db_conn.execute("SELECT 1 FROM findings WHERE finding_id=?", (finding_id,)).fetchone() is None:
        raise ValueError(f"No finding '{finding_id}'.")
    from PIL import ImageGrab  # Windows-only grab; imported here so tests run anywhere

    time.sleep(delay)
    captured_at = datetime.now().astimezone()
    try:
        image = ImageGrab.grab(all_screens=True)
    except OSError as exc:
        raise ValueError(f"Screen grab failed ({exc}). Run this from the VM desktop, not over SSH.") from exc
    with tempfile.TemporaryDirectory() as tmp:
        shot = Path(tmp) / "capture.png"
        image.save(shot)
        return save_evidence(db_conn, target, finding_id, shot, captured_at=captured_at,
                             description=note or "Desktop screenshot")


def main() -> int:
    parser = argparse.ArgumentParser(description="Screenshot the desktop as evidence for a finding.")
    parser.add_argument("finding_id")
    parser.add_argument("--target", default=None)
    parser.add_argument("--delay", type=float, default=5, help="Seconds to wait before capturing")
    parser.add_argument("--note", default="", help="What the screenshot shows")
    args = parser.parse_args()

    target = load_target(args.target)
    conn = get_connection(target)
    try:
        ev = capture(conn, target, args.finding_id, args.note, args.delay)
    except ValueError as exc:
        print(f"Error: {exc}")
        return 1
    finally:
        conn.close()
    print(f"Saved {ev['file_name']} for {args.finding_id} ({ev['file_path']}).")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
