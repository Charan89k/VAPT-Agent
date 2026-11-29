r"""Guided proof: the 5 text-mode MP-DYN input-validation cases (Phase 3).

The handbook's dynamic battery has 5 cases that need a human to type into the
app's GUI field (MP-DYN-01/02/03/04/07 - the argv/file cases MP-DYN-05/06/08 are
automated by phase3). This script launches the app once, then for each case
stages the exact payload, prints the one action (type it, observe validation),
and on your keypress screenshots the app's response and writes the evidence row.

    python -m scripts.proof_mp_dyn                 # all 5 text cases in order
    python -m scripts.proof_mp_dyn --case MP-DYN-02

One Detected finding per case; a human confirms (or rejects) each after review.
"""

from __future__ import annotations

import argparse
import subprocess
from pathlib import Path

from config import load_target
from db import get_connection
from scripts.proof_harness import ProofSpec, run_guided

# test_id -> (short label, the payload to type, what secure handling looks like)
CASES = {
    "MP-DYN-01": ("Empty input", "", "required-field validation rejects it"),
    "MP-DYN-02": ("Special characters", "<>&\"'`;|$%{}", "input is handled safely, no crash/injection"),
    "MP-DYN-03": ("Boundary-length input", "A" * 5000, "excessive length is bounded/rejected, no crash"),
    "MP-DYN-04": ("Invalid numeric input", "12abc!!-3.4e9", "invalid values are rejected"),
    "MP-DYN-07": ("Unexpected but harmless text", "The quick brown fox jumps; DROP TABLE x;--",
                  "handled safely as plain text"),
}
ORDER = ["MP-DYN-01", "MP-DYN-02", "MP-DYN-03", "MP-DYN-04", "MP-DYN-07"]


def _launch(exe: str):
    try:
        return subprocess.Popen([exe])
    except OSError as exc:
        print(f"[mp-dyn] could not launch {exe}: {exc}")
        return None


def _case_spec(target, test_id: str) -> ProofSpec:
    label, payload, secure = CASES[test_id]
    shown = payload if len(payload) <= 60 else f"{payload[:57]}... (len {len(payload)})"
    shown = shown or "<empty>"
    return ProofSpec(
        finding_id=f"{target.target_id}-{test_id}",
        title=f"Dynamic input test {test_id}: {label}",
        category="Input validation (dynamic test battery)",
        cwe="CWE-20",
        affected_location=f"{target.display_name} primary input field",
        setup_lines=[f"Case {test_id} - {label}",
                     f"Payload to type: {shown}",
                     f"Secure behaviour = {secure}"],
        gui_action=(f'Type the payload above into {target.display_name}\'s primary input field and\n'
                    f'     trigger its action; observe whether {secure}.'),
        default_note=(f"{test_id} ({label}): entered the payload into {target.display_name}; "
                      f"screenshot shows the app's validation response."),
    )


def main() -> int:
    ap = argparse.ArgumentParser(description="Guided MP-DYN text-case proofs.")
    ap.add_argument("--target", default=None)
    ap.add_argument("--case", default=None, help="One of MP-DYN-01/02/03/04/07 (default: all)")
    args = ap.parse_args()
    target = load_target(args.target)

    ids = [args.case] if args.case else ORDER
    for tid in ids:
        if tid not in CASES:
            print(f"Unknown case {tid}; valid: {', '.join(ORDER)}")
            return 2

    if not Path(target.exe_path).exists():
        print(f"exe not found: {target.exe_path}")
        return 1
    proc = _launch(target.exe_path)

    conn = get_connection(target)
    rc = 0
    try:
        for tid in ids:
            rc = run_guided(conn, target, _case_spec(target, tid)) or rc
    finally:
        conn.close()
        if proc and proc.poll() is None:
            subprocess.run(["taskkill", "/IM", Path(target.exe_path).name, "/T", "/F"],
                           capture_output=True)
    return rc


if __name__ == "__main__":
    raise SystemExit(main())
