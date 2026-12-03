"""Feed ONE crafted carrier to the target and emit a JSON crash/accept verdict.

Invoked by the broker via tools.yaml -> run_crafted_input (fuzz phase). Launches
the app with the crafted file as an argument in the isolated VM, lets it settle,
and reports whether it crashed, rejected the input, or accepted it. x64dbg attach
for deeper crash triage is a SEPARATE approval-gated step - this only observes the
process exit, it never auto-confirms a vulnerability.

Mirrors scripts/run_dyn_test.py's crash model so verdicts are consistent.
"""

from __future__ import annotations

import argparse
import json
import subprocess
import sys
import time
from pathlib import Path

GRACE_SECONDS = 5
# Windows crash exit codes are UNSIGNED when seen via some launchers; include both.
CRASH_EXIT_CODES = frozenset({
    -1073741819, 3221225477,   # 0xC0000005 access violation
    -1073741571, 3221225725,   # 0xC00000FD stack overflow
    -1073740791, 3221226505,   # 0xC0000409 stack buffer overrun
    134, 139,
})


def run(test_id: str, exe: str, file_path: str) -> dict:
    exe_p, file_p = Path(exe), Path(file_path)
    if not exe_p.exists():
        return {"test_id": test_id, "observed": "error", "exit_code": None, "note": f"exe not found: {exe}"}
    if not file_p.exists():
        return {"test_id": test_id, "observed": "error", "exit_code": None, "note": f"carrier not found: {file_path}"}
    try:
        proc = subprocess.Popen([str(exe_p), str(file_p)])
    except OSError as exc:
        return {"test_id": test_id, "observed": "error", "exit_code": None, "note": f"launch failed: {exc}"}

    time.sleep(GRACE_SECONDS)
    code = proc.poll()
    if code is None:
        proc.terminate()
        try:
            proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            proc.kill()
        return {"test_id": test_id, "observed": "accepted", "exit_code": None,
                "note": "app still running after grace; no crash observed (manual check of reject vs accept)"}
    if code in CRASH_EXIT_CODES:
        return {"test_id": test_id, "observed": "crash", "exit_code": code,
                "note": "crash-like exit code - triage with x64dbg (approval-gated) before confirming"}
    return {"test_id": test_id, "observed": "exited", "exit_code": code,
            "note": "app exited within grace; clean rejection or normal exit (human reads which)"}


def main() -> int:
    ap = argparse.ArgumentParser(description="Run one crafted carrier against the target.")
    ap.add_argument("--test-id", required=True)
    ap.add_argument("--exe", required=True)
    ap.add_argument("--file", required=True, dest="file_path")
    args = ap.parse_args()
    print(json.dumps(run(args.test_id, args.exe, args.file_path)))
    return 0


if __name__ == "__main__":
    sys.exit(main())
