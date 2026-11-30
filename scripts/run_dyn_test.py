"""Run ONE MP-DYN dynamic test case against the target and print a JSON verdict.

Invoked by the broker via tools.yaml -> run_dynamic_test_case, never directly by
the orchestrator. It launches the target under test, delivers the payload
according to the test's mode, watches for a crash/early error, then emits a
single JSON object on stdout for phase3_dynamic.py to parse.

Honesty note (CLAUDE.md: never auto-confirm): GUI text-field injection into an
arbitrary desktop app cannot be done blind, so 'text'-mode cases launch the app
and return "manual_required" - the tester types the payload and records the
result. 'argv'/'file' cases are automatable: the payload becomes a command-line
argument or a temp file the app is told to open, and we observe the exit.

shortcut: text-mode cases need a human to type the input; upgrade to pywinauto/
UIAutomation once the app's input fields are known from Phase 2 decompilation.

Verdict ("observed"):
  accepted        - app ran and stayed up / exited cleanly (no validation failure seen)
  crash           - app exited with a crash-like negative/!=0 code
  error           - launch itself failed (e.g. exe not found)
  manual_required - text-mode: app launched, human must enter the payload
"""

from __future__ import annotations

import argparse
import base64
import json
import subprocess
import sys
import tempfile
import time
from pathlib import Path

GRACE_SECONDS = 4          # how long to let the app settle before calling it "accepted"
CRASH_EXIT_CODES = frozenset({-1073741819, -1073741571, 134, 139})  # AV, stack overflow, SIGABRT, SIGSEGV

TEXT_MODE_IDS = frozenset({"MP-DYN-01", "MP-DYN-02", "MP-DYN-03", "MP-DYN-04", "MP-DYN-07"})
ARGV_MODE_IDS = frozenset({"MP-DYN-05"})
FILE_MODE_IDS = frozenset({"MP-DYN-06", "MP-DYN-08"})


def _mode_for(test_id: str) -> str:
    if test_id in ARGV_MODE_IDS:
        return "argv"
    if test_id in FILE_MODE_IDS:
        return "file"
    return "text"  # default incl. TEXT_MODE_IDS and anything unexpected


def _verdict(observed: str, exit_code: int | None, note: str, test_id: str, mode: str) -> dict:
    return {"test_id": test_id, "mode": mode, "observed": observed, "exit_code": exit_code, "note": note}


def _launch(args: list[str]) -> dict:
    """Launch, wait GRACE_SECONDS. Still running -> accepted (terminate it).
    Exited within grace -> crash if the code looks crash-like, else accepted."""
    try:
        proc = subprocess.Popen(args)
    except (OSError, ValueError) as exc:
        return {"observed": "error", "exit_code": None, "note": f"launch failed: {exc}"}

    image = Path(args[0]).name
    try:
        try:
            exit_code = proc.wait(timeout=GRACE_SECONDS)
        except subprocess.TimeoutExpired:
            return {"observed": "accepted", "exit_code": None, "note": "app stayed up through grace window"}

        if exit_code in CRASH_EXIT_CODES or exit_code < 0:
            return {"observed": "crash", "exit_code": exit_code, "note": "exited with crash-like code"}
        # A clean fast exit may just be a launcher handing off to a re-exec'd runtime of
        # the same image name (ModernPaint does this): judge the runtime, not the launcher.
        time.sleep(GRACE_SECONDS)
        if _image_running(image):
            return {"observed": "accepted", "exit_code": exit_code,
                    "note": "launcher exited 0; runtime stayed up through grace window"}
        return {"observed": "error", "exit_code": exit_code,
                "note": "launcher exited 0 but no runtime survived the grace window (check ProcMon/WER)"}
    finally:
        # Never leave test instances behind: they pile up and pollute the next case.
        subprocess.run(["taskkill", "/IM", image, "/T", "/F"], capture_output=True)


def _image_running(image: str) -> bool:
    out = subprocess.run(["tasklist", "/FI", f"IMAGENAME eq {image}", "/NH"],
                         capture_output=True, text=True).stdout
    return image.lower() in out.lower()


def run_case(test_id: str, exe: str, payload: str) -> dict:
    mode = _mode_for(test_id)

    if not Path(exe).exists():
        return _verdict("error", None, f"exe not found: {exe}", test_id, mode)

    if mode == "text":
        res = _launch([exe])
        if res["observed"] == "error":
            return _verdict("error", res["exit_code"], res["note"], test_id, mode)
        return _verdict(
            "manual_required", res["exit_code"],
            f"App launched; manually enter payload (len={len(payload)}) into the primary "
            f"input field and record validation behaviour.", test_id, mode,
        )

    if mode == "argv":
        res = _launch([exe, payload])
        return _verdict(res["observed"], res["exit_code"], res["note"], test_id, mode)

    # mode == "file": write payload to a temp file and open it with the app.
    suffix = Path(payload).suffix or ".bin"
    with tempfile.NamedTemporaryFile(prefix=f"{test_id}_", suffix=suffix, delete=False) as fh:
        fh.write(payload.encode("latin-1", errors="replace"))
        temp_path = fh.name
    res = _launch([exe, temp_path])
    return _verdict(res["observed"], res["exit_code"], f'{res["note"]} (file={temp_path})', test_id, mode)


def main() -> int:
    parser = argparse.ArgumentParser(description="Run one MP-DYN dynamic test case.")
    parser.add_argument("--test-id", required=True)
    parser.add_argument("--exe", required=True)
    parser.add_argument("--payload-b64", default="", help="payload, base64 of its latin-1 bytes")
    args = parser.parse_args()

    payload = base64.b64decode(args.payload_b64).decode("latin-1")
    verdict = run_case(args.test_id, args.exe, payload)
    print(json.dumps(verdict))
    return 0


if __name__ == "__main__":
    sys.exit(main())
