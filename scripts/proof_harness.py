"""Shared guided-proof harness for the Part A item A3 desktop scripts.

Each scripts/proof_*.py drives ONE [P] attack to near one-click: it stages the
test, prints the single GUI action for the tester, and on their keypress grabs a
timestamped screenshot (evidence/screenshot.py), writes the evidence row, and
records the reproduction note. Run these from the VM DESKTOP session (ImageGrab
needs a real screen), not over SSH.

Gate (CLAUDE.md Section 9 / FINISH_MODERNPAINT.md): this harness only ever takes
a finding to Detected and attaches evidence. It NEVER confirms or rejects. After
the screenshot it prints the exact `validation_cli confirm` line for the human to
run once they have seen the proof - confirmation stays a human action.
"""

from __future__ import annotations

import sqlite3
from collections.abc import Callable
from dataclasses import dataclass, field

from config import Target
from db import record_detected
from evidence.screenshot import capture


@dataclass
class ProofSpec:
    finding_id: str
    title: str
    category: str
    cwe: str = "N/A"
    affected_location: str = ""
    description: str = ""
    poc_steps: str = ""
    # Lines printed as the staging summary (what the script set up for the tester).
    setup_lines: list[str] = field(default_factory=list)
    # The ONE thing the tester does in the GUI before pressing Enter.
    gui_action: str = ""
    # Default reproduction note if the tester just presses Enter.
    default_note: str = ""
    # Real URL/IP if any; None -> the mandatory "N/A - Local Windows..." notice.
    url_or_ip: str | None = None


def ensure_detected(conn: sqlite3.Connection, spec: ProofSpec) -> None:
    """Create/refresh the Detected finding so evidence can attach to it. Leaves a
    finding a human already confirmed/rejected untouched (record_detected does)."""
    record_detected(conn, {
        "finding_id": spec.finding_id,
        "title": spec.title,
        "category": spec.category,
        "affected_location": spec.affected_location,
        "cwe": spec.cwe,
        "description": spec.description,
        "poc_steps": spec.poc_steps,
    })
    conn.commit()


def _write_repro_note(target: Target, finding_id: str, note: str) -> str:
    out_dir = target.folders["findings"]
    out_dir.mkdir(parents=True, exist_ok=True)
    path = out_dir / f"{finding_id}_repro_note.txt"
    path.write_text(note + "\n", encoding="utf-8")
    return str(path)


def run_guided(conn: sqlite3.Connection, target: Target, spec: ProofSpec,
               delay: float = 6.0, before_capture: Callable[[], str] | None = None) -> int:
    """Stage summary -> GUI action -> keypress -> [before_capture] -> screenshot
    + evidence + note. before_capture runs the automated recovery (e.g. LSB or
    stegseek) and prints its result to the terminal so it is on screen when the
    delayed screenshot fires; its return string is appended to the note.
    Returns a process exit code (0 ok, 1 on capture error)."""
    ensure_detected(conn, spec)

    print("=" * 70)
    print(f"GUIDED PROOF: {spec.finding_id}")
    print(f"  {spec.title}")
    print("=" * 70)
    if spec.setup_lines:
        print("\nStaged for you:")
        for line in spec.setup_lines:
            print(f"  - {line}")
    print("\n>>> SINGLE GUI ACTION <<<")
    print(f"  {spec.gui_action}")
    print(f"\nThen bring the proof window to the front. A screenshot is taken "
          f"{delay:.0f}s after you press Enter (keep the taskbar clock visible).")
    note = input("\nPress Enter to capture (or type a reproduction note first): ").strip()
    note = note or spec.default_note

    if before_capture is not None:
        extra = before_capture()
        if extra:
            note = f"{note} {extra}".strip()

    try:
        ev = capture(conn, target, spec.finding_id, note=note, delay=delay)
    except ValueError as exc:
        print(f"\nERROR: {exc}")
        print("Run this from the VM desktop session, not over SSH.")
        return 1

    note_path = _write_repro_note(target, spec.finding_id, note)
    print(f"\nSaved screenshot {ev['file_name']} ({ev['url_or_ip']})")
    print(f"Reproduction note -> {note_path}")
    print("\nNEXT (human gate - review the screenshot first, then run):")
    print(f'  python -m orchestrator.validation_cli confirm {spec.finding_id} \\')
    print(f'      --by "<your name>" --note "{note}" --evidence "{ev["file_path"]}"')
    print("  (or `reject` with a reason). This harness never confirms for you.")
    return 0
