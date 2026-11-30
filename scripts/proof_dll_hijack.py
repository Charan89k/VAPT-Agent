r"""Guided proof: DLL-search-order hijack load (modernpaint-DLL-HIJACK, CWE-427).

Run from the VM DESKTOP session after vm/marker_dll/build_marker.ps1 has staged
the benign marker DLL. This script finds the staged DLL and the writable runtime
plant dir, tells you the one action (plant + relaunch), then on your keypress
screenshots the proof file + Process Explorer and writes the evidence row.

    python -m scripts.proof_dll_hijack
    python -m scripts.proof_dll_hijack --dll-name UxTheme.dll

Benign PoC only: the planted DLL writes one timestamped text file and nothing
else. Confirmation stays a human action (the harness prints the confirm line).
"""

from __future__ import annotations

import argparse
from pathlib import Path

from config import load_target
from db import get_connection
from scripts.proof_harness import ProofSpec, run_guided

STAGE_DIR = Path(r"C:\TLI_OFFPST\ModernPaint\08_Vulnerability_Findings\dll_hijack_staged")
PROOF_DIR = Path(r"C:\TLI_OFFPST\ModernPaint\08_Vulnerability_Findings\dll_hijack_proof")


def _plant_dir(target) -> str:
    """The app's writable runtime subdir (where the missing DLLs are searched)."""
    rt = Path(target.runtime_dir) if target.runtime_dir else None
    if rt and rt.exists():
        subs = [p for p in rt.iterdir() if p.is_dir()]
        return str(subs[0] if len(subs) == 1 else rt)
    return target.runtime_dir or target.app_dir


def main() -> int:
    ap = argparse.ArgumentParser(description="Guided DLL-hijack load proof.")
    ap.add_argument("--target", default=None)
    ap.add_argument("--dll-name", default="UxTheme.dll")
    args = ap.parse_args()

    target = load_target(args.target)
    staged = STAGE_DIR / args.dll_name
    plant = _plant_dir(target)

    setup = [
        f"Marker DLL staged at: {staged}"
        + ("" if staged.exists() else "  (NOT FOUND - run vm/marker_dll/build_marker.ps1 first)"),
        f"Proof files will appear in: {PROOF_DIR}",
        f"Writable plant dir (app searches here): {plant}",
    ]
    gui = (
        f'1. Copy the staged DLL into the plant dir:\n'
        f'       Copy-Item "{staged}" "{plant}\\{args.dll_name}"\n'
        f'  2. Launch {target.display_name} from the desktop.\n'
        f'  3. Open the newest file in {PROOF_DIR} and open Process Explorer showing\n'
        f'     {target.exe_name}.exe with the planted {args.dll_name} module loaded.'
    )
    spec = ProofSpec(
        finding_id=f"{target.target_id}-DLL-HIJACK",
        title="Application searches a user-writable directory for DLLs (planting vector)",
        category="Insecure library loading / DLL hijacking",
        cwe="CWE-427",
        affected_location=plant,
        setup_lines=setup,
        gui_action=gui,
        default_note=(
            f"Planted benign marker {args.dll_name} into writable dir {plant}; relaunched "
            f"{target.display_name}; the app loaded it and it wrote a timestamped proof file "
            f"to {PROOF_DIR}. Screenshot shows the proof file and Process Explorer with the "
            f"planted module loaded into {target.exe_name}.exe."),
    )
    conn = get_connection(target)
    try:
        return run_guided(conn, target, spec)
    finally:
        conn.close()


if __name__ == "__main__":
    raise SystemExit(main())
