"""Find DLL-hijack candidates in an already-captured ProcMon CSV (CWE-427).

Invoked by the broker via tools.yaml -> procmon_dll_search. Needs no new binary:
it reads the CSV that procmon_stop_and_export already produced and looks for the
classic planting signature - the app trying to load a DLL that is NOT FOUND along
its search path, where one of the searched locations is a directory the current
user can write to (so an attacker could drop a malicious DLL there and have it
loaded on next launch).

ProcMon CSV columns of interest (default export header): "Operation", "Path",
"Result", "Process Name". We key on:
  Operation in {CreateFile, Load Image}  AND  Path endswith .dll
  AND Result in {NAME NOT FOUND, PATH NOT FOUND}
  AND the missing path sits inside --app-dir (the writable install dir).

Emits ONE JSON object. It does NOT decide the finding - it reports the candidate
set; phase/validation code and a human confirm plantability with a benign marker
DLL (attack #1), never this parser alone.
"""

from __future__ import annotations

import argparse
import csv
import json
import os
import sys

MISSING = {"NAME NOT FOUND", "PATH NOT FOUND"}
OPS = {"CreateFile", "Load Image", "CreateFileMapping"}


def _writable_roots() -> list[str]:
    """Directories a normal (non-admin) user can write to, so a DLL missed from one
    of them is plantable. The user's own profile + AppData + Temp are writable by
    definition; ProgramData is writable by Authenticated Users by default."""
    roots = []
    for var in ("USERPROFILE", "LOCALAPPDATA", "APPDATA", "TEMP", "TMP", "ProgramData"):
        v = os.environ.get(var)
        if v:
            roots.append(os.path.normcase(os.path.abspath(v)).rstrip("\\/"))
    return sorted(set(roots))


def scan(csv_path: str, app_dir: str, process: str = "") -> dict:
    app_dir_norm = os.path.normcase(os.path.abspath(app_dir)).rstrip("\\/")
    writable_roots = _writable_roots()
    proc_lc = process.strip().lower()
    missing_dlls: dict[str, dict] = {}
    scanned = 0
    try:
        with open(csv_path, "r", encoding="utf-8", errors="replace", newline="") as fh:
            reader = csv.DictReader(fh)
            for row in reader:
                scanned += 1
                if proc_lc and proc_lc not in (row.get("Process Name") or "").lower():
                    continue  # keep only the target process's own DLL search (drop capture noise)
                path = (row.get("Path") or "").strip()
                result = (row.get("Result") or "").strip().upper()
                op = (row.get("Operation") or "").strip()
                if not path.lower().endswith(".dll"):
                    continue
                if result not in MISSING or op not in OPS:
                    continue
                norm = os.path.normcase(os.path.abspath(path))
                in_app_dir = norm.startswith(app_dir_norm + os.sep) or os.path.dirname(norm) == app_dir_norm
                user_writable = any(norm.startswith(r + os.sep) for r in writable_roots)
                rec = missing_dlls.setdefault(norm, {"path": path, "result": result, "operation": op,
                                                     "in_app_dir": in_app_dir, "user_writable": user_writable,
                                                     "count": 0})
                rec["count"] += 1
    except FileNotFoundError:
        return {"error": f"CSV not found: {csv_path}", "app_dir": app_dir}

    plantable = [r for r in missing_dlls.values() if r["in_app_dir"] or r["user_writable"]]
    return {
        "app_dir": app_dir,
        "process_filter": process or None,
        "writable_roots": writable_roots,
        "scanned_rows": scanned,
        "missing_dll_count": len(missing_dlls),
        "plantable_count": len(plantable),
        "plantable": plantable[:80],
        "missing_dlls": list(missing_dlls.values())[:50],
    }


def main() -> int:
    ap = argparse.ArgumentParser(description="DLL-hijack candidate finder over a ProcMon CSV.")
    ap.add_argument("--csv", required=True)
    ap.add_argument("--app-dir", required=True)
    ap.add_argument("--process", default="", help="Only this process's DLL search (e.g. ModernPaint.exe)")
    args = ap.parse_args()
    print(json.dumps(scan(args.csv, args.app_dir, args.process)))
    return 0


if __name__ == "__main__":
    sys.exit(main())
