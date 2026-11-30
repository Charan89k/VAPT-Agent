"""DLL-hijack detection (BUILD_TONIGHT.md attack #1, CWE-427).

Phase 4 proves an executable/runtime directory is *writable* (a static ACL fact).
This phase proves the matching *reachability*: that the application actually
SEARCHES a user-writable directory for DLLs and does not find them there (a
NAME NOT FOUND in a plantable location), using the ProcMon capture already on
disk. Together they are the planting vector - a local user drops a malicious DLL
into that writable search path and gets code execution on next launch.

Runs the registry tool `procmon_dll_search` through the broker (so it gets a
tool_run row + raw output), then records ONE Detected finding if there is any
plantable miss. Detected only - the benign-marker-DLL plant + relaunch proof is a
human/Phase-8 step (and needs a compiler + the interactive desktop). Gate 1: this
never writes past Detected.

    python -m orchestrator.phase_dll_hijack                    # newest CSV in 04_Dynamic_Analysis
    python -m orchestrator.phase_dll_hijack --csv "C:\\...\\x.csv"
"""

from __future__ import annotations

import argparse
import json
import sqlite3
from pathlib import Path

from broker.registry import ToolRegistry
from broker.tool_broker import execute_tool
from config import Target, load_target
from db import get_connection, record_detected

MAX_LISTED = 25  # sample of plantable DLLs put into the finding text


def _newest_csv(target: Target) -> str | None:
    dyn = target.folders.get("dynamic") or (target.workspace_root / "04_Dynamic_Analysis")
    csvs = sorted(Path(dyn).glob("*.csv"), key=lambda p: p.stat().st_mtime, reverse=True)
    return str(csvs[0]) if csvs else None


def _app_dir(target: Target) -> str:
    # the directory the exe runs from; plantability of user-writable dirs is
    # detected regardless, this just also covers the install dir itself.
    roots = getattr(target, "scan_roots", None)
    if roots:
        return roots[0]
    return str(Path(target.exe_path).parent)


def run(target: Target, db_conn: sqlite3.Connection, registry: ToolRegistry, csv_path: str | None = None) -> dict:
    csv_path = csv_path or _newest_csv(target)
    if not csv_path:
        print("[DLL-hijack] No ProcMon CSV in 04_Dynamic_Analysis - run Phase 3 first.")
        return {"skipped": "no procmon csv"}

    app_dir = _app_dir(target)
    result = execute_tool("procmon_dll_search",
                          {"csv_path": csv_path, "app_dir": app_dir, "process": target.exe_name},
                          db_conn, registry, target)
    try:
        data = json.loads(result["stdout"].strip().splitlines()[-1])
    except (ValueError, IndexError):
        print(f"[DLL-hijack] parser produced no JSON (run {result['run_id']}); see {result['raw_output_path']}")
        return {"tool_run_id": result["run_id"], "error": "no json"}

    plantable = data.get("plantable", [])
    print(f"[DLL-hijack] scanned {data.get('scanned_rows')} rows, "
          f"{data.get('plantable_count', len(plantable))} plantable missing DLL(s)")

    out = {"csv": csv_path, "tool_run_id": result["run_id"], "plantable_count": data.get("plantable_count", 0),
           "finding_detected": None}
    if plantable:
        finding = _finding(target, data, plantable, result)
        record_detected(db_conn, finding)
        db_conn.commit()
        out["finding_detected"] = finding["finding_id"]

    summary = Path(target.workspace_root) / "08_Vulnerability_Findings" / "dll_hijack_summary.json"
    summary.parent.mkdir(parents=True, exist_ok=True)
    summary.write_text(json.dumps({**out, "detail": data}, indent=2), encoding="utf-8")
    print(f"[DLL-hijack] summary -> {summary}")
    return out


def _finding(target: Target, data: dict, plantable: list[dict], result: dict) -> dict:
    dirs = sorted({str(Path(p["path"]).parent) for p in plantable})
    sample = ", ".join(Path(p["path"]).name for p in plantable[:MAX_LISTED])
    loc = dirs[0] if dirs else _app_dir(target)
    name = getattr(target, "display_name", target.target_id)
    return {
        "finding_id": f"{target.target_id}-DLL-HIJACK",
        "title": "Application searches a user-writable directory for DLLs (planting vector)",
        "category": "Insecure library loading / DLL hijacking",
        "affected_location": loc,
        "cwe": "CWE-427",
        "description": (
            f"ProcMon shows {name} attempting to load {data.get('plantable_count', len(plantable))} DLL(s) "
            f"from user-writable director{'ies' if len(dirs) > 1 else 'y'} ({'; '.join(dirs[:4])}) where they "
            f"do not exist (NAME NOT FOUND) before falling back to System32. A local non-administrative user "
            f"can plant a malicious DLL of one of these names there and have it loaded at the application's "
            f"privilege on next launch. Searched-but-missing names include: {sample}. "
            f"Detected only - a benign-marker-DLL plant + relaunch (Phase 8) confirms the actual load."
        ),
        "poc_steps": (
            f"1. From the ProcMon capture, the app searches writable dirs {dirs[:4]} for the DLLs above "
            f"(tool_run_id={result['run_id']}; raw: {result['raw_output_path']}; "
            f"summary: 08_Vulnerability_Findings/dll_hijack_summary.json). "
            f"2. Place a BENIGN marker DLL (writes a timestamped text file only) named e.g. UxTheme.dll into "
            f"the writable runtime dir. 3. Relaunch the app from the desktop session and screenshot the marker "
            f"file + Process Explorer showing the planted module loaded. Benign PoC only; never a real payload."
        ),
    }


def main() -> int:
    ap = argparse.ArgumentParser(description="Detect DLL-hijack planting vectors from a ProcMon CSV.")
    ap.add_argument("--target", default=None)
    ap.add_argument("--csv", default=None)
    args = ap.parse_args()
    target = load_target(args.target)
    db = get_connection(target)
    try:
        run(target, db, ToolRegistry(), args.csv)
    finally:
        db.close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
