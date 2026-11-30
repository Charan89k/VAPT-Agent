"""Phase 2 - Static Analysis (handbook Section 7): technology ID first,
then file inventory + signature check. Branches to ILSpy or Ghidra only
AFTER technology is actually confirmed - never assumed.

Requires `diec.exe` (Detect It Easy CLI) on PATH. If it's not installed yet,
this phase will fail loudly rather than silently guessing the technology -
that's intentional, per the handbook: "must not assume ... until the
technology is established."
"""

from __future__ import annotations

import json
import sqlite3

from broker.registry import ToolRegistry
from broker.tool_broker import ApprovalRequired, execute_tool
from config import Target


def run(target: Target, db_conn: sqlite3.Connection, registry: ToolRegistry) -> dict:
    results = {}

    die_result = execute_tool(
        "detect_it_easy", {"exe_path": target.exe_path}, db_conn, registry, target
    )
    die_output = die_result["stdout"]
    results["detect_it_easy_raw"] = die_output

    technology = _infer_technology(die_output)
    if technology != "unknown":
        target.set_technology(technology)
        print(f"[Phase 2] Technology confirmed: {technology}")
    else:
        print(
            "[Phase 2] WARNING: could not determine native vs .NET from DIE output. "
            "Inspect 03_Static_Analysis/ manually before running ilspy_decompile "
            "or ghidra_headless_analyze - do not guess."
        )

    sig_result = execute_tool(
        "sigcheck", {"exe_path": target.exe_path}, db_conn, registry, target
    )
    results["signature"] = sig_result["stdout"]

    files_result = execute_tool(
        "list_app_files", {"app_dir": target.app_dir}, db_conn, registry, target
    )
    results["app_files"] = _try_json(files_result["stdout"])

    out_path = target.folders["static"] / "phase2_static_summary.json"
    out_path.write_text(json.dumps(results, indent=2), encoding="utf-8")
    print(f"[Phase 2] Static analysis summary written to {out_path}")

    if technology == "dotnet":
        _decompile = execute_tool(
            "ilspy_decompile",
            {"exe_path": target.exe_path, "output_dir": str(target.folders["static"] / "ilspy_output")},
            db_conn,
            registry,
            target,
        )
        results["decompile"] = {"tool": "ilspy", "run_id": _decompile["run_id"]}
    elif technology == "native":
        try:
            _decompile = execute_tool(
                "ghidra_headless_analyze",
                {
                    "project_dir": str(target.folders["static"] / "ghidra_project"),
                    "exe_path": target.exe_path,
                },
                db_conn,
                registry,
                target,
            )
            results["decompile"] = {"tool": "ghidra", "run_id": _decompile["run_id"]}
        except ApprovalRequired:
            print("[Phase 2] Ghidra analysis flagged for approval - run again with approved=True.")

    return results


def _infer_technology(die_output: str) -> str:
    """Best-effort parse of Detect It Easy's output. Review 03_Static_Analysis/
    manually if this returns 'unknown' - do not hardcode a guess."""
    lower = die_output.lower()
    if ".net" in lower or "mono" in lower:
        return "dotnet"
    if "pe32" in lower or "pe64" in lower or "native" in lower:
        return "native"
    return "unknown"


def _try_json(raw: str):
    try:
        return json.loads(raw) if raw.strip() else None
    except json.JSONDecodeError:
        return None
