"""Phase 1 - Application Discovery (handbook Section 6).

Fully deterministic - no Claude reasoning needed here, just run the tools
and record the facts. This is the first thing to run against a real target
and the quickest way to confirm the whole broker/registry/evidence plumbing
actually works end to end before building the reasoning layer on top.
"""

from __future__ import annotations

import json
import sqlite3

from broker.registry import ToolRegistry
from broker.tool_broker import execute_tool
from config import Target


def run(target: Target, db_conn: sqlite3.Connection, registry: ToolRegistry) -> dict:
    results = {}

    proc_result = execute_tool(
        "get_process_info", {"exe_name": target.exe_name}, db_conn, registry, target
    )
    results["process_info"] = _try_json(proc_result["stdout"])

    hash_result = execute_tool(
        "get_file_hash", {"exe_path": target.exe_path}, db_conn, registry, target
    )
    results["file_hash"] = _try_json(hash_result["stdout"])

    props_result = execute_tool(
        "get_file_properties", {"exe_path": target.exe_path}, db_conn, registry, target
    )
    results["file_properties"] = _try_json(props_result["stdout"])

    out_path = target.folders["discovery"] / "phase1_discovery.json"
    out_path.write_text(json.dumps(results, indent=2), encoding="utf-8")

    print(f"[Phase 1] Discovery complete. Summary written to {out_path}")
    if results["process_info"] is None:
        print(
            "[Phase 1] WARNING: could not confirm the process is running. "
            "Launch the application manually before continuing, per the "
            "handbook's 'verify Modern Paint launches successfully before "
            "testing' requirement."
        )

    return results


def _try_json(raw: str):
    try:
        return json.loads(raw) if raw.strip() else None
    except json.JSONDecodeError:
        return None
