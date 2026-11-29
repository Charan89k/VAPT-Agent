"""Phase 4 - Windows Security and Local Privileges (handbook Section 9).

Checks the effective filesystem permissions on every scan root (install dir
AND the unpacked runtime dir) with AccessChk. The classic desktop-app finding
is a binary/DLL-planting vector: the directory an executable RUNS FROM is
writable by a non-administrative principal, so a local user can replace or
drop a DLL next to the exe and get code execution at the app's privilege.

Findings are recorded Detected only - Phase 8 confirms reachability/impact
(CLAUDE.md Section 9: a permissive ACL alone is not a Validated finding).
"""

from __future__ import annotations

import json
import re
import sqlite3

from broker.registry import ToolRegistry
from broker.tool_broker import execute_tool
from config import Target

# Principals whose WRITE access to an executable directory is a planting risk:
# broad local groups and the interactive user. Matched against what AccessChk prints.
RISKY_WRITE_PRINCIPALS = (
    "everyone", "builtin\\users", "authenticated users", "users",
    "interactive", "authenticated",
)


def run(target: Target, db_conn: sqlite3.Connection, registry: ToolRegistry) -> dict:
    sec_dir = target.folders["windows_security"]
    results: dict = {"roots": [], "findings_detected": []}

    for root in target.scan_roots:
        run_result = execute_tool(
            "accesschk_directory", {"app_dir": root}, db_conn, registry, target
        )
        risky = _parse_accesschk(run_result["stdout"])
        results["roots"].append({
            "path": root,
            "tool_run_id": run_result["run_id"],
            "raw_output_path": run_result["raw_output_path"],
            "risky_write_grants": risky,
        })
        print(f"[Phase 4] {root}: {len(risky)} risky write grant(s)")

        if risky:
            finding = _planting_finding(target, root, risky, run_result)
            _record_finding(db_conn, finding)
            results["findings_detected"].append(finding["finding_id"])

    db_conn.commit()
    out_path = sec_dir / "phase4_windows_security_summary.json"
    out_path.write_text(json.dumps(results, indent=2), encoding="utf-8")
    print(f"[Phase 4] Windows security summary written to {out_path}")
    return results


def _parse_accesschk(raw: str) -> list[dict]:
    """Pull entries where a risky principal is granted write/all access.
    AccessChk prints, per object: a 'RW '/'W ' line with the principal, then
    indented access detail. We flag the risky-principal write lines."""
    risky: list[dict] = []
    for line in raw.splitlines():
        s = line.strip()
        m = re.match(r"^(R?W)\s+(.+)$", s)  # 'RW DOMAIN\Principal' or 'W ...'
        if not m:
            continue
        principal = m.group(2).strip().lower()
        if any(p in principal for p in RISKY_WRITE_PRINCIPALS):
            risky.append({"access": m.group(1), "principal": m.group(2).strip()})
    return risky


def _planting_finding(target: Target, root: str, risky: list[dict], run_result: dict) -> dict:
    who = ", ".join(sorted({r["principal"] for r in risky}))
    return {
        "finding_id": f"{target.target_id}-WINSEC-{_root_tag(root)}",
        "title": f"Executable directory writable by non-admin principal ({root})",
        "category": "Insecure file permissions / binary planting",
        "affected_location": root,
        "cwe": "CWE-276",  # Incorrect Default Permissions
        "description": (
            f"AccessChk shows write access to '{root}' granted to: {who}. "
            f"Because the application executes from this directory, a local "
            f"non-administrative user could plant or replace a DLL/executable "
            f"and achieve code execution in the application's context. "
            f"Detected only - Phase 8 must confirm the app actually loads a "
            f"plantable module from here."
        ),
        "poc_steps": (
            f"Re-run: accesschk64.exe -accepteula -uwdqs \"{root}\" "
            f"(tool_run_id={run_result['run_id']}); raw: {run_result['raw_output_path']}. "
            f"Confirm a writable, app-loaded path, then attempt a benign DLL plant."
        ),
    }


def _root_tag(root: str) -> str:
    return "RUNTIME" if "runtime" in root.lower() or "appdata" in root.lower() else "INSTALL"


def _record_finding(db_conn: sqlite3.Connection, finding: dict) -> None:
    db_conn.execute(
        "INSERT OR REPLACE INTO findings "
        "(finding_id, title, status, category, affected_location, cwe, description, poc_steps) "
        "VALUES (?, ?, 'Detected', ?, ?, ?, ?, ?)",
        (
            finding["finding_id"], finding["title"], finding["category"],
            finding["affected_location"], finding.get("cwe", "N/A"),
            finding["description"], finding["poc_steps"],
        ),
    )
