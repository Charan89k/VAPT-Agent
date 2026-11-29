"""Phase 7 - Dependency and Software Vulnerability Assessment (handbook Section 12).

Runs OWASP Dependency-Check over every scan root and parses its JSON report for
third-party components with known CVEs. Each vulnerable dependency becomes a
Detected finding carrying the CVE id (Phase 8 still has to confirm the
component is actually present/loaded and the CVE reachable).

Dependency-Check needs its NVD data feed; on a fresh machine the first run
downloads it (slow) and recent NVD API rate limits may require an API key. If
the tool can't produce a report, this phase says so plainly and records a
BLOCKED marker - it never invents dependency results.
"""

from __future__ import annotations

import json
import sqlite3
from pathlib import Path

from broker.registry import ToolRegistry
from broker.tool_broker import execute_tool
from config import Target


def run(target: Target, db_conn: sqlite3.Connection, registry: ToolRegistry) -> dict:
    dep_dir = target.folders["dependency"]
    results: dict = {"roots": [], "findings_detected": [], "blocked": []}

    for i, root in enumerate(target.scan_roots):
        out_dir = dep_dir / f"depcheck_{i}"
        run_result = execute_tool(
            "dependency_check", {"app_dir": root, "output_dir": str(out_dir)},
            db_conn, registry, target,
        )
        report = out_dir / "dependency-check-report.json"
        if run_result.get("exit_code") not in (0, None) or not report.exists():
            msg = (f"Dependency-Check did not produce a report for '{root}' "
                   f"(exit={run_result.get('exit_code')}). Likely the NVD data feed "
                   f"isn't initialised yet (first run / NVD API key needed). "
                   f"See raw: {run_result.get('raw_output_path')}.")
            print(f"[Phase 7] BLOCKED: {msg}")
            results["blocked"].append({"root": root, "reason": msg})
            continue

        vulns = _parse_depcheck(report)
        results["roots"].append({"path": root, "vulnerable_deps": len(vulns),
                                 "tool_run_id": run_result["run_id"]})
        for v in vulns:
            finding = _dep_finding(target, root, v, run_result, report)
            _record_finding(db_conn, finding)
            results["findings_detected"].append(finding["finding_id"])
        print(f"[Phase 7] {root}: {len(vulns)} vulnerable component(s)")

    db_conn.commit()
    out_path = dep_dir / "phase7_dependency_summary.json"
    out_path.write_text(json.dumps(results, indent=2), encoding="utf-8")
    print(f"[Phase 7] Dependency summary written to {out_path}")
    return results


def _parse_depcheck(report: Path) -> list[dict]:
    """Extract (component, highest CVE) pairs from a Dependency-Check JSON report."""
    try:
        data = json.loads(report.read_text(encoding="utf-8", errors="replace"))
    except (json.JSONDecodeError, OSError):
        return []
    out = []
    for dep in data.get("dependencies", []):
        vulns = dep.get("vulnerabilities") or []
        if not vulns:
            continue
        cves = [v.get("name", "") for v in vulns if v.get("name")]
        out.append({
            "file": dep.get("fileName", "?"),
            "path": dep.get("filePath", "?"),
            "cves": cves,
        })
    return out


def _dep_finding(target: Target, root: str, v: dict, run_result: dict, report: Path) -> dict:
    cve_list = ", ".join(v["cves"][:8])
    return {
        "finding_id": f"{target.target_id}-DEP-{v['file']}"[:60],
        "title": f"Known-vulnerable component: {v['file']}",
        "category": "Vulnerable third-party dependency",
        "affected_location": v["path"],
        "cve": v["cves"][0] if v["cves"] else "N/A",
        "cwe": "CWE-1035",  # Using Components with Known Vulnerabilities
        "description": (
            f"OWASP Dependency-Check matched '{v['file']}' (in {root}) to known "
            f"CVE(s): {cve_list}. Detected only - Phase 8 must confirm the component "
            f"is actually shipped/loaded by the app and the CVE is reachable."
        ),
        "poc_steps": (
            f"Review {report} (tool_run_id={run_result['run_id']}); locate '{v['file']}' "
            f"and verify its version against the cited CVE(s)."
        ),
    }


def _record_finding(db_conn: sqlite3.Connection, finding: dict) -> None:
    db_conn.execute(
        "INSERT OR REPLACE INTO findings "
        "(finding_id, title, status, category, affected_location, cve, cwe, description, poc_steps) "
        "VALUES (?, ?, 'Detected', ?, ?, ?, ?, ?, ?)",
        (
            finding["finding_id"], finding["title"], finding["category"],
            finding["affected_location"], finding.get("cve", "N/A"),
            finding.get("cwe", "N/A"), finding["description"], finding["poc_steps"],
        ),
    )
