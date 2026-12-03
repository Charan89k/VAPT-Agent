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
import os
import sqlite3
import tempfile
from pathlib import Path

from broker.registry import ToolRegistry
from broker.tool_broker import execute_tool
from config import Target
from db import record_detected


def _nvd_propertyfile() -> tuple[str, bool]:
    """Write a Dependency-Check properties file carrying the NVD API key from the
    NVD_API_KEY env var, and return (path, key_present). The key lives only in this
    temp file (deleted by the caller) - never in the stored command, DB, or git.
    When no key is set the file is still written (comment only) so the tool command
    stays well-formed; the scan then runs keyless and usually blocks on the NVD feed."""
    key = os.environ.get("NVD_API_KEY", "").strip()
    fd, path = tempfile.mkstemp(prefix="dc_", suffix=".properties")
    with os.fdopen(fd, "w", encoding="utf-8") as fh:
        if key:
            fh.write(f"nvd.api.key={key}\n")
        else:
            fh.write("# no NVD_API_KEY set; keyless run (NVD feed may rate-limit/block)\n")
    return path, bool(key)


def run(target: Target, db_conn: sqlite3.Connection, registry: ToolRegistry) -> dict:
    dep_dir = target.folders["dependency"]
    results: dict = {"roots": [], "findings_detected": [], "blocked": [],
                     "nvd_api_key_present": False}

    propertyfile, key_present = _nvd_propertyfile()
    results["nvd_api_key_present"] = key_present
    key_note = ("" if key_present else
                "NVD_API_KEY is not set (add it to .env or via the Settings API). ")
    if not key_present:
        print("[Phase 7] NOTE: no NVD_API_KEY set; the NVD data feed will likely "
              "rate-limit or block. Set it in .env to enable Phase 7.")

    try:
        for i, root in enumerate(target.scan_roots):
            out_dir = dep_dir / f"depcheck_{i}"
            run_result = execute_tool(
                "dependency_check",
                {"app_dir": root, "output_dir": str(out_dir), "propertyfile": propertyfile},
                db_conn, registry, target,
            )
            report = out_dir / "dependency-check-report.json"
            if run_result.get("exit_code") not in (0, None) or not report.exists():
                msg = (f"blocked: Dependency-Check produced no report for '{root}' "
                       f"(exit={run_result.get('exit_code')}). {key_note}"
                       f"See raw: {run_result.get('raw_output_path')}.")
                print(f"[Phase 7] BLOCKED: {msg}")
                results["blocked"].append({"root": root, "reason": msg})
                continue

            vulns = _parse_depcheck(report)
            results["roots"].append({"path": root, "vulnerable_deps": len(vulns),
                                     "tool_run_id": run_result["run_id"]})
            for v in vulns:
                finding = _dep_finding(target, root, v, run_result, report)
                record_detected(db_conn, finding)
                results["findings_detected"].append(finding["finding_id"])
            print(f"[Phase 7] {root}: {len(vulns)} vulnerable component(s)")
    finally:
        # The key must not outlive this run on disk.
        try:
            os.unlink(propertyfile)
        except OSError:
            pass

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
