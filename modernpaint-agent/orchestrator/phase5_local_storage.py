"""Phase 5 - Local Storage and Data Protection (handbook Section 10).

Inventories the files the app ships/unpacks across all scan roots, then reads
the text-ish config/data files and scans them for plaintext secrets (API keys,
passwords, connection strings, private keys). A hit is a Detected finding; a
clean scan still lists the candidate files reviewed, so "no finding" is
evidenced, not assumed.

The 12-folder OFFPST layout has no dedicated storage folder, so this phase's
summary is written alongside Phase 4 in 05_Windows_Security.
"""

from __future__ import annotations

import json
import re
import sqlite3

from broker.registry import ToolRegistry
from broker.tool_broker import execute_tool
from config import Target

# Text-ish files worth reading for secrets. Binaries/images are skipped.
CANDIDATE_EXTS = {
    ".ini", ".cfg", ".config", ".conf", ".json", ".xml", ".yml", ".yaml",
    ".txt", ".env", ".log", ".properties", ".toml",
}
MAX_READ_BYTES = 262_144  # don't pull huge logs through the broker

# Conservative secret patterns: each needs an assignment/marker, to limit noise.
SECRET_PATTERNS = {
    "password": re.compile(r"(?i)\b(pass(word|wd)?|pwd)\b\s*[:=]\s*\S+"),
    "api_key": re.compile(r"(?i)\b(api[_-]?key|secret|access[_-]?token|token)\b\s*[:=]\s*\S+"),
    "connection_string": re.compile(r"(?i)(server|data source)=.*(password|pwd)=", re.S),
    "private_key": re.compile(r"-----BEGIN (RSA |EC |OPENSSH |)PRIVATE KEY-----"),
    "aws_key": re.compile(r"\bAKIA[0-9A-Z]{16}\b"),
}


def run(target: Target, db_conn: sqlite3.Connection, registry: ToolRegistry) -> dict:
    results: dict = {"roots": [], "candidates_reviewed": [], "findings_detected": []}

    for root in target.scan_roots:
        listing = execute_tool("list_app_files", {"app_dir": root}, db_conn, registry, target)
        files = _candidate_files(listing["stdout"])
        results["roots"].append({"path": root, "candidate_count": len(files),
                                 "tool_run_id": listing["run_id"]})

        for fpath in files:
            read = execute_tool("read_text_file", {"file_path": fpath}, db_conn, registry, target)
            content = (read.get("stdout") or "")[:MAX_READ_BYTES]
            hits = _scan_secrets(content)
            results["candidates_reviewed"].append({"file": fpath, "secret_hits": list(hits)})
            if hits:
                finding = _secret_finding(target, fpath, hits, read)
                _record_finding(db_conn, finding)
                results["findings_detected"].append(finding["finding_id"])
                print(f"[Phase 5] SECRET-LIKE content in {fpath}: {', '.join(hits)}")

    db_conn.commit()
    out_path = target.folders["windows_security"] / "phase5_local_storage_summary.json"
    out_path.write_text(json.dumps(results, indent=2), encoding="utf-8")
    print(f"[Phase 5] Reviewed {len(results['candidates_reviewed'])} file(s); "
          f"{len(results['findings_detected'])} secret finding(s). Summary: {out_path}")
    return results


def _candidate_files(listing_json: str) -> list[str]:
    """list_app_files returns Get-ChildItem JSON (object or list). Keep text-ish
    files by extension."""
    try:
        data = json.loads(listing_json) if listing_json.strip() else []
    except json.JSONDecodeError:
        return []
    if isinstance(data, dict):
        data = [data]
    out = []
    for item in data:
        full = (item.get("FullName") or "").strip()
        ext = (item.get("Extension") or "").strip().lower()
        if full and ext in CANDIDATE_EXTS:
            out.append(full)
    return out


def _scan_secrets(text: str) -> set[str]:
    return {name for name, pat in SECRET_PATTERNS.items() if pat.search(text)}


def _secret_finding(target: Target, fpath: str, hits: set[str], read: dict) -> dict:
    kinds = ", ".join(sorted(hits))
    safe_id = re.sub(r"[^A-Za-z0-9]+", "-", fpath).strip("-")[-40:]
    return {
        "finding_id": f"{target.target_id}-STORAGE-{safe_id}",
        "title": f"Plaintext secret-like content in local file ({fpath})",
        "category": "Sensitive data stored in plaintext",
        "affected_location": fpath,
        "cwe": "CWE-312",  # Cleartext Storage of Sensitive Information
        "description": (
            f"Pattern(s) [{kinds}] matched in '{fpath}', which the application "
            f"stores on the local filesystem. If these are real credentials/keys "
            f"stored unprotected, any local user reading the file obtains them. "
            f"Detected only - Phase 8 must confirm the value is a live secret, "
            f"not a placeholder/sample."
        ),
        "poc_steps": (
            f"Read the file: Get-Content \"{fpath}\" (tool_run_id={read['run_id']}; "
            f"raw: {read['raw_output_path']}). Confirm the matched value is a real secret."
        ),
    }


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
