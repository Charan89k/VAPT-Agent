"""Evidence writer: enforces the handbook's naming convention and the
mandatory N/A screenshot rule for local-only findings. Writes both the
physical file AND the `evidence` DB row - never just one or the other.

Target-agnostic: naming prefix and destination folder come from the
`target` (config.Target) passed in, so this works unmodified for any
future target (e.g. Testbed 1 "AI Browser").
"""

from __future__ import annotations

import hashlib
import shutil
import sqlite3
from datetime import datetime
from pathlib import Path

from config import LOCAL_FINDING_NOTICE, Target


def _free_evidence_path(db_conn: sqlite3.Connection, target: Target, suffix: str) -> Path:
    """Next <project>_Evidence_NN path. NN is project-wide (the name has no
    finding id), and an existing file is never reused, so nothing is overwritten."""
    seq = db_conn.execute("SELECT COUNT(*) FROM evidence").fetchone()[0] + 1
    dest_dir = target.folders["screenshots"]
    while (path := dest_dir / f"{target.project_id}_Evidence_{seq:02d}{suffix}").exists():
        seq += 1
    return path


def _sha256(path: Path) -> str:
    h = hashlib.sha256()
    h.update(path.read_bytes())
    return h.hexdigest()


def save_evidence(
    db_conn: sqlite3.Connection,
    target: Target,
    finding_id: str,
    source_file: Path,
    captured_at: datetime | None = None,
    url_or_ip: str | None = None,
    description: str = "",
    tool_run_id: int | None = None,
) -> dict:
    """Copy source_file into <target>/09_POC_Screenshots/ with the mandatory
    naming convention (<target.project_id>_Evidence_NN.ext), record it in
    the evidence table, and return the row's info.

    captured_at: the EXACT date/time shown in the screenshot itself - do not
    pass datetime.now() unless that genuinely matches what's on screen. Per
    the handbook, a screenshot without a visible exact timestamp is not
    counted by CERT-In, so this is mandatory, not best-effort.

    url_or_ip: pass the real URL/IP if the finding involves one. For a local
    Windows-only finding (the common case for a desktop app), leave this
    None and the mandatory fallback text is used automatically - never
    invent a URL or IP.
    """
    if captured_at is None:
        raise ValueError(
            "captured_at is mandatory - it must be the exact timestamp visible "
            "in the screenshot, per the OFFPST evidence requirements."
        )

    source_file = Path(source_file)
    target.folders["screenshots"].mkdir(parents=True, exist_ok=True)
    dest_path = _free_evidence_path(db_conn, target, source_file.suffix or ".png")
    file_name = dest_path.name

    shutil.copy2(source_file, dest_path)
    file_hash = _sha256(dest_path)

    final_url_or_ip = url_or_ip if url_or_ip else LOCAL_FINDING_NOTICE

    cur = db_conn.execute(
        "INSERT INTO evidence "
        "(finding_id, tool_run_id, file_path, file_name, file_hash, captured_at, url_or_ip, description) "
        "VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
        (
            finding_id,
            tool_run_id,
            str(dest_path),
            file_name,
            file_hash,
            captured_at.isoformat(),
            final_url_or_ip,
            description,
        ),
    )
    db_conn.commit()

    return {
        "evidence_id": cur.lastrowid,
        "file_name": file_name,
        "file_path": str(dest_path),
        "file_hash": file_hash,
        "url_or_ip": final_url_or_ip,
    }
