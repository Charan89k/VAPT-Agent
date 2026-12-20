"""Per-run workspace: SQLite (findings/evidence/coverage/requests) plus raw
evidence files. No evidence = no completion: every finding links to files."""
from __future__ import annotations

import hashlib
import json
import re
import sqlite3
from pathlib import Path

from .models import Coverage, Evidence, Finding, now_iso

SCHEMA = """
CREATE TABLE IF NOT EXISTS findings (id TEXT PRIMARY KEY, data TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS evidence (id TEXT PRIMARY KEY, finding_id TEXT NOT NULL
    REFERENCES findings(id), data TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS coverage (n INTEGER PRIMARY KEY AUTOINCREMENT, data TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS requests (n INTEGER PRIMARY KEY AUTOINCREMENT, data TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS meta (k TEXT PRIMARY KEY, v TEXT NOT NULL);
"""


class RunStore:
    def __init__(self, run_dir: str | Path):
        self.dir = Path(run_dir)
        (self.dir / "evidence").mkdir(parents=True, exist_ok=True)
        self.db = sqlite3.connect(self.dir / "run.db")
        self.db.executescript(SCHEMA)

    # -- writes ------------------------------------------------------------
    def set_meta(self, **kv) -> None:
        for k, v in kv.items():
            self.db.execute("REPLACE INTO meta VALUES (?,?)", (k, json.dumps(v)))
        self.db.commit()

    def save_finding(self, f: Finding) -> None:
        self.db.execute("REPLACE INTO findings VALUES (?,?)", (f.id, json.dumps(f.to_dict())))
        self.db.commit()

    def attach_text(self, f: Finding, description: str, text: str, url_or_ip: str = "") -> Evidence:
        n = len(self.evidence_for(f.id)) + 1
        safe = re.sub(r"[^A-Za-z0-9_-]", "_", f.id)
        path = self.dir / "evidence" / f"{safe}_Evidence_{n:02d}.txt"
        stamp = f"Captured: {now_iso()}\n" \
                f"URL/IP: {url_or_ip or 'N/A'}\nFinding: {f.id} — {f.title}\n\n"
        path.write_text(stamp + text, encoding="utf-8")
        ev = Evidence(f.id, description, str(path.relative_to(self.dir)),
                      hashlib.sha256(path.read_bytes()).hexdigest(), url_or_ip)
        self.db.execute("INSERT INTO evidence VALUES (?,?,?)",
                        (ev.id, f.id, json.dumps(ev.to_dict())))
        self.db.commit()
        return ev

    def save_coverage(self, cov: Coverage) -> None:
        self.db.executemany("INSERT INTO coverage (data) VALUES (?)",
                            [(json.dumps(i.to_dict()),) for i in cov.items])
        self.db.commit()

    def save_requests(self, log: list[dict]) -> None:
        self.db.executemany("INSERT INTO requests (data) VALUES (?)",
                            [(json.dumps(r),) for r in log])
        self.db.commit()

    # -- reads -------------------------------------------------------------
    def meta(self) -> dict:
        return {k: json.loads(v) for k, v in self.db.execute("SELECT k, v FROM meta")}

    def findings(self) -> list[Finding]:
        out = []
        for (data,) in self.db.execute("SELECT data FROM findings"):
            out.append(Finding(**json.loads(data)))
        return out

    def finding(self, fid: str) -> Finding:
        row = self.db.execute("SELECT data FROM findings WHERE id=?", (fid,)).fetchone()
        if not row:
            raise KeyError(f"no finding {fid}")
        return Finding(**json.loads(row[0]))

    def evidence_for(self, fid: str) -> list[dict]:
        return [json.loads(d) for (d,) in
                self.db.execute("SELECT data FROM evidence WHERE finding_id=?", (fid,))]

    def coverage(self) -> list[dict]:
        return [json.loads(d) for (d,) in self.db.execute("SELECT data FROM coverage ORDER BY n")]

    def request_count(self) -> int:
        return self.db.execute("SELECT COUNT(*) FROM requests").fetchone()[0]
