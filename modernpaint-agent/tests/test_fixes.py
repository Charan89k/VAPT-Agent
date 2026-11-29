"""Regression tests for audit fixes 1-5 (data loss, evidence names, injection, Phase 3 capture)."""

from __future__ import annotations

import sqlite3
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path

import pytest

from broker.registry import ToolDef, validate_params
from db import record_detected
from evidence.evidence_writer import save_evidence
from orchestrator import phase3_dynamic as p3
from scoring import validation

SCHEMA = (Path(__file__).parent.parent / "schema.sql").read_text(encoding="utf-8")
NOTE = "Steps. Expected: denied. Actual: allowed. Impact: code execution."
ACL = "Insecure file permissions / binary planting"


@dataclass
class _Target:
    root: Path
    project_id: str = "TLI-TEST-001"
    target_id: str = "t"
    exe_path: str = r"C:\App\App.exe"
    exe_name: str = "App"
    folders: dict = field(default_factory=dict)

    def __post_init__(self):
        self.workspace_root = self.root
        self.folders = {k: self.root / k for k in ("screenshots", "findings", "dynamic")}
        for p in self.folders.values():
            p.mkdir(parents=True, exist_ok=True)


@pytest.fixture()
def db():
    conn = sqlite3.connect(":memory:")
    conn.executescript(SCHEMA)
    yield conn
    conn.close()


def _finding(fid, cat=ACL):
    return {"finding_id": fid, "title": fid, "category": cat, "affected_location": "C:\\x",
            "description": "d", "poc_steps": "p"}


def test_rerun_does_not_erase_a_human_confirmation(db, tmp_path):  # fix 1
    target, proof = _Target(tmp_path), tmp_path / "proof.png"
    proof.write_bytes(b"png")
    record_detected(db, _finding("F"))
    validation.confirm(db, target, "F", "Tester", NOTE, proof)
    record_detected(db, {**_finding("F"), "title": "rescanned"})  # a phase re-run
    row = db.execute("SELECT status, reviewer, title FROM findings WHERE finding_id='F'").fetchone()
    assert row == ("Reproduced", "Tester", "F")
    assert db.execute("SELECT COUNT(*) FROM evidence").fetchone()[0] == 1
    assert db.execute("SELECT COUNT(*) FROM cvss_scores").fetchone()[0] == 1


def test_rerun_still_refreshes_a_detected_finding(db):
    record_detected(db, _finding("F"))
    record_detected(db, {**_finding("F"), "title": "updated"})
    assert db.execute("SELECT title FROM findings").fetchone()[0] == "updated"


def test_evidence_names_never_collide_across_findings(db, tmp_path):  # fix 2
    target, src = _Target(tmp_path), tmp_path / "shot.png"
    src.write_bytes(b"png")
    for fid in ("A", "B"):
        record_detected(db, _finding(fid))
    now = datetime.now(timezone.utc)
    a = save_evidence(db, target, "A", src, captured_at=now)
    b = save_evidence(db, target, "B", src, captured_at=now)
    assert a["file_name"] != b["file_name"]
    assert Path(a["file_path"]).exists() and Path(b["file_path"]).exists()


@pytest.mark.parametrize("value", ["a'; calc; '.txt", 'x"y', "a & b", "%PATH%", "x;y", "a\nb"])
def test_shell_metacharacters_are_refused(value):  # fix 3
    tool = ToolDef(name="read_text_file", phase="p", description="", os="windows", risk="low",
                   command_template="Get-Content -Path '{file_path}'", params=["file_path"],
                   approval=False, timeout_seconds=1, output_format="text")
    with pytest.raises(ValueError):
        validate_params(tool, {"file_path": value})
    validate_params(tool, {"file_path": r"C:\Program Files\App\settings.json"})  # normal path still fine


def _fake_tools(monkeypatch, start_exit=0, case_error=None):
    calls = []

    def fake(name, params, db_conn, registry, target, approved=False):
        calls.append(name)
        if name == "run_dynamic_test_case" and case_error:
            raise case_error
        return {"run_id": len(calls), "exit_code": start_exit if name == "procmon_start_capture" else 0,
                "stdout": '{"observed": "accepted"}', "raw_output_path": "raw.log"}

    monkeypatch.setattr(p3, "execute_tool", fake)
    return calls


def test_phase3_blocks_when_procmon_does_not_start(db, tmp_path, monkeypatch):  # fix 5
    calls = _fake_tools(monkeypatch, start_exit=1)
    res = p3.run(_Target(tmp_path), db, registry=None, approved=True)
    assert "blocked" in res["procmon"] and res["test_cases"] == []
    assert calls == ["procmon_start_capture"]


def test_phase3_always_stops_procmon(db, tmp_path, monkeypatch):
    calls = _fake_tools(monkeypatch, case_error=KeyboardInterrupt())
    with pytest.raises(KeyboardInterrupt):
        p3.run(_Target(tmp_path), db, registry=None, approved=True)
    assert calls[-1] == "procmon_stop_and_export"


def test_phase3_missing_csv_is_reported_not_clean(db, tmp_path, monkeypatch):
    _fake_tools(monkeypatch)
    res = p3.run(_Target(tmp_path), db, registry=None, approved=True)
    assert "blocked" in res["procmon"] and res["procmon"]["suspicious_events"] == []


# --- procmon_dll_search: user-writable + process filter (scripts/procmon_dll_search.py) ---

def test_dll_search_flags_user_writable_and_filters_process(tmp_path, monkeypatch):
    import csv as _csv
    from scripts import procmon_dll_search as pds
    monkeypatch.setenv("LOCALAPPDATA", str(tmp_path / "AppData" / "Local"))
    writable = tmp_path / "AppData" / "Local" / "App" / "runtime"
    csvp = tmp_path / "pm.csv"
    with open(csvp, "w", newline="") as f:
        w = _csv.writer(f)
        w.writerow(["Operation", "Path", "Result", "Process Name"])
        w.writerow(["Load Image", str(writable / "UxTheme.dll"), "NAME NOT FOUND", "ModernPaint.exe"])
        w.writerow(["Load Image", str(writable / "other.dll"), "NAME NOT FOUND", "python.exe"])  # noise
        w.writerow(["CreateFile", "C:\\Windows\\System32\\real.dll", "SUCCESS", "ModernPaint.exe"])
    # process filter keeps only ModernPaint's own miss, and it is user-writable -> plantable
    res = pds.scan(str(csvp), "C:\\nonexistent", process="ModernPaint.exe")
    assert res["plantable_count"] == 1
    assert res["plantable"][0]["user_writable"] is True
    assert "UxTheme.dll" in res["plantable"][0]["path"]
    # without the filter, the python.exe noise row is also counted
    res_all = pds.scan(str(csvp), "C:\\nonexistent")
    assert res_all["plantable_count"] == 2
