"""Read-only console API (api/console.py) with a temp-file DB and fastapi TestClient."""

from __future__ import annotations

import sqlite3
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from api.console import create_app
from broker.approvals import enqueue
from db import record_detected

SCHEMA = (Path(__file__).parent.parent / "schema.sql").read_text(encoding="utf-8")


@pytest.fixture()
def client(tmp_path):
    dbfile = tmp_path / "t.db"
    seed = sqlite3.connect(dbfile)
    seed.executescript(SCHEMA)
    seed.execute("INSERT INTO tool_runs (run_id, tool_name, phase, command, start_time) "
                 "VALUES (1,'accesschk_directory','p4','x','2026-11-29T00:00:00')")
    record_detected(seed, {"finding_id": "x-DLL-HIJACK", "title": "DLL hijack",
                           "category": "Insecure library loading", "cwe": "CWE-427",
                           "affected_location": "C:\\x", "description": "d", "poc_steps": "p"})
    enqueue(seed, "procmon_start_capture", {"pml_path": "C:\\x.pml"}, "phase_3_dynamic")
    seed.commit(); seed.close()
    return TestClient(create_app(lambda: sqlite3.connect(dbfile)))


def test_status_and_findings(client):
    s = client.get("/api/status").json()
    assert s["findings_total"] == 1 and s["findings_by_status"]["Detected"] == 1
    assert s["approvals_pending"] == 1 and s["tool_runs"] == 1
    fs = client.get("/api/findings").json()
    assert fs[0]["finding_id"] == "x-DLL-HIJACK" and fs[0]["cwe"] == "CWE-427"


def test_finding_detail_and_404(client):
    d = client.get("/api/findings/x-DLL-HIJACK").json()
    assert d["finding"]["title"] == "DLL hijack" and d["proposals"] == []
    assert client.get("/api/findings/nope").status_code == 404


def test_approval_requires_reviewer_then_approves(client):
    assert client.post("/api/approvals/1/approve", json={"reviewer": "  "}).status_code == 400
    r = client.post("/api/approvals/1/approve", json={"reviewer": "Tester"})
    assert r.status_code == 200 and r.json()["status"] == "Approved"
    # unknown / already-decided id -> 400, not a 500
    assert client.post("/api/approvals/1/deny", json={"reviewer": "Tester"}).status_code == 400
    assert client.get("/api/approvals/pending").json() == []
