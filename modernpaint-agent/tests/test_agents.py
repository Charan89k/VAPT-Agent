"""Validation and Reporting agents, with a fake Anthropic client (no API calls, no cost)."""

from __future__ import annotations

import json
import sqlite3
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from types import SimpleNamespace

import pytest

from db import record_detected
from evidence.evidence_writer import save_evidence
from reports import reporting_agent
from scoring import validation, validation_agent

SCHEMA = (Path(__file__).parent.parent / "schema.sql").read_text(encoding="utf-8")
VECTOR = "CVSS:4.0/AV:L/AC:L/AT:N/PR:L/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N"
NOTE = "1. Plant DLL. 2. Launch app. Expected: not loaded. Actual: loaded. Impact: code execution."


@dataclass
class _Target:
    root: Path
    project_id: str = "TLI-TEST-001"
    target_id: str = "t"
    display_name: str = "Test App"
    offpst_testbed_number: int = 2
    folders: dict = field(default_factory=dict)

    def __post_init__(self):
        self.workspace_root = self.root
        self.folders = {k: self.root / k for k in ("screenshots", "findings", "final_report")}
        for p in self.folders.values():
            p.mkdir(parents=True, exist_ok=True)


class _FakeClient:
    def __init__(self, payload, stop_reason="end_turn"):
        self.calls, self.payload, self.stop_reason = [], payload, stop_reason
        self.beta = SimpleNamespace(messages=SimpleNamespace(create=self._create))

    def _create(self, **kwargs):
        self.calls.append(kwargs)
        return SimpleNamespace(stop_reason=self.stop_reason, stop_details=None, model="claude-opus-5-5",
                               content=[SimpleNamespace(type="text", text=json.dumps(self.payload))])


def _answer(**over):
    base = {"evidence_demonstrates": True, "classification": "Confirmed", "reasoning": "Loaded.",
            "missing_evidence": "", "cvss_vector": VECTOR, "cvss_rationale": "AV:L local..."}
    return {**base, **over}


@pytest.fixture()
def env(tmp_path):
    db = sqlite3.connect(":memory:")
    db.executescript(SCHEMA)
    log = tmp_path / "run.log"
    log.write_text("RW BUILTIN\\Users", encoding="utf-8")
    db.execute("INSERT INTO tool_runs (run_id, tool_name, phase, command, start_time, raw_output_path) "
               "VALUES (7, 'accesschk_directory', 'p4', 'accesschk', '2026', ?)", (str(log),))
    record_detected(db, {"finding_id": "F", "title": "Writable dir", "category": "New category",
                         "affected_location": "C:\\x", "description": "d",
                         "poc_steps": "Re-run accesschk (tool_run_id=7)."})
    db.commit()
    yield db, _Target(tmp_path)
    db.close()


def _status(db):
    return db.execute("SELECT status FROM findings WHERE finding_id='F'").fetchone()[0]


def test_agent_proposes_but_never_changes_status(env):
    db, target = env
    client = _FakeClient(_answer())
    validation_agent.propose(db, target, "F", client, "claude-opus-5-5")
    assert _status(db) == "Detected"
    p = validation.latest_proposal(db, "F")
    assert p["classification"] == "Confirmed" and p["cvss_vector"] == VECTOR
    sent = json.dumps(client.calls[0]["messages"])
    assert "RW BUILTIN" in sent  # the cited tool run's raw output reached Claude


def test_confirmed_without_reproduction_is_downgraded(env):
    db, target = env
    validation_agent.propose(db, target, "F", _FakeClient(_answer(evidence_demonstrates=False)), "m")
    p = validation.latest_proposal(db, "F")
    assert p["classification"] == "Suspected" and p["cvss_vector"] is None


def test_malformed_vector_is_dropped(env):
    db, target = env
    validation_agent.propose(db, target, "F", _FakeClient(_answer(cvss_vector="CVSS:4.0/AV:Z")), "m")
    assert validation.latest_proposal(db, "F")["cvss_vector"] is None


def test_refusal_stores_nothing(env):
    db, target = env
    with pytest.raises(ValueError):
        validation_agent.propose(db, target, "F", _FakeClient(_answer(), stop_reason="refusal"), "m")
    assert validation.latest_proposal(db, "F") is None


def test_human_confirms_with_existing_evidence_and_proposed_vector(env):
    db, target = env
    validation_agent.propose(db, target, "F", _FakeClient(_answer()), "claude-opus-5-5")
    with pytest.raises(ValueError):  # no evidence yet
        validation.confirm(db, target, "F", "Tester", NOTE, cvss_from_proposal=True)
    shot = target.root / "shot.png"
    shot.write_bytes(b"png")
    save_evidence(db, target, "F", shot, captured_at=datetime.now(timezone.utc))
    res = validation.confirm(db, target, "F", "Tester", NOTE, cvss_from_proposal=True)
    assert _status(db) == "Reproduced" and res["score"]["base_score"] == 8.5
    rationale = db.execute("SELECT rationale FROM cvss_scores WHERE finding_id='F'").fetchone()[0]
    assert "accepted by Tester" in rationale


def test_reporting_agent_waits_for_a_human_confirmation(env):
    db, target = env
    client = _FakeClient({})
    assert reporting_agent.draft(db, target, client, "m") is None
    assert client.calls == []


def test_reporting_agent_drafts_only_confirmed_findings(env):
    db, target = env
    proof = target.root / "proof.txt"
    proof.write_text("log", encoding="utf-8")
    validation.confirm(db, target, "F", "Tester", NOTE, proof, cvss_vector=VECTOR, cvss_rationale="r")
    drafted = {"executive_summary": {k: "x" for k in ("organisation_overview", "summary_of_findings",
                                                      "key_risks", "methodology")},
               "findings": [{"finding_id": "F", "name_of_vulnerability": "DLL planting", "description": "d",
                             "poc_steps": "1.", "remediation": "Fix ACL"},
                            {"finding_id": "INVENTED", "name_of_vulnerability": "x", "description": "x",
                             "poc_steps": "x", "remediation": "x"}]}
    data = reporting_agent.draft(db, target, _FakeClient(drafted), "m")
    assert [w["finding_id"] for w in data["findings"]] == ["F"]
    assert (target.folders["final_report"] / "TLI-TEST-001_OFFPST_Report_DRAFT.pdf").exists()
