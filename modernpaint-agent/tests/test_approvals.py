"""Approvals queue: the gate's safety rules (named, single-use, exact-params)."""

from __future__ import annotations

import sqlite3
from pathlib import Path

import pytest

from broker import approvals

SCHEMA = (Path(__file__).parent.parent / "schema.sql").read_text(encoding="utf-8")
PARAMS = {"pml_path": r"C:\x\capture.pml"}


@pytest.fixture()
def db():
    conn = sqlite3.connect(":memory:")
    conn.executescript(SCHEMA)
    yield conn
    conn.close()


def _run_row(db) -> int:
    return db.execute(
        "INSERT INTO tool_runs (tool_name, phase, command, start_time) VALUES ('t','p','c','now')"
    ).lastrowid


def test_enqueue_reuses_pending_row(db):
    a = approvals.enqueue(db, "procmon_start_capture", PARAMS, "phase_3_dynamic")
    b = approvals.enqueue(db, "procmon_start_capture", dict(PARAMS), "phase_3_dynamic")
    assert a == b and len(approvals.list_pending(db)) == 1


def test_pending_or_denied_never_counts_as_approved(db):
    aid = approvals.enqueue(db, "procmon_start_capture", PARAMS, None)
    assert approvals.take_approved(db, "procmon_start_capture", PARAMS) is None
    approvals.decide(db, aid, approve=False, decided_by="Tester")
    assert approvals.take_approved(db, "procmon_start_capture", PARAMS) is None


def test_decision_must_name_a_human(db):
    aid = approvals.enqueue(db, "procmon_start_capture", PARAMS, None)
    with pytest.raises(ValueError):
        approvals.decide(db, aid, approve=True, decided_by="  ")


def test_approval_is_single_use_and_exact_params(db):
    aid = approvals.enqueue(db, "procmon_start_capture", PARAMS, None)
    approvals.decide(db, aid, approve=True, decided_by="Tester")
    assert approvals.take_approved(db, "procmon_start_capture", {"pml_path": r"C:\other.pml"}) is None
    assert approvals.take_approved(db, "procmon_start_capture", PARAMS) == aid
    approvals.mark_used(db, aid, _run_row(db))
    assert approvals.take_approved(db, "procmon_start_capture", PARAMS) is None


def test_cannot_decide_twice(db):
    aid = approvals.enqueue(db, "procmon_start_capture", PARAMS, None)
    approvals.decide(db, aid, approve=True, decided_by="Tester")
    with pytest.raises(ValueError):
        approvals.decide(db, aid, approve=False, decided_by="Tester")
