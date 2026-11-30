"""Phase 8 human validation: confirm needs a named human + evidence, never self-confirms."""

from __future__ import annotations

import sqlite3
from dataclasses import dataclass, field
from pathlib import Path

import pytest

from scoring import phase8_validation as p8
from scoring import validation

SCHEMA = (Path(__file__).parent.parent / "schema.sql").read_text(encoding="utf-8")
ACL = "Insecure file permissions / binary planting"
NOTE = "Steps to reproduce. Expected: write denied. Actual: write allowed. Impact: documented."


@dataclass
class _Target:
    root: Path
    project_id: str = "TLI-TEST-001"
    folders: dict = field(default_factory=dict)

    def __post_init__(self):
        self.folders = {"screenshots": self.root / "09", "findings": self.root / "08"}
        for p in self.folders.values():
            p.mkdir(parents=True, exist_ok=True)


@pytest.fixture()
def env(tmp_path):
    conn = sqlite3.connect(":memory:")
    conn.executescript(SCHEMA)
    for fid, cat in (("F-ACL", ACL), ("F-NOPROFILE", "Something new")):
        conn.execute("INSERT INTO findings (finding_id, title, category) VALUES (?, ?, ?)", (fid, fid, cat))
    conn.commit()
    proof = tmp_path / "proof.png"
    proof.write_bytes(b"png")
    yield conn, _Target(tmp_path), proof
    conn.close()


def _status(conn, fid):
    return conn.execute("SELECT status FROM findings WHERE finding_id=?", (fid,)).fetchone()[0]


def _count(conn, table, fid):
    return conn.execute(f"SELECT COUNT(*) FROM {table} WHERE finding_id=?", (fid,)).fetchone()[0]


def test_phase8_run_never_self_confirms(env):
    conn, target, _ = env
    res = p8.run(target, conn, registry=None)
    assert set(res["needs_review"]) == {"F-ACL", "F-NOPROFILE"} and res["confirmed"] == []
    assert _status(conn, "F-ACL") == "Detected" and _count(conn, "cvss_scores", "F-ACL") == 0


def test_confirm_requires_reviewer_and_evidence(env):
    conn, target, proof = env
    with pytest.raises(ValueError):
        validation.confirm(conn, target, "F-ACL", "  ", NOTE, proof)
    with pytest.raises(ValueError):
        validation.confirm(conn, target, "F-ACL", "Tester", NOTE, proof.parent / "missing.png")
    assert _status(conn, "F-ACL") == "Detected" and _count(conn, "evidence", "F-ACL") == 0


def test_confirm_without_justified_vector_writes_nothing(env):
    conn, target, proof = env
    with pytest.raises(ValueError):
        validation.confirm(conn, target, "F-NOPROFILE", "Tester", NOTE, proof)
    with pytest.raises(ValueError):  # vector but no rationale
        validation.confirm(conn, target, "F-NOPROFILE", "Tester", NOTE, proof,
                           cvss_vector="CVSS:4.0/AV:L/AC:L/AT:N/PR:L/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N")
    assert _status(conn, "F-NOPROFILE") == "Detected" and _count(conn, "evidence", "F-NOPROFILE") == 0


def test_confirm_marks_reproduced_scores_and_links_evidence(env):
    conn, target, proof = env
    res = validation.confirm(conn, target, "F-ACL", "Tester", NOTE, proof)
    assert _status(conn, "F-ACL") == "Reproduced"
    assert res["score"]["base_score"] == 8.5 and res["score"]["severity"] == "High"
    assert _count(conn, "evidence", "F-ACL") == 1
    assert conn.execute("SELECT reviewer FROM findings WHERE finding_id='F-ACL'").fetchone()[0] == "Tester"
    assert p8.run(target, conn, registry=None)["confirmed"] == ["F-ACL"]


def test_reject_is_final_and_needs_reason(env):
    conn, target, proof = env
    with pytest.raises(ValueError):
        validation.reject(conn, "F-ACL", "Tester", " ")
    validation.reject(conn, "F-ACL", "Tester", "Not a real boundary crossing")
    assert _status(conn, "F-ACL") == "False positive"
    with pytest.raises(ValueError):
        validation.confirm(conn, target, "F-ACL", "Tester", NOTE, proof)
