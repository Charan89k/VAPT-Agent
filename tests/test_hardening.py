"""Stage A safety-rail tests (PRODUCTION_HARDENING): the gates and secret redaction.

These are the hardest-tested rails: approval gate, scope gate, technology condition,
startup validation, and that no log line can carry a secret."""

from __future__ import annotations

import logging
import sqlite3
from pathlib import Path
from types import SimpleNamespace

import pytest

import config
from broker.registry import ToolRegistry, validate_params
from broker.tool_broker import ApprovalRequired, ScopeViolation, execute_tool
from config import ConfigError, validate_target
from logging_setup import JsonFormatter, redact

SCHEMA = (Path(__file__).parent.parent / "schema.sql").read_text(encoding="utf-8")
REG = ToolRegistry()


def _target(tmp_path, **over):
    base = dict(target_id="t", display_name="T", exe_path=str(tmp_path / "app.exe"),
                app_dir=str(tmp_path), exe_name="app.exe", technology="native",
                authorised_testbed_ips=[], workspace_root=tmp_path,
                folders={"tool_outputs": tmp_path})
    base.update(over)
    return SimpleNamespace(**base)


@pytest.fixture()
def db():
    c = sqlite3.connect(":memory:"); c.executescript(SCHEMA); yield c; c.close()


# --- approval gate ---
def test_approval_gated_tool_raises_when_not_approved(db, tmp_path):
    with pytest.raises(ApprovalRequired):
        execute_tool("procmon_start_capture", {"pml_path": "C:\\x.pml"}, db, REG, _target(tmp_path))


# --- scope gate ---
def test_scope_violation_for_unauthorised_ip(db, tmp_path):
    t = _target(tmp_path, authorised_testbed_ips=["10.0.0.5"])
    with pytest.raises(ScopeViolation):
        execute_tool("nmap_authorised_scan", {"port": "80", "authorised_testbed_ip": "8.8.8.8"},
                     db, REG, t, approved=True)

def test_scope_violation_when_no_ips_configured(db, tmp_path):
    with pytest.raises(ScopeViolation):
        execute_tool("nmap_authorised_scan", {"port": "80", "authorised_testbed_ip": "10.0.0.5"},
                     db, REG, _target(tmp_path), approved=True)


# --- technology condition ---
def test_condition_mismatch_refused(db, tmp_path):
    t = _target(tmp_path, technology="native")
    with pytest.raises(ValueError):  # ilspy requires .NET
        execute_tool("ilspy_decompile", {"exe_path": "C:\\a.exe", "output_dir": "C:\\o"},
                     db, REG, t)


# --- param validation ---
def test_validate_params_rejects_missing_and_extra():
    tool = REG.get("get_file_hash")
    with pytest.raises(ValueError):
        validate_params(tool, {})
    with pytest.raises(ValueError):
        validate_params(tool, {"exe_path": "C:\\a", "surprise": "x"})


# --- startup validation ---
def test_validate_target_raises_on_missing_paths(tmp_path):
    with pytest.raises(ConfigError):
        validate_target(_target(tmp_path, exe_path=str(tmp_path / "nope.exe")))

def test_validate_target_requires_api_key(tmp_path, monkeypatch):
    monkeypatch.delenv("ANTHROPIC_API_KEY", raising=False)
    monkeypatch.delenv("ANTHROPIC_AUTH_TOKEN", raising=False)
    (tmp_path / "app.exe").write_text("x")
    with pytest.raises(ConfigError):
        validate_target(_target(tmp_path), require_api_key=True)

def test_validate_target_warns_on_empty_scope(tmp_path):
    (tmp_path / "app.exe").write_text("x")
    warns = validate_target(_target(tmp_path), REG)
    assert any("authorised_testbed_ips" in w for w in warns)


# --- secret redaction (a log line must never carry a secret) ---
def test_redact_scrubs_api_key(monkeypatch):
    monkeypatch.setenv("ANTHROPIC_API_KEY", "sk-ant-SECRETVALUE1234567890")
    out = redact("key is sk-ant-SECRETVALUE1234567890 here")
    assert "SECRETVALUE" not in out and "***REDACTED***" in out

def test_json_formatter_redacts_message_and_fields(monkeypatch):
    monkeypatch.setenv("ANTHROPIC_API_KEY", "sk-ant-abcd1234efgh5678ijkl")
    rec = logging.LogRecord("t", logging.INFO, __file__, 1,
                            "using sk-ant-abcd1234efgh5678ijkl", None, None)
    rec.password = "hunter2pass"
    line = JsonFormatter().format(rec)
    assert "abcd1234" not in line and "hunter2pass" not in line
    assert "***REDACTED***" in line


# --- Stage B/C: audit log is append-only and never anonymous ---
def test_audit_log_append_only_and_named(db):
    from db import record_audit
    record_audit(db, actor="Tester", action="approve", target_id="t", detail={"approval_id": 1})
    row = db.execute("SELECT actor, action, detail FROM audit_log").fetchone()
    assert row[0] == "Tester" and row[1] == "approve" and "approval_id" in row[2]
    with pytest.raises(Exception):   # anonymous audit refused
        record_audit(db, actor="  ", action="approve")
    aid = db.execute("SELECT audit_id FROM audit_log").fetchone()[0]
    with pytest.raises(Exception):   # immutable: no UPDATE
        db.execute("UPDATE audit_log SET actor='x' WHERE audit_id=?", (aid,)); db.commit()
    with pytest.raises(Exception):   # immutable: no DELETE
        db.execute("DELETE FROM audit_log WHERE audit_id=?", (aid,)); db.commit()
