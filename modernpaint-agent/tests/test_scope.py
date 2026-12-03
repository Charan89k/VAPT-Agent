"""Scope / authorization + broker safety tests."""
import os
import tempfile

from certin_vapt.scope import ScopePolicy, sha256_file
from certin_vapt.broker import _render


def _tmpfile(content=b"hello"):
    fd, path = tempfile.mkstemp(suffix=".exe")
    os.write(fd, content)
    os.close(fd)
    return path


def test_target_hash_mismatch_denied():
    p = _tmpfile()
    sp = ScopePolicy(targets=[{"path": p, "sha256": "deadbeef"}])
    assert sp.authorize_target(p).allowed is False
    os.unlink(p)


def test_target_hash_match_allowed():
    p = _tmpfile()
    sp = ScopePolicy(targets=[{"path": p, "sha256": sha256_file(p)}])
    assert sp.authorize_target(p).allowed is True
    os.unlink(p)


def test_out_of_scope_target_denied():
    sp = ScopePolicy(targets=[{"path": "allowed.exe", "sha256": None}])
    assert sp.authorize_target("something_else.exe").allowed is False


def test_broker_rejects_shell_metacharacters():
    try:
        _render(["tool", "{arg}"], {"arg": "x; rm -rf /"})
        assert False, "should have refused shell metacharacters"
    except ValueError:
        pass


def test_gate_escalates_admin_to_manual():
    sp = ScopePolicy(approvals={"auto_max_risk": "low"})
    d = sp.gate_for("low", "admin", "auto")
    assert d.gate == "manual" and d.requires_approval
