"""Scope authorization — including the BUG-5 fix (no basename-only authorization)."""
import os
import tempfile

from aib_agent.scope import ScopePolicy, sha256_file
from aib_agent.broker import _render


def _tmp(content=b"x"):
    fd, p = tempfile.mkstemp(suffix=".exe"); os.write(fd, content); os.close(fd)
    return p


def test_exact_path_with_matching_hash_allowed():
    p = _tmp()
    sp = ScopePolicy(targets=[{"path": p, "sha256": sha256_file(p)}])
    assert sp.authorize_target(p).allowed is True
    os.unlink(p)


def test_hash_mismatch_denied():
    p = _tmp()
    sp = ScopePolicy(targets=[{"path": p, "sha256": "deadbeef"}])
    assert sp.authorize_target(p).allowed is False
    os.unlink(p)


def test_basename_match_without_hash_denied():
    # same filename, different directory, scope entry has NO hash -> must be denied
    a = _tmp(); import shutil, tempfile
    d = tempfile.mkdtemp()
    b = os.path.join(d, os.path.basename(a))
    shutil.copy2(a, b)
    sp = ScopePolicy(targets=[{"path": a, "sha256": None}])  # authorizes 'a' only, no hash
    assert sp.authorize_target(b).allowed is False           # 'b' (same name) NOT authorized
    os.unlink(a); os.unlink(b)


def test_basename_match_with_hash_allowed():
    a = _tmp(); import shutil, tempfile
    d = tempfile.mkdtemp()
    b = os.path.join(d, os.path.basename(a))
    shutil.copy2(a, b)
    sp = ScopePolicy(targets=[{"path": a, "sha256": sha256_file(a)}])
    assert sp.authorize_target(b).allowed is True            # same name + same hash -> ok
    os.unlink(a); os.unlink(b)


def test_broker_rejects_shell_metacharacters():
    try:
        _render(["tool", "{a}"], {"a": "x; rm -rf /"})
        assert False
    except ValueError:
        pass
