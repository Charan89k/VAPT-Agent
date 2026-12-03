"""The agent's own workspace must never be reportable as a finding."""
from aib_agent.analyzers.base import AnalyzerContext


def _ctx(workspace):
    return AnalyzerContext(profile={}, broker=None, scope=None, evidence=None,
                           coverage=None, workspace_dirs=[workspace])


def test_agent_owned_dir_detected(tmp_path):
    ctx = _ctx(str(tmp_path))
    sub = tmp_path / "run" / "target"
    sub.mkdir(parents=True)
    assert ctx.is_agent_owned(str(sub)) is True
    assert ctx.is_agent_owned(str(tmp_path)) is True


def test_real_install_path_not_agent_owned(tmp_path):
    ctx = _ctx(str(tmp_path / "workspace"))
    assert ctx.is_agent_owned(r"C:\Program Files\AIBrowser") is False
