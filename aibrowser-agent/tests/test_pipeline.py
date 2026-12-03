"""End-to-end: a fresh run yields 0 Confirmed and populates coverage, never
fabricating findings about absent binaries/server, and never flagging self dirs."""
import shutil
import sys
from pathlib import Path

from aib_agent.config import Settings
from aib_agent.scope import ScopePolicy, sha256_file
from aib_agent.tool_registry import ToolRegistry
from aib_agent.orchestrator import Agent
from aib_agent.reporting import render_all, render_coverage

ROOT = Path(__file__).resolve().parent.parent


def _settings(): return Settings.load(ROOT / "config" / "settings.yaml")
def _registry(): return ToolRegistry.load(ROOT / "config" / "tool_registry.yaml")


def test_run_without_binaries_is_zero_confirmed(tmp_path):
    profile = {"name": "Testbed 1 - AI Browser",
               "components": {"desktop_exe": {"path": ""}, "search_server": {"path": ""}},
               "server": {"base_url": ""}, "workspace_dirs": [str(tmp_path)]}
    scope = ScopePolicy(name="t", targets=[], hosts=["127.0.0.1", "localhost"],
                        approvals={"auto_max_risk": "low"})
    agent = Agent(_settings(), scope, _registry(), tmp_path / "run",
                  workspace_dirs=[str(tmp_path)])
    result = agent.assess(profile)
    assert len(result.confirmed) == 0          # fresh run => 0 confirmed
    assert len(result.coverage.items) > 0      # coverage recorded
    # reports render
    paths = render_all(result, _settings(), {"testbed": "t"}, tmp_path / "rep")
    cov = render_coverage(result.coverage, {"testbed": "t"}, tmp_path / "rep")
    assert Path(paths["md"]).exists() and Path(cov).exists()
    agent.store.close()


def test_desktop_static_runs_and_stays_detected(tmp_path):
    # use a benign placeholder exe as the "desktop" binary
    src = next((Path(c) for c in [r"C:\Windows\System32\where.exe",
                                  r"C:\Windows\System32\cmd.exe", sys.executable]
                if Path(c).exists()), None)
    assert src is not None
    exe = tmp_path / "desktop.exe"
    shutil.copy2(src, exe)
    profile = {"name": "t",
               "components": {"desktop_exe": {"path": str(exe), "install_path": ""},
                              "search_server": {"path": ""}},
               "server": {"base_url": ""}, "workspace_dirs": [str(tmp_path)]}
    scope = ScopePolicy(name="t", targets=[{"path": str(exe), "sha256": sha256_file(exe)}],
                        hosts=["127.0.0.1"], approvals={"auto_max_risk": "low"})
    agent = Agent(_settings(), scope, _registry(), tmp_path / "run",
                  workspace_dirs=[str(tmp_path)])
    result = agent.assess(profile)
    # every finding stays Detected (no auto-promotion)
    for f in result.findings:
        assert f.confidence == "Detected"
    # no directory-class finding points at the agent-owned dir (self-dir guard)
    for f in result.findings:
        if f.category == "filesystem" or f.cwe in {"CWE-276", "CWE-427"}:
            assert str(tmp_path).replace("\\", "/") not in (f.path_port_url or "").replace("\\", "/")
    assert len(result.confirmed) == 0
    agent.store.close()
