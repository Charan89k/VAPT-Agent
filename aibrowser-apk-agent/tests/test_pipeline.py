"""A fresh run with no APK yields 0 Confirmed and records coverage (no fabrication)."""
from pathlib import Path

from apk_agent.config import Settings
from apk_agent.scope import ScopePolicy
from apk_agent.tool_registry import ToolRegistry
from apk_agent.orchestrator import Agent
from apk_agent.reporting import render_all, render_coverage

ROOT = Path(__file__).resolve().parent.parent


def test_run_without_apk_is_zero_confirmed(tmp_path):
    settings = Settings.load(ROOT / "config" / "settings.yaml")
    registry = ToolRegistry.load(ROOT / "config" / "tool_registry.yaml")
    scope = ScopePolicy(name="t", targets=[], approvals={"auto_max_risk": "low"})
    profile = {"name": "t", "apk": {"path": ""}, "dynamic": {"adb_serial": ""},
               "workspace_dirs": [str(tmp_path)]}
    agent = Agent(settings, scope, registry, tmp_path / "run", workspace_dirs=[str(tmp_path)])
    result = agent.assess(profile)
    assert len(result.confirmed) == 0
    assert len(result.coverage.items) > 0
    paths = render_all(result, settings, {"testbed": "t"}, tmp_path / "rep")
    cov = render_coverage(result.coverage, {"testbed": "t"}, tmp_path / "rep")
    assert Path(paths["md"]).exists() and Path(cov).exists()
    agent.store.close()
