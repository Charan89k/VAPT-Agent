"""End-to-end pipeline test against a benign placeholder binary."""
import shutil
import sys
from pathlib import Path

from certin_vapt.config import Settings
from certin_vapt.scope import ScopePolicy, sha256_file
from certin_vapt.tool_registry import ToolRegistry
from certin_vapt.orchestrator import Agent
from certin_vapt.reporting import render_all

ROOT = Path(__file__).resolve().parent.parent


def _placeholder(tmp_path) -> Path:
    for c in [r"C:\Windows\System32\where.exe", r"C:\Windows\System32\cmd.exe", sys.executable]:
        if Path(c).exists():
            dst = tmp_path / "sample_target.exe"
            shutil.copy2(c, dst)
            return dst
    raise RuntimeError("no placeholder binary")


def test_full_pipeline(tmp_path):
    target = _placeholder(tmp_path)
    scope = ScopePolicy(
        name="test",
        targets=[{"path": str(target), "sha256": sha256_file(target)}],
        approvals={"auto_max_risk": "low"},
    )
    settings = Settings.load(ROOT / "config" / "settings.yaml")
    registry = ToolRegistry.load(ROOT / "config" / "tool_registry.yaml")
    agent = Agent(settings, scope, registry, tmp_path / "run")
    result = agent.assess(target)

    # recon populated
    assert result.target.type in ("native", "dotnet", "unknown")
    assert result.target.sha256
    # findings produced and every confirmed finding is scored + evidenced
    assert len(result.findings) >= 1
    for f in result.confirmed:
        assert f.cvss_vector.startswith("CVSS:4.0/")
        assert 0.0 <= f.cvss_score <= 10.0
        assert f.evidence_ids, "confirmed finding must carry evidence"
    # report renders both formats
    paths = render_all(result, settings, {"testbed": "test"}, tmp_path / "report")
    assert Path(paths["md"]).exists() and Path(paths["html"]).exists()
    agent.store.close()


def test_target_out_of_scope_raises(tmp_path):
    target = _placeholder(tmp_path)
    scope = ScopePolicy(targets=[{"path": "other.exe"}])
    settings = Settings.load(ROOT / "config" / "settings.yaml")
    registry = ToolRegistry.load(ROOT / "config" / "tool_registry.yaml")
    agent = Agent(settings, scope, registry, tmp_path / "run")
    try:
        agent.assess(target)
        assert False, "should refuse out-of-scope target"
    except PermissionError:
        pass
