"""Dynamic analyzer: drives adb/Frida when an emulator is configured, and
degrades to coverage (no crash, no fabricated findings) when adb is absent."""
from pathlib import Path

from apk_agent.models import Target
from apk_agent.coverage import Coverage
from apk_agent.db import Store
from apk_agent.evidence import EvidenceEngine
from apk_agent.scope import ScopePolicy
from apk_agent.tool_registry import ToolRegistry
from apk_agent.broker import Broker
from apk_agent.analyzers.base import AnalyzerContext
from apk_agent.analyzers import dynamic

ROOT = Path(__file__).resolve().parent.parent


def _ctx(tmp_path, profile):
    reg = ToolRegistry.load(ROOT / "config" / "tool_registry.yaml")
    scope = ScopePolicy(name="t", targets=[], approvals={"auto_max_risk": "low"})
    store = Store(tmp_path / "f.db")
    brk = Broker(reg, scope, tmp_path, approval_fn=lambda tool, gate, argv: tool.name in ("adb", "frida"), store=store)
    t = Target(path="x.apk", name="x.apk", type="android",
               recon={"package": "com.example.ai", "main_activity": "com.example.ai.Main",
                      "exported_components": []})
    ctx = AnalyzerContext(profile=profile, broker=brk, scope=scope,
                          evidence=EvidenceEngine(tmp_path, store=store), coverage=Coverage(),
                          apk_target=t, workspace_dirs=[str(tmp_path)], store=store)
    return ctx, store


def test_no_emulator_configured_blocks(tmp_path):
    ctx, store = _ctx(tmp_path, {"dynamic": {"adb_serial": ""}, "apk": {}})
    findings = dynamic.analyze(ctx)
    assert findings == []
    assert ctx.coverage.summary().get("blocked", 0) > 0
    store.close()


def test_emulator_configured_but_adb_absent_degrades(tmp_path):
    # adb is not installed in CI -> broker 'skipped' -> coverage, never a crash/fabrication
    ctx, store = _ctx(tmp_path, {"dynamic": {"adb_serial": "emulator-5554"}, "apk": {}})
    findings = dynamic.analyze(ctx)
    assert findings == []
    assert ctx.coverage.summary().get("blocked", 0) > 0
    store.close()
