"""Manifest analyzer finds the expected issues from recon facts, all Detected."""
from apk_agent.models import Target
from apk_agent.coverage import Coverage
from apk_agent.db import Store
from apk_agent.evidence import EvidenceEngine
from apk_agent.analyzers.base import AnalyzerContext
from apk_agent.analyzers import manifest_analysis


def _ctx(tmp_path, recon):
    t = Target(path="x.apk", name="x.apk", sha256="d", type="android", recon=recon)
    store = Store(tmp_path / "f.db")
    ev = EvidenceEngine(tmp_path, store=store)
    return AnalyzerContext(profile={}, broker=None, scope=None, evidence=ev,
                           coverage=Coverage(), apk_target=t, workspace_dirs=[str(tmp_path)],
                           store=store), store


def test_insecure_manifest_flags(tmp_path):
    recon = {
        "package": "com.example.ai", "version_name": "3.0.0",
        "min_sdk": "23", "target_sdk": "26",
        "signed": {"v1": True, "v2": False, "v3": False},
        "permissions": ["android.permission.INTERNET"],
        "app_flags": {"debuggable": "true", "allowBackup": "true",
                      "usesCleartextTraffic": "true", "networkSecurityConfig": None},
        "exported_components": [{"type": "activity", "name": "com.example.ai.Main",
                                 "exported": "true", "intent_filter": True, "permission": None}],
    }
    ctx, store = _ctx(tmp_path, recon)
    findings = manifest_analysis.analyze(ctx)
    titles = " | ".join(f.title for f in findings)
    assert "debuggable" in titles
    assert "backup" in titles.lower()
    assert "Cleartext" in titles
    assert "v1 scheme only" in titles
    assert "Exported components" in titles
    for f in findings:                       # automated output must stay Detected
        assert f.confidence == "Detected"
    store.close()


def test_clean_manifest_few_or_no_flags(tmp_path):
    recon = {
        "package": "com.example.ai", "version_name": "3.0.0",
        "min_sdk": "29", "target_sdk": "34",
        "signed": {"v1": True, "v2": True, "v3": True},
        "permissions": [], "app_flags": {"debuggable": "false", "allowBackup": "false",
                                          "usesCleartextTraffic": "false", "networkSecurityConfig": "@xml/nsc"},
        "exported_components": [],
    }
    ctx, store = _ctx(tmp_path, recon)
    findings = manifest_analysis.analyze(ctx)
    assert all(f.confidence == "Detected" for f in findings)
    # a hardened manifest should not raise the insecure flags
    assert not any("debuggable" in f.title for f in findings)
    store.close()
