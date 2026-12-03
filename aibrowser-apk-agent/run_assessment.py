"""AI Browser APK assessment entrypoint (static Phase 1 + planned dynamic).

Auto-detects the extracted APK, runs the agent (Detected-only), and writes the
DRAFT CERT-In report + coverage report. Safe to run before an emulator exists:
dynamic areas become coverage records, never fabricated findings.

  python run_assessment.py
"""
from __future__ import annotations

import sys
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parent
sys.path.insert(0, str(ROOT))

from apk_agent.config import Settings, claude_available       # noqa: E402
from apk_agent.scope import ScopePolicy, sha256_file          # noqa: E402
from apk_agent.tool_registry import ToolRegistry              # noqa: E402
from apk_agent.orchestrator import Agent                      # noqa: E402
from apk_agent.reporting import render_all, render_coverage   # noqa: E402

APK = Path("C:/TLI_OFFPST/AIBrowser/_download/dANTE_extracted/dANTE/AI-Browser-Forge-3.0.0.apk")


def main():
    settings = Settings.load(ROOT / "config" / "settings.yaml")
    registry = ToolRegistry.load(ROOT / "config" / "tool_registry.yaml")
    profile = yaml.safe_load((ROOT / "config" / "target_apk.example.yaml").read_text(encoding="utf-8"))
    if APK.exists():
        profile["apk"]["path"] = str(APK)
        print(f"[auto] APK found ({APK.stat().st_size} bytes): {APK}")
        targets = [{"path": str(APK), "sha256": sha256_file(APK), "type": "android"}]
    else:
        print(f"[auto] APK NOT extracted ({APK}) — static will be coverage.blocked")
        targets = []
    scope = ScopePolicy(name="OFFPST Testbed 1 - AI Browser (APK)", targets=targets,
                        hosts=[], approvals={"auto_max_risk": "low"},
                        forbidden=["real_payment", "modify_real_user_data", "denial_of_service"])

    run_dir = ROOT / "out" / "apk"
    workspace_dirs = profile.get("workspace_dirs", []) + [str(run_dir)]
    allow_dynamic = bool((profile.get("dynamic", {}) or {}).get("adb_serial"))
    if allow_dynamic:
        print(f"[dynamic] emulator configured ({profile['dynamic']['adb_serial']}) — adb/Frida execution enabled")
    agent = Agent(settings, scope, registry, run_dir, workspace_dirs=workspace_dirs,
                  allow_dynamic=allow_dynamic, log_fn=print)
    result = agent.assess(profile)
    meta = {"testbed": profile.get("name", "Testbed 1 - AI Browser (Android APK)")}
    paths = render_all(result, settings, meta, run_dir / "report")
    cov = render_coverage(result.coverage, meta, run_dir / "report")
    agent.store.close()

    print("\n" + "=" * 64)
    print(f"DRAFT — Detected: {len(result.detected)} | Confirmed (human): {len(result.confirmed)}")
    print(f"Coverage: {result.coverage.summary()}")
    print(f"Claude: {'ENABLED' if claude_available() else 'deterministic fallback'}")
    for f in result.detected:
        print(f"  - [{f.severity:13}] {f.title}" + (f"  (CVSS {f.cvss_score})" if f.cvss_vector not in ('', 'N/A') else ""))
    print("=" * 64)
    print(f"CERT-In DRAFT: {paths['md']}")
    print(f"Coverage:      {cov}")


if __name__ == "__main__":
    main()
