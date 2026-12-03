"""AI Browser assessment entrypoint (Steps 2-4).

Auto-detects the extracted in-scope executables, fills the target profile, runs
the agent (Detected-only), and writes the DRAFT CERT-In report + coverage report.
Safe to run before extraction: missing binaries/server become coverage records,
never fabricated findings.

  python run_assessment.py
"""
from __future__ import annotations

import sys
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parent
sys.path.insert(0, str(ROOT))

from aib_agent.config import Settings, claude_available       # noqa: E402
from aib_agent.scope import ScopePolicy, sha256_file          # noqa: E402
from aib_agent.tool_registry import ToolRegistry              # noqa: E402
from aib_agent.orchestrator import Agent                      # noqa: E402
from aib_agent.reporting import render_all, render_coverage   # noqa: E402

EXTRACT = Path("C:/TLI_OFFPST/AIBrowser/_download/dANTE_extracted/dANTE")
DESKTOP = "AI-Browser-Forge-Desktop-3.0.2-windows-x64.exe"
SERVER = "AI-Browser-Search-Server-2.5.2-windows-x64.exe"


def _valid_exe(p: Path) -> bool:
    # Must exist, be non-trivial, and start with the PE magic 'MZ' — guards against
    # 0-byte/partial stubs left by a failed/aborted extraction.
    try:
        if not p.exists() or p.stat().st_size < 1024:
            return False
        with open(p, "rb") as fh:
            return fh.read(2) == b"MZ"
    except Exception:
        return False


def _autofill(profile: dict) -> dict:
    d = EXTRACT / DESKTOP
    s = EXTRACT / SERVER
    if _valid_exe(d):
        profile["components"]["desktop_exe"]["path"] = str(d)
        print(f"[auto] desktop exe found ({d.stat().st_size} bytes): {d}")
    else:
        print(f"[auto] desktop exe NOT a valid PE / not extracted ({d}) — coverage.blocked")
    if _valid_exe(s):
        profile["components"]["search_server"]["path"] = str(s)
        print(f"[auto] search server found ({s.stat().st_size} bytes): {s}")
    else:
        print(f"[auto] search server NOT a valid PE / not extracted ({s}) — coverage.blocked")
    return profile


def _scope_for(profile: dict) -> ScopePolicy:
    targets = []
    for comp in ("desktop_exe", "search_server"):
        p = profile["components"][comp].get("path")
        if p and Path(p).exists():
            targets.append({"path": p, "sha256": sha256_file(p), "type": "auto"})
    return ScopePolicy(name="OFFPST Testbed 1 - AI Browser", targets=targets,
                       hosts=["127.0.0.1", "localhost"],
                       approvals={"auto_max_risk": "low"},
                       forbidden=["real_payment", "modify_real_user_files",
                                  "denial_of_service", "android_apk_testing"])


def main():
    settings = Settings.load(ROOT / "config" / "settings.yaml")
    registry = ToolRegistry.load(ROOT / "config" / "tool_registry.yaml")
    profile = yaml.safe_load((ROOT / "config" / "target_aibrowser.yaml").read_text(encoding="utf-8"))
    profile = _autofill(profile)
    scope = _scope_for(profile)

    run_dir = ROOT / "out" / "aibrowser"
    workspace_dirs = profile.get("workspace_dirs", []) + [str(run_dir),
                     "C:/TLI_OFFPST/AIBrowser/_download"]
    agent = Agent(settings, scope, registry, run_dir, workspace_dirs=workspace_dirs, log_fn=print)
    result = agent.assess(profile)

    meta = {"testbed": profile.get("name", "Testbed 1 - AI Browser")}
    paths = render_all(result, settings, meta, run_dir / "report")
    cov = render_coverage(result.coverage, meta, run_dir / "report")
    agent.store.close()

    print("\n" + "=" * 64)
    print(f"DRAFT — Detected: {len(result.detected)} | Confirmed (human): {len(result.confirmed)}")
    print(f"Coverage: {result.coverage.summary()}")
    print(f"Claude: {'ENABLED' if claude_available() else 'deterministic fallback'}")
    for f in result.detected:
        print(f"  - [{f.severity:13}] {f.component:14} {f.title}"
              + (f"  (CVSS {f.cvss_score})" if f.cvss_vector not in ('', 'N/A') else ""))
    print("=" * 64)
    print(f"CERT-In DRAFT: {paths['md']}")
    print(f"             : {paths['html']}")
    print(f"Coverage:      {cov}")


if __name__ == "__main__":
    main()
