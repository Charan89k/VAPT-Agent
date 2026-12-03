"""End-to-end pipeline demonstration.

Runs the full agent (recon -> discovery -> validation -> CVSS v4.0 -> QA ->
CERT-In report) against a BENIGN PLACEHOLDER binary copied into a local,
user-writable folder. This proves the mechanics; it is NOT an assessment of any
real product. Point the agent at a real testbed binary (in an isolated VM) via
`python -m certin_vapt.cli assess ...` to produce a genuine report.
"""
from __future__ import annotations

import os
import shutil
import sys
from pathlib import Path

from certin_vapt.config import Settings, claude_available
from certin_vapt.scope import ScopePolicy, sha256_file
from certin_vapt.tool_registry import ToolRegistry
from certin_vapt.orchestrator import Agent
from certin_vapt.reporting import render_all

ROOT = Path(__file__).resolve().parent
DEMO = ROOT / "out" / "demo"
TARGET_DIR = DEMO / "target"


def _pick_source_binary() -> Path:
    candidates = [
        r"C:\Windows\System32\where.exe",
        r"C:\Windows\System32\cmd.exe",
        r"C:\Windows\System32\find.exe",
        sys.executable,  # python.exe fallback (any OS)
    ]
    for c in candidates:
        p = Path(c)
        if p.exists():
            return p
    raise SystemExit("No source binary found to use as a placeholder target.")


def main() -> None:
    TARGET_DIR.mkdir(parents=True, exist_ok=True)
    src = _pick_source_binary()
    target = TARGET_DIR / "sample_target.exe"
    shutil.copy2(src, target)
    print(f"[demo] placeholder target: {target}  (copied from {src.name})")

    # scope pinned to the copied binary's hash
    scope = ScopePolicy(
        name="PIPELINE DEMO - benign placeholder",
        targets=[{"path": str(target), "sha256": sha256_file(target), "type": "auto"}],
        hosts=[],
        approvals={"auto_max_risk": "low"},
        forbidden=["real_payment", "modify_real_user_files"],
    )

    settings = Settings.load(ROOT / "config" / "settings.yaml")
    registry = ToolRegistry.load(ROOT / "config" / "tool_registry.yaml")

    agent = Agent(settings, scope, registry, DEMO / "run", log_fn=print)
    result = agent.assess(target)

    tool_runs = agent.store.tool_runs()
    exercised = sorted({r["tool"] for r in tool_runs})
    statuses = {r["tool"]: r["status"] for r in tool_runs}
    meta = {
        "testbed": "DEMO (benign placeholder - not a real assessment)",
        "tools_used": [("Analysis", f"{t} ({statuses.get(t,'?')})", "broker-driven") for t in exercised],
    }
    paths = render_all(result, settings, meta, DEMO / "run" / "report")
    agent.store.close()

    print("\n" + "=" * 60)
    print(f"Findings: {len(result.findings)} | Confirmed: {len(result.confirmed)}")
    print(f"Claude orchestration: {'ENABLED' if claude_available() else 'deterministic fallback'}")
    for f in result.findings:
        print(f"  - [{f.severity:13}] {f.confidence:10} {f.title}"
              + (f"  (CVSS {f.cvss_score})" if f.cvss_vector not in ('', 'N/A') else ""))
    print("=" * 60)
    print(f"Markdown report: {paths['md']}")
    print(f"HTML report:     {paths['html']}")


if __name__ == "__main__":
    main()
