"""PIPELINE DEMONSTRATION — NOT an assessment.

Runs the agent against a BENIGN PLACEHOLDER binary (a copied Windows exe) to
prove the pipeline end-to-end: Detected-only output, CVSS scoring, evidence,
CERT-In DRAFT + coverage. Output goes to out/_pipeline_demo (kept OUT of the
real assessment DB at out/aibrowser). Clearly watermarked as a demo.
"""
from __future__ import annotations

import shutil
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent
sys.path.insert(0, str(ROOT))

from aib_agent.config import Settings                         # noqa: E402
from aib_agent.scope import ScopePolicy, sha256_file          # noqa: E402
from aib_agent.tool_registry import ToolRegistry              # noqa: E402
from aib_agent.orchestrator import Agent                      # noqa: E402
from aib_agent.reporting import render_all, render_coverage   # noqa: E402

DEMO = ROOT / "out" / "_pipeline_demo"


def main():
    src = next((Path(c) for c in [r"C:\Windows\System32\where.exe",
                                  r"C:\Windows\System32\cmd.exe", sys.executable]
                if Path(c).exists()), None)
    tdir = DEMO / "placeholder"; tdir.mkdir(parents=True, exist_ok=True)
    exe = tdir / "placeholder_desktop.exe"
    shutil.copy2(src, exe)
    print(f"[demo] placeholder desktop exe: {exe} (from {src.name})")

    profile = {"name": "PIPELINE DEMO (benign placeholder - NOT an assessment)",
               "components": {"desktop_exe": {"path": str(exe),
                                              "install_path": r"C:\Program Files\DemoApp"},
                              "search_server": {"path": ""}},
               "server": {"base_url": ""},
               "workspace_dirs": [str(DEMO)]}
    scope = ScopePolicy(name="demo",
                        targets=[{"path": str(exe), "sha256": sha256_file(exe)}],
                        hosts=["127.0.0.1", "localhost"], approvals={"auto_max_risk": "low"})
    settings = Settings.load(ROOT / "config" / "settings.yaml")
    registry = ToolRegistry.load(ROOT / "config" / "tool_registry.yaml")
    agent = Agent(settings, scope, registry, DEMO / "run", workspace_dirs=[str(DEMO)], log_fn=print)
    result = agent.assess(profile)
    meta = {"testbed": "PIPELINE_DEMO"}
    paths = render_all(result, settings, meta, DEMO / "run" / "report")
    cov = render_coverage(result.coverage, meta, DEMO / "run" / "report")
    agent.store.close()
    print("\n" + "=" * 60)
    print(f"Detected: {len(result.detected)} | Confirmed: {len(result.confirmed)} (must be 0)")
    for f in result.detected:
        print(f"  - [{f.severity:13}] {f.confidence:9} {f.component:12} {f.title}"
              + (f"  CVSS {f.cvss_score}" if f.cvss_vector not in ('', 'N/A') else ""))
    print("=" * 60)
    print(f"Run dir: {DEMO/'run'}  (promote with validation_cli to see Confirmed > 0)")


if __name__ == "__main__":
    main()
