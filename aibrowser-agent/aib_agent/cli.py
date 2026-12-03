"""aib_agent CLI.

  python -m aib_agent.cli list-tools --target-type native
  python -m aib_agent.cli recon --target path\\to\\exe
  python -m aib_agent.cli score --vector "CVSS:4.0/..."
  python -m aib_agent.cli assess --profile config\\target_aibrowser.yaml --scope config\\scope.yaml --out out\\aibrowser
  python -m aib_agent.cli console --run out\\aibrowser
"""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

import yaml

from . import __version__, PROJECT_ID
from .config import Settings, claude_available
from .scope import ScopePolicy
from .tool_registry import ToolRegistry
from . import cvss
from .recon import recon_target
from .console import show as console_show


def _settings(a): return Settings.load(a.settings)
def _registry(s): return ToolRegistry.load(s.tool_registry_path)


def cmd_list_tools(a):
    reg = _registry(_settings(a))
    print(f"Tool capability for '{a.target_type}':\n{'tool':16}{'category':14}{'risk':8}{'approval':9}installed")
    print("-" * 62)
    for r in reg.capability_report(a.target_type):
        print(f"{r['tool']:16}{r['category']:14}{r['risk']:8}{r['approval']:9}"
              f"{'yes' if r['installed'] else 'NO -> ' + r['install_hint']}")


def cmd_recon(a):
    print(json.dumps(recon_target(a.target).to_dict(), indent=2, default=str))


def cmd_score(a):
    if not cvss.validate(a.vector):
        print("Invalid CVSS v4.0 vector", file=sys.stderr); sys.exit(2)
    sc = cvss.score(a.vector)
    print(f"Base score: {sc.base_score}  Severity: {sc.severity}")


def cmd_console(a):
    console_show(a.run)


def cmd_assess(a):
    from .orchestrator import Agent
    from .reporting import render_all, render_coverage
    s = _settings(a)
    reg = _registry(s)
    scope = ScopePolicy.load(a.scope)
    profile = yaml.safe_load(Path(a.profile).read_text(encoding="utf-8")) or {}
    run_dir = Path(a.out)
    workspace_dirs = profile.get("workspace_dirs", []) + [str(run_dir)]
    agent = Agent(s, scope, reg, run_dir, workspace_dirs=workspace_dirs, log_fn=print)
    result = agent.assess(profile)
    meta = {"testbed": profile.get("name", "Testbed 1 - AI Browser")}
    paths = render_all(result, s, meta, run_dir / "report")
    cov = render_coverage(result.coverage, meta, run_dir / "report")
    agent.store.close()
    print("\n=== DRAFT assessment complete ===")
    print(f"Project: {PROJECT_ID}")
    print(f"Detected: {len(result.detected)} | Confirmed (human): {len(result.confirmed)}")
    print(f"Coverage records: {len(result.coverage.items)}  summary={result.coverage.summary()}")
    print(f"Claude: {'ENABLED' if claude_available() else 'deterministic fallback'}")
    print(f"CERT-In DRAFT (md):  {paths['md']}")
    print(f"CERT-In DRAFT (html):{paths['html']}")
    print(f"Coverage report:     {cov}")


def build_parser():
    p = argparse.ArgumentParser(prog="aib_agent", description="AI Browser (OFFPST Testbed 1) VAPT Agent")
    p.add_argument("--version", action="version", version=f"aib_agent {__version__}")
    p.add_argument("--settings", default="config/settings.yaml")
    sub = p.add_subparsers(dest="cmd", required=True)
    lt = sub.add_parser("list-tools"); lt.add_argument("--target-type", default="native",
        choices=["native", "dotnet", "web", "api", "network", "any"]); lt.set_defaults(func=cmd_list_tools)
    rc = sub.add_parser("recon"); rc.add_argument("--target", required=True); rc.set_defaults(func=cmd_recon)
    sc = sub.add_parser("score"); sc.add_argument("--vector", required=True); sc.set_defaults(func=cmd_score)
    cs = sub.add_parser("console"); cs.add_argument("--run", required=True); cs.set_defaults(func=cmd_console)
    asmt = sub.add_parser("assess")
    asmt.add_argument("--profile", required=True); asmt.add_argument("--scope", required=True)
    asmt.add_argument("--out", default="out/aibrowser"); asmt.set_defaults(func=cmd_assess)
    return p


def main(argv=None):
    a = build_parser().parse_args(argv)
    a.func(a)


if __name__ == "__main__":
    main()
