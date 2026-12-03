"""Command-line interface for the CERT-In VAPT agent.

Examples:
  python -m certin_vapt.cli list-tools --target-type native
  python -m certin_vapt.cli recon  --target path\\to\\app.exe
  python -m certin_vapt.cli assess --target path\\to\\app.exe --scope config\\scope.yaml \
        --testbed "Testbed 2 - ModernPaint" --out out\\modernpaint
  python -m certin_vapt.cli score  --vector "CVSS:4.0/AV:L/AC:L/AT:N/PR:L/UI:N/VC:H/VI:H/VA:N/SC:N/SI:N/SA:N"
"""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from . import __version__
from .config import Settings, claude_available
from .scope import ScopePolicy
from .tool_registry import ToolRegistry
from . import cvss
from .recon import recon_target


def _settings(args) -> Settings:
    return Settings.load(args.settings)


def _registry(s: Settings) -> ToolRegistry:
    return ToolRegistry.load(s.tool_registry_path)


def cmd_list_tools(args):
    s = _settings(args)
    reg = _registry(s)
    rows = reg.capability_report(args.target_type)
    print(f"Tool capability for target-type '{args.target_type}':\n")
    print(f"{'tool':18} {'category':14} {'risk':7} {'approval':9} installed")
    print("-" * 64)
    for r in rows:
        print(f"{r['tool']:18} {r['category']:14} {r['risk']:7} {r['approval']:9} "
              f"{'yes' if r['installed'] else 'NO  '}"
              f"{'' if r['installed'] else '  -> ' + r['install_hint']}")


def cmd_recon(args):
    t = recon_target(args.target)
    print(json.dumps(t.to_dict(), indent=2, default=str))


def cmd_score(args):
    if not cvss.validate(args.vector):
        print("Invalid CVSS v4.0 vector", file=sys.stderr)
        sys.exit(2)
    sc = cvss.score(args.vector)
    print(f"Base score: {sc.base_score}  Severity: {sc.severity}")


def cmd_assess(args):
    from .orchestrator import Agent
    from .reporting import render_all

    s = _settings(args)
    reg = _registry(s)
    scope = ScopePolicy.load(args.scope)
    run_dir = Path(args.out)

    agent = Agent(s, scope, reg, run_dir, log_fn=lambda m: print(m))
    result = agent.assess(args.target)

    # tools actually exercised
    tool_runs = agent.store.tool_runs()
    exercised = sorted({r["tool"] for r in tool_runs})
    statuses = {r["tool"]: r["status"] for r in tool_runs}
    tools_used = [("Analysis", f"{t} ({statuses.get(t,'?')})",
                   "External analysis via broker") for t in exercised]

    meta = {
        "testbed": args.testbed,
        "tools_used": tools_used,
    }
    paths = render_all(result, s, meta, run_dir / "report")
    agent.store.close()

    print("\n=== Assessment complete ===")
    print(f"Findings: {len(result.findings)} | Confirmed: {len(result.confirmed)}")
    print(f"Claude orchestration: {'ENABLED' if claude_available() else 'deterministic fallback'}")
    print(f"Report (Markdown): {paths['md']}")
    print(f"Report (HTML):     {paths['html']}")
    print(f"Evidence + DB:     {run_dir}")


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="certin_vapt", description="CERT-In OFFPST AI VAPT Agent")
    p.add_argument("--version", action="version", version=f"certin_vapt {__version__}")
    p.add_argument("--settings", default="config/settings.yaml")
    sub = p.add_subparsers(dest="cmd", required=True)

    lt = sub.add_parser("list-tools", help="show tool registry + install status")
    lt.add_argument("--target-type", default="native", choices=["native", "dotnet", "web", "api", "any"])
    lt.set_defaults(func=cmd_list_tools)

    rc = sub.add_parser("recon", help="recon a target binary (pure-Python)")
    rc.add_argument("--target", required=True)
    rc.set_defaults(func=cmd_recon)

    sc = sub.add_parser("score", help="score a CVSS v4.0 vector")
    sc.add_argument("--vector", required=True)
    sc.set_defaults(func=cmd_score)

    asmt = sub.add_parser("assess", help="full assessment + CERT-In report")
    asmt.add_argument("--target", required=True)
    asmt.add_argument("--scope", required=True)
    asmt.add_argument("--testbed", default="Testbed")
    asmt.add_argument("--out", default="out/run")
    asmt.set_defaults(func=cmd_assess)
    return p


def main(argv=None):
    args = build_parser().parse_args(argv)
    args.func(args)


if __name__ == "__main__":
    main()
