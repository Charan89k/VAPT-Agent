"""Top-level orchestrator entrypoint.

Phases 1-2 below are deterministic and run exactly as written - get these
working against the real target FIRST, since they prove the whole
broker/registry/evidence/DB plumbing before anything reasoning-based is
built on top.

Phases 3-9 are intentionally left as NotImplementedError stubs with a clear
pointer to CLAUDE.md's build order. This is where Claude-the-reasoning-layer
plugs in: for each phase, it should read the evidence gathered so far
(query the DB / read the phase JSON summaries), decide which tool(s) from
tools.yaml to call next (via the Anthropic API, see ORCHESTRATOR_MODEL in
config.py), call broker.tool_broker.execute_tool with its choice, and loop
until that phase's objective (handbook Section numbers below) is met.

Run:
    python -m orchestrator.orchestrator --target modernpaint --phases 1,2
"""

from __future__ import annotations

import argparse

from broker.registry import ToolRegistry
from config import ConfigError, load_target, validate_target
from logging_setup import setup_logging
from db import get_connection
from orchestrator import (
    phase1_discovery,
    phase2_static,
    phase3_dynamic,
    phase4_windows_security,
    phase5_local_storage,
    phase6_network,
    phase7_dependency,
    phase_dll_hijack,
)


def main():
    parser = argparse.ArgumentParser(description="VAPT AI Assessment Agent")
    parser.add_argument("--target", default=None, help="Target id under targets/ (default: $VAPT_TARGET or 'modernpaint')")
    parser.add_argument("--phases", default="1,2", help="Comma-separated phase numbers to run, e.g. 1,2")
    parser.add_argument("--approve", action="store_true", help="Human sign-off for approval-gated steps (e.g. Phase 3 ProcMon capture). Never set this unattended.")
    args = parser.parse_args()

    setup_logging()
    target = load_target(args.target)
    target.ensure_workspace_exists()
    registry = ToolRegistry()
    try:
        for _w in validate_target(target, registry):
            print(f"[config] WARNING: {_w}")
    except ConfigError as exc:
        print(f"[config] {exc}")
        raise SystemExit(2)
    db_conn = get_connection(target)

    print(f"=== VAPT Agent | target={target.target_id} ({target.display_name}) ===")
    print(f"Workspace: {target.workspace_root}")
    print(f"DB:        {target.db_path}")

    phases = {int(p) for p in args.phases.split(",") if p.strip()}

    if 1 in phases:
        print("\n--- Phase 1: Application Discovery (handbook Section 6) ---")
        phase1_discovery.run(target, db_conn, registry)

    if 2 in phases:
        print("\n--- Phase 2: Static Analysis (handbook Section 7) ---")
        phase2_static.run(target, db_conn, registry)

    if 3 in phases:
        print("\n--- Phase 3: Dynamic Application Testing (handbook Section 8) ---")
        phase3_dynamic.run(target, db_conn, registry, approved=args.approve)

    if 4 in phases:
        print("\n--- Phase 4: Windows Security and Local Privileges (handbook Section 9) ---")
        phase4_windows_security.run(target, db_conn, registry)
        print("\n--- Phase 4b: DLL-hijack reachability from ProcMon (attack #1, CWE-427) ---")
        phase_dll_hijack.run(target, db_conn, registry)

    if 5 in phases:
        print("\n--- Phase 5: Local Storage and Data Protection (handbook Section 10) ---")
        phase5_local_storage.run(target, db_conn, registry)

    if 6 in phases:
        print("\n--- Phase 6: Network and Exposed Service Assessment (handbook Section 11) ---")
        phase6_network.run(target, db_conn, registry)

    if 7 in phases:
        print("\n--- Phase 7: Dependency and Software Vulnerability Assessment (handbook Section 12) ---")
        phase7_dependency.run(target, db_conn, registry)

    if 8 in phases:
        print("\n--- Phase 8: Vulnerability Validation and CVSS v4.0 Scoring (handbook Section 13) ---")
        from scoring import phase8_validation
        phase8_validation.run(target, db_conn, registry)

    if 9 in phases:
        print("\n--- Phase 9: Reporting (handbook Section 17) ---")
        from reports import phase9_report
        phase9_report.run(target, db_conn)

    db_conn.close()


if __name__ == "__main__":
    main()
