"""Phase 6 - Network and Exposed Service Assessment (handbook Section 11).

Passive by default. Snapshots the app's own TCP endpoints (TCPView tool) if the
process is running. Active-scan tools (nmap, wireshark) are approval-gated AND
scope-gated: the broker refuses them while target.authorised_testbed_ips is
empty, and this phase NEVER tries to bypass that - it records the refusal as
the guardrail working, not as a finding.

If the app holds no listening/outbound endpoints, that is recorded as evidenced
"no network exposure observed", not silently skipped.
"""

from __future__ import annotations

import json
import sqlite3

from broker.registry import ToolRegistry
from broker.tool_broker import execute_tool
from config import Target


def run(target: Target, db_conn: sqlite3.Connection, registry: ToolRegistry) -> dict:
    net_dir = target.folders["network"]
    results: dict = {"process_running": False, "endpoints": [],
                     "active_scan": "skipped", "findings_detected": []}

    # 1. Locate the process (non-gated). No PID -> app isn't running now.
    proc = execute_tool("get_process_info", {"exe_name": target.exe_name},
                        db_conn, registry, target)
    pid = _first_pid(proc["stdout"])
    results["process_running"] = pid is not None

    # 2. Passive endpoint snapshot, only if we have a live PID.
    if pid is not None:
        snap = execute_tool("tcpview_snapshot", {"pid": pid}, db_conn, registry, target)
        results["endpoints"] = _parse_endpoints(snap["stdout"])
        results["tcpview_run_id"] = snap["run_id"]
    else:
        print("[Phase 6] Application not running; no live endpoints to snapshot. "
              "Launch it and re-run Phase 6 to capture active connections.")

    # 3. Active scans stay gated. We record WHY they didn't run, honestly.
    if not target.authorised_testbed_ips:
        results["active_scan"] = ("refused: authorised_testbed_ips is empty "
                                  "(network-scope tools stay disabled per scope policy)")
        print("[Phase 6] nmap/wireshark NOT run: no authorised testbed IPs in scope.")
    else:
        # Even with IPs in scope, these need explicit human approval - never looped.
        results["active_scan"] = ("authorised IPs present, but nmap/wireshark are "
                                  "approval-gated; run them manually with sign-off.")

    # 4. Evidence the negative result.
    if pid is not None and not results["endpoints"]:
        print("[Phase 6] Process running with 0 TCP endpoints: no network exposure observed.")

    db_conn.commit()
    out_path = net_dir / "phase6_network_summary.json"
    out_path.write_text(json.dumps(results, indent=2), encoding="utf-8")
    print(f"[Phase 6] Network summary written to {out_path}")
    return results


def _first_pid(stdout: str):
    try:
        data = json.loads(stdout) if stdout.strip() else None
    except json.JSONDecodeError:
        return None
    if isinstance(data, list):
        data = data[0] if data else None
    if isinstance(data, dict):
        return data.get("Id")
    return None


def _parse_endpoints(stdout: str) -> list[dict]:
    try:
        data = json.loads(stdout) if stdout.strip() else []
    except json.JSONDecodeError:
        return []
    if isinstance(data, dict):
        data = [data]
    out = []
    for c in data:
        out.append({
            "local": f"{c.get('LocalAddress')}:{c.get('LocalPort')}",
            "remote": f"{c.get('RemoteAddress')}:{c.get('RemotePort')}",
            "state": c.get("State"),
        })
    return out
