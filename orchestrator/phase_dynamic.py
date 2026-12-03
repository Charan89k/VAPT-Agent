"""Phase D - Dynamic Application Testing (live, end-to-end).

This is the first-class dynamic stage. It:
  1. brings ModernPaint to a running state (launches it, or reuses a running
     instance) and waits until its embedded loopback HTTP server is LISTENING,
     recording the real base URL http://127.0.0.1:<port>;
  2. runtime control verification - exercises each live /api control with benign
     requests and records the real request/response as EVIDENCE *and* a Detected
     finding (scoring.verify_controls.verify_all), so dynamic output flows into
     the same findings -> evidence -> validation pipeline as static;
  3. input-handling + runtime behaviour monitoring - when `approved=True`, runs
     the existing ProcMon capture + MP-DYN input battery (phase3_dynamic), whose
     .PML/CSV and parsed summary are saved as evidence here.

Gates: everything benign and loopback-only; every finding stays Detected with
evidence; a human confirms via orchestrator.validation_cli. Nothing is launched
outside the VM and nothing is sent to CERT-In.

Run on its own:
    python -m orchestrator.phase_dynamic --target modernpaint [--approve] [--no-launch]
"""

from __future__ import annotations

import json
import subprocess
import time
from datetime import datetime, timezone
from pathlib import Path

from broker.registry import ToolRegistry
from config import Target, load_target
from db import get_connection, record_detected
from evidence.evidence_writer import save_evidence
from scoring.verify_controls import discover_base, verify_all

SUMMARY_NAME = "phase_dynamic_summary.json"


# ---------------------------------------------------------------- launch + wait
def launch_and_wait(target: Target, timeout: int = 45) -> dict:
    """Return {base, launched, pid, waited_s}. If the embedded server is already
    up, reuse it. Otherwise launch target.exe_path and poll until /api/items
    answers on a 127.0.0.1 port. Never kills a server the user already had up."""
    base = discover_base()
    if base:
        return {"base": base, "launched": False, "pid": None, "waited_s": 0}

    exe = target.exe_path
    if not Path(exe).exists():
        return {"base": None, "launched": False, "pid": None, "waited_s": 0,
                "error": f"exe not found: {exe}"}
    print(f"[Phase D] launching {exe} ...")
    try:
        proc = subprocess.Popen([exe], cwd=str(Path(exe).parent))
    except OSError as e:
        return {"base": None, "launched": False, "pid": None, "waited_s": 0,
                "error": f"launch failed: {e}"}

    start = time.time()
    while time.time() - start < timeout:
        time.sleep(1.5)
        base = discover_base()
        if base:
            waited = round(time.time() - start, 1)
            print(f"[Phase D] embedded server up at {base} after {waited}s (pid {proc.pid})")
            return {"base": base, "launched": True, "pid": proc.pid, "waited_s": waited}
    # ModernPaint's ShopServer (QTcpServer) is started ON DEMAND from the GUI menu
    # "Texture & Art Shop..." / "Purchase License (Shop)...", not at process launch, so a
    # headless launch alone will not bind it. Honest guidance, not a silent skip.
    return {"base": None, "launched": True, "pid": proc.pid, "waited_s": timeout,
            "error": f"server not listening within {timeout}s - ModernPaint's shop server is "
                     f"GUI-on-demand: open 'Texture & Art Shop...' in the app, then re-run "
                     f"'python -m orchestrator.phase_dynamic --no-launch' (or orchestrator "
                     f"--phases 3 --no-launch) with the shop open.",
            "server_trigger": "GUI menu: Texture & Art Shop... (QTcpServer ShopServer)"}


# ---------------------------------------------------------------- phase run
def run(target: Target, db_conn, registry: ToolRegistry,
        approved: bool = False, launch: bool = True) -> dict:
    dyn_dir = target.folders["dynamic"]
    dyn_dir.mkdir(parents=True, exist_ok=True)
    scratch = Path(target.workspace_root) / "08_Vulnerability_Findings" / "control_verification"
    results: dict = {"base_url": None, "launch": None, "controls": [],
                     "findings_detected": [], "procmon": None, "started_at":
                     datetime.now(timezone.utc).isoformat()}

    # 1) running state
    lw = launch_and_wait(target) if launch else {"base": discover_base(), "launched": False}
    results["launch"] = lw
    base = lw.get("base")
    results["base_url"] = base
    if base:
        print(f"[Phase D] base URL confirmed: {base}")
    else:
        print(f"[Phase D] WARNING: no live server ({lw.get('error','not found')}). "
              f"Host-side checks still run; server controls are skipped.")

    # 2) runtime control verification -> Detected findings + evidence
    print("[Phase D] runtime control verification (benign, loopback):")
    controls = verify_all(target, db_conn, base, scratch)
    for c in controls:
        record_detected(db_conn, {
            "finding_id": c["finding_id"], "title": c["title"], "category": c["category"],
            "affected_location": c["affected"], "cwe": c["cwe"], "cve": "N/A",
            "description": c["description"], "poc_steps": c["poc_steps"],
        })
        results["controls"].append({k: c[k] for k in
                                    ("finding_id", "enforced", "verdict", "evidence", "evidence_id")})
        results["findings_detected"].append(c["finding_id"])
    db_conn.commit()

    # 3) runtime behaviour monitoring + input battery (approval-gated) via phase3
    if approved:
        print("[Phase D] ProcMon capture + MP-DYN input battery (approved):")
        from orchestrator import phase3_dynamic
        p3 = phase3_dynamic.run(target, db_conn, registry, approved=True)
        results["procmon"] = p3.get("procmon")
        for fid in p3.get("findings_detected", []):
            if fid not in results["findings_detected"]:
                results["findings_detected"].append(fid)
        # register the ProcMon CSV as evidence if it was produced
        pm = (p3.get("procmon") or {})
        csv_path = pm.get("csv_path")
        if csv_path and Path(csv_path).exists() and Path(csv_path).stat().st_size > 0:
            save_evidence(db_conn, target, f"{target.target_id}-PROCMON-01", Path(csv_path),
                          captured_at=datetime.now(timezone.utc), url_or_ip=None,
                          description="ProcMon runtime capture (parsed for insecure DLL/config/file access).")
    else:
        results["procmon"] = {"skipped": "ProcMon + MP-DYN need --approve (same-user, "
                              "medium-risk capture). Re-run: ... phase_dynamic --approve."}
        print("[Phase D] ProcMon + MP-DYN skipped (needs --approve).")

    results["finished_at"] = datetime.now(timezone.utc).isoformat()
    out = dyn_dir / SUMMARY_NAME
    out.write_text(json.dumps(results, indent=2), encoding="utf-8")
    enforced = sum(1 for c in results["controls"] if c["enforced"])
    print(f"[Phase D] dynamic testing complete: {len(results['controls'])} controls checked "
          f"({enforced} enforced / {len(results['controls'])-enforced} NOT enforced), "
          f"{len(results['findings_detected'])} finding(s) Detected (NOT confirmed). Summary: {out}")
    return results


def main():
    import argparse
    ap = argparse.ArgumentParser(description="Phase D - live dynamic application testing.")
    ap.add_argument("--target", default=None)
    ap.add_argument("--approve", action="store_true", help="Allow the ProcMon capture + MP-DYN battery.")
    ap.add_argument("--no-launch", action="store_true", help="Do not launch the app; only use a server already up.")
    args = ap.parse_args()
    target = load_target(args.target)
    conn = get_connection(target)
    registry = ToolRegistry()
    run(target, conn, registry, approved=args.approve, launch=not args.no_launch)
    conn.close()


if __name__ == "__main__":
    main()
