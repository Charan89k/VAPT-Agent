"""Phase 3 - Dynamic Application Testing (handbook Section 8).

Runs the 8 hard-coded MP-DYN input-validation test cases against the target
while Process Monitor captures activity, then parses the ProcMon export for
suspicious events (access-denied / missing-file reads that hint at insecure
DLL/config loading). Any crash, error, or suspicious ProcMon event is recorded
as a **Detected** finding only - never Validated/Reproduced here. Confirmation
is Phase 8's job (CLAUDE.md Section 9: never auto-confirm from a crash alone).

ProcMon start is approval-gated (risk=medium, approval=true). Per CLAUDE.md,
this is never auto-approved in a loop: the caller must pass approved=True
(the orchestrator exposes --approve), otherwise the phase aborts cleanly with
guidance instead of silently skipping the capture.

Everything target-specific comes from `target`; the 8 cases are
ModernPaint's defined battery (handbook 3.1) and live here, not in the broker.
"""

from __future__ import annotations

import base64
import json
import sqlite3
from dataclasses import dataclass
from pathlib import Path

from broker import approvals
from broker.registry import ToolRegistry
from broker.tool_broker import ApprovalRequired, execute_tool
from config import Target
from db import record_detected


@dataclass(frozen=True)
class DynTestCase:
    test_id: str
    payload: str          # the input fed to the app (empty string is a valid payload)
    observe: str          # what a human reviewer is checking for
    mode: str             # how run_dyn_test.py delivers it: 'text' | 'argv' | 'file'


# Handbook 3.1 - these 8 are prescriptive, run them all, in order.
DYN_TEST_CASES: tuple[DynTestCase, ...] = (
    DynTestCase("MP-DYN-01", "", "Required-field validation on empty input", "text"),
    DynTestCase("MP-DYN-02", "!@#$%^&*()<>\"';", "Safe handling of special characters", "text"),
    DynTestCase("MP-DYN-03", "A" * 5000, "Safe handling of excessive/boundary-length input", "text"),
    DynTestCase("MP-DYN-04", "12e999", "Rejection of invalid numeric input", "text"),
    DynTestCase("MP-DYN-05", 'bad<>:"/\\|?*name.png', "Safe file-path handling for an invalid filename", "argv"),
    DynTestCase("MP-DYN-06", "payload.xyz", "Rejection of an unsupported file format", "file"),
    DynTestCase("MP-DYN-07", "the quick brown fox", "Safe handling of unexpected but harmless text", "text"),
    DynTestCase("MP-DYN-08", "\x00\xff\xfe not a real image", "Safe handling of malformed file contents", "file"),
)

# ProcMon "Result" values worth a human's attention near the app's own files -
# classic insecure DLL / config loading tells. Not auto-confirmed, just flagged.
SUSPICIOUS_PROCMON_RESULTS = ("ACCESS DENIED", "NAME NOT FOUND", "PATH NOT FOUND")
SUMMARY_NAME = "phase3_dynamic_summary.json"


def run(
    target: Target,
    db_conn: sqlite3.Connection,
    registry: ToolRegistry,
    approved: bool = False,
) -> dict:
    """Run Phase 3. `approved` must be True to allow the ProcMon capture to
    start (medium-risk, approval-gated). Returns a summary dict and also
    writes it to 04_Dynamic_Analysis/phase3_dynamic_summary.json."""
    dyn_dir = target.folders["dynamic"]
    pml_path = str(dyn_dir / "procmon_capture.pml")
    csv_path = str(dyn_dir / "procmon_capture.csv")

    results: dict = {"test_cases": [], "procmon": None, "findings_detected": []}

    start_params = {"pml_path": pml_path}
    # A queued approval a human already granted counts once; --approve still works too.
    approval_id = approvals.take_approved(db_conn, "procmon_start_capture", start_params)
    try:
        start_run = execute_tool(
            "procmon_start_capture", start_params, db_conn, registry, target,
            approved=approved or approval_id is not None,
        )
    except ApprovalRequired:
        queued = approvals.enqueue(db_conn, "procmon_start_capture", start_params, "phase_3_dynamic")
        print(
            f"[Phase 3] ProcMon capture needs human approval (queued as approval #{queued}). "
            f"Approve: python -m orchestrator.approvals_cli approve {queued} --by <your name>, "
            f"then re-run phase 3. (CLAUDE.md: never auto-approve this in a loop.)"
        )
        return results
    if approval_id is not None:
        approvals.mark_used(db_conn, approval_id, start_run["run_id"])
    if start_run["exit_code"] != 0:
        # No capture = no ProcMon evidence; never let that read as "0 suspicious events".
        results["procmon"] = {"blocked": f"ProcMon did not start (exit={start_run['exit_code']}); "
                                         f"see {start_run['raw_output_path']}. No cases were run."}
        print(f"[Phase 3] BLOCKED: {results['procmon']['blocked']}")
        _write_summary(dyn_dir, results)
        return results
    Path(csv_path).unlink(missing_ok=True)  # the new capture replaces the old PML; drop its stale CSV

    try:
        for case in DYN_TEST_CASES:
            run_result = execute_tool(
                "run_dynamic_test_case",
                # base64: payloads hold NUL bytes and shell metachars ("<>|) that can't ride a cmd line raw
                {"test_id": case.test_id, "exe_path": target.exe_path,
                 "input_payload": base64.b64encode(case.payload.encode("latin-1")).decode("ascii")},
                db_conn, registry, target,
            )
            observed = _parse_test_result(run_result["stdout"])
            results["test_cases"].append({
                "test_id": case.test_id,
                "observe": case.observe,
                "mode": case.mode,
                "observed": observed,
                "tool_run_id": run_result["run_id"],
                "raw_output_path": run_result["raw_output_path"],
            })
            print(f"[Phase 3] {case.test_id}: {observed.get('observed', 'no-result')}")
    finally:
        # Always stop, even on Ctrl+C or an error: a running ProcMon writes to disk without limit.
        stop_result = execute_tool(
            "procmon_stop_and_export", {"pml_path": pml_path, "csv_path": csv_path},
            db_conn, registry, target,
        )

    csv_text = _read_text(csv_path)
    procmon_events = _parse_procmon_csv(
        csv_text, target.exe_name, ignore_root=str(target.workspace_root)
    )
    results["procmon"] = {
        "csv_path": csv_path,
        "tool_run_id": stop_result["run_id"],
        "suspicious_events": procmon_events,
    }
    if not csv_text.strip():
        results["procmon"]["blocked"] = (f"ProcMon export produced no CSV (exit={stop_result['exit_code']}); "
                                         f"see {stop_result['raw_output_path']}.")
        print(f"[Phase 3] BLOCKED: {results['procmon']['blocked']}")

    detected = _build_detected_findings(target, results["test_cases"], procmon_events, csv_path)
    for finding in detected:
        record_detected(db_conn, finding)
        results["findings_detected"].append(finding["finding_id"])
    db_conn.commit()

    out_path = _write_summary(dyn_dir, results)
    print(
        f"[Phase 3] Dynamic testing complete. {len(detected)} finding(s) marked "
        f"Detected (NOT confirmed - validate in Phase 8). Summary: {out_path}"
    )
    return results


def _build_detected_findings(
    target: Target, test_records: list[dict], procmon_events: list[dict], csv_path: str
) -> list[dict]:
    """Pure: turn raw observations into Detected-stage finding rows. A finding is
    raised when a test case crashed/errored, or ProcMon shows suspicious access
    near the app's own files. Everything stays 'Detected' - Phase 8 confirms."""
    findings: list[dict] = []

    for rec in test_records:
        observed = (rec.get("observed") or {}).get("observed", "")
        if observed in ("crash", "error"):
            findings.append({
                "finding_id": rec["test_id"],
                "title": f"Dynamic test {rec['test_id']} triggered '{observed}'",
                "category": "Input validation / dynamic",
                "affected_location": target.exe_path,
                "description": (
                    f"Test case {rec['test_id']} ({rec['observe']}) produced '{observed}' "
                    f"when run against the application. Needs Phase 8 validation to confirm "
                    f"reachability and security impact before being reported."
                ),
                "poc_steps": (
                    f"Re-run scripts/run_dyn_test.py for {rec['test_id']} "
                    f"(tool_run_id={rec['tool_run_id']}); raw log: {rec['raw_output_path']}."
                ),
            })

    if procmon_events:
        preview = "; ".join(f"{e['result']} {e['path']}" for e in procmon_events[:5])
        findings.append({
            "finding_id": f"{target.target_id}-PROCMON-01",
            "title": "Suspicious file/registry access during dynamic testing",
            "category": "Insecure loading (DLL/config) - suspected",
            "affected_location": target.exe_path,
            "description": (
                f"ProcMon recorded {len(procmon_events)} access-denied / missing-file "
                f"event(s) referencing the application directory during testing "
                f"(e.g. {preview}). These can indicate insecure DLL/config search-path "
                f"behaviour but are NOT confirmed - Phase 8 must establish exploitability."
            ),
            "poc_steps": (
                f"Inspect {Path(csv_path).with_name(SUMMARY_NAME)} (procmon.suspicious_events, "
                f"the filtered list) and the raw export {csv_path}; Result in {SUSPICIOUS_PROCMON_RESULTS}."
            ),
        })

    return findings


def _parse_test_result(raw: str) -> dict:
    try:
        return json.loads(raw) if raw.strip() else {"observed": "no-output"}
    except json.JSONDecodeError:
        return {"observed": "unparseable", "raw": raw[:500]}


def _parse_procmon_csv(csv_text: str, exe_name: str, ignore_root: str | None = None) -> list[dict]:
    """Pure: pull rows whose Result is suspicious AND whose Path references the
    app. ProcMon's CSV columns vary by version, so match by content, not index.
    Paths under ignore_root (the agent's own evidence workspace, whose name often
    contains the app's) are the agent's activity, not the app's, and are skipped."""
    if not csv_text.strip():
        return []
    import csv
    import io

    ignore = ignore_root.rstrip("\\/").lower() + "\\" if ignore_root else None
    events: list[dict] = []
    reader = csv.DictReader(io.StringIO(csv_text))
    for row in reader:
        result = (row.get("Result") or "").strip().upper()
        path = (row.get("Path") or "").strip()
        if ignore and path.lower().startswith(ignore):
            continue
        if result in SUSPICIOUS_PROCMON_RESULTS and exe_name.lower() in path.lower():
            events.append({
                "operation": (row.get("Operation") or "").strip(),
                "path": path,
                "result": result,
            })
    return events


def _write_summary(dyn_dir, results: dict) -> Path:
    out_path = Path(dyn_dir) / SUMMARY_NAME
    out_path.write_text(json.dumps(results, indent=2), encoding="utf-8")
    return out_path


def _read_text(path: str) -> str:
    p = Path(path)
    return p.read_text(encoding="utf-8", errors="replace") if p.exists() else ""
