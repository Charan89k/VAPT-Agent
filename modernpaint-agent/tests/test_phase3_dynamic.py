"""Pure-logic tests for Phase 3 - runnable on any OS (no Windows tools needed).

Covers the parts that decide what becomes a finding: the test battery is
complete, ProcMon CSV parsing flags only app-relevant suspicious rows, and
crash/error results (but not 'accepted') raise Detected findings.
"""

from __future__ import annotations

from dataclasses import dataclass, field

from orchestrator import phase3_dynamic as p3
from scripts import run_dyn_test as rdt


@dataclass
class _FakeTarget:
    exe_path: str = r"C:\Path\To\ModernPaint.exe"
    exe_name: str = "ModernPaint"
    target_id: str = "modernpaint"
    folders: dict = field(default_factory=dict)


def test_all_eight_cases_present_and_unique():
    ids = [c.test_id for c in p3.DYN_TEST_CASES]
    assert ids == [f"MP-DYN-{n:02d}" for n in range(1, 9)]
    assert len(set(ids)) == 8


def test_empty_payload_is_a_valid_text_case():
    first = p3.DYN_TEST_CASES[0]
    assert first.payload == "" and first.mode == "text"


def test_procmon_csv_flags_only_suspicious_app_rows():
    csv_text = (
        "Operation,Path,Result\n"
        "CreateFile,C:\\Program Files\\ModernPaint\\missing.dll,NAME NOT FOUND\n"
        "RegOpenKey,HKLM\\Software\\Other,ACCESS DENIED\n"             # not app-related -> skip
        "ReadFile,C:\\Program Files\\ModernPaint\\paint.cfg,SUCCESS\n"  # success -> skip
    )
    events = p3._parse_procmon_csv(csv_text, "ModernPaint")
    assert len(events) == 1
    assert events[0]["result"] == "NAME NOT FOUND"
    assert "missing.dll" in events[0]["path"]


def test_procmon_empty_input_is_empty():
    assert p3._parse_procmon_csv("", "ModernPaint") == []


def test_crash_result_becomes_detected_finding():
    target = _FakeTarget()
    records = [
        {"test_id": "MP-DYN-08", "observe": "malformed file", "observed": {"observed": "crash"},
         "tool_run_id": 7, "raw_output_path": "run_0007.log"},
        {"test_id": "MP-DYN-01", "observe": "empty", "observed": {"observed": "accepted"},
         "tool_run_id": 8, "raw_output_path": "run_0008.log"},
    ]
    findings = p3._build_detected_findings(target, records, [], "x.csv")
    ids = {f["finding_id"] for f in findings}
    assert ids == {"MP-DYN-08"}  # accepted case raises nothing


def test_procmon_events_raise_one_suspected_finding():
    target = _FakeTarget()
    events = [{"operation": "CreateFile", "path": "...ModernPaint\\x.dll", "result": "NAME NOT FOUND"}]
    findings = p3._build_detected_findings(target, [], events, "cap.csv")
    assert len(findings) == 1
    assert findings[0]["finding_id"] == "modernpaint-PROCMON-01"


def test_parse_test_result_handles_empty_and_garbage():
    assert p3._parse_test_result("")["observed"] == "no-output"
    assert p3._parse_test_result("not json")["observed"] == "unparseable"


def test_run_dyn_test_mode_mapping():
    assert rdt._mode_for("MP-DYN-05") == "argv"
    assert rdt._mode_for("MP-DYN-06") == "file"
    assert rdt._mode_for("MP-DYN-01") == "text"


def test_run_case_reports_error_for_missing_exe():
    verdict = rdt.run_case("MP-DYN-05", r"Z:\nope\missing.exe", "x")
    assert verdict["observed"] == "error"
    assert verdict["test_id"] == "MP-DYN-05"


def test_payloads_survive_base64_cli_round_trip(monkeypatch, capsys):
    # NUL bytes and "<>| can't go on a cmd line raw; every payload must decode back exactly.
    import base64
    import sys
    seen = {}

    def fake_run_case(test_id, exe, payload):
        seen[test_id] = payload
        return {}

    monkeypatch.setattr(rdt, "run_case", fake_run_case)
    for case in p3.DYN_TEST_CASES:
        b64 = base64.b64encode(case.payload.encode("latin-1")).decode("ascii")
        monkeypatch.setattr(sys, "argv", ["x", "--test-id", case.test_id, "--exe", "e", "--payload-b64", b64])
        rdt.main()
        assert seen[case.test_id] == case.payload


def test_procmon_filter_skips_agent_workspace():
    csv_text = (
        '"Operation","Path","Result"\n'
        '"CreateFile","C:\\TLI_OFFPST\\ModernPaint\\modernpaint_agent.db-journal","NAME NOT FOUND"\n'
        '"CreateFile","C:\\Users\\u\\AppData\\Local\\ModernPaint\\runtime\\dxgi.dll","NAME NOT FOUND"\n'
    )
    events = p3._parse_procmon_csv(csv_text, "ModernPaint", ignore_root="C:\\TLI_OFFPST\\ModernPaint")
    assert [e["path"] for e in events] == ["C:\\Users\\u\\AppData\\Local\\ModernPaint\\runtime\\dxgi.dll"]
