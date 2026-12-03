"""Ghidra headless analysis for the AI Browser desktop client (native).

Runs analyzeHeadless + the ExtractFindings post-script, waits on it, and ingests
Ghidra-confirmed dangerous-API cross-references (xref > 0) as a Detected finding
with the Ghidra output attached as evidence. Confidence stays Detected (promotion
is human-only via validation_cli). Degrades to a coverage record (never a
fabricated finding) when analyzeHeadless is absent, times out, or errors.
"""
from __future__ import annotations

import json
from pathlib import Path

from ..models import Finding
from .base import AnalyzerContext, new_finding, propose_metrics

SCRIPT_DIR = str((Path(__file__).resolve().parents[2] / "ghidra_scripts"))
COMP = "desktop_exe"


def analyze(ctx: AnalyzerContext) -> list[Finding]:
    t = ctx.desktop_target
    findings: list[Finding] = []
    if t is None or t.type != "native":
        return findings  # Ghidra path is for native binaries only

    run_dir = Path(ctx.broker.run_dir)
    proj_dir = run_dir / "ghidra_proj"
    proj_dir.mkdir(parents=True, exist_ok=True)
    out_file = str(run_dir / "ghidra_desktop_findings.json")

    # The agent waits on Ghidra here (broker.run blocks up to the tool timeout).
    run = ctx.broker.run("ghidra", "headless", {
        "project_dir": str(proj_dir),
        "project_name": "aibvapt",
        "target": t.path,
        "script_dir": SCRIPT_DIR,
        "script": "ExtractFindings.py",
        "out_file": out_file,
    })

    if run.status != "ok":
        smap = {"skipped": ("blocked", "analyzeHeadless not on PATH"),
                "timeout": ("gap", "Ghidra exceeded its timeout"),
                "denied": ("blocked", "approval gate not granted"),
                "error": ("gap", "Ghidra returned an error")}
        state, why = smap.get(run.status, ("gap", run.status))
        ctx.coverage.record("Ghidra deep static analysis", COMP, state,
                            detail=f"ghidra status={run.status} ({why}); {run.note}".strip(),
                            required_step="Put Ghidra support/analyzeHeadless on PATH or set tools.ghidra.path, then re-run.")
        return findings

    try:
        data = json.loads(Path(out_file).read_text(encoding="utf-8"))
    except Exception:
        ctx.coverage.gap("Ghidra deep static analysis", COMP,
                         detail="Ghidra ran but produced no parseable output.")
        return findings

    ctx.coverage.covered("Ghidra deep static analysis", COMP,
                         f"functions={data.get('function_count')}")
    dangerous = {k: v for k, v in (data.get("dangerous") or {}).items() if v and int(v) > 0}
    if dangerous:
        fd = new_finding(
            ctx, title="Ghidra-confirmed use of dangerous API functions (desktop)",
            category="static", component=COMP, cwe="CWE-676",
            description=("Ghidra static analysis confirms memory-unsafe / process-execution APIs are "
                         "referenced at call sites (xref count > 0): "
                         + ", ".join(f"{k}x{v}" for k, v in sorted(dangerous.items()))),
            root_cause="Use of unsafe C runtime / process-execution APIs with reachable call sites.",
            technical_impact="Reachable unsafe calls raise the likelihood of exploitable memory-safety or command-execution bugs.",
            remediation="Review the referenced call sites; replace with safe variants and validate inputs.",
            parameter=", ".join(sorted(dangerous.keys())), location=t.name, path_port_url=t.path,
            references=["https://cwe.mitre.org/data/definitions/676.html"],
            poc_steps=["Open the binary in Ghidra; inspect cross-references to the listed imports.",
                       "Human must confirm an attacker-influenced, reachable call path."])
        propose_metrics(fd, {"AC": ("H", "requires a reachable, attacker-influenced call path")})
        ev = ctx.evidence.capture_file(fd.id, "Ghidra ExtractFindings output", out_file, source_tool="ghidra")
        ctx.evidence.attach(fd, ev)
        findings.append(fd)
    return findings
