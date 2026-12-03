"""Ghidra headless analysis — the agent runs analyzeHeadless and waits on it.

For native targets, drives Ghidra's analyzeHeadless via the broker with the
ExtractFindings post-script, then ingests the JSON it writes (dangerous imported
functions with real cross-reference counts). Degrades gracefully:
  * analyzeHeadless not on PATH -> ToolRun 'skipped' -> no finding (documented).
  * analysis exceeds the timeout  -> ToolRun 'timeout' -> no finding.
A dangerous API becomes a finding only when Ghidra confirms it is actually
referenced (xref count > 0), which is stronger than an import-table mention.
"""
from __future__ import annotations

import json
from pathlib import Path

from ..models import Finding
from .base import AnalyzerContext, new_finding, propose_metrics

SCRIPT_DIR = str((Path(__file__).resolve().parents[2] / "ghidra_scripts"))


def analyze(ctx: AnalyzerContext) -> list[Finding]:
    t = ctx.target
    findings: list[Finding] = []
    if t is None or t.type != "native":
        return findings  # Ghidra path is for native binaries

    run_dir = Path(ctx.broker.run_dir)
    proj_dir = run_dir / "ghidra_proj"
    proj_dir.mkdir(parents=True, exist_ok=True)
    out_file = str(run_dir / "ghidra_findings.json")

    # The agent "listens for" Ghidra here: broker.run blocks until analyzeHeadless
    # finishes or the configured max_runtime elapses.
    run = ctx.broker.run("ghidra", "headless", {
        "project_dir": str(proj_dir),
        "project_name": "aibvapt",
        "target": t.path,
        "script_dir": SCRIPT_DIR,
        "script": "ExtractFindings.py",
        "out_file": out_file,
    })

    if run.status != "ok":
        # not installed / timed out / errored — record an evidence note, no finding
        ctx.evidence.capture_text(
            "GHIDRA", f"Ghidra headless status={run.status}",
            f"note={run.note}\nTo enable: put Ghidra's support/analyzeHeadless on PATH "
            f"(or set tools.ghidra.path in config/tool_registry.yaml).")
        return findings

    data = {}
    try:
        data = json.loads(Path(out_file).read_text(encoding="utf-8"))
    except Exception:
        return findings

    dangerous = {k: v for k, v in (data.get("dangerous") or {}).items() if v and int(v) > 0}
    if dangerous:
        fd = new_finding(
            ctx, title="Ghidra-confirmed use of dangerous API functions",
            category="static", cwe="CWE-676",
            description=("Ghidra static analysis confirms the binary references memory-unsafe / "
                         "process-execution APIs at call sites (xref count > 0): "
                         + ", ".join(f"{k}×{v}" for k, v in sorted(dangerous.items()))),
            root_cause="Use of unsafe C runtime / process-execution APIs with reachable call sites.",
            technical_impact="Reachable unsafe calls raise the likelihood of exploitable memory-safety or command-execution bugs.",
            remediation="Review the referenced call sites; replace with safe variants and validate inputs.",
            parameter=", ".join(sorted(dangerous.keys())),
            location=t.name,
            references=["https://cwe.mitre.org/data/definitions/676.html"],
        )
        propose_metrics(fd, {"AC": ("H", "requires a reachable, attacker-influenced call path")})
        ev = ctx.evidence.capture_file(fd.id, "Ghidra ExtractFindings output", out_file, source_tool="ghidra")
        ctx.evidence.attach(fd, ev)
        findings.append(fd)

    # record the function-count as corroborating evidence (not a finding)
    ctx.evidence.capture_text("GHIDRA", "Ghidra analysis summary",
                              f"functions={data.get('function_count')} dangerous={dangerous}")
    return findings
