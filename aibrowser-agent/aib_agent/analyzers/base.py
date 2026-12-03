"""Analyzer context + shared helpers (AI Browser agent).

All analyzers emit findings at confidence=Detected ONLY. Promotion to
Validated/Reproduced is human-gated (validation_cli). Analyzers record what they
attempted into ctx.coverage so coverage stays separate from findings.
"""
from __future__ import annotations

import os
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable

from ..broker import Broker
from ..coverage import Coverage
from ..evidence import EvidenceEngine
from ..models import Confidence, Finding
from ..scope import ScopePolicy


@dataclass
class AnalyzerContext:
    profile: dict[str, Any]            # AI Browser target profile (components, paths, server)
    broker: Broker
    scope: ScopePolicy
    evidence: EvidenceEngine
    coverage: Coverage
    workspace_dirs: list[str] = field(default_factory=list)  # agent-owned dirs (never findings)
    desktop_target: Any = None         # recon Target for the desktop exe (or None)
    store: object = None

    def is_agent_owned(self, path: str | os.PathLike) -> bool:
        """True if `path` is inside an agent-owned dir (workspace/_download/scratch).
        Used to forbid reporting the agent's own directories as findings."""
        try:
            p = Path(path).resolve()
        except Exception:
            return False
        for d in self.workspace_dirs:
            try:
                dd = Path(d).resolve()
                if p == dd or dd in p.parents:
                    return True
            except Exception:
                continue
        return False


def new_finding(ctx: AnalyzerContext, *, title: str, category: str, component: str,
                description: str, cwe: str = "", root_cause: str = "",
                technical_impact: str = "", remediation: str = "",
                location: str = "", path_port_url: str = "", parameter: str = "",
                references: list[str] | None = None,
                poc_steps: list[str] | None = None) -> Finding:
    """Create a DETECTED finding. Automated code must never set a higher confidence."""
    return Finding(
        title=title, category=category, description=description, cwe=cwe,
        root_cause=root_cause, technical_impact=technical_impact, remediation=remediation,
        vulnerable_location=location, path_port_url=path_port_url, parameter=parameter,
        references=references or [], poc_steps=poc_steps or [],
        confidence=Confidence.DETECTED.value, component=component,
    )


def propose_metrics(finding: Finding, metrics_with_reasons: dict[str, tuple[str, str]]) -> dict[str, str]:
    bare: dict[str, str] = {}
    for metric, (value, why) in metrics_with_reasons.items():
        bare[metric] = value
        finding.cvss_rationale[metric] = f"{value} — {why}"
    return bare


AnalyzerFn = Callable[[AnalyzerContext], list[Finding]]


def _registry() -> list[tuple[str, AnalyzerFn]]:
    from . import (desktop_static, ghidra_analysis, container_scan,
                   docker_exposure, server_http, pairing_flow)
    return [
        ("desktop_static", desktop_static.analyze),
        ("ghidra", ghidra_analysis.analyze),
        ("container_scan", container_scan.analyze),
        ("docker_exposure", docker_exposure.analyze),
        ("server_http", server_http.analyze),
        ("pairing_flow", pairing_flow.analyze),
    ]


ALL_ANALYZERS = _registry
