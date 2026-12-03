"""Analyzer context + shared helpers.

Each analyzer is a callable: analyze(ctx) -> list[Finding]. Analyzers emit
candidate findings at confidence=DETECTED and *propose* CVSS metrics with a
rationale. The agent's validation + scoring passes finalize confidence and score.
"""
from __future__ import annotations

from dataclasses import dataclass
from typing import Callable

from ..broker import Broker
from ..evidence import EvidenceEngine
from ..models import Finding, Target
from ..scope import ScopePolicy


@dataclass
class AnalyzerContext:
    target: Target
    broker: Broker
    scope: ScopePolicy
    evidence: EvidenceEngine
    store: object = None


def new_finding(ctx: AnalyzerContext, *, title: str, category: str,
                description: str, cwe: str = "", root_cause: str = "",
                technical_impact: str = "", remediation: str = "",
                location: str = "", parameter: str = "",
                references: list[str] | None = None) -> Finding:
    return Finding(
        title=title, category=category, description=description, cwe=cwe,
        root_cause=root_cause, technical_impact=technical_impact,
        remediation=remediation,
        vulnerable_location=location or ctx.target.name,
        path_port_url=ctx.target.path,
        parameter=parameter,
        references=references or [],
        target_id=ctx.target.id,
    )


def propose_metrics(finding: Finding, metrics_with_reasons: dict[str, tuple[str, str]]) -> dict[str, str]:
    """metrics_with_reasons: {'VC': ('H', 'reads secrets'), ...}.
    Stores a human rationale on the finding and returns the bare metric dict
    for the CVSS engine."""
    bare: dict[str, str] = {}
    for metric, (value, why) in metrics_with_reasons.items():
        bare[metric] = value
        finding.cvss_rationale[metric] = f"{value} — {why}"
    return bare


# Registered in load order; the planner may reorder based on target type.
AnalyzerFn = Callable[[AnalyzerContext], list[Finding]]


def _registry() -> list[tuple[str, AnalyzerFn]]:
    from . import (static_analysis, filesystem, network, dependency, dynamic,
                   thick_client, ghidra_analysis)
    return [
        ("static", static_analysis.analyze),
        ("ghidra", ghidra_analysis.analyze),
        ("filesystem", filesystem.analyze),
        ("dependency", dependency.analyze),
        ("network", network.analyze),
        ("dynamic", dynamic.analyze),
        ("thickclient", thick_client.analyze),
    ]


ALL_ANALYZERS = _registry
