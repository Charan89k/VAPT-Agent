"""The agent loop — discovery -> validation -> scoring -> QA -> report-ready.

Maps to the Truth Labs 7-stage lifecycle:
  Stage 1-2  scope + recon + attack-surface
  Stage 3    analyzer phases (discovery)
  Stage 4    controlled validation (confidence promotion, non-destructive)
  Stage 5    CVSS v4.0 scoring + technical QA
  (Stage 6 reporting is handled by reporting/certin_report.py)
"""
from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path
from typing import Callable

from .. import cvss
from ..broker import Broker, Tool
from ..config import Settings, claude_available
from ..db import Store
from ..evidence import EvidenceEngine
from ..models import Confidence, Finding, Severity, Target
from ..scope import ScopePolicy
from ..tool_registry import ToolRegistry
from ..recon import recon_target
from ..analyzers.base import AnalyzerContext, ALL_ANALYZERS
from .planner import build_planner


@dataclass
class AgentResult:
    target: Target
    findings: list[Finding]
    plan: list[str]
    planner: str
    run_dir: str
    log: list[str] = field(default_factory=list)

    @property
    def confirmed(self) -> list[Finding]:
        return [f for f in self.findings if f.is_confirmed]


def _default_approval(auto_gate_review: bool):
    # Non-interactive default: allow 'review' gate for low/medium corroboration
    # tools, deny 'manual' (admin/high-risk, e.g. live dynamic analysis).
    def fn(tool: Tool, gate: str, argv: list[str]) -> bool:
        return gate == "review" and auto_gate_review
    return fn


class Agent:
    def __init__(self, settings: Settings, scope: ScopePolicy,
                 registry: ToolRegistry, run_dir: str | Path,
                 approval_fn: Callable | None = None,
                 log_fn: Callable[[str], None] | None = None):
        self.settings = settings
        self.scope = scope
        self.registry = registry
        self.run_dir = Path(run_dir)
        self.run_dir.mkdir(parents=True, exist_ok=True)
        self.store = Store(self.run_dir / "findings.db")
        self.evidence = EvidenceEngine(
            self.run_dir, store=self.store,
            stamp=bool(settings.get("evidence", "stamp_screenshots", default=True)),
            timezone=settings.get("evidence", "timezone", default="Asia/Kolkata"))
        self.approval_fn = approval_fn or _default_approval(True)
        self.broker = Broker(registry, scope, self.run_dir,
                             approval_fn=self.approval_fn, store=self.store)
        self._log = log_fn or (lambda m: None)
        self.log: list[str] = []

    def _emit(self, msg: str) -> None:
        self.log.append(msg)
        self._log(msg)

    def assess(self, target_path: str | Path) -> AgentResult:
        # --- Stage 1: scope authorization -------------------------------
        decision = self.scope.authorize_target(target_path)
        if not decision.allowed:
            raise PermissionError(f"Target not authorized by scope: {decision.reason}")
        self._emit(f"[scope] authorized: {decision.reason}")

        # --- Stage 1-2: recon + attack surface --------------------------
        target = recon_target(target_path)
        self.store.save_target(target)
        self._emit(f"[recon] {target.name} type={target.type} arch={target.arch} "
                   f"signed={target.recon.get('authenticode_signed')} sha256={target.sha256[:16]}…")

        # --- plan ---
        claude_ok = claude_available()
        planner = build_planner(self.settings.orchestrator_mode, self.settings.model, claude_ok)
        plan = planner.plan(target)
        self._emit(f"[plan] planner={planner.explain()} order={plan}")

        # --- Stage 3: discovery -----------------------------------------
        ctx = AnalyzerContext(target=target, broker=self.broker, scope=self.scope,
                              evidence=self.evidence, store=self.store)
        registry = {name: fn for name, fn in ALL_ANALYZERS()}
        findings: list[Finding] = []
        for phase in plan:
            fn = registry.get(phase)
            if not fn:
                continue
            got = fn(ctx)
            self._emit(f"[discover:{phase}] {len(got)} candidate(s)")
            findings.extend(got)

        # --- Stage 4: validation (de-dup + confidence promotion) --------
        findings = self._dedup(findings)
        for f in findings:
            self._validate(f)

        # --- Stage 5: CVSS scoring + QA ---------------------------------
        for f in findings:
            self._score(f)
        self._qa(findings)

        # persist + evidence packages
        for f in findings:
            self.store.save_finding(f)
            self.evidence.package(f)

        confirmed = [f for f in findings if f.is_confirmed]
        self._emit(f"[done] {len(findings)} findings, {len(confirmed)} confirmed")
        return AgentResult(target=target, findings=findings, plan=plan,
                           planner=planner.explain(), run_dir=str(self.run_dir),
                           log=self.log)

    # ---- validation --------------------------------------------------
    def _validate(self, f: Finding) -> None:
        """Promote confidence based on deterministic static evidence.
        Coverage/informational items stay DETECTED (require manual/dynamic step)."""
        if f.category == "thickclient":
            f.confidence = Confidence.DETECTED.value
            return
        # deterministic static/filesystem/dependency signals with evidence => VALIDATED
        has_evidence = bool(f.evidence_ids)
        deterministic = f.category in ("static", "filesystem", "dependency", "network")
        if deterministic and has_evidence:
            f.confidence = Confidence.VALIDATED.value
        elif deterministic:
            f.confidence = Confidence.VALIDATED.value if f.cwe else Confidence.DETECTED.value
        else:
            f.confidence = Confidence.DETECTED.value

    # ---- scoring -----------------------------------------------------
    def _score(self, f: Finding) -> None:
        if f.severity == Severity.INFO.value and not f.cvss_rationale:
            f.cvss_vector = "N/A"
            return
        metrics = cvss.proposed_from_rationale(f.cvss_rationale)
        if not metrics:
            # no impact raised => informational
            f.severity = Severity.INFO.value
            f.cvss_vector = "N/A"
            return
        sc = cvss.score_metrics(metrics, local_defaults=self.settings.cvss_local_defaults)
        f.cvss_vector = sc.vector
        f.cvss_score = sc.base_score
        f.severity = sc.severity

    # ---- QA ----------------------------------------------------------
    def _qa(self, findings: list[Finding]) -> None:
        """Technical QA: ensure mandatory fields are present; fill N/A; flag issues."""
        for f in findings:
            if not f.remediation:
                f.remediation = "N/A"
            if not f.technical_impact:
                f.technical_impact = "N/A"
            if not f.cvss_vector:
                f.cvss_vector = "N/A"
            # A Free-Version screenshot is not a license-bypass PoC (doc guardrail)
            if "entitlement" in f.title.lower() or "license" in f.title.lower():
                if f.confidence == Confidence.VALIDATED.value and not any(
                        "protected function" in s.lower() for s in f.poc_steps):
                    f.confidence = Confidence.DETECTED.value
                    f.cvss_rationale["_qa"] = "Downgraded: entitlement bypass needs a protected-function PoC."

    def _dedup(self, findings: list[Finding]) -> list[Finding]:
        seen: dict[tuple[str, str], Finding] = {}
        out: list[Finding] = []
        for f in findings:
            key = (f.title, f.category)
            if key in seen:
                continue
            seen[key] = f
            out.append(f)
        return out
