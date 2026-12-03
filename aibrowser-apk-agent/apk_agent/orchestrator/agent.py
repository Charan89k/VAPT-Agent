"""The APK agent loop: scope -> recon (androguard) -> analyzers (Detected-only)
-> de-dup -> CVSS severity -> persist. Promotion stays human-only; coverage is
tracked separately."""
from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path
from typing import Callable

from .. import cvss
from ..broker import Broker, Tool
from ..config import Settings, claude_available
from ..coverage import Coverage
from ..db import Store
from ..evidence import EvidenceEngine
from ..models import Confidence, Finding, Severity, Target
from ..recon import recon_apk
from ..scope import ScopePolicy
from ..tool_registry import ToolRegistry
from ..analyzers.base import AnalyzerContext, ALL_ANALYZERS
from .planner import build_planner


@dataclass
class AgentResult:
    profile: dict
    target: Target | None
    findings: list[Finding]
    coverage: Coverage
    plan: list[str]
    planner: str
    run_dir: str
    log: list[str] = field(default_factory=list)

    @property
    def confirmed(self):
        return [f for f in self.findings if f.is_confirmed]

    @property
    def detected(self):
        return [f for f in self.findings if f.confidence == Confidence.DETECTED.value]


_DYNAMIC_TOOLS = ("adb", "frida")


def _default_approval(allow_review: bool, allow_dynamic: bool = False):
    # 'review' gates (low/medium corroboration tools) auto-granted; 'manual' gates
    # are denied EXCEPT the dynamic tools (adb/frida), which are granted only when
    # the operator explicitly opted into dynamic testing (an emulator is configured).
    def fn(tool: Tool, gate: str, argv: list[str]) -> bool:
        if tool.name in _DYNAMIC_TOOLS:
            return allow_dynamic
        return gate == "review" and allow_review
    return fn


class Agent:
    def __init__(self, settings: Settings, scope: ScopePolicy, registry: ToolRegistry,
                 run_dir: str | Path, workspace_dirs: list[str] | None = None,
                 approval_fn: Callable | None = None, log_fn: Callable[[str], None] | None = None,
                 allow_dynamic: bool = False):
        self.settings = settings
        self.scope = scope
        self.registry = registry
        self.run_dir = Path(run_dir)
        self.run_dir.mkdir(parents=True, exist_ok=True)
        self.store = Store(self.run_dir / "findings.db")
        self.evidence = EvidenceEngine(self.run_dir, store=self.store,
                                       stamp=bool(settings.get("evidence", "stamp_screenshots", default=True)),
                                       timezone=settings.get("evidence", "timezone", default="Asia/Kolkata"))
        self.broker = Broker(registry, scope, self.run_dir,
                             approval_fn=approval_fn or _default_approval(True, allow_dynamic),
                             store=self.store)
        self.coverage = Coverage()
        self.workspace_dirs = list(workspace_dirs or [])
        self.workspace_dirs.append(str(self.run_dir))
        self._log = log_fn or (lambda m: None)
        self.log: list[str] = []

    def _emit(self, m: str):
        self.log.append(m); self._log(m)

    def assess(self, profile: dict) -> AgentResult:
        apk_path = (profile.get("apk", {}) or {}).get("path")
        target = None
        if apk_path and Path(apk_path).exists():
            dec = self.scope.authorize_target(apk_path)
            if not dec.allowed:
                raise PermissionError(f"APK not authorized by scope: {dec.reason}")
            self._emit(f"[scope] authorized: {dec.reason}")
            target = recon_apk(apk_path)
            self.store.save_target(target)
            r = target.recon
            self._emit(f"[recon] {r.get('package')} v{r.get('version_name')} "
                       f"min={r.get('min_sdk')} target={r.get('target_sdk')} abis={r.get('abis')}")
        else:
            self._emit("[recon] APK not present — recorded as coverage")
            self.coverage.blocked("APK static analysis", "apk",
                                  detail="APK not extracted/available.",
                                  required_step="Extract the APK and set apk.path in the profile.")

        claude_ok = claude_available()
        planner = build_planner(self.settings.orchestrator_mode, self.settings.model, claude_ok)
        plan = planner.plan(profile)
        self._emit(f"[plan] {planner.explain()} order={plan}")

        ctx = AnalyzerContext(profile=profile, broker=self.broker, scope=self.scope,
                              evidence=self.evidence, coverage=self.coverage,
                              apk_target=target, workspace_dirs=self.workspace_dirs, store=self.store)
        registry = {name: fn for name, fn in ALL_ANALYZERS()}
        findings: list[Finding] = []
        for phase in plan:
            fn = registry.get(phase)
            if not fn:
                continue
            got = fn(ctx)
            self._emit(f"[discover:{phase}] {len(got)} Detected candidate(s)")
            findings.extend(got)

        findings = self._dedup(findings)
        for f in findings:
            self._score(f)
            f.target_id = target.id if target else ""
            self.store.save_finding(f)
            self.evidence.package(f)

        self._emit(f"[done] {len(findings)} Detected, {len(self.confirmed_in(findings))} Confirmed, "
                   f"{len(self.coverage.items)} coverage records")
        return AgentResult(profile=profile, target=target, findings=findings, coverage=self.coverage,
                           plan=plan, planner=planner.explain(), run_dir=str(self.run_dir), log=self.log)

    @staticmethod
    def confirmed_in(findings):
        return [f for f in findings if f.is_confirmed]

    def _score(self, f: Finding) -> None:
        metrics = cvss.proposed_from_rationale(f.cvss_rationale)
        if not metrics:
            f.severity = Severity.INFO.value
            f.cvss_vector = "N/A"
            return
        sc = cvss.score_metrics(metrics, local_defaults=self.settings.cvss_local_defaults)
        f.cvss_vector = sc.vector
        f.cvss_score = sc.base_score
        f.severity = sc.severity

    def _dedup(self, findings: list[Finding]) -> list[Finding]:
        seen, out = set(), []
        for f in findings:
            key = (f.title, f.component, f.parameter)
            if key in seen:
                continue
            seen.add(key)
            out.append(f)
        return out
