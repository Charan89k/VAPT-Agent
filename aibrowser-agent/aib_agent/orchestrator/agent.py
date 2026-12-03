"""The AI Browser agent loop.

Stages: scope/recon -> discovery (Detected only) -> de-dup/correlate -> CVSS
severity estimate -> persist. It NEVER promotes confidence past Detected; that
is reserved for validation_cli (human). Coverage is tracked separately.
"""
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
from ..recon import recon_target
from ..scope import ScopePolicy
from ..tool_registry import ToolRegistry
from ..analyzers.base import AnalyzerContext, ALL_ANALYZERS
from .planner import build_planner


@dataclass
class AgentResult:
    profile: dict
    findings: list[Finding]
    coverage: Coverage
    plan: list[str]
    planner: str
    run_dir: str
    desktop_target: Target | None = None
    log: list[str] = field(default_factory=list)

    @property
    def confirmed(self) -> list[Finding]:
        # Human-confirmed only. A fresh automated run returns [].
        return [f for f in self.findings if f.is_confirmed]

    @property
    def detected(self) -> list[Finding]:
        return [f for f in self.findings if f.confidence == Confidence.DETECTED.value]


def _default_approval(allow_review: bool):
    def fn(tool: Tool, gate: str, argv: list[str]) -> bool:
        return gate == "review" and allow_review   # never auto-grant 'manual'
    return fn


class Agent:
    def __init__(self, settings: Settings, scope: ScopePolicy, registry: ToolRegistry,
                 run_dir: str | Path, workspace_dirs: list[str] | None = None,
                 approval_fn: Callable | None = None, log_fn: Callable[[str], None] | None = None):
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
                             approval_fn=approval_fn or _default_approval(True), store=self.store)
        self.coverage = Coverage()
        # agent-owned dirs that must NEVER be reported as findings
        self.workspace_dirs = list(workspace_dirs or [])
        self.workspace_dirs.append(str(self.run_dir))
        self._log = log_fn or (lambda m: None)
        self.log: list[str] = []

    def _emit(self, m: str):
        self.log.append(m); self._log(m)

    def assess(self, profile: dict) -> AgentResult:
        # --- recon the desktop exe if present & in scope ------------------
        desktop_target = None
        dcomp = (profile.get("components", {}).get("desktop_exe", {}) or {})
        dpath = dcomp.get("path")
        if dpath and Path(dpath).exists():
            dec = self.scope.authorize_target(dpath)
            if dec.allowed:
                desktop_target = recon_target(dpath)
                self.store.save_target(desktop_target)
                self._emit(f"[recon] desktop exe {desktop_target.name} type={desktop_target.type} "
                           f"signed={desktop_target.recon.get('authenticode_signed')}")
            else:
                self._emit(f"[scope] desktop exe not authorized: {dec.reason}")
                self.coverage.blocked("Desktop executable static analysis", "desktop_exe",
                                      detail=dec.reason, required_step="Add the exe to scope with its SHA-256.")
        else:
            self._emit("[recon] desktop exe not present (archive not extracted) — recorded as coverage")
            self.coverage.blocked("Desktop executable static analysis", "desktop_exe",
                                  detail="Desktop exe not extracted/available.",
                                  required_step="Extract the desktop exe and set components.desktop_exe.path.")

        claude_ok = claude_available()
        planner = build_planner(self.settings.orchestrator_mode, self.settings.model, claude_ok)
        plan = planner.plan(profile)
        self._emit(f"[plan] {planner.explain()} order={plan}")

        ctx = AnalyzerContext(profile=profile, broker=self.broker, scope=self.scope,
                              evidence=self.evidence, coverage=self.coverage,
                              workspace_dirs=self.workspace_dirs, desktop_target=desktop_target,
                              store=self.store)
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
        # safety net: drop any finding that points at an agent-owned dir
        findings = [f for f in findings if not self._is_self_dir(ctx, f)]
        for f in findings:
            self._score(f)                     # severity estimate; confidence stays Detected
            # Attribute provenance by component — only desktop_exe findings carry the
            # desktop target id; server/container findings must not be mis-attributed.
            f.target_id = desktop_target.id if (desktop_target and f.component == "desktop_exe") else ""
            self.store.save_finding(f)
            self.evidence.package(f)

        self._emit(f"[done] {len(findings)} Detected finding(s), {len(self.confirmed_in(findings))} Confirmed "
                   f"(human-confirmed), {len(self.coverage.items)} coverage records")
        return AgentResult(profile=profile, findings=findings, coverage=self.coverage,
                           plan=plan, planner=planner.explain(), run_dir=str(self.run_dir),
                           desktop_target=desktop_target, log=self.log)

    @staticmethod
    def confirmed_in(findings):
        return [f for f in findings if f.is_confirmed]

    # Directory-property vulnerability classes (about a PATH being writable/
    # hijackable). Only these are suppressed when they point at an agent-owned
    # dir — binary-property findings (signature/secrets/etc.) keep their path
    # even while the binary temporarily lives under _download.
    _DIR_CLASS_CWE = {"CWE-276", "CWE-427", "CWE-732"}

    def _is_self_dir(self, ctx: AnalyzerContext, f: Finding) -> bool:
        is_dir_class = f.category == "filesystem" or f.cwe in self._DIR_CLASS_CWE
        if not is_dir_class:
            return False
        for v in (f.vulnerable_location, f.path_port_url):
            if v and ("\\" in v or "/" in v) and ctx.is_agent_owned(v):
                self._emit(f"[guard] dropped self-directory finding: {f.title} -> {v}")
                return True
        return False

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
        seen: set[tuple[str, str, str]] = set()
        out: list[Finding] = []
        for f in findings:
            key = (f.title, f.component, f.path_port_url)
            if key in seen:
                continue
            seen.add(key)
            out.append(f)
        return out
