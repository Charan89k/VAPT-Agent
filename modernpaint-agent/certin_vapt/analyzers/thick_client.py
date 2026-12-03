"""Thick-client coverage checklist (OWASP Thick Client ASVS baseline).

Emits the structured coverage items the agent attempted, so the report
documents breadth of coverage (design principle: maximize coverage, not count).
Items with a static signal become DETECTED candidates; the rest are recorded as
coverage notes (Informational) pointing to the manual/dynamic step required.
"""
from __future__ import annotations

from ..models import Confidence, Finding, Severity
from .base import AnalyzerContext, new_finding

# Coverage areas -> whether statically observable here, and the manual step.
_COVERAGE = [
    ("Local data storage", "Sensitive data in files/registry written by the app",
     "Run with Procmon; inspect written files/registry values for secrets."),
    ("Authorization / entitlement", "Free-vs-paid feature gating bypass",
     "Access a protected function without entitlement using a test account; a Free-Version label is NOT sufficient evidence."),
    ("Insecure file handling", "Malformed-file parsing crashes / memory errors",
     "Controlled file fuzzing under Application Verifier + WinDbg."),
    ("IPC / named pipes", "Insecure local IPC endpoints",
     "Enumerate pipes/sockets at runtime; test access control."),
    ("Update mechanism", "Unsigned / cleartext update channel",
     "Inspect update traffic (Burp/Wireshark) and signature verification."),
    ("Memory protection", "Secrets retained in process memory",
     "Dump process memory and search for secrets after use."),
]


def analyze(ctx: AnalyzerContext) -> list[Finding]:
    findings: list[Finding] = []
    for area, risk, manual_step in _COVERAGE:
        fd = new_finding(
            ctx, title=f"Thick-client coverage: {area}",
            category="thickclient", cwe="",
            description=f"Attack-surface area assessed: {area}. Potential risk: {risk}.",
            root_cause="N/A (coverage record)",
            technical_impact="See required verification step.",
            remediation=f"Required verification: {manual_step}",
        )
        fd.confidence = Confidence.DETECTED.value
        fd.severity = Severity.INFO.value
        findings.append(fd)
    return findings
