"""Core data model for the VAPT agent.

Deliberately plain dataclasses so findings serialize cleanly to the DB,
to JSON evidence manifests, and to the CERT-In report templates.
"""
from __future__ import annotations

import enum
import time
import uuid
from dataclasses import dataclass, field, asdict
from typing import Any, Optional


def _uid(prefix: str) -> str:
    return f"{prefix}-{uuid.uuid4().hex[:8]}"


def now_iso() -> str:
    # Local time with offset; CERT-In requires exact date/time on evidence.
    return time.strftime("%Y-%m-%d %H:%M:%S %z", time.localtime())


class Severity(str, enum.Enum):
    CRITICAL = "Critical"
    HIGH = "High"
    MEDIUM = "Medium"
    LOW = "Low"
    INFO = "Informational"
    NONE = "None"

    @staticmethod
    def from_cvss(score: float) -> "Severity":
        if score <= 0.0:
            return Severity.NONE
        if score < 4.0:
            return Severity.LOW
        if score < 7.0:
            return Severity.MEDIUM
        if score < 9.0:
            return Severity.HIGH
        return Severity.CRITICAL


class Confidence(str, enum.Enum):
    """Evidence confidence (Security AI Agents doc, section 4)."""
    DETECTED = "Detected"              # a tool flagged a potential weakness
    VALIDATED = "Validated"           # evidence confirms the weakness
    REPRODUCED = "Reproduced"         # reproduced under controlled conditions
    NOT_REPRODUCIBLE = "Not reproducible"
    FALSE_POSITIVE = "False positive"

    @property
    def is_confirmed(self) -> bool:
        return self in (Confidence.VALIDATED, Confidence.REPRODUCED)


class FindingStatus(str, enum.Enum):
    """Re-test lifecycle status (methodology Stage 7)."""
    OPEN = "Open"
    REMEDIATED_PENDING_RETEST = "Remediated - Pending Retest"
    PARTIALLY_REMEDIATED = "Partially Remediated"
    CLOSED = "Closed"
    RISK_ACCEPTED = "Risk Accepted"
    FALSE_POSITIVE = "False Positive"


@dataclass
class Target:
    path: str
    sha256: str = ""
    name: str = ""
    type: str = "unknown"             # dotnet | native | web | api | unknown
    arch: str = ""
    version: str = ""
    size_bytes: int = 0
    recon: dict[str, Any] = field(default_factory=dict)
    id: str = field(default_factory=lambda: _uid("TGT"))

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class Evidence:
    kind: str                         # text | file | screenshot | tool_output
    description: str
    path: str = ""                    # on-disk artifact (relative to run dir)
    sha256: str = ""
    captured_at: str = field(default_factory=now_iso)
    source_tool: str = ""
    url_or_ip: str = ""               # stamped on screenshots per CERT-In
    finding_id: str = ""
    id: str = field(default_factory=lambda: _uid("EV"))

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class ToolRun:
    tool: str
    template: str
    argv: list[str]
    status: str                       # ok | skipped | error | timeout | denied
    exit_code: Optional[int] = None
    stdout_path: str = ""
    stderr_path: str = ""
    artifacts: list[str] = field(default_factory=list)
    note: str = ""
    started_at: str = field(default_factory=now_iso)
    duration_s: float = 0.0
    id: str = field(default_factory=lambda: _uid("RUN"))

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class Finding:
    title: str
    category: str                     # static | dynamic | filesystem | network | dependency | thickclient
    description: str = ""
    # CERT-In Para VI detailed-report fields
    vulnerable_location: str = ""     # file / component / error location
    path_port_url: str = ""
    parameter: str = ""
    cwe: str = ""
    cve: str = ""
    cvss_vector: str = ""
    cvss_score: float = 0.0
    epss: str = "N/A"
    severity: str = Severity.NONE.value
    root_cause: str = ""
    technical_impact: str = ""
    business_impact: str = ""
    poc_steps: list[str] = field(default_factory=list)
    remediation: str = ""
    references: list[str] = field(default_factory=list)
    # tracking
    confidence: str = Confidence.DETECTED.value
    status: str = FindingStatus.OPEN.value
    cvss_rationale: dict[str, str] = field(default_factory=dict)
    evidence_ids: list[str] = field(default_factory=list)
    # Human validation gate (set ONLY by validation_cli; never by automated stages)
    validation: dict[str, Any] = field(default_factory=dict)  # {by, at, method, evidence_ids, note}
    component: str = ""          # desktop_exe | search_server | container
    target_id: str = ""
    discovered_at: str = field(default_factory=now_iso)
    id: str = field(default_factory=lambda: _uid("VULN"))

    @property
    def is_confirmed(self) -> bool:
        """Confirmed ONLY when a human promoted it to Validated/Reproduced with evidence."""
        return Confidence(self.confidence).is_confirmed and bool(self.validation.get("by"))

    def field_or_na(self, name: str) -> str:
        """Para VI: blank fields are not permitted -> 'N/A'."""
        val = getattr(self, name, None)
        if val is None or val == "" or val == []:
            return "N/A"
        if isinstance(val, list):
            return "; ".join(str(v) for v in val)
        return str(val)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)
