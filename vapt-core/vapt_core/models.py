"""Plain data model shared by every component plugin."""
from __future__ import annotations

import time
import uuid
from dataclasses import asdict, dataclass, field
from typing import Any


def now_iso() -> str:
    """Local time with UTC offset: evidence must carry the exact date/time."""
    return time.strftime("%Y-%m-%d %H:%M:%S %z", time.localtime())


def _uid(prefix: str) -> str:
    return f"{prefix}-{uuid.uuid4().hex[:8]}"


# Confidence ladder. Plugins may only ever produce DETECTED; the two confirmed
# states are set exclusively by validation.confirm() with a named human.
DETECTED = "Detected"
VALIDATED = "Validated"
REPRODUCED = "Reproduced"
FALSE_POSITIVE = "False positive"
CONFIRMED_STATES = {VALIDATED, REPRODUCED}


@dataclass
class Finding:
    title: str
    category: str                 # transport | config | exposure | input | authn | authz | info
    component: str                # component name from the profile
    description: str = ""
    location: str = ""            # URL / file / function
    parameter: str = ""
    cwe: str = ""
    remediation: str = ""
    poc_steps: list[str] = field(default_factory=list)
    references: list[str] = field(default_factory=list)
    # Proposed CVSS v4.0 metrics -> "value — reason". Score is derived, never typed in.
    cvss_rationale: dict[str, str] = field(default_factory=dict)
    cvss_vector: str = ""
    cvss_score: float = 0.0
    severity: str = "None"
    confidence: str = DETECTED
    validation: dict[str, Any] = field(default_factory=dict)  # {by, at, note, decision}
    discovered_at: str = field(default_factory=now_iso)
    id: str = field(default_factory=lambda: _uid("F"))

    @property
    def is_confirmed(self) -> bool:
        return self.confidence in CONFIRMED_STATES and bool(self.validation.get("by"))

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class Evidence:
    finding_id: str
    description: str
    path: str
    sha256: str
    url_or_ip: str = ""
    captured_at: str = field(default_factory=now_iso)
    id: str = field(default_factory=lambda: _uid("EV"))

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class CoverageItem:
    area: str
    component: str
    status: str                   # covered | gap | blocked | manual-required
    detail: str = ""
    required_step: str = ""
    at: str = field(default_factory=now_iso)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


class Coverage:
    """What was attempted. Never counted as findings."""

    def __init__(self) -> None:
        self.items: list[CoverageItem] = []

    def record(self, area, component, status, detail="", required_step=""):
        self.items.append(CoverageItem(area, component, status, detail, required_step))

    def covered(self, area, component, detail=""):
        self.record(area, component, "covered", detail)

    def gap(self, area, component, detail="", required_step=""):
        self.record(area, component, "gap", detail, required_step)

    def blocked(self, area, component, detail="", required_step=""):
        self.record(area, component, "blocked", detail, required_step)

    def manual(self, area, component, detail="", required_step=""):
        self.record(area, component, "manual-required", detail, required_step)

    def summary(self) -> dict[str, int]:
        out: dict[str, int] = {}
        for i in self.items:
            out[i.status] = out.get(i.status, 0) + 1
        return out
