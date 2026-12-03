"""Coverage tracking — SEPARATE from findings.

HARD RULE: coverage gaps (areas attempted but not conclusively assessed, or
skipped because a tool/target was unavailable) are recorded here and reported in
the coverage report. They never enter the findings table or the finding count.
"""
from __future__ import annotations

from dataclasses import dataclass, field, asdict
from typing import Any

from .models import now_iso


@dataclass
class CoverageItem:
    area: str                 # e.g. "Container image CVE scan"
    component: str            # desktop_exe | search_server | container
    status: str               # covered | partial | gap | blocked | manual-required
    detail: str = ""
    required_step: str = ""   # what would close the gap
    at: str = field(default_factory=now_iso)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


class Coverage:
    def __init__(self) -> None:
        self.items: list[CoverageItem] = []

    def record(self, area: str, component: str, status: str,
               detail: str = "", required_step: str = "") -> None:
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
