"""CVSS v4.0 scoring engine (wraps the validated `cvss` library).

Design rule (Security AI Agents doc, section 3): the agent proposes metrics from
*verified evidence*; this engine validates the vector and derives the number.
Never invent a score from the description, and never default AV:N for a local app.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

from cvss import CVSS4

from .models import Severity

# CVSS v4.0 Base metric groups and the allowed values we validate against.
_BASE = {
    "AV": ["N", "A", "L", "P"],
    "AC": ["L", "H"],
    "AT": ["N", "P"],
    "PR": ["N", "L", "H"],
    "UI": ["N", "P", "A"],
    "VC": ["H", "L", "N"],
    "VI": ["H", "L", "N"],
    "VA": ["H", "L", "N"],
    "SC": ["H", "L", "N"],
    "SI": ["H", "L", "N"],
    "SA": ["H", "L", "N"],
}
_ORDER = list(_BASE.keys())
BASE_METRICS = set(_BASE)  # public: the recognised CVSS v4.0 base metric keys


def proposed_from_rationale(rationale: dict[str, str]) -> dict[str, str]:
    """Extract {metric: value} from a finding's rationale dict whose values look
    like 'L — reason'. Non-metric keys (e.g. '_metrics') are ignored."""
    out: dict[str, str] = {}
    for k, v in (rationale or {}).items():
        if k in _BASE and isinstance(v, str) and v:
            out[k] = v.split()[0].strip()
    return out


@dataclass
class Score:
    vector: str
    base_score: float
    severity: str
    rationale: dict[str, str] = field(default_factory=dict)


def _local_defaults(overrides: dict[str, str] | None) -> dict[str, str]:
    # Impact defaults to None; a finding must raise impact from evidence.
    base = {
        "AV": "L", "AC": "L", "AT": "N", "PR": "L", "UI": "N",
        "VC": "N", "VI": "N", "VA": "N", "SC": "N", "SI": "N", "SA": "N",
    }
    if overrides:
        base.update({k: v for k, v in overrides.items() if k in _BASE})
    return base


def build_vector(metrics: dict[str, str], local_defaults: dict[str, str] | None = None) -> str:
    """Compose a full CVSS:4.0 base vector from a partial metric dict."""
    m = _local_defaults(local_defaults)
    for k, v in (metrics or {}).items():
        if k in _BASE and v in _BASE[k]:
            m[k] = v
    parts = [f"{k}:{m[k]}" for k in _ORDER]
    return "CVSS:4.0/" + "/".join(parts)


def validate(vector: str) -> bool:
    try:
        CVSS4(vector)
        return True
    except Exception:
        return False


def score(vector: str, rationale: dict[str, str] | None = None) -> Score:
    c = CVSS4(vector)
    base = float(c.base_score)
    sev = Severity.from_cvss(base).value
    return Score(vector=vector, base_score=base, severity=sev, rationale=rationale or {})


def score_metrics(metrics: dict[str, str], rationale: dict[str, str] | None = None,
                  local_defaults: dict[str, str] | None = None) -> Score:
    vec = build_vector(metrics, local_defaults)
    return score(vec, rationale)
