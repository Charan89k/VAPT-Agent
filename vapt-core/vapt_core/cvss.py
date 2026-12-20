"""CVSS v4.0 via the tested `cvss` library. Checks propose metrics with reasons;
the number always comes from the library, never from the model or a check."""
from __future__ import annotations

from cvss import CVSS4

BASE_ORDER = ["AV", "AC", "AT", "PR", "UI", "VC", "VI", "VA", "SC", "SI", "SA"]
ALLOWED = {"AV": "NALP", "AC": "LH", "AT": "NP", "PR": "NLH", "UI": "NPA",
           "VC": "HLN", "VI": "HLN", "VA": "HLN", "SC": "HLN", "SI": "HLN", "SA": "HLN"}
# Baseline for a remotely reachable web component; checks override what their
# evidence supports. Impact defaults to None so nothing is inflated by default.
WEB_DEFAULTS = {"AV": "N", "AC": "L", "AT": "N", "PR": "N", "UI": "N",
                "VC": "N", "VI": "N", "VA": "N", "SC": "N", "SI": "N", "SA": "N"}


def vector_from(metrics: dict[str, str], defaults: dict[str, str] = WEB_DEFAULTS) -> str:
    m = {**defaults, **metrics}
    for k in BASE_ORDER:
        if m.get(k, "") not in ALLOWED[k] or len(m.get(k, "")) != 1:
            raise ValueError(f"invalid CVSS v4.0 value {k}:{m.get(k)!r}")
    return "CVSS:4.0/" + "/".join(f"{k}:{m[k]}" for k in BASE_ORDER)


def score(vector: str) -> tuple[float, str]:
    c = CVSS4(vector)
    return float(c.base_score), str(c.severity)


def apply(finding, metrics: dict[str, tuple[str, str]]) -> None:
    """Record proposed metrics with reasons and derive vector/score/severity."""
    for k, (v, why) in metrics.items():
        finding.cvss_rationale[k] = f"{v} — {why}"
    finding.cvss_vector = vector_from({k: v for k, (v, _) in metrics.items()})
    finding.cvss_score, finding.severity = score(finding.cvss_vector)
