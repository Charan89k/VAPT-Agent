"""Validation state machine.

HARD RULE: automated stages only ever produce `Detected`. A finding advances to
`Validated` or `Reproduced` ONLY through `promote()`, which requires a human
actor, a reproduction method, and at least one evidence id. This is the single
code path allowed to raise confidence, and it is invoked only by validation_cli.
"""
from __future__ import annotations

from ..models import Confidence, Finding, now_iso

# Allowed confidence transitions (human-driven).
LEGAL_TRANSITIONS = {
    Confidence.DETECTED.value: {
        Confidence.VALIDATED.value,
        Confidence.REPRODUCED.value,
        Confidence.NOT_REPRODUCIBLE.value,
        Confidence.FALSE_POSITIVE.value,
    },
    Confidence.VALIDATED.value: {
        Confidence.REPRODUCED.value,
        Confidence.FALSE_POSITIVE.value,
    },
    Confidence.REPRODUCED.value: {
        Confidence.FALSE_POSITIVE.value,
    },
    Confidence.NOT_REPRODUCIBLE.value: {
        Confidence.VALIDATED.value, Confidence.REPRODUCED.value,
        Confidence.FALSE_POSITIVE.value,
    },
    Confidence.FALSE_POSITIVE.value: set(),
}


class TransitionError(ValueError):
    pass


def promote(finding: Finding, *, to: str, actor: str, method: str,
            evidence_ids: list[str], note: str = "") -> Finding:
    """Human-confirm a finding. Raises unless the transition is legal and the
    confirmation carries an actor + real evidence (for Validated/Reproduced)."""
    frm = finding.confidence
    if to not in LEGAL_TRANSITIONS.get(frm, set()):
        raise TransitionError(f"illegal transition {frm} -> {to}")
    if not actor or not str(actor).strip():
        raise TransitionError("a human actor is required to confirm a finding")
    if to in (Confidence.VALIDATED.value, Confidence.REPRODUCED.value):
        if not evidence_ids:
            raise TransitionError("Validated/Reproduced requires at least one evidence id")
        if not method or not method.strip():
            raise TransitionError("a reproduction method is required for Validated/Reproduced")
    finding.confidence = to
    finding.validation = {
        "by": actor, "at": now_iso(), "method": method,
        "to": to, "evidence_ids": list(evidence_ids), "note": note,
    }
    return finding
