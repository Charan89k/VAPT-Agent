"""The human gate. Automated code never calls these; the CLI does, and only
with a named person and a reproduction note."""
from __future__ import annotations

from . import cvss
from .models import FALSE_POSITIVE, REPRODUCED, VALIDATED, now_iso
from .store import RunStore


class ValidationError(Exception):
    pass


def confirm(store: RunStore, fid: str, *, by: str, note: str, reproduced: bool = True,
            cvss_vector: str | None = None, rationale: str | None = None):
    if not by.strip() or not note.strip():
        raise ValidationError("confirm needs --by (your name) and --note (how you reproduced it)")
    f = store.finding(fid)
    if not store.evidence_for(fid):
        raise ValidationError("no evidence attached: no evidence = no completion")
    if cvss_vector:
        if not rationale:
            raise ValidationError("an explicit CVSS vector needs a --rationale")
        f.cvss_vector = cvss_vector
        f.cvss_score, f.severity = cvss.score(cvss_vector)
        f.cvss_rationale["_override"] = f"{by}: {rationale}"
    f.confidence = REPRODUCED if reproduced else VALIDATED
    f.validation = {"by": by, "at": now_iso(), "note": note, "decision": f.confidence}
    store.save_finding(f)
    return f


def reject(store: RunStore, fid: str, *, by: str, note: str):
    if not by.strip() or not note.strip():
        raise ValidationError("reject needs --by and --note")
    f = store.finding(fid)
    f.confidence = FALSE_POSITIVE
    f.validation = {"by": by, "at": now_iso(), "note": note, "decision": FALSE_POSITIVE}
    store.save_finding(f)
    return f
