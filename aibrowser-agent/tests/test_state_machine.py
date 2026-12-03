"""The validation gate: no auto-promotion; promotion needs a human + evidence."""
import pytest

from aib_agent.models import Finding, Confidence
from aib_agent.validation import promote, TransitionError


def _f():
    return Finding(title="t", category="static", component="search_server")


def test_new_finding_is_detected_and_not_confirmed():
    f = _f()
    assert f.confidence == Confidence.DETECTED.value
    assert f.is_confirmed is False


def test_promote_requires_evidence_for_validated():
    f = _f()
    with pytest.raises(TransitionError):
        promote(f, to="Validated", actor="Pravallika", method="repro", evidence_ids=[])
    assert f.confidence == Confidence.DETECTED.value  # unchanged


def test_promote_requires_actor():
    f = _f()
    with pytest.raises(TransitionError):
        promote(f, to="Reproduced", actor="", method="repro", evidence_ids=["EV-1"])


def test_promote_success_sets_confirmed():
    f = _f()
    promote(f, to="Reproduced", actor="Pravallika Ch", method="replayed request",
            evidence_ids=["EV-1"], note="ok")
    assert f.confidence == Confidence.REPRODUCED.value
    assert f.is_confirmed is True
    assert f.validation["by"] == "Pravallika Ch"


def test_illegal_transition_refused():
    f = _f()
    promote(f, to="False positive", actor="QA", method="", evidence_ids=[])
    with pytest.raises(TransitionError):
        promote(f, to="Validated", actor="QA", method="x", evidence_ids=["EV-2"])
