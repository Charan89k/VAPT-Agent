"""Human-gated validation: no auto-promotion; promotion needs a human + evidence."""
import pytest

from apk_agent.models import Finding, Confidence
from apk_agent.validation import promote, TransitionError


def _f():
    return Finding(title="t", category="manifest", component="apk")


def test_new_finding_is_detected_and_not_confirmed():
    f = _f()
    assert f.confidence == Confidence.DETECTED.value
    assert f.is_confirmed is False


def test_promote_requires_evidence():
    f = _f()
    with pytest.raises(TransitionError):
        promote(f, to="Validated", actor="Analyst", method="repro", evidence_ids=[])
    assert f.confidence == Confidence.DETECTED.value


def test_promote_success():
    f = _f()
    promote(f, to="Reproduced", actor="Analyst", method="adb repro", evidence_ids=["EV-1"])
    assert f.is_confirmed is True and f.validation["by"] == "Analyst"
