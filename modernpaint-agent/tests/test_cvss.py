"""CVSS v4.0 engine tests."""
from certin_vapt import cvss


def test_known_vector_score():
    sc = cvss.score("CVSS:4.0/AV:L/AC:L/AT:N/PR:L/UI:N/VC:H/VI:H/VA:N/SC:N/SI:N/SA:N")
    assert sc.base_score == 8.4
    assert sc.severity == "High"


def test_build_vector_defaults_local_not_network():
    vec = cvss.build_vector({"VC": "H"})
    assert "AV:L" in vec        # must NOT default to AV:N for a local app
    assert "VC:H" in vec


def test_validate_rejects_garbage():
    assert cvss.validate("not-a-vector") is False
    assert cvss.validate("CVSS:4.0/AV:L/AC:L/AT:N/PR:L/UI:N/VC:N/VI:N/VA:N/SC:N/SI:N/SA:N") is True


def test_proposed_from_rationale_parses_values():
    rationale = {"VC": "H — reads secrets", "AV": "L — local", "_metrics": "junk"}
    got = cvss.proposed_from_rationale(rationale)
    assert got == {"VC": "H", "AV": "L"}
