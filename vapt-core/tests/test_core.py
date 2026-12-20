import textwrap

import pytest

from tests.labserver import Hardened, Soft404, Weak, start
from vapt_core import report, runner, validation
from vapt_core.http import ScopedClient, ScopeError
from vapt_core.profile import ProfileError, Scope, load_profile


def profile_for(tmp_path, port, extra_components="", sensitive="['/admin']"):
    p = tmp_path / "t.yaml"
    p.write_text(textwrap.dedent(f"""
        target_id: lab
        display_name: Lab
        engagement: {{client: Lab, authorised_by: Tester}}
        scope: {{allowed_hosts: ["127.0.0.1:{port}"], max_requests: 400, min_interval_s: 0}}
        components:
          - name: web
            type: web_app
            base_url: http://127.0.0.1:{port}
            sensitive_paths: {sensitive}
        {extra_components}
    """))
    return load_profile(p)


@pytest.fixture
def weak():
    s = start(Weak); yield s; s.shutdown()


def titles(store):
    return {f.title for f in store.findings()}


def test_weak_server_detections(tmp_path, weak):
    store = runner.run(profile_for(tmp_path, weak.server_port), tmp_path / "runs")
    t = " | ".join(sorted(titles(store)))
    for expected in ["cleartext HTTP", "Missing HTTP security headers", "Cookies set without",
                     "version disclosed", "CORS reflects arbitrary origins with credentials",
                     "Git repository", "Environment file", "Directory listing", "stack trace",
                     "Protected path readable", "reflection of 'q'", "SQL injection candidate",
                     "Open redirect via 'next'", "TRACE"]:
        assert expected in t, expected
    fs = store.findings()
    assert all(f.confidence == "Detected" for f in fs)        # never self-confirmed
    assert all(store.evidence_for(f.id) for f in fs)            # no evidence = no finding
    assert all(f.cvss_vector.startswith("CVSS:4.0/") for f in fs)
    assert weak.posts == 0                                      # nothing state-changing sent
    assert "http://other.example/x?y=1" not in [r.get("url") for r in store_requests(store)]


def store_requests(store):
    import json
    return [json.loads(d) for (d,) in store.db.execute("SELECT data FROM requests")]


def test_hardened_server_is_quiet(tmp_path):
    s = start(Hardened)
    try:
        store = runner.run(profile_for(tmp_path, s.server_port), tmp_path / "runs")
    finally:
        s.shutdown()
    assert titles(store) == {"Application served over cleartext HTTP"}


def test_soft404_does_not_create_file_findings(tmp_path):
    s = start(Soft404)
    try:
        store = runner.run(profile_for(tmp_path, s.server_port, sensitive="[]"), tmp_path / "runs")
    finally:
        s.shutdown()
    assert not any("exposed" in x or "Protected" in x for x in titles(store))


def test_scope_guard_refuses_out_of_scope_and_unsafe_methods():
    c = ScopedClient(Scope(allowed_hosts=["127.0.0.1:1"], min_interval_s=0))
    with pytest.raises(ScopeError):
        c.request("http://evil.example/")
    with pytest.raises(ScopeError):
        c.request("http://127.0.0.1:1/", method="POST")
    with pytest.raises(ScopeError):
        c.request("http://127.0.0.1:2/")          # same host, other port
    assert c.sent == 0


def test_redirects_are_not_followed(weak):
    c = ScopedClient(Scope(allowed_hosts=[f"127.0.0.1:{weak.server_port}"], min_interval_s=0))
    r = c.request(f"http://127.0.0.1:{weak.server_port}/go?next=http://evil.example/")
    assert r.status == 302 and c.sent == 1


def test_budget_is_enforced(weak):
    from vapt_core.http import BudgetExceeded
    c = ScopedClient(Scope(allowed_hosts=[f"127.0.0.1:{weak.server_port}"], max_requests=1,
                           min_interval_s=0))
    c.request(f"http://127.0.0.1:{weak.server_port}/")
    with pytest.raises(BudgetExceeded):
        c.request(f"http://127.0.0.1:{weak.server_port}/")


@pytest.mark.parametrize("body,msg", [
    ("engagement: {authorised_by: X}\nscope: {allowed_hosts: [a]}\ncomponents: [{name: w, type: web_app}]", "target_id"),
    ("target_id: t\nscope: {allowed_hosts: [a]}\ncomponents: [{name: w, type: web_app}]", "authorised_by"),
    ("target_id: t\nengagement: {authorised_by: X}\ncomponents: [{name: w, type: web_app}]", "allowed_hosts"),
    ("target_id: t\nengagement: {authorised_by: X}\nscope: {allowed_hosts: [a.test]}\n"
     "components: [{name: w, type: web_app, base_url: 'http://b.test'}]", "not in scope"),
])
def test_profile_validation(tmp_path, body, msg):
    p = tmp_path / "p.yaml"; p.write_text(body)
    with pytest.raises(ProfileError, match=msg):
        load_profile(p)


def test_unported_component_is_blocked_coverage(tmp_path, weak):
    extra = "  - {name: desk, type: windows_exe, exe_path: 'C:/x.exe'}"
    store = runner.run(profile_for(tmp_path, weak.server_port, extra_components=extra), tmp_path / "r")
    blocked = [c for c in store.coverage() if c["component"] == "desk"]
    assert blocked and blocked[0]["status"] == "blocked"


def test_human_gate_and_report(tmp_path, weak):
    store = runner.run(profile_for(tmp_path, weak.server_port), tmp_path / "runs")
    f = next(x for x in store.findings() if "Environment file" in x.title)
    with pytest.raises(validation.ValidationError):
        validation.confirm(store, f.id, by="", note="x")
    with pytest.raises(validation.ValidationError):
        validation.confirm(store, f.id, by="A", note="x", cvss_vector="CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:N/VA:N/SC:N/SI:N/SA:N")
    validation.confirm(store, f.id, by="Asha", note="curl /.env returned DB_PASSWORD")
    other = next(x for x in store.findings() if "TRACE" in x.title)
    validation.reject(store, other.id, by="Asha", note="TRACE returns 405 when sent")
    text = report.render(store).read_text()
    confirmed = text.split("## 2. Confirmed findings")[1].split("## 3.")[0]
    assert "Environment file" in confirmed and "TRACE" not in confirmed
    assert "Rejected as false positives" in text and "DRAFT" in text
