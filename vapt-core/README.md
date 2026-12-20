# vapt-core: one generic VAPT agent

The target-agnostic core the per-testbed agents in this repo are being merged into.
A target profile (YAML) lists typed components; the core loads it, enforces scope,
runs the plugin for each component type and writes a draft client report.

**First target type: `web_app` / `api`.** Non-destructive checks only: transport/HSTS,
security headers, cookie flags, version banners, CORS reflection, advertised methods,
exposed files (.git, .env, actuator, phpinfo...), directory listing, stack traces,
OpenAPI discovery, unauthenticated access to listed sensitive paths, and benign
canary probes on crawled parameters (reflection, SQL error signals, open redirect).

## Safety rails (enforced in code, covered by tests)
- Every request goes through `ScopedClient`: host must be in `scope.allowed_hosts`,
  only GET/HEAD/OPTIONS, redirects never followed, hard request budget, rate limit.
- A profile without `engagement.authorised_by` or `scope.allowed_hosts` will not run.
- Plugins only create `Detected` findings, each with saved evidence. Only a named
  human can `confirm` (with a reproduction note) or `reject` one.
- The report is always a DRAFT; confirmed findings and unreviewed detections are
  kept apart, and coverage gaps are never counted as findings.

## Use
```
pip install -r requirements.txt
python -m vapt_core run --target targets/example_webapp.yaml
python -m vapt_core confirm runs/<target>/<ts> F-xxxx --by "Name" --note "How I reproduced it"
python -m vapt_core report runs/<target>/<ts>
python -m pytest -q tests
```

## Not yet ported
`windows_exe`, `android_apk` and `docker_service` components are recorded as blocked
coverage and still run through the existing testbed agents until they are ported here.
