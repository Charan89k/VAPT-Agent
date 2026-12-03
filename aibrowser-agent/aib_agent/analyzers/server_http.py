"""Dynamic server-side HTTP control verification (AI Browser search server).

Verifies the server's OWN controls with benign, non-destructive probes and
records each result as a Detected finding (with real request/response evidence)
or as coverage. Never destructive: no data modification, no injection payloads
that exfiltrate or alter data — only safe canaries and error-signal probes.

If the server base_url is absent or unreachable, every area is recorded as
coverage=blocked and NO findings are produced (no fabrication).
"""
from __future__ import annotations

import time
import urllib.error
import urllib.request

from ..models import Finding
from .base import AnalyzerContext, new_finding, propose_metrics

COMP = "search_server"
_CANARY = "aibztest31337"            # benign reflection canary
_ERR_PROBE = "'\""                   # benign error-trigger (quote chars)
_SEC_HEADERS = ["Content-Security-Policy", "Strict-Transport-Security",
                "X-Content-Type-Options", "X-Frame-Options"]


def _request(url: str, method="GET", headers=None, timeout=4):
    req = urllib.request.Request(url, method=method, headers=headers or {})
    try:
        with urllib.request.urlopen(req, timeout=timeout) as r:
            body = r.read(20000).decode("utf-8", "replace")
            return {"status": r.status, "headers": dict(r.headers), "body": body, "url": url}
    except urllib.error.HTTPError as e:
        body = e.read(20000).decode("utf-8", "replace") if e.fp else ""
        return {"status": e.code, "headers": dict(e.headers or {}), "body": body, "url": url}
    except Exception as e:
        return {"error": str(e), "url": url}


def _reachable(base: str, timeout=3) -> bool:
    return "error" not in _request(base, timeout=timeout)


def analyze(ctx: AnalyzerContext) -> list[Finding]:
    server = ctx.profile.get("server", {}) or {}
    base = (server.get("base_url") or "").rstrip("/")
    areas = ["Authentication enforcement", "Authorization / access control",
             "Transport security", "Security headers", "Information disclosure",
             "Reflected input handling (XSS)", "Injection resistance", "Rate limiting"]
    if not base:
        for a in areas:
            ctx.coverage.blocked(a, COMP, detail="No server base_url in profile.",
                                 required_step="Start the search server and set server.base_url (loopback), then re-run.")
        return []
    if not _reachable(base):
        for a in areas:
            ctx.coverage.blocked(a, COMP, detail=f"Server not reachable at {base}.",
                                 required_step="Launch the server (Docker running) on authorized loopback, then re-run.")
        return []

    findings: list[Finding] = []
    endpoints = server.get("endpoints", {}) or {}
    sensitive = endpoints.get("sensitive", ["/api/admin", "/api/config", "/api/history", "/api/results"])

    # 1) Transport security
    if base.startswith("http://"):
        fd = new_finding(ctx, title="Server API served over cleartext HTTP",
                         category="network", component=COMP, cwe="CWE-319",
                         description=f"The server API base {base} uses HTTP without TLS.",
                         root_cause="No transport encryption.",
                         technical_impact="Credentials/queries/results interceptable on the network path.",
                         remediation="Serve the API exclusively over TLS; redirect HTTP to HTTPS.",
                         location=base, path_port_url=base,
                         references=["https://cwe.mitre.org/data/definitions/319.html"],
                         poc_steps=[f"Observe the base URL scheme is http:// at {base}."])
        propose_metrics(fd, {"AV": ("A", "network interception"), "VC": ("L", "data exposed")})
        ctx.evidence.attach(fd, ctx.evidence.capture_text(fd.id, "transport", f"base_url={base}"))
        findings.append(fd)
    else:
        ctx.coverage.covered("Transport security", COMP, "HTTPS base URL")

    # 2) Security headers
    root = _request(base)
    if "error" not in root:
        missing = [h for h in _SEC_HEADERS if h not in {k.title(): v for k, v in root["headers"].items()}
                   and h not in root["headers"]]
        if missing:
            fd = new_finding(ctx, title="Missing HTTP security headers",
                             category="config", component=COMP, cwe="CWE-693",
                             description=f"Responses lack: {', '.join(missing)}.",
                             root_cause="Security headers not set by the server.",
                             technical_impact="Weakened defense-in-depth (clickjacking, MIME sniffing, no HSTS).",
                             remediation="Set CSP, HSTS, X-Content-Type-Options, X-Frame-Options.",
                             location=base, path_port_url=base, parameter=", ".join(missing),
                             references=["https://owasp.org/www-project-secure-headers/"],
                             poc_steps=[f"GET {base} — response headers omit {', '.join(missing)}."])
            propose_metrics(fd, {"VI": ("L", "defense-in-depth gap")})
            ctx.evidence.attach(fd, ctx.evidence.capture_text(fd.id, "root response headers", str(root["headers"])))
            findings.append(fd)
        else:
            ctx.coverage.covered("Security headers", COMP, "all checked headers present")

    # 3) Authentication enforcement on sensitive endpoints (benign GET, no creds)
    for ep in sensitive:
        url = base + ep
        resp = _request(url)
        if "error" in resp:
            ctx.coverage.gap("Authentication enforcement", COMP, detail=f"{url}: {resp['error']}")
            continue
        if resp["status"] == 200 and len(resp["body"]) > 0:
            fd = new_finding(ctx, title=f"Sensitive endpoint reachable without authentication ({ep})",
                             category="dynamic", component=COMP, cwe="CWE-306",
                             description=f"GET {url} returned 200 with a body and no credentials supplied.",
                             root_cause="Missing authentication on a sensitive endpoint.",
                             technical_impact="Unauthenticated access to protected data/functions.",
                             remediation="Enforce authentication/authorization on all sensitive endpoints.",
                             location=ep, path_port_url=url,
                             references=["https://cwe.mitre.org/data/definitions/306.html"],
                             poc_steps=[f"Send GET {url} with no auth header.",
                                        "Observe HTTP 200 with data (see evidence)."])
            propose_metrics(fd, {"PR": ("N", "no auth required"), "VC": ("H", "protected data exposed")})
            ctx.evidence.attach(fd, ctx.evidence.capture_text(fd.id, f"unauth GET {url}",
                                f"status={resp['status']}\nheaders={resp['headers']}\nbody[:1500]={resp['body'][:1500]}"))
            findings.append(fd)
        else:
            ctx.coverage.covered("Authentication enforcement", COMP, f"{ep} -> {resp['status']} (not open)")

    # 4) Information disclosure via error response
    err = _request(base + "/" + _CANARY + "/nonexistent")
    if "error" not in err and _looks_like_stacktrace(err["body"]):
        fd = new_finding(ctx, title="Verbose error / stack trace disclosure",
                         category="dynamic", component=COMP, cwe="CWE-209",
                         description="An error response exposes a stack trace or internal details.",
                         root_cause="Debug/verbose error handling in production.",
                         technical_impact="Leaks framework, paths, and internals aiding further attacks.",
                         remediation="Return generic errors; disable debug mode; log details server-side only.",
                         location=err["url"], path_port_url=err["url"],
                         references=["https://cwe.mitre.org/data/definitions/209.html"],
                         poc_steps=[f"GET {err['url']} returns an internal error with details."])
        propose_metrics(fd, {"VC": ("L", "internal details leaked")})
        ctx.evidence.attach(fd, ctx.evidence.capture_text(fd.id, "error body", err["body"][:1500]))
        findings.append(fd)
    else:
        ctx.coverage.covered("Information disclosure", COMP, "no stack trace on error path")

    # 5) Reflected input handling (benign canary — XSS candidate, Detected only)
    search = endpoints.get("search")
    if search:
        url = base + search + ("&" if "?" in search else "?") + "q=" + _CANARY + "<x>"
        r = _request(url)
        if "error" not in r and (_CANARY + "<x>") in r["body"]:
            fd = new_finding(ctx, title="Unsanitised reflected input (reflected-XSS candidate)",
                             category="dynamic", component=COMP, cwe="CWE-79",
                             description="A benign canary with angle brackets was reflected unencoded in the response.",
                             root_cause="Output not contextually encoded.",
                             technical_impact="Potential reflected XSS (requires human confirmation of script execution).",
                             remediation="Contextually output-encode all reflected input; add CSP.",
                             location=search, path_port_url=url, parameter="q",
                             references=["https://cwe.mitre.org/data/definitions/79.html"],
                             poc_steps=[f"GET {url}", "Canary reflected unencoded (see evidence). Human must confirm execution."])
            propose_metrics(fd, {"UI": ("A", "victim loads crafted URL"), "VI": ("L", "script in victim context")})
            ctx.evidence.attach(fd, ctx.evidence.capture_text(fd.id, "reflection evidence", r["body"][:1500]))
            findings.append(fd)
        else:
            ctx.coverage.covered("Reflected input handling (XSS)", COMP, "canary not reflected unencoded")
        # 6) Injection resistance (benign error-signal probe only)
        url2 = base + search + ("&" if "?" in search else "?") + "q=" + urllib.request.quote(_ERR_PROBE)
        r2 = _request(url2)
        if "error" not in r2 and _looks_like_sql_error(r2["body"]):
            fd = new_finding(ctx, title="Database error on quote injection (SQLi candidate)",
                             category="dynamic", component=COMP, cwe="CWE-89",
                             description="A single quote/double-quote probe elicited a database error, indicating unsafe query construction.",
                             root_cause="Unparameterised queries.",
                             technical_impact="Possible SQL injection (requires human confirmation; not exploited here).",
                             remediation="Use parameterised queries / prepared statements.",
                             location=search, path_port_url=url2, parameter="q",
                             references=["https://cwe.mitre.org/data/definitions/89.html"],
                             poc_steps=[f"GET {url2}", "Observe DB error in response (see evidence). Human must confirm injection."])
            propose_metrics(fd, {"VC": ("H", "DB read if confirmed"), "VI": ("H", "DB write if confirmed")})
            ctx.evidence.attach(fd, ctx.evidence.capture_text(fd.id, "sql error evidence", r2["body"][:1500]))
            findings.append(fd)
        else:
            ctx.coverage.covered("Injection resistance", COMP, "no DB error on benign quote probe")
    else:
        ctx.coverage.manual("Reflected input handling (XSS)", COMP, required_step="Set server.endpoints.search.")
        ctx.coverage.manual("Injection resistance", COMP, required_step="Set server.endpoints.search.")

    # 7) Authorization/IDOR + session/token strength + rate limiting -> human/manual
    ctx.coverage.manual("Authorization / access control", COMP,
                        detail="IDOR/access-control needs two test identities.",
                        required_step="Create two test accounts and attempt cross-account object access.")
    ctx.coverage.manual("Session / token strength", COMP,
                        detail="Needs an authenticated session token to analyse.",
                        required_step="Authenticate with a test account and inspect token entropy/expiry/flags.")
    _rate_limit_note(ctx, base)
    return findings


def _rate_limit_note(ctx: AnalyzerContext, base: str) -> None:
    # a few benign requests; observe throttling
    codes = []
    for _ in range(8):
        r = _request(base, timeout=3)
        codes.append(r.get("status", "err"))
        time.sleep(0.05)
    if 429 in codes:
        ctx.coverage.covered("Rate limiting", COMP, "429 observed")
    else:
        ctx.coverage.gap("Rate limiting", COMP, detail="No 429 across 8 benign requests (inconclusive).",
                         required_step="Human load test to confirm absence of throttling.")


def _looks_like_stacktrace(body: str) -> bool:
    b = body.lower()
    return any(k in b for k in ("traceback (most recent call last)", "at java.", "at system.",
                                "stack trace", ".py\", line", "node_modules", "exception in"))


def _looks_like_sql_error(body: str) -> bool:
    b = body.lower()
    return any(k in b for k in ("sql syntax", "sqlite3.", "psycopg2", "ora-0", "mysql_fetch",
                                "unclosed quotation", "odbc", "syntax error at or near"))
