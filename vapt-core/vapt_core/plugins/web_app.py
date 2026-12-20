"""Web application / HTTP API checks.

Every check is non-destructive: GET/HEAD/OPTIONS only (enforced by the scoped
client), benign canaries instead of attack payloads, small bounded crawl. Each
hit becomes a Detected finding with the raw request/response saved as evidence;
anything that needs credentials, two identities or human judgement is recorded
as manual-required coverage instead of being guessed at.

Component settings (all optional except base_url):
    base_url: https://app.example.test
    max_pages: 20                    # bounded same-origin crawl
    sensitive_paths: [/admin, /api/users]   # must not be readable without auth
    extra_urls: [/search?q=test]     # seed URLs with parameters to test
"""
from __future__ import annotations

import re
import uuid
from html.parser import HTMLParser
from urllib.parse import parse_qsl, urlencode, urljoin, urlsplit, urlunsplit

from .. import cvss
from ..http import BudgetExceeded, Response, ScopeError
from ..models import Finding
from . import PluginContext

CANARY = "kx" + uuid.uuid4().hex[:6]
REFLECT_PROBE = CANARY + "<i>\"'"
SQL_PROBE = "'\""
REDIRECT_PROBE = "https://example.invalid/" + CANARY
REDIRECT_PARAMS = {"next", "url", "redirect", "redirect_uri", "redirect_url", "return",
                   "returnto", "return_url", "continue", "dest", "destination", "goto"}

SEC_HEADERS = {
    "Content-Security-Policy": "Restricts script sources; main browser-side XSS mitigation.",
    "X-Content-Type-Options": "Stops MIME sniffing (should be 'nosniff').",
    "Referrer-Policy": "Limits URL leakage to third parties.",
}
STACK_PATTERNS = [r"Traceback \(most recent call last\)", r"at [\w.$]+\([\w]+\.java:\d+\)",
                  r"System\.\w+Exception", r"Fatal error</b>:", r"Warning</b>:.*on line \d+",
                  r"Microsoft OLE DB", r"Whitelabel Error Page", r"DEBUG = True",
                  r"Werkzeug Debugger", r"django\.core\.exceptions"]
SQL_ERRORS = [r"SQL syntax.*MySQL", r"Warning.*mysql_", r"unterminated quoted string",
              r"pg_query\(\)", r"PSQLException", r"SQLite3?::|sqlite3\.OperationalError",
              r"ORA-\d{5}", r"Microsoft SQL Server", r"Unclosed quotation mark",
              r"SQLSTATE\[", r"syntax error at or near"]

# (path, content signature that must be present, title, cwe, severity metrics)
EXPOSED_FILES = [
    ("/.git/HEAD", r"^ref: refs/", "Git repository metadata exposed", "CWE-538",
     {"VC": ("H", "source code and history downloadable")}),
    ("/.env", r"(?m)^[A-Z][A-Z0-9_]{2,}=", "Environment file (.env) exposed", "CWE-538",
     {"VC": ("H", "configuration secrets readable")}),
    ("/.DS_Store", r"Bud1", "macOS .DS_Store file exposed", "CWE-538",
     {"VC": ("L", "directory names disclosed")}),
    ("/server-status", r"Apache Server Status", "Apache server-status page exposed", "CWE-200",
     {"VC": ("L", "live request and client details")}),
    ("/phpinfo.php", r"phpinfo\(\)|PHP Version", "phpinfo() page exposed", "CWE-200",
     {"VC": ("L", "runtime configuration disclosed")}),
    ("/actuator/env", r"\"propertySources\"", "Spring Boot actuator /env exposed", "CWE-200",
     {"VC": ("H", "environment and possibly secrets")}),
]
API_DOCS = ["/openapi.json", "/swagger.json", "/v3/api-docs", "/swagger/v1/swagger.json",
            "/api-docs", "/api/openapi.json"]


class _LinkParser(HTMLParser):
    def __init__(self):
        super().__init__()
        self.links: list[str] = []
        self.forms: list[tuple[str, list[str]]] = []
        self._form: tuple[str, list[str]] | None = None

    def handle_starttag(self, tag, attrs):
        a = dict(attrs)
        if tag in ("a", "link") and a.get("href"):
            self.links.append(a["href"])
        elif tag == "form" and (a.get("method") or "get").lower() == "get":
            self._form = (a.get("action") or "", [])
        elif tag in ("input", "select", "textarea") and self._form is not None and a.get("name"):
            self._form[1].append(a["name"])

    def handle_endtag(self, tag):
        if tag == "form" and self._form is not None:
            self.forms.append(self._form)
            self._form = None


def _with_param(url: str, name: str, value: str) -> str:
    p = urlsplit(url)
    q = [(k, v) for k, v in parse_qsl(p.query, keep_blank_values=True) if k != name]
    q.append((name, value))
    return urlunsplit((p.scheme, p.netloc, p.path, urlencode(q), ""))


class WebChecks:
    def __init__(self, ctx: PluginContext):
        self.ctx = ctx
        self.comp = ctx.component.name
        self.base = str(ctx.component.settings.get("base_url", "")).rstrip("/")
        self.cov = ctx.coverage
        self.findings: list[Finding] = []
        self.soft404: Response | None = None

    # -- helpers -----------------------------------------------------------
    def get(self, url: str, method: str = "GET", headers=None) -> Response | None:
        try:
            return self.ctx.client.request(url, method, headers)
        except ScopeError as e:
            self.cov.gap("Scope", self.comp, detail=str(e))
            return None

    def finding(self, *, title, category, description, location, cwe, remediation,
                metrics, evidence: list[tuple[str, str]], parameter="", poc=None, refs=None):
        f = Finding(title=title, category=category, component=self.comp,
                    description=description, location=location, parameter=parameter,
                    cwe=cwe, remediation=remediation, poc_steps=poc or [],
                    references=refs or [f"https://cwe.mitre.org/data/definitions/{cwe.split('-')[-1]}.html"])
        cvss.apply(f, metrics)
        self.ctx.store.save_finding(f)
        for desc, text in evidence:
            self.ctx.store.attach_text(f, desc, text, url_or_ip=location)
        self.findings.append(f)
        return f

    def _is_soft404(self, r: Response) -> bool:
        s = self.soft404
        return bool(s and s.ok and s.status == r.status and
                    abs(len(s.body) - len(r.body)) < 32)

    # -- checks ------------------------------------------------------------
    def run(self) -> list[Finding]:
        if not self.base:
            self.cov.blocked("Web application checks", self.comp, "No base_url in component.",
                             "Set base_url for this component in the target profile.")
            return []
        root = self.get(self.base + "/")
        if root is None or not root.ok:
            why = root.error if root is not None else "out of scope"
            self.cov.blocked("Web application checks", self.comp, f"{self.base} unreachable: {why}",
                             "Start the application or fix base_url, then re-run.")
            return []
        self.soft404 = self.get(f"{self.base}/{CANARY}-does-not-exist")
        for check in (lambda: self.transport(root), lambda: self.headers(root),
                      lambda: self.cookies(root), lambda: self.banner(root), self.cors,
                      self.methods, self.exposed_files, self.directory_listing,
                      self.error_disclosure, self.api_docs, self.sensitive_paths,
                      self.parameters):
            try:
                check()
            except BudgetExceeded as e:
                self.cov.gap("Request budget", self.comp, str(e),
                             "Raise scope.max_requests if the client agrees, then re-run.")
                break
        self.cov.manual("Authentication and session management", self.comp,
                        "Login, lockout, MFA, token expiry and logout need test credentials.",
                        "Provide a test account and run the authenticated checklist.")
        self.cov.manual("Authorisation / IDOR", self.comp,
                        "Cross-account object access needs two test identities.",
                        "Provide two test accounts of different roles.")
        self.cov.manual("Business logic", self.comp,
                        "Workflow abuse cannot be judged automatically.",
                        "Tester walks the key workflows (payments, approvals, uploads).")
        self.cov.manual("Rate limiting / brute force", self.comp,
                        "Not tested: high request volume is outside the safe default.",
                        "Get written approval for a bounded rate-limit test.")
        return self.findings

    def transport(self, root: Response):
        if self.base.startswith("http://"):
            self.finding(title="Application served over cleartext HTTP", category="transport",
                         description=f"{self.base} accepts traffic without TLS.",
                         location=self.base, cwe="CWE-319",
                         remediation="Serve only over HTTPS and redirect HTTP to HTTPS; enable HSTS.",
                         metrics={"AT": ("P", "attacker must be on the network path"),
                                  "VC": ("L", "session data readable in transit")},
                         evidence=[("Root response over HTTP", root.transcript(500))],
                         poc=[f"Open {self.base}/ and note the http:// scheme is served without redirect."])
        else:
            hsts = root.header("Strict-Transport-Security")
            if not hsts:
                self.finding(title="HSTS header missing", category="transport",
                             description="HTTPS responses do not set Strict-Transport-Security.",
                             location=self.base, cwe="CWE-319",
                             remediation="Add 'Strict-Transport-Security: max-age=31536000; includeSubDomains'.",
                             metrics={"AT": ("P", "needs a network-position attacker and a downgrade"),
                                      "UI": ("P", "victim must browse via the attacker"),
                                      "VC": ("L", "session could be intercepted after downgrade")},
                             evidence=[("Root response headers", root.transcript(0))])
            else:
                self.cov.covered("Transport security", self.comp, f"HTTPS with HSTS: {hsts}")

    def headers(self, root: Response):
        missing = [h for h in SEC_HEADERS if not root.header(h)]
        csp = root.header("Content-Security-Policy")
        if not root.header("X-Frame-Options") and "frame-ancestors" not in csp:
            missing.append("X-Frame-Options / CSP frame-ancestors")
        if missing:
            self.finding(title="Missing HTTP security headers", category="config",
                         description="Responses omit: " + ", ".join(missing) + ".",
                         location=self.base + "/", cwe="CWE-693", parameter=", ".join(missing),
                         remediation="Set Content-Security-Policy, X-Content-Type-Options: nosniff, "
                                     "Referrer-Policy and frame-ancestors (or X-Frame-Options).",
                         metrics={"UI": ("P", "needs a victim to load a hostile page"),
                                  "VI": ("L", "defence-in-depth gap only")},
                         evidence=[("Root response headers", root.transcript(0))])
        else:
            self.cov.covered("Security headers", self.comp, "all checked headers present")

    def cookies(self, root: Response):
        weak = []
        for c in root.all_headers("Set-Cookie"):
            name = c.split("=", 1)[0].strip()
            low = c.lower()
            miss = [flag for flag, ok in (("HttpOnly", "httponly" in low),
                                          ("Secure", "secure" in low or self.base.startswith("http://")),
                                          ("SameSite", "samesite" in low)) if not ok]
            if miss:
                weak.append(f"{name}: missing {', '.join(miss)}")
        if weak:
            self.finding(title="Cookies set without protective flags", category="config",
                         description="; ".join(weak), location=self.base + "/", cwe="CWE-1004",
                         parameter=", ".join(w.split(":")[0] for w in weak),
                         remediation="Set HttpOnly, Secure and SameSite=Lax/Strict on session cookies.",
                         metrics={"AT": ("P", "needs XSS or network position to abuse"),
                                  "VC": ("L", "cookie value may be stolen")},
                         evidence=[("Set-Cookie headers", root.transcript(0))])
        elif root.all_headers("Set-Cookie"):
            self.cov.covered("Cookie flags", self.comp, "cookies carry HttpOnly/Secure/SameSite")
        else:
            self.cov.gap("Cookie flags", self.comp, "No cookies set on the root page.",
                         "Re-check cookie flags on the login response with a test account.")

    def banner(self, root: Response):
        leaks = [f"{h}: {root.header(h)}" for h in ("Server", "X-Powered-By", "X-AspNet-Version")
                 if re.search(r"\d", root.header(h))]
        if leaks:
            self.finding(title="Software version disclosed in response headers", category="info",
                         description="Headers reveal exact versions: " + "; ".join(leaks),
                         location=self.base + "/", cwe="CWE-200", parameter=", ".join(l.split(":")[0] for l in leaks),
                         remediation="Remove or genericise Server/X-Powered-By version strings.",
                         metrics={"VC": ("L", "helps target known CVEs for that version")},
                         evidence=[("Root response headers", root.transcript(0))])
        else:
            self.cov.covered("Version disclosure", self.comp, "no versions in headers")

    def cors(self):
        origin = "https://evil.example"
        r = self.get(self.base + "/", headers={"Origin": origin})
        if r is None or not r.ok:
            return
        acao = r.header("Access-Control-Allow-Origin")
        creds = r.header("Access-Control-Allow-Credentials").lower() == "true"
        if acao == origin or (acao == "null"):
            self.finding(title="CORS reflects arbitrary origins" + (" with credentials" if creds else ""),
                         category="config", location=self.base + "/", cwe="CWE-942",
                         description=f"Origin '{origin}' was echoed in Access-Control-Allow-Origin"
                                     + (" and credentials are allowed." if creds else "."),
                         remediation="Allow only an explicit list of trusted origins; never reflect Origin.",
                         metrics={"UI": ("P", "victim visits attacker site"),
                                  "VC": ("H" if creds else "L",
                                         "authenticated data readable cross-origin" if creds
                                         else "unauthenticated data readable cross-origin")},
                         evidence=[("Request with Origin: https://evil.example", r.transcript(300))],
                         poc=[f"curl -H 'Origin: {origin}' -I {self.base}/",
                              "Observe the origin echoed in Access-Control-Allow-Origin."])
        else:
            self.cov.covered("CORS policy", self.comp, f"foreign origin not reflected (ACAO={acao or 'none'})")

    def methods(self):
        r = self.get(self.base + "/", method="OPTIONS")
        if r is None or not r.ok:
            return
        allow = (r.header("Allow") + "," + r.header("Access-Control-Allow-Methods")).upper()
        risky = sorted({m for m in ("PUT", "DELETE", "TRACE", "CONNECT", "PATCH")
                        if re.search(rf"\b{m}\b", allow)})
        if "TRACE" in risky:
            self.finding(title="HTTP TRACE method advertised", category="config",
                         description="OPTIONS lists TRACE, which can enable cross-site tracing.",
                         location=self.base + "/", cwe="CWE-16", parameter="TRACE",
                         remediation="Disable TRACE on the web server.",
                         metrics={"UI": ("P", "needs victim interaction"), "VC": ("L", "header echo")},
                         evidence=[("OPTIONS response", r.transcript(0))])
        if risky:
            self.cov.manual("HTTP methods", self.comp, f"Advertised: {', '.join(risky)} (not sent).",
                            "Confirm write methods require authentication, with a test account.")
        else:
            self.cov.covered("HTTP methods", self.comp, f"Allow: {allow.strip(',') or 'not advertised'}")

    def exposed_files(self):
        for path, sig, title, cwe, metrics in EXPOSED_FILES:
            r = self.get(self.base + path)
            if r is None or not r.ok:
                continue
            if r.status == 200 and re.search(sig, r.body) and not self._is_soft404(r):
                self.finding(title=title, category="exposure", location=self.base + path, cwe=cwe,
                             description=f"GET {path} returned the file's real contents without authentication.",
                             remediation=f"Block {path} at the web server and remove it from the web root; "
                                         "rotate any secrets it contained.",
                             metrics=metrics,
                             evidence=[(f"GET {path}", r.transcript(800))],
                             poc=[f"curl {self.base}{path}", "Response matches the file's signature."])
        self.cov.covered("Sensitive file exposure", self.comp,
                         f"{len(EXPOSED_FILES)} well-known paths checked with content signatures")

    def directory_listing(self):
        for path in ("/", "/static/", "/uploads/", "/images/", "/files/"):
            r = self.get(self.base + path)
            if r and r.ok and r.status == 200 and re.search(r"<title>Index of /|Directory listing for /", r.body):
                self.finding(title=f"Directory listing enabled ({path})", category="exposure",
                             location=self.base + path, cwe="CWE-548",
                             description=f"{path} returns an auto-generated file index.",
                             remediation="Disable auto-indexing (Options -Indexes / autoindex off).",
                             metrics={"VC": ("L", "file names and unlinked files visible")},
                             evidence=[(f"GET {path}", r.transcript(800))])
                return
        self.cov.covered("Directory listing", self.comp, "no auto-index on common paths")

    def error_disclosure(self):
        r = self.soft404
        probe = self.get(self.base + "/" + CANARY + "%00'\"")
        for resp in (r, probe):
            if resp and resp.ok and any(re.search(p, resp.body) for p in STACK_PATTERNS):
                self.finding(title="Verbose error / stack trace disclosed", category="info",
                             location=resp.url, cwe="CWE-209",
                             description="An error page reveals stack traces or framework internals.",
                             remediation="Turn off debug mode; return generic error pages; log details server-side.",
                             metrics={"VC": ("L", "internal paths and framework details leaked")},
                             evidence=[("Error response", resp.transcript(1500))])
                return
        self.cov.covered("Error handling", self.comp, "no stack traces on error paths")

    def api_docs(self):
        for path in API_DOCS:
            r = self.get(self.base + path)
            if r and r.ok and r.status == 200 and re.search(r"\"(openapi|swagger)\"\s*:", r.body):
                paths = re.findall(r"\"(/[^\"\s]*)\"\s*:\s*\{", r.body)[:40]
                self.cov.manual("API surface", self.comp,
                                f"API description at {path} lists {len(paths)} paths: {', '.join(paths[:15])}",
                                "Review each operation's auth requirement with a test account.")
                return
        self.cov.gap("API surface", self.comp, "No public OpenAPI/Swagger document found.",
                     "Ask the client for the API specification.")

    def sensitive_paths(self):
        paths = self.ctx.component.settings.get("sensitive_paths") or []
        if not paths:
            self.cov.manual("Unauthenticated access to protected pages", self.comp,
                            "No sensitive_paths listed in the profile.",
                            "List admin/API paths that must require login.")
            return
        for p in paths:
            r = self.get(self.base + p)
            if r is None or not r.ok:
                continue
            if r.status == 200 and r.body.strip() and not self._is_soft404(r) \
                    and not re.search(r"(?i)<input[^>]+type=.?password", r.body):
                self.finding(title=f"Protected path readable without authentication ({p})",
                             category="authn", location=self.base + p, cwe="CWE-306",
                             description=f"GET {p} with no credentials returned HTTP 200 with content.",
                             remediation="Enforce authentication and authorisation on this route server-side.",
                             metrics={"VC": ("H", "protected data returned to anonymous users")},
                             evidence=[(f"Unauthenticated GET {p}", r.transcript(1500))],
                             poc=[f"curl {self.base}{p}  (no cookies or tokens)",
                                  "Observe HTTP 200 with protected content."])
            else:
                self.cov.covered("Unauthenticated access to protected pages", self.comp,
                                 f"{p} -> HTTP {r.status}")

    # -- parameters: crawl, then reflection / SQL-error / open-redirect --------
    def _crawl(self) -> set[str]:
        seeds = [self.base + "/"] + [urljoin(self.base + "/", u.lstrip("/"))
                                     for u in self.ctx.component.settings.get("extra_urls") or []]
        max_pages = int(self.ctx.component.settings.get("max_pages", 20))
        seen, queue, with_params = set(), list(seeds), set()
        while queue and len(seen) < max_pages:
            url = queue.pop(0).split("#")[0]
            if url in seen or not self.ctx.client.in_scope(url):
                continue
            seen.add(url)
            if urlsplit(url).query:
                with_params.add(url)
            r = self.get(url)
            if not r or not r.ok or "html" not in r.header("Content-Type").lower():
                continue
            lp = _LinkParser()
            try:
                lp.feed(r.body)
            except Exception:
                continue
            for href in lp.links:
                queue.append(urljoin(url, href))
            for action, names in lp.forms:
                if names:
                    with_params.add(urljoin(url, action or url) + "?" +
                                    urlencode([(n, "test") for n in names]))
        self.cov.covered("Crawl", self.comp, f"{len(seen)} pages, {len(with_params)} URLs with parameters")
        return with_params

    def parameters(self):
        targets = self._crawl()
        if not targets:
            self.cov.gap("Input handling (XSS / SQLi / open redirect)", self.comp,
                         "No URLs with parameters found.",
                         "Add parameterised URLs under extra_urls in the profile.")
            return
        tested = 0
        for url in sorted(targets):
            for name, _ in parse_qsl(urlsplit(url).query, keep_blank_values=True):
                tested += 1
                self._reflection(url, name)
                self._sql_error(url, name)
                if name.lower() in REDIRECT_PARAMS:
                    self._open_redirect(url, name)
        self.cov.covered("Input handling (XSS / SQLi / open redirect)", self.comp,
                         f"{tested} parameters probed with benign canaries")

    def _reflection(self, url, name):
        u = _with_param(url, name, REFLECT_PROBE)
        r = self.get(u)
        if r and r.ok and CANARY + "<i>" in r.body and "html" in r.header("Content-Type").lower():
            self.finding(title=f"Unencoded reflection of '{name}' (reflected XSS candidate)",
                         category="input", location=urlsplit(url).path or "/", parameter=name,
                         cwe="CWE-79",
                         description="A harmless marker containing '<i>' came back unencoded in HTML. "
                                     "Script execution has NOT been attempted; a tester must confirm.",
                         remediation="Context-aware output encoding for all reflected input; add a strict CSP.",
                         metrics={"UI": ("A", "victim must open a crafted link"),
                                  "VC": ("L", "script runs in victim session if confirmed"),
                                  "VI": ("L", "page content can be altered if confirmed")},
                         evidence=[("Reflection request/response", r.transcript(1500))],
                         poc=[f"Open {u}", "View source: the <i> tag appears unencoded."])

    def _sql_error(self, url, name):
        base_r = self.get(_with_param(url, name, "1"))
        r = self.get(_with_param(url, name, SQL_PROBE))
        if not (r and r.ok):
            return
        hit = next((p for p in SQL_ERRORS if re.search(p, r.body)), None)
        if hit and not (base_r and base_r.ok and re.search(hit, base_r.body)):
            self.finding(title=f"Database error triggered via '{name}' (SQL injection candidate)",
                         category="input", location=urlsplit(url).path or "/", parameter=name,
                         cwe="CWE-89",
                         description="A lone quote produced a database error that the normal value did not. "
                                     "No injection was attempted; a tester must confirm exploitability.",
                         remediation="Use parameterised queries everywhere; suppress DB errors to users.",
                         metrics={"VC": ("H", "database read if confirmed"),
                                  "VI": ("L", "data change possible if confirmed")},
                         evidence=[("Baseline (value=1)", base_r.transcript(800) if base_r else "n/a"),
                                   ("Quote probe", r.transcript(1500))],
                         poc=[f"Compare {_with_param(url, name, '1')} with {_with_param(url, name, SQL_PROBE)}"])

    def _open_redirect(self, url, name):
        u = _with_param(url, name, REDIRECT_PROBE)
        r = self.get(u)
        if r and r.ok and 300 <= r.status < 400 and r.header("Location").startswith(REDIRECT_PROBE):
            self.finding(title=f"Open redirect via '{name}'", category="input",
                         location=urlsplit(url).path or "/", parameter=name, cwe="CWE-601",
                         description="The application redirects to an arbitrary external URL taken from the parameter.",
                         remediation="Allow only relative paths or an allow-list of destinations.",
                         metrics={"UI": ("A", "victim clicks a trusted-looking link"),
                                  "VI": ("L", "phishing via trusted domain")},
                         evidence=[("Redirect response (not followed)", r.transcript(300))],
                         poc=[f"curl -I '{u}'", f"Location header points to {REDIRECT_PROBE}"])


def run(ctx: PluginContext) -> list[Finding]:
    return WebChecks(ctx).run()
