"""Scoped HTTP client: the only way a plugin may send network traffic.

Guarantees, enforced here rather than trusted to each check:
  * every URL's host must be in scope.allowed_hosts, or ScopeError is raised;
  * only GET, HEAD and OPTIONS are ever sent (no state-changing methods);
  * redirects are never followed automatically (a redirect could leave scope);
  * a hard request budget and a minimum interval between requests;
  * every request/response is kept in a transcript for evidence.
"""
from __future__ import annotations

import ssl
import time
import urllib.error
import urllib.request
from dataclasses import dataclass, field
from typing import Any

from .profile import Scope, host_key

SAFE_METHODS = {"GET", "HEAD", "OPTIONS"}
USER_AGENT = "vapt-core/0.1 (authorised security assessment)"


class ScopeError(Exception):
    """A request would leave the authorised scope; it was not sent."""


class BudgetExceeded(Exception):
    """The profile's max_requests budget is used up."""


@dataclass
class Response:
    url: str
    method: str
    status: int = 0
    headers: dict[str, str] = field(default_factory=dict)
    header_list: list[tuple[str, str]] = field(default_factory=list)
    body: str = ""
    error: str = ""

    @property
    def ok(self) -> bool:
        return not self.error

    def header(self, name: str) -> str:
        name = name.lower()
        for k, v in self.headers.items():
            if k.lower() == name:
                return v
        return ""

    def all_headers(self, name: str) -> list[str]:
        return [v for k, v in self.header_list if k.lower() == name.lower()]

    def transcript(self, limit: int = 2000) -> str:
        if self.error:
            return f"{self.method} {self.url}\n-> error: {self.error}"
        hdrs = "\n".join(f"{k}: {v}" for k, v in self.header_list)
        return f"{self.method} {self.url}\n-> HTTP {self.status}\n{hdrs}\n\n{self.body[:limit]}"


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *a, **k):  # noqa: D401 - urllib hook
        return None


class ScopedClient:
    def __init__(self, scope: Scope, *, timeout: float = 6.0, verify_tls: bool = True):
        self.scope = scope
        self.timeout = timeout
        self.sent = 0
        self.refused: list[str] = []
        self.log: list[dict[str, Any]] = []
        self._last = 0.0
        ctx = ssl.create_default_context() if verify_tls else ssl._create_unverified_context()
        self._opener = urllib.request.build_opener(
            _NoRedirect, urllib.request.HTTPSHandler(context=ctx))

    def in_scope(self, url: str) -> bool:
        return url.lower().startswith(("http://", "https://")) and \
            host_key(url) in self.scope.allowed_hosts

    def request(self, url: str, method: str = "GET", headers: dict[str, str] | None = None,
                max_body: int = 50_000) -> Response:
        method = method.upper()
        if method not in SAFE_METHODS:
            raise ScopeError(f"method {method} is not permitted (only {sorted(SAFE_METHODS)})")
        if not self.in_scope(url):
            self.refused.append(url)
            raise ScopeError(f"out of scope, not sent: {url}")
        if self.sent >= self.scope.max_requests:
            raise BudgetExceeded(f"request budget of {self.scope.max_requests} used up")
        wait = self.scope.min_interval_s - (time.monotonic() - self._last)
        if wait > 0:
            time.sleep(wait)
        self._last = time.monotonic()
        self.sent += 1

        hdrs = {"User-Agent": USER_AGENT, **(headers or {})}
        req = urllib.request.Request(url, method=method, headers=hdrs)
        resp = Response(url=url, method=method)
        try:
            r = self._opener.open(req, timeout=self.timeout)
        except urllib.error.HTTPError as e:   # includes unfollowed 3xx
            r = e
        except Exception as e:  # network / TLS failure
            resp.error = f"{type(e).__name__}: {e}"
            self.log.append({"method": method, "url": url, "error": resp.error})
            return resp
        resp.status = r.status if hasattr(r, "status") else r.code
        resp.header_list = list(r.headers.items()) if r.headers else []
        resp.headers = dict(resp.header_list)
        if method != "HEAD":
            try:
                resp.body = (r.read(max_body) or b"").decode("utf-8", "replace")
            except Exception:
                resp.body = ""
        self.log.append({"method": method, "url": url, "status": resp.status})
        return resp
