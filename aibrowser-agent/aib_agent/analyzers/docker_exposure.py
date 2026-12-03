"""Docker daemon exposure — unauthenticated Docker API on the host.

Benign, loopback-only probe: attempt a TCP connect to 2375/2376 and, if open, a
single GET /version. An unauthenticated response => Detected (CWE-306). If the
ports are closed that is a good posture (coverage=covered). Nothing destructive.
"""
from __future__ import annotations

import json
import socket
import urllib.request

from ..models import Finding
from .base import AnalyzerContext, new_finding, propose_metrics

COMP = "container"
_HOSTS = [("127.0.0.1", 2375, "http"), ("127.0.0.1", 2376, "https")]


def _port_open(host: str, port: int, timeout: float = 1.5) -> bool:
    try:
        with socket.create_connection((host, port), timeout=timeout):
            return True
    except Exception:
        return False


def analyze(ctx: AnalyzerContext) -> list[Finding]:
    findings: list[Finding] = []
    # Only probe hosts that are in the authorized loopback scope.
    for host, port, scheme in _HOSTS:
        if host not in (ctx.scope.hosts or ["127.0.0.1", "localhost"]):
            # loopback is implicitly in-scope for a local testbed; others must be listed
            if host not in ("127.0.0.1", "localhost"):
                continue
        if not _port_open(host, port):
            ctx.coverage.covered("Exposed Docker API check", COMP,
                                 f"{scheme}://{host}:{port} closed (good)")
            continue
        # port open — try an unauthenticated /version (benign read)
        url = f"{scheme}://{host}:{port}/version"
        try:
            req = urllib.request.Request(url, method="GET")
            with urllib.request.urlopen(req, timeout=3) as resp:
                body = resp.read(4000).decode("utf-8", "replace")
                ver = ""
                try:
                    ver = json.loads(body).get("Version", "")
                except Exception:
                    pass
            fd = new_finding(ctx, title="Unauthenticated Docker Engine API exposed",
                             category="network", component=COMP, cwe="CWE-306",
                             description=f"The Docker Engine API answered an unauthenticated request at {url} (version {ver}).",
                             root_cause="Docker daemon bound to a TCP port without TLS/auth.",
                             technical_impact="Full control of the Docker host — arbitrary container/host code execution.",
                             remediation="Do not expose the Docker API over TCP; if required, enable mutual TLS and restrict to localhost.",
                             location=f"{host}:{port}", path_port_url=url,
                             references=["https://cwe.mitre.org/data/definitions/306.html"],
                             poc_steps=[f"GET {url} returns engine info without credentials."])
            propose_metrics(fd, {"AV": ("L", "loopback testbed; network if remotely bound"),
                                 "VC": ("H", "host takeover"), "VI": ("H", "host takeover"), "VA": ("H", "host takeover"),
                                 "PR": ("N", "no auth")})
            ctx.evidence.attach(fd, ctx.evidence.capture_text(fd.id, f"Docker /version response ({url})", body[:2000]))
            findings.append(fd)
        except Exception as e:
            ctx.coverage.gap("Exposed Docker API check", COMP,
                             detail=f"{url} open but probe inconclusive: {e}")
    # default-creds check needs a running server/registry
    ctx.coverage.manual("Default credentials check", COMP,
                        detail="Requires the running server/registry.",
                        required_step="With the server running, test documented default accounts via the server's own auth endpoint.")
    return findings
