"""Network analysis — service/TLS enumeration for in-scope hosts.

For thick-client targets with a network backend (e.g. Testbed 1's AI Browser
Search Server) the agent scans authorized hosts via nmap. Nothing runs unless
the host is explicitly in scope.
"""
from __future__ import annotations

from ..models import Finding
from .base import AnalyzerContext, new_finding


def analyze(ctx: AnalyzerContext) -> list[Finding]:
    findings: list[Finding] = []
    hosts = ctx.scope.hosts or []
    if not hosts:
        return findings

    for host in hosts:
        decision = ctx.scope.authorize_host(host)
        if not decision.allowed:
            continue
        out_file = str(ctx.broker.run_dir / f"nmap_{host.replace('.', '_')}.xml")
        run = ctx.broker.run("nmap", "service_scan", {"host": host, "out_file": out_file})
        if run.status == "ok":
            fd = new_finding(
                ctx, title=f"Network service exposure on {host}",
                category="network", cwe="CWE-200",
                description=f"Service/version enumeration captured for in-scope host {host}.",
                root_cause="Exposed network services (see nmap evidence).",
                technical_impact="Exposed services broaden the attack surface; review each for known CVEs and weak configuration.",
                remediation="Close unused ports, patch services, and enforce TLS where applicable.",
                location=host, path_port_url=host,
            )
            ctx.evidence.attach(fd, ctx.evidence.capture_file(
                fd.id, f"nmap service scan {host}", out_file, source_tool="nmap"))
            findings.append(fd)
    return findings
