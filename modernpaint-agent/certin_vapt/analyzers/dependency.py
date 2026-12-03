"""Dependency analysis — bundled components and known-vulnerable libraries.

Pure-Python heuristic flags legacy/known-risky bundled DLLs by name. SBOM +
CVE matching (Syft -> Grype) runs via the broker when those tools are present.
"""
from __future__ import annotations

from ..models import Finding
from .base import AnalyzerContext, new_finding, propose_metrics

# Small built-in watchlist of commonly-bundled, frequently-outdated components.
_RISKY_COMPONENTS = {
    "libeay32.dll": "OpenSSL (legacy 1.0.x naming) — frequently outdated/vulnerable",
    "ssleay32.dll": "OpenSSL (legacy) — frequently outdated/vulnerable",
    "libcrypto-1_1.dll": "OpenSSL 1.1.x — verify against current CVEs",
    "zlib1.dll": "zlib — check for CVE-2018-25032 / CVE-2022-37434",
    "msvcr71.dll": "Very old VC++ runtime — no ASLR, known weaknesses",
    "msvcr100.dll": "Old VC++ runtime — verify servicing",
    "libcurl.dll": "curl — frequently outdated; check CVE feed",
    "sqlite3.dll": "SQLite — verify version against CVEs",
}


def analyze(ctx: AnalyzerContext) -> list[Finding]:
    recon = ctx.target.recon or {}
    findings: list[Finding] = []

    # SBOM via broker (skips gracefully)
    out_file = str((ctx.broker.run_dir / "sbom.json"))
    ctx.broker.run("syft", "sbom", {"target": ctx.target.path, "out_file": out_file})

    imported = [d.lower() for d in recon.get("imported_dlls", [])]
    flagged = {d: _RISKY_COMPONENTS[d] for d in imported if d in _RISKY_COMPONENTS}

    if flagged:
        fd = new_finding(
            ctx, title="Potentially outdated / known-vulnerable bundled components",
            category="dependency", cwe="CWE-1104",
            description=("The application links components historically associated with known "
                         "vulnerabilities: " + "; ".join(f"{k} ({v})" for k, v in flagged.items())),
            root_cause="Use of unmaintained or outdated third-party components.",
            technical_impact="Inherited vulnerabilities from outdated libraries may be exploitable.",
            remediation="Generate an SBOM, map components to CVEs (Syft+Grype), and upgrade to patched versions.",
            parameter=", ".join(flagged.keys()),
            references=["https://cwe.mitre.org/data/definitions/1104.html",
                        "https://owasp.org/Top10/A06_2021-Vulnerable_and_Outdated_Components/"],
        )
        propose_metrics(fd, {"AC": ("H", "depends on the specific component CVE")})
        ctx.evidence.attach(fd, ctx.evidence.capture_text(
            fd.id, "Flagged bundled components", str(flagged)))
        findings.append(fd)

    return findings
