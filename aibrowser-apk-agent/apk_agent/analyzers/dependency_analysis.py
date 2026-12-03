"""Bundled components / native libraries (OWASP MASVS-CODE).

Flags legacy/known-risky bundled native libraries by name and records the ABI /
native surface. SBOM+CVE matching (Syft->Grype) runs via the broker when present.
"""
from __future__ import annotations

from ..models import Finding
from .base import AnalyzerContext, new_finding, propose_metrics

COMP = "apk"

_RISKY = {
    "libssl.so": "OpenSSL — verify version against CVEs",
    "libcrypto.so": "OpenSSL — verify version against CVEs",
    "libwebp.so": "libwebp — check CVE-2023-4863",
    "libsqlite.so": "SQLite — verify version",
    "libflutter.so": "Flutter engine — verify version",
    "libreactnativejni.so": "React Native — verify version",
    "libhermes.so": "Hermes JS engine — verify version",
}


def analyze(ctx: AnalyzerContext) -> list[Finding]:
    t = ctx.apk_target
    findings: list[Finding] = []
    if t is None:
        return findings
    r = t.recon or {}
    native = r.get("native_libs", {}) or {}
    all_libs = sorted({lib for libs in native.values() for lib in libs})
    ctx.coverage.covered("Native library inventory", COMP,
                         f"ABIs={r.get('abis')} libs={len(all_libs)}")

    # SBOM via broker (skips cleanly)
    out_file = str(ctx.broker.run_dir / "apk_sbom.json")
    sr = ctx.broker.run("syft", "sbom", {"target": t.path, "out_file": out_file})
    if sr.status != "ok":
        ctx.coverage.record("Dependency CVE scan (Syft/Grype)", COMP,
                            "blocked" if sr.status == "skipped" else "gap",
                            detail=f"syft status={sr.status}",
                            required_step="Install Syft+Grype to map bundled components to CVEs.")

    flagged = {lib: _RISKY[lib] for lib in all_libs if lib in _RISKY}
    if flagged:
        fd = new_finding(ctx, title="Potentially outdated / known-vulnerable bundled native libraries",
                         category="dependency", cwe="CWE-1104",
                         description="The app bundles native libraries historically associated with known CVEs: "
                                     + "; ".join(f"{k} ({v})" for k, v in flagged.items()),
                         root_cause="Use of unmaintained/outdated third-party native components.",
                         technical_impact="Inherited vulnerabilities from outdated libraries may be exploitable.",
                         remediation="Identify exact versions, map to CVEs (Syft+Grype), and upgrade to patched releases.",
                         parameter=", ".join(flagged.keys()), location=r.get("package", t.name),
                         references=["https://cwe.mitre.org/data/definitions/1104.html",
                                     "https://owasp.org/Top10/A06_2021-Vulnerable_and_Outdated_Components/"])
        propose_metrics(fd, {"AC": ("H", "depends on the specific component CVE")})
        ctx.evidence.attach(fd, ctx.evidence.capture_text(fd.id, "flagged native libs", str(flagged)))
        findings.append(fd)
    return findings
