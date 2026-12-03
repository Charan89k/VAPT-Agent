"""Code & resource static checks (OWASP MASVS-STORAGE / -CRYPTO / -CODE).

Uses the bounded secret sweep from recon (no full decompile needed for Phase 1).
Flags embedded secrets, cleartext/JDBC endpoints, and private keys. Deeper
decompile (jadx/apktool) runs via the broker when installed, captured as evidence.
"""
from __future__ import annotations

from ..models import Finding
from .base import AnalyzerContext, new_finding, propose_metrics

COMP = "apk"


def analyze(ctx: AnalyzerContext) -> list[Finding]:
    t = ctx.apk_target
    findings: list[Finding] = []
    if t is None:
        return findings
    r = t.recon or {}
    secrets = r.get("secret_hits", {}) or {}

    # optional deeper decompile via broker (skips cleanly)
    out_dir = str(ctx.broker.run_dir / "jadx_out")
    jr = ctx.broker.run("jadx", "decompile", {"target": t.path, "out_dir": out_dir})
    cov_state = {"ok": "covered", "skipped": "blocked"}.get(jr.status, "gap")
    ctx.coverage.record("Full decompile (jadx)", COMP, cov_state,
                        detail=f"jadx status={jr.status} {jr.note}".strip(),
                        required_step="Install jadx for full source-level review." if jr.status == "skipped" else "")

    if r.get("secret_scan_capped"):
        mb = (r.get("secret_scan_bytes", 0)) // (1024 * 1024)
        ctx.coverage.record("Embedded-secret sweep", COMP, "partial",
                            detail=f"Swept first {mb} MB of DEX/assets.",
                            required_step="Decompile (jadx) and grep the full source/assets for exhaustive coverage.")
    else:
        ctx.coverage.covered("Embedded-secret sweep", COMP, "full DEX/asset sweep")

    cred_like = {k: v for k, v in secrets.items()
                 if k in ("google_api_key", "aws_access_key", "firebase_url",
                          "private_key_block", "generic_secret", "jdbc_url")}
    if cred_like:
        fd = new_finding(ctx, title="Hard-coded secrets / credentials embedded in the app",
                         category="static", cwe="CWE-798",
                         description="Secret-like values (keys, tokens, connection strings) were found in the DEX/assets.",
                         root_cause="Secrets compiled/bundled into the app instead of secure provisioning.",
                         technical_impact="Recovery of keys/credentials enabling unauthorized access to backend services.",
                         remediation="Remove secrets from the package; provision at runtime via a secure channel; rotate exposed values.",
                         parameter=", ".join(cred_like.keys()), location=r.get("package", t.name),
                         references=["https://cwe.mitre.org/data/definitions/798.html",
                                     "https://mas.owasp.org/MASTG/"])
        propose_metrics(fd, {"PR": ("L", "local read of the app package"), "VC": ("H", "secrets recoverable")})
        redacted = {k: [s[:6] + "…" for s in v] for k, v in cred_like.items()}
        ctx.evidence.attach(fd, ctx.evidence.capture_text(fd.id, "secret-pattern matches (redacted)", str(redacted)))
        findings.append(fd)

    http = secrets.get("http_url") or []
    if http:
        fd = new_finding(ctx, title="Cleartext HTTP endpoint referenced in the app",
                         category="network", cwe="CWE-319",
                         description="The app references http:// endpoints (possible cleartext communication).",
                         root_cause="Use of unencrypted transport.",
                         technical_impact="Sensitive data may be transmitted without TLS and be interceptable.",
                         remediation="Use HTTPS/TLS for all communication; enforce via network_security_config + pinning.",
                         parameter="; ".join(http[:5]), location=r.get("package", t.name),
                         references=["https://cwe.mitre.org/data/definitions/319.html"])
        propose_metrics(fd, {"AV": ("A", "network interception"), "VC": ("L", "data exposed")})
        ctx.evidence.attach(fd, ctx.evidence.capture_text(fd.id, "http endpoints", "\n".join(http[:20])))
        findings.append(fd)

    # WebView / insecure-API deep checks need source -> manual/coverage for Phase 1
    ctx.coverage.manual("WebView & insecure-API review", COMP,
                        detail="addJavascriptInterface / setAllowFileAccess / JS-enabled checks need decompiled source.",
                        required_step="Decompile with jadx and review WebView configuration and exported JS bridges.")
    return findings
