"""Static analysis — binary protections, signature, secrets, dangerous imports.

Pure-Python heuristics derived from recon facts (always run). External static
tools (FLOSS, ILSpy for .NET, Ghidra for native) are driven via the broker and
captured as corroborating evidence when installed.
"""
from __future__ import annotations

from ..models import Finding
from .base import AnalyzerContext, new_finding, propose_metrics

_DANGEROUS_IMPORTS = {
    "strcpy", "strcat", "gets", "sprintf", "scanf", "memcpy", "system",
    "WinExec", "LoadLibraryA", "GetProcAddress", "ShellExecuteA",
}


def analyze(ctx: AnalyzerContext) -> list[Finding]:
    f = ctx.target.recon or {}
    findings: list[Finding] = []

    # --- external corroboration (graceful skip if not installed) ----------
    if ctx.target.type == "dotnet":
        ctx.broker.run("ilspycmd", "metadata", {"target": ctx.target.path})
    elif ctx.target.type == "native":
        ctx.broker.run("floss", "strings", {"target": ctx.target.path})

    prot = f.get("protections", {}) or {}

    # 1) Missing Authenticode signature
    if f.get("is_pe") and not f.get("authenticode_signed", False):
        fd = new_finding(
            ctx, title="Executable is not Authenticode-signed",
            category="static", cwe="CWE-347",
            description=("The executable does not carry a valid Authenticode digital "
                         "signature. Integrity and publisher authenticity cannot be "
                         "verified, enabling tampering or trojanised replacement."),
            root_cause="No embedded code-signing certificate / security directory.",
            technical_impact="A modified or malicious binary can masquerade as the application.",
            remediation="Sign the released binary with a trusted code-signing certificate and enforce signature verification on update/load.",
            references=["https://cwe.mitre.org/data/definitions/347.html"],
        )
        m = propose_metrics(fd, {"VI": ("L", "integrity of the distributed binary is unverifiable"),
                                 "AV": ("L", "local desktop application")})
        ctx.evidence.attach(fd, ctx.evidence.capture_text(
            fd.id, "Signature directory absent in PE optional header",
            f"authenticode_signed=False\nsha256={ctx.target.sha256}"))
        fd.cvss_rationale["_metrics"] = str(m)
        findings.append(fd)

    # 2) Missing exploit mitigations
    for key, cwe, label, impact in [
        ("ASLR_dynamic_base", "CWE-1419", "ASLR (dynamic base)",
         "Predictable memory layout eases reliable memory-corruption exploitation."),
        ("DEP_nx_compat", "CWE-119", "DEP/NX",
         "Executable data pages ease code-injection exploitation."),
        ("CFG_guard", "CWE-1419", "Control Flow Guard",
         "Indirect-call integrity is not enforced."),
    ]:
        if f.get("is_pe") and key in prot and not prot.get(key):
            fd = new_finding(
                ctx, title=f"Binary compiled without {label}", category="static",
                cwe=cwe,
                description=f"The PE header indicates {label} is disabled.",
                root_cause=f"{label} not enabled at build time.",
                technical_impact=impact,
                remediation=f"Rebuild with {label} enabled (linker flags) and re-test.",
                references=["https://learn.microsoft.com/windows/win32/secbp/"],
            )
            propose_metrics(fd, {"VI": ("L", "mitigation weakens exploit resistance"),
                                 "AC": ("H", "requires a co-resident memory-corruption bug")})
            ctx.evidence.attach(fd, ctx.evidence.capture_text(
                fd.id, f"{label} flag state", f"protections={prot}"))
            findings.append(fd)

    # 3) Embedded secrets / credentials
    secrets = f.get("secret_hits", {}) or {}
    cred_like = {k: v for k, v in secrets.items()
                 if k in ("aws_access_key", "private_key_block", "generic_api_key",
                          "password_assignment", "sql_conn_string")}
    if cred_like:
        fd = new_finding(
            ctx, title="Hard-coded secrets / credentials embedded in binary",
            category="static", cwe="CWE-798",
            description=("Secret-like strings (keys, passwords, or connection strings) "
                         "were found embedded in the executable."),
            root_cause="Secrets compiled into the application instead of secure storage.",
            technical_impact="Recovery of credentials enabling unauthorized access to backend services.",
            remediation="Remove secrets from the binary; load them from protected OS credential storage at runtime; rotate exposed secrets.",
            parameter=", ".join(cred_like.keys()),
            references=["https://cwe.mitre.org/data/definitions/798.html"],
        )
        propose_metrics(fd, {"VC": ("H", "confidential secrets recoverable"),
                             "PR": ("L", "local read access to the binary")})
        redacted = {k: [s[:6] + "…" for s in vals] for k, vals in cred_like.items()}
        ctx.evidence.attach(fd, ctx.evidence.capture_text(
            fd.id, "Secret-pattern matches (redacted)", str(redacted)))
        findings.append(fd)

    # 4) Cleartext HTTP endpoints
    http = (secrets.get("http_url") or [])
    if http:
        fd = new_finding(
            ctx, title="Cleartext HTTP endpoint referenced in binary",
            category="static", cwe="CWE-319",
            description="The binary references http:// endpoints, indicating possible cleartext communication.",
            root_cause="Use of unencrypted transport.",
            technical_impact="Sensitive data may be transmitted without TLS and be interceptable.",
            remediation="Use HTTPS/TLS for all communication; remove cleartext endpoints.",
            parameter="; ".join(http[:5]),
            references=["https://cwe.mitre.org/data/definitions/319.html"],
        )
        propose_metrics(fd, {"VC": ("L", "data could be intercepted"),
                             "AV": ("A", "adjacent/network interception")})
        ctx.evidence.attach(fd, ctx.evidence.capture_text(
            fd.id, "HTTP endpoints referenced", "\n".join(http[:20])))
        findings.append(fd)

    # 5) Dangerous imported functions (native)
    imports = f.get("imports", {}) or {}
    flagged = sorted({fn for funcs in imports.values() for fn in funcs
                      if fn in _DANGEROUS_IMPORTS})
    if flagged:
        fd = new_finding(
            ctx, title="Use of potentially dangerous API functions",
            category="static", cwe="CWE-676",
            description=f"The binary imports functions associated with memory-safety risk: {', '.join(flagged)}.",
            root_cause="Use of unsafe C runtime / process-execution APIs.",
            technical_impact="Possible buffer overflow or unsafe command execution depending on usage.",
            remediation="Replace with safe variants (e.g., strcpy_s), validate inputs, and review call sites.",
            parameter=", ".join(flagged),
            references=["https://cwe.mitre.org/data/definitions/676.html"],
        )
        propose_metrics(fd, {"AC": ("H", "requires a reachable unsafe call path")})
        findings.append(fd)

    # 6) Packing / high entropy (informational)
    if f.get("packing_suspect"):
        fd = new_finding(
            ctx, title="High-entropy sections (possible packing/obfuscation)",
            category="static", cwe="CWE-506",
            description=f"High-entropy sections suggest packing/compression: {f.get('high_entropy_sections')}.",
            root_cause="Packed or encrypted code sections.",
            technical_impact="Complicates static analysis; may hide embedded logic (not itself a vulnerability).",
            remediation="If unexpected, investigate the packer; ensure the build pipeline is trusted.",
        )
        findings.append(fd)

    return findings
