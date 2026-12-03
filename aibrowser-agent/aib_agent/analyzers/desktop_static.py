"""Desktop executable — static analysis (Detected only).

Reports properties OF THE BINARY (signature, mitigations, dangerous imports,
embedded secrets, cleartext endpoints). Directory/DLL-hijack checks are only
asserted against the TARGET's REAL install path from the profile, and never
against an agent-owned directory; otherwise they are logged as coverage.
"""
from __future__ import annotations

from pathlib import Path

from ..models import Finding
from .base import AnalyzerContext, new_finding, propose_metrics

_DANGEROUS = {"strcpy", "strcat", "gets", "sprintf", "scanf", "system",
              "WinExec", "ShellExecuteA"}
_SYSTEM_DLLS = {"kernel32.dll", "ntdll.dll", "user32.dll", "gdi32.dll",
                "advapi32.dll", "ole32.dll", "ws2_32.dll", "shell32.dll",
                "msvcrt.dll", "rpcrt4.dll", "combase.dll", "sechost.dll"}
COMP = "desktop_exe"


def analyze(ctx: AnalyzerContext) -> list[Finding]:
    t = ctx.desktop_target
    if t is None:
        ctx.coverage.manual("Desktop executable static analysis", COMP,
                            detail="No desktop exe located in the package yet.",
                            required_step="Point the profile at the AI Browser desktop .exe.")
        return []

    f = t.recon or {}
    findings: list[Finding] = []
    ctx.coverage.covered("Executable identification", COMP,
                         f"type={t.type} arch={t.arch} signed={f.get('authenticode_signed')}")
    if f.get("scan_capped"):
        mb = f.get("scan_bytes", 0) // (1024 * 1024)
        ctx.coverage.record("String/secret sweep (large binary)", COMP, "partial",
                            detail=f"Scanned first {mb} MB of a {t.size_bytes // (1024*1024)} MB binary.",
                            required_step="For exhaustive string/secret coverage, run FLOSS/strings over the full file (or unpack the Electron asar) and review.")

    # corroboration via broker (graceful skip) — record the outcome in coverage
    _cov = {"ok": ("covered", ""), "skipped": ("blocked", "tool not installed"),
            "denied": ("blocked", "approval gate"), "timeout": ("gap", "timed out"),
            "error": ("gap", "tool error")}
    if t.type == "dotnet":
        r = ctx.broker.run("ilspycmd", "metadata", {"target": t.path})
        s, why = _cov.get(r.status, ("gap", r.status))
        ctx.coverage.record("Managed-code decompile corroboration (ILSpy)", COMP, s,
                            detail=f"ilspycmd status={r.status} {why}".strip(),
                            required_step=("Install ilspycmd" if r.status == "skipped" else ""))
        if r.status == "ok" and r.stdout_path:
            ctx.evidence.capture_file("ILSPY", "ilspycmd metadata", r.stdout_path, source_tool="ilspycmd")
    elif t.type == "native":
        r = ctx.broker.run("floss", "strings", {"target": t.path})
        s, why = _cov.get(r.status, ("gap", r.status))
        ctx.coverage.record("Native string/secret corroboration (FLOSS)", COMP, s,
                            detail=f"floss status={r.status} {why}".strip(),
                            required_step=("Install FLOSS" if r.status == "skipped" else ""))
        if r.status == "ok" and r.stdout_path:
            ctx.evidence.capture_file("FLOSS", "floss strings", r.stdout_path, source_tool="floss")

    prot = f.get("protections", {}) or {}

    if f.get("is_pe") and not f.get("authenticode_signed", False):
        fd = new_finding(ctx, title="Desktop executable is not Authenticode-signed",
                         category="static", component=COMP, cwe="CWE-347",
                         description="The desktop executable has no valid Authenticode signature; integrity/publisher cannot be verified.",
                         root_cause="No embedded code-signing certificate.",
                         technical_impact="A tampered or trojanised binary can masquerade as the application.",
                         remediation="Sign the release binary and enforce signature verification on update/load.",
                         location=t.name, path_port_url=t.path,
                         references=["https://cwe.mitre.org/data/definitions/347.html"],
                         poc_steps=["Inspect the PE security directory (empty).",
                                    "sigcheck <exe> shows 'Unsigned'."])
        propose_metrics(fd, {"VI": ("L", "distributed-binary integrity unverifiable"), "AV": ("L", "local app")})
        ctx.evidence.attach(fd, ctx.evidence.capture_text(fd.id, "Signature absent",
                            f"authenticode_signed=False sha256={t.sha256}"))
        findings.append(fd)

    for key, cwe, label, impact in [
        ("ASLR_dynamic_base", "CWE-1419", "ASLR", "Predictable memory layout eases memory-corruption exploitation."),
        ("DEP_nx_compat", "CWE-119", "DEP/NX", "Executable data pages ease code injection."),
        ("CFG_guard", "CWE-1419", "Control Flow Guard", "Indirect-call integrity is not enforced."),
    ]:
        if f.get("is_pe") and key in prot and not prot.get(key):
            fd = new_finding(ctx, title=f"Desktop binary built without {label}",
                             category="static", component=COMP, cwe=cwe,
                             description=f"PE header indicates {label} is disabled.",
                             root_cause=f"{label} not enabled at build time.",
                             technical_impact=impact,
                             remediation=f"Rebuild with {label} enabled.",
                             location=t.name, path_port_url=t.path)
            propose_metrics(fd, {"VI": ("L", "weakened exploit resistance"),
                                 "AC": ("H", "needs a co-resident memory bug")})
            ctx.evidence.attach(fd, ctx.evidence.capture_text(fd.id, f"{label} state", f"protections={prot}"))
            findings.append(fd)

    secrets = f.get("secret_hits", {}) or {}
    cred_like = {k: v for k, v in secrets.items()
                 if k in ("aws_access_key", "private_key_block", "generic_api_key",
                          "password_assignment", "sql_conn_string")}
    if cred_like:
        fd = new_finding(ctx, title="Hard-coded secrets embedded in desktop binary",
                         category="static", component=COMP, cwe="CWE-798",
                         description="Secret-like strings (keys/passwords/connection strings) found in the executable.",
                         root_cause="Secrets compiled into the application.",
                         technical_impact="Credential recovery enabling unauthorized backend access.",
                         remediation="Remove secrets from the binary; use protected OS credential storage; rotate.",
                         parameter=", ".join(cred_like.keys()), location=t.name, path_port_url=t.path,
                         references=["https://cwe.mitre.org/data/definitions/798.html"])
        propose_metrics(fd, {"VC": ("H", "confidential secrets recoverable"), "PR": ("L", "local read")})
        redacted = {k: [s[:6] + "…" for s in v] for k, v in cred_like.items()}
        ctx.evidence.attach(fd, ctx.evidence.capture_text(fd.id, "Secret matches (redacted)", str(redacted)))
        findings.append(fd)

    http = secrets.get("http_url") or []
    if http:
        fd = new_finding(ctx, title="Cleartext HTTP endpoint referenced in desktop binary",
                         category="static", component=COMP, cwe="CWE-319",
                         description="The binary references http:// endpoints (possible cleartext comms to the search server).",
                         root_cause="Unencrypted transport.",
                         technical_impact="Sensitive data may traverse the network without TLS.",
                         remediation="Use HTTPS/TLS for all client-server communication.",
                         parameter="; ".join(http[:5]), location=t.name, path_port_url=t.path,
                         references=["https://cwe.mitre.org/data/definitions/319.html"])
        propose_metrics(fd, {"VC": ("L", "interceptable data"), "AV": ("A", "adjacent interception")})
        ctx.evidence.attach(fd, ctx.evidence.capture_text(fd.id, "HTTP endpoints", "\n".join(http[:20])))
        findings.append(fd)

    imports = f.get("imports", {}) or {}
    flagged = sorted({fn for v in imports.values() for fn in v if fn in _DANGEROUS})
    if flagged:
        fd = new_finding(ctx, title="Use of potentially dangerous API functions (desktop)",
                         category="static", component=COMP, cwe="CWE-676",
                         description=f"Imports associated with memory-safety risk: {', '.join(flagged)}.",
                         root_cause="Unsafe C runtime / process-execution APIs.",
                         technical_impact="Possible buffer overflow / unsafe command execution depending on usage.",
                         remediation="Replace with safe variants; validate inputs; review call sites.",
                         parameter=", ".join(flagged), location=t.name, path_port_url=t.path,
                         references=["https://cwe.mitre.org/data/definitions/676.html"])
        propose_metrics(fd, {"AC": ("H", "needs a reachable unsafe path")})
        findings.append(fd)

    # DLL search-order hijack — ONLY against the real install path, never agent dirs.
    install_path = (ctx.profile.get("components", {}).get("desktop_exe", {}) or {}).get("install_path")
    non_system = [d for d in (f.get("imported_dlls") or []) if d.lower() not in _SYSTEM_DLLS]
    if install_path and not ctx.is_agent_owned(install_path):
        fd = new_finding(ctx, title="DLL search-order hijacking candidate (desktop)",
                         category="filesystem", component=COMP, cwe="CWE-427",
                         description=f"Binary imports non-system DLLs ({', '.join(non_system[:8])}); the real install dir {install_path} must be assessed for user-writability to confirm.",
                         root_cause="Uncontrolled DLL search path at the install location.",
                         technical_impact="If the install dir is user-writable, DLL planting yields code execution in the app context.",
                         remediation="Use fully-qualified LoadLibrary / SetDefaultDllDirectories; restrict install-dir ACLs to admins.",
                         parameter=", ".join(non_system[:8]), location=install_path, path_port_url=install_path,
                         references=["https://cwe.mitre.org/data/definitions/427.html"],
                         poc_steps=[f"Check ACLs of {install_path} (icacls) for non-admin write.",
                                    "If writable, plant a proxy DLL named after an imported non-system DLL.",
                                    "Human must confirm code execution on next launch."])
        propose_metrics(fd, {"VC": ("H", "code exec confidentiality"), "VI": ("H", "code exec integrity"),
                             "VA": ("H", "code exec availability"), "AT": ("P", "user must launch the app")})
        ctx.evidence.attach(fd, ctx.evidence.capture_text(fd.id, "Hijackable non-system imports + install path",
                            f"install_path={install_path}\nnon_system_dlls={non_system}"))
        findings.append(fd)
    else:
        ctx.coverage.manual("DLL search-order / install-dir ACL", COMP,
                            detail="No real install path in profile (the agent's own dir is NOT a valid target).",
                            required_step="Install the AI Browser on a reference host and set components.desktop_exe.install_path.")

    if non_system:
        ctx.coverage.covered("Desktop dependency surface", COMP, f"non-system DLLs: {', '.join(non_system[:12])}")
    return findings
