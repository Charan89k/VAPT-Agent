"""Filesystem security — install-directory ACLs and DLL search-order hijack.

A native PE whose own directory is writable by a non-privileged user, that
imports non-system DLLs resolvable from that directory, is a classic DLL
planting / search-order hijack candidate (CWE-427).
"""
from __future__ import annotations

import os
import tempfile
from pathlib import Path

from ..models import Finding
from .base import AnalyzerContext, new_finding, propose_metrics

# DLLs that are KnownDLLs / always resolved from System32 -> not hijackable here.
_SYSTEM_DLLS = {
    "kernel32.dll", "ntdll.dll", "user32.dll", "gdi32.dll", "advapi32.dll",
    "ole32.dll", "oleaut32.dll", "ws2_32.dll", "shell32.dll", "comctl32.dll",
    "msvcrt.dll", "rpcrt4.dll", "sechost.dll", "combase.dll",
}


def _user_writable(directory: Path) -> bool:
    try:
        with tempfile.NamedTemporaryFile(dir=str(directory), prefix=".perm_probe_", delete=True):
            return True
    except Exception:
        return False


def analyze(ctx: AnalyzerContext) -> list[Finding]:
    findings: list[Finding] = []
    target_path = Path(ctx.target.path)
    install_dir = target_path.parent
    recon = ctx.target.recon or {}

    # corroborate ACLs via broker (icacls is built-in on Windows; else skip)
    run = ctx.broker.run("icacls", "perms", {"path": str(install_dir)})

    writable = _user_writable(install_dir)
    imported = [d.lower() for d in recon.get("imported_dlls", [])]
    non_system = [d for d in imported if d not in _SYSTEM_DLLS]

    if writable:
        fd = new_finding(
            ctx, title="Application directory is writable by a non-privileged user",
            category="filesystem", cwe="CWE-276",
            description=(f"The application install directory ({install_dir}) is writable by the "
                         "current non-privileged user, permitting replacement of binaries/DLLs."),
            root_cause="Weak directory ACLs on the installation path.",
            technical_impact="Binary/DLL planting leading to code execution, potentially with the privileges of any user who runs the app.",
            remediation="Install under a protected path (e.g., Program Files) with ACLs restricting write to administrators.",
            location=str(install_dir),
            references=["https://cwe.mitre.org/data/definitions/276.html"],
        )
        propose_metrics(fd, {"VI": ("H", "attacker can modify application files"),
                             "VA": ("H", "availability affected by tampering"),
                             "PR": ("L", "ordinary user write access")})
        ev = ctx.evidence.capture_text(fd.id, "Writability probe result",
                                       f"dir={install_dir}\nuser_writable=True")
        ctx.evidence.attach(fd, ev)
        if run.status == "ok" and run.stdout_path:
            ctx.evidence.attach(fd, ctx.evidence.capture_file(
                fd.id, "icacls output", run.stdout_path, source_tool="icacls"))
        findings.append(fd)

        if non_system:
            fd2 = new_finding(
                ctx, title="DLL search-order hijacking candidate",
                category="filesystem", cwe="CWE-427",
                description=("The binary imports non-system DLLs and resides in a user-writable "
                             f"directory, enabling DLL planting. Imported non-system DLLs: {', '.join(non_system[:10])}."),
                root_cause="Uncontrolled DLL search path combined with a writable application directory.",
                technical_impact="Planting a malicious DLL leads to arbitrary code execution in the app's context.",
                remediation="Use SetDefaultDllDirectories / fully-qualified LoadLibrary paths, enable safe DLL search mode, and restrict directory ACLs.",
                parameter=", ".join(non_system[:10]),
                location=str(install_dir),
                references=["https://cwe.mitre.org/data/definitions/427.html"],
            )
            propose_metrics(fd2, {"VC": ("H", "code exec yields confidentiality impact"),
                                  "VI": ("H", "code exec yields integrity impact"),
                                  "VA": ("H", "code exec yields availability impact"),
                                  "AT": ("P", "requires the user to launch the app")})
            ctx.evidence.attach(fd2, ctx.evidence.capture_text(
                fd2.id, "Hijackable import candidates", "\n".join(non_system)))
            findings.append(fd2)

    return findings
