"""Manifest & packaging posture (OWASP MASVS-PLATFORM / -NETWORK / -CODE).

Flags debuggable builds, allowBackup, cleartext traffic, weak signing, and
exported components reachable without a permission. All Detected-only.
"""
from __future__ import annotations

from ..models import Finding
from .base import AnalyzerContext, new_finding, propose_metrics

COMP = "apk"


def analyze(ctx: AnalyzerContext) -> list[Finding]:
    t = ctx.apk_target
    findings: list[Finding] = []
    if t is None:
        ctx.coverage.blocked("APK manifest analysis", COMP,
                             detail="APK not available.",
                             required_step="Extract the APK and point the profile at it.")
        return findings
    r = t.recon or {}
    flags = r.get("app_flags", {}) or {}
    ctx.coverage.covered("APK identification", COMP,
                         f"pkg={r.get('package')} vn={r.get('version_name')} "
                         f"min={r.get('min_sdk')} target={r.get('target_sdk')} signed={r.get('signed')}")

    loc = f"{r.get('package')} (AndroidManifest.xml)"

    # debuggable
    if str(flags.get("debuggable")).lower() == "true":
        fd = new_finding(ctx, title="Application is debuggable (android:debuggable=true)",
                         category="manifest", cwe="CWE-489",
                         description="The release APK is marked debuggable, allowing runtime debugging and code/data inspection.",
                         root_cause="android:debuggable=\"true\" shipped in the release build.",
                         technical_impact="An attacker with device access can attach a debugger, read memory, and tamper with execution.",
                         remediation="Set android:debuggable=\"false\" (default) for release builds.",
                         location=loc, parameter="application@android:debuggable",
                         references=["https://cwe.mitre.org/data/definitions/489.html",
                                     "https://mas.owasp.org/MASVS/"],
                         poc_steps=["aapt dump badging / manifest shows debuggable=true.",
                                    "adb: debugger attaches to the app process."])
        propose_metrics(fd, {"PR": ("L", "device/app access"), "VC": ("H", "memory/data readable"),
                             "VI": ("H", "execution tamperable")})
        ctx.evidence.attach(fd, ctx.evidence.capture_text(fd.id, "app flags", str(flags)))
        findings.append(fd)
    else:
        ctx.coverage.covered("Debuggable flag", COMP, f"debuggable={flags.get('debuggable')}")

    # allowBackup
    if flags.get("allowBackup") in (None, "true"):
        fd = new_finding(ctx, title="Application data backup is allowed (android:allowBackup)",
                         category="manifest", cwe="CWE-530",
                         description="allowBackup is not disabled, so app data can be extracted via adb backup on many devices.",
                         root_cause="android:allowBackup not set to false.",
                         technical_impact="Local attacker can exfiltrate app private data via backup.",
                         remediation="Set android:allowBackup=\"false\" unless backup is required and safe.",
                         location=loc, parameter="application@android:allowBackup",
                         references=["https://cwe.mitre.org/data/definitions/530.html"],
                         poc_steps=["adb backup -f out.ab <package>; unpack and inspect private data."])
        propose_metrics(fd, {"PR": ("L", "local/adb access"), "VC": ("L", "data exfiltration")})
        findings.append(fd)

    # cleartext traffic
    if str(flags.get("usesCleartextTraffic")).lower() == "true" or (
            flags.get("usesCleartextTraffic") is None and not flags.get("networkSecurityConfig")
            and int(r.get("target_sdk") or 0) < 28):
        fd = new_finding(ctx, title="Cleartext (HTTP) traffic permitted",
                         category="network", cwe="CWE-319",
                         description="The app permits cleartext network traffic (usesCleartextTraffic/NSC), risking interception.",
                         root_cause="Cleartext allowed by manifest / default for low targetSdk without a network security config.",
                         technical_impact="Sensitive data (credentials, queries) may be transmitted without TLS.",
                         remediation="Set usesCleartextTraffic=false and ship a network_security_config enforcing TLS + pinning.",
                         location=loc, parameter="application@android:usesCleartextTraffic",
                         references=["https://cwe.mitre.org/data/definitions/319.html"])
        propose_metrics(fd, {"AV": ("A", "network interception"), "VC": ("L", "data exposed")})
        findings.append(fd)
    else:
        ctx.coverage.covered("Cleartext traffic policy", COMP,
                             f"cleartext={flags.get('usesCleartextTraffic')} nsc={bool(flags.get('networkSecurityConfig'))}")

    # weak signing (v1-only)
    signed = r.get("signed", {}) or {}
    if signed.get("v1") and not signed.get("v2") and not signed.get("v3"):
        fd = new_finding(ctx, title="APK signed with v1 scheme only (Janus-exposed)",
                         category="manifest", cwe="CWE-347",
                         description="Only the legacy v1 (JAR) signature is present; v1-only APKs are exposed to the Janus (CVE-2017-13156) class of tampering.",
                         root_cause="APK signature scheme v2/v3 not applied.",
                         technical_impact="Attacker may modify the APK while keeping a valid v1 signature.",
                         remediation="Sign with APK Signature Scheme v2/v3 (and v4 where applicable).",
                         location=loc, references=["https://cwe.mitre.org/data/definitions/347.html"])
        propose_metrics(fd, {"VI": ("H", "integrity bypass"), "AV": ("L", "requires sideload")})
        findings.append(fd)
    else:
        ctx.coverage.covered("Signing scheme", COMP, str(signed))

    # exported components without a permission
    unprotected = [c for c in (r.get("exported_components") or []) if not c.get("permission")]
    if unprotected:
        names = ", ".join(f"{c['type']}:{(c.get('name') or '').split('.')[-1]}" for c in unprotected[:10])
        fd = new_finding(ctx, title="Exported components reachable without a permission",
                         category="platform", cwe="CWE-926",
                         description=f"{len(unprotected)} component(s) are exported with no guarding permission: {names}.",
                         root_cause="Components exported (explicitly or via intent-filter) without android:permission.",
                         technical_impact="Other apps can invoke these components, enabling intent-based attacks / unauthorized actions.",
                         remediation="Set exported=false where not needed, or guard with a signature-level permission; validate all incoming intents.",
                         location=loc, parameter=names,
                         references=["https://cwe.mitre.org/data/definitions/926.html"],
                         poc_steps=["Enumerate with drozer / `adb shell dumpsys package`.",
                                    "Invoke via `adb shell am start/startservice/broadcast` and observe behaviour (human-confirm)."])
        propose_metrics(fd, {"PR": ("N", "another app, no privilege"), "VI": ("L", "state change via intent")})
        ctx.evidence.attach(fd, ctx.evidence.capture_text(fd.id, "exported components", str(unprotected)))
        findings.append(fd)
    else:
        ctx.coverage.covered("Exported components", COMP, f"{len(r.get('exported_components') or [])} exported (all permission-guarded or none)")

    # dangerous permissions (informational coverage)
    ctx.coverage.covered("Requested permissions", COMP, f"{len(r.get('permissions') or [])} permissions declared")
    return findings
