"""Dynamic analysis on an Android 10+ emulator (OWASP MASVS, MASTG dynamic).

Dynamic mobile testing requires an emulator/device and is gated. In an
unattended run (no emulator / adb), every area is recorded as coverage
(blocked / manual-required) and NO findings are fabricated. When an emulator is
available, the broker can install the app and drive adb/Frida; destructive or
account-affecting actions are never performed.
"""
from __future__ import annotations

from ..models import Finding
from .base import AnalyzerContext

COMP = "apk"

_AREAS = [
    ("Install & launch on emulator", "adb install the APK on an Android 10+ emulator and launch it."),
    ("Local storage inspection", "Pull shared_prefs / databases / files and check for sensitive data at rest."),
    ("Logcat leakage", "Capture logcat during use; check for secrets/PII written to logs."),
    ("Network interception (TLS/pinning)", "Route through mitmproxy/Burp with a user CA; test TLS, cleartext and cert-pinning."),
    ("Exported-component exploitation", "Invoke exported activities/services/receivers via `adb am` / drozer; observe effects."),
    ("WebView runtime behaviour", "Exercise WebViews; test JS bridges and file access at runtime."),
    ("Root/tamper detection & Frida hooks", "Attempt Frida attach / objection; test SSL-pinning bypass and anti-tamper."),
    ("QR-pairing / trust flow (app side)", "Drive the app's pairing to the search server; verify token strength and binding."),
]


def analyze(ctx: AnalyzerContext) -> list[Finding]:
    emulator = (ctx.profile.get("dynamic", {}) or {}).get("adb_serial")
    # In this build the agent does not auto-drive adb/Frida; it records the planned
    # dynamic coverage so the report reflects intended scope without executing the
    # app unattended. Wire an adb/Frida broker tool to activate these.
    for area, step in _AREAS:
        if emulator:
            ctx.coverage.manual(area, COMP,
                                detail=f"Emulator {emulator} configured; perform under human supervision.",
                                required_step=step)
        else:
            ctx.coverage.blocked(area, COMP,
                                 detail="No emulator/adb configured for this run.",
                                 required_step="Start an Android 10+ emulator, set dynamic.adb_serial, and perform: " + step)
    return []
