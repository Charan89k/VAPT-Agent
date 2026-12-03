"""Dynamic analysis on an Android 10+ emulator — adb/Frida driven (benign).

When an emulator is configured (`profile.dynamic.adb_serial`) and adb is present,
the agent drives a set of NON-DESTRUCTIVE checks via the broker:
  install -> launch -> logcat leakage -> local-storage inspection (run-as) ->
  exported-component reachability -> Frida resilience probe -> QR pairing (manual).
Findings stay Detected (human-confirm only). Every step degrades to a coverage
record when a tool/emulator is missing or a step is denied — nothing is fabricated,
and nothing destructive (no payloads, no data wipes, no account actions) is done.
"""
from __future__ import annotations

import re
from pathlib import Path

from ..models import Finding
from .base import AnalyzerContext, new_finding, propose_metrics

COMP = "apk"
FRIDA_SCRIPT = str((Path(__file__).resolve().parents[2] / "frida_scripts" / "pinning_probe.js"))

_LEAK = {
    "password": re.compile(r"(?i)\bpassword\b\s*[:=]\s*\S+"),
    "token": re.compile(r"(?i)\b(?:auth|access|bearer|session)[_-]?token\b\s*[:=]?\s*\S+"),
    "api_key": re.compile(r"(?i)\bapi[_-]?key\b\s*[:=]?\s*\S+"),
    "jwt": re.compile(r"\beyJ[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,}\b"),
    "google_key": re.compile(r"AIza[0-9A-Za-z\-_]{35}"),
}


def _read(run):
    try:
        return Path(run.stdout_path).read_text(encoding="utf-8", errors="replace") if run.stdout_path else ""
    except Exception:
        return ""


def analyze(ctx: AnalyzerContext) -> list[Finding]:
    findings: list[Finding] = []
    t = ctx.apk_target
    serial = (ctx.profile.get("dynamic", {}) or {}).get("adb_serial")
    pkg = (t.recon.get("package") if t else None) or (ctx.profile.get("apk", {}) or {}).get("package")

    if not serial:
        for area, step in _PLANNED:
            ctx.coverage.blocked(area, COMP, detail="No emulator/adb_serial configured.",
                                 required_step="Start an Android 10+ emulator, set dynamic.adb_serial, re-run. " + step)
        return findings
    if not t:
        ctx.coverage.blocked("APK dynamic analysis", COMP, detail="APK not available.")
        return findings

    # 1) Install
    inst = ctx.broker.run("adb", "install", {"serial": serial, "target": t.path})
    if inst.status == "skipped":
        for area, step in _PLANNED:
            ctx.coverage.blocked(area, COMP, detail="adb not installed.", required_step="Install Android platform-tools (adb). " + step)
        return findings
    if inst.status != "ok":
        ctx.coverage.gap("Install & launch on emulator", COMP,
                         detail=f"adb install status={inst.status} ({inst.note})",
                         required_step="Confirm the emulator serial and that the APK installs.")
        return findings
    ctx.coverage.covered("Install & launch on emulator", COMP, f"installed on {serial}")
    ctx.broker.run("adb", "logcat_clear", {"serial": serial})

    # 2) Launch main activity (benign)
    main = (t.recon.get("main_activity") if t else None)
    if main and pkg:
        ctx.broker.run("adb", "start", {"serial": serial, "component": f"{pkg}/{main}"})

    # 3) Logcat leakage
    lc = ctx.broker.run("adb", "logcat", {"serial": serial})
    if lc.status == "ok":
        text = _read(lc)
        hits = {}
        for name, rx in _LEAK.items():
            found = rx.findall(text)
            if found:
                hits[name] = len(found)
        if hits:
            fd = new_finding(ctx, title="Sensitive data written to logcat",
                             category="dynamic", cwe="CWE-532",
                             description=f"Runtime logs contain sensitive-looking values: {hits}.",
                             root_cause="Secrets/PII logged to the Android system log.",
                             technical_impact="Any app with READ_LOGS (or a local attacker) can harvest credentials/tokens.",
                             remediation="Remove sensitive data from logs; disable verbose logging in release builds.",
                             location=pkg or t.name, parameter=", ".join(hits),
                             references=["https://cwe.mitre.org/data/definitions/532.html"],
                             poc_steps=[f"adb -s {serial} logcat -d while using the app; observe the values (see evidence)."])
            propose_metrics(fd, {"PR": ("L", "local/READ_LOGS access"), "VC": ("H", "credentials/PII exposed")})
            # redact the evidence
            red = "\n".join(l for l in text.splitlines()
                            if any(rx.search(l) for rx in _LEAK.values()))[:4000]
            red = re.sub(r"(\S{4})\S{4,}", r"\1****", red)
            ctx.evidence.attach(fd, ctx.evidence.capture_text(fd.id, "logcat leakage (redacted)", red))
            findings.append(fd)
        else:
            ctx.coverage.covered("Logcat leakage", COMP, "no sensitive values matched")
    else:
        ctx.coverage.gap("Logcat leakage", COMP, detail=f"logcat status={lc.status}")

    # 4) Local storage inspection (run-as works for debuggable apps on the emulator)
    if pkg:
        ls = ctx.broker.run("adb", "shell", {"serial": serial,
                                             "cmd": f"run-as {pkg} ls -R ./shared_prefs ./databases ./files"})
        out = _read(ls)
        if ls.status == "ok" and out.strip() and "run-as" not in out.lower():
            ctx.coverage.covered("Local storage inspection", COMP, "enumerated app-private storage via run-as")
            # pull shared_prefs for review (benign copy to the run dir)
            pull_dir = str(ctx.broker.run_dir / "storage_pull")
            ctx.broker.run("adb", "pull", {"serial": serial,
                                           "remote": f"/data/data/{pkg}/shared_prefs", "out_dir": pull_dir})
            ctx.evidence.capture_text("STORAGE", "run-as storage listing", out[:4000])
            # quick scan of pulled prefs for sensitive data
            leaked = _scan_dir_for_secrets(pull_dir)
            if leaked:
                fd = new_finding(ctx, title="Sensitive data stored in cleartext (app-private storage)",
                                 category="dynamic", cwe="CWE-312",
                                 description=f"App-private storage contains sensitive-looking values: {leaked}.",
                                 root_cause="Secrets/PII persisted unencrypted in shared_prefs/files.",
                                 technical_impact="A local attacker (backup, root, or malware with the right access) can read them.",
                                 remediation="Encrypt sensitive data at rest (e.g. Jetpack Security / EncryptedSharedPreferences); avoid storing secrets on device.",
                                 location=f"/data/data/{pkg}/", parameter=", ".join(leaked),
                                 references=["https://cwe.mitre.org/data/definitions/312.html"],
                                 poc_steps=[f"adb -s {serial} shell run-as {pkg} cat shared_prefs/*.xml (see evidence)."])
                propose_metrics(fd, {"PR": ("L", "local access"), "VC": ("H", "secrets at rest readable")})
                findings.append(fd)
        else:
            ctx.coverage.manual("Local storage inspection", COMP,
                                detail="run-as unavailable (release/non-debuggable build).",
                                required_step="Use a rooted emulator to inspect /data/data/<pkg> storage.")

    # 5) Exported-component reachability (benign launch; corroborates the static finding)
    exported = [c for c in (t.recon.get("exported_components") or []) if c.get("type") in ("activity", "activity-alias")]
    if exported and pkg:
        c0 = exported[0]
        comp = f"{pkg}/{c0.get('name')}"
        er = ctx.broker.run("adb", "start", {"serial": serial, "component": comp})
        ctx.coverage.covered("Exported-component exploitation", COMP,
                             f"launched {comp} via am start (status={er.status})")
        ctx.evidence.capture_text("EXPORTED", f"am start {comp}", _read(er)[:2000])

    # 6) Frida resilience probe (optional; benign, read-only)
    if pkg:
        fr = ctx.broker.run("frida", "hook", {"package": pkg, "script": FRIDA_SCRIPT})
        if fr.status == "ok":
            out = _read(fr)
            if "attached to process" in out:
                fd = new_finding(ctx, title="App is instrumentable at runtime (no anti-instrumentation)",
                                 category="dynamic", cwe="CWE-919",
                                 description="Frida attached to the running app and enumerated TLS/trust classes; no anti-instrumentation/root/tamper resilience was observed.",
                                 root_cause="No runtime self-protection against hooking/instrumentation.",
                                 technical_impact="An attacker can hook methods, bypass client-side controls (e.g. pinning), and inspect secrets at runtime.",
                                 remediation="Add tamper/root/instrumentation detection appropriate to the risk; do not rely on client-side controls alone.",
                                 location=pkg, references=["https://cwe.mitre.org/data/definitions/919.html",
                                                           "https://mas.owasp.org/MASVS/09-MASVS-RESILIENCE/"],
                                 poc_steps=[f"frida -U -f {pkg} -l pinning_probe.js --no-pause attaches and runs (see evidence)."])
                propose_metrics(fd, {"AC": ("H", "requires device access + tooling"), "VI": ("L", "client controls bypassable")})
                ctx.evidence.attach(fd, ctx.evidence.capture_text(fd.id, "frida probe output", out[:3000]))
                findings.append(fd)
            else:
                ctx.coverage.covered("Root/tamper detection & Frida hooks", COMP, "frida ran; attach not confirmed")
        else:
            ctx.coverage.record("Root/tamper detection & Frida hooks", COMP,
                                "blocked" if fr.status == "skipped" else "gap",
                                detail=f"frida status={fr.status}",
                                required_step="Install frida-tools + frida-server on the emulator for the resilience probe.")

    # 7) Traffic interception + QR pairing remain human-driven
    ctx.coverage.manual("Network interception (TLS/pinning)", COMP,
                        required_step="Route the emulator through mitmproxy/Burp with a user CA; test TLS, cleartext and pinning.")
    ctx.coverage.manual("QR-pairing / trust flow (app side)", COMP,
                        required_step="Drive the app's pairing to the search server; verify pairing-token entropy/binding.")
    return findings


def _scan_dir_for_secrets(d: str) -> list[str]:
    out = set()
    p = Path(d)
    if not p.exists():
        return []
    for f in p.rglob("*"):
        if f.is_file() and f.stat().st_size < 1_000_000:
            try:
                txt = f.read_text(encoding="utf-8", errors="replace")
            except Exception:
                continue
            for name, rx in _LEAK.items():
                if rx.search(txt):
                    out.add(name)
    return sorted(out)


_PLANNED = [
    ("Install & launch on emulator", "install the APK and launch it."),
    ("Logcat leakage", "capture logcat during use and check for secrets/PII."),
    ("Local storage inspection", "inspect shared_prefs/databases/files for sensitive data at rest."),
    ("Exported-component exploitation", "invoke exported components via am and observe effects."),
    ("Network interception (TLS/pinning)", "intercept traffic and test TLS/pinning."),
    ("Root/tamper detection & Frida hooks", "attempt Frida attach / resilience probe."),
    ("QR-pairing / trust flow (app side)", "drive pairing to the search server."),
]
