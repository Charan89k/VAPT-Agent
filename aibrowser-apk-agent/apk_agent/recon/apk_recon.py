"""Pure-Python Android APK reconnaissance (androguard + zipfile).

Extracts the facts the mobile analyzers need — package, SDKs, signing scheme,
permissions, exported components, debuggable/backup/cleartext flags, native libs,
file inventory, and a bounded secret scan — without an emulator or external tools.
androguard parses the (binary) manifest and certificates; the DEX/asset byte
sweep is bounded so very large APKs stay tractable.
"""
from __future__ import annotations

import re
import zipfile
from pathlib import Path
from typing import Any

from ..models import Target
from ..scope import sha256_file

# Silence androguard's very verbose loguru output.
try:
    from loguru import logger as _lg
    _lg.remove()
except Exception:
    pass

ANDROID_NS = "http://schemas.android.com/apk/res/android"
_SCAN_CAP = 160 * 1024 * 1024  # bytes of DEX/asset data to sweep for secrets

_SECRET_PATTERNS = {
    "google_api_key": re.compile(r"AIza[0-9A-Za-z\-_]{35}"),
    "aws_access_key": re.compile(r"AKIA[0-9A-Z]{16}"),
    "firebase_url": re.compile(r"https://[a-z0-9\-]+\.firebaseio\.com"),
    "private_key_block": re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH |)PRIVATE KEY-----"),
    "generic_secret": re.compile(r"(?i)(?:api[_-]?key|secret|token|password)\s*[:=]\s*['\"][A-Za-z0-9/\+_\-]{12,}['\"]"),
    "http_url": re.compile(r"http://[A-Za-z0-9\.\-:/]+"),
    "jdbc_url": re.compile(r"jdbc:[a-z]+://[^\s'\"]+"),
}
_PKI_RE = re.compile(r"(?i)http://((ocsp|crl\d*|cacerts?|pki)\.|[^/\s]*(digicert|sectigo|godaddy|letsencrypt|globalsign|verisign|comodoca|usertrust|android\.com|gstatic\.com|googleapis\.com/.*crl))")


def _axml_attr(el, name: str):
    return el.get("{%s}%s" % (ANDROID_NS, name))


def _ascii_strings(data: bytes, minlen: int = 6):
    out, cur = [], bytearray()
    for b in data:
        if 32 <= b < 127:
            cur.append(b)
        else:
            if len(cur) >= minlen:
                out.append(cur.decode("ascii", "ignore"))
            cur = bytearray()
    if len(cur) >= minlen:
        out.append(cur.decode("ascii", "ignore"))
    return out


def recon_apk(path: str | Path) -> Target:
    p = Path(path)
    t = Target(path=str(p.resolve()), name=p.name, sha256=sha256_file(p),
               size_bytes=p.stat().st_size, type="android")
    facts: dict[str, Any] = {}

    from androguard.core.apk import APK
    a = APK(str(p))

    facts["package"] = a.get_package()
    facts["version_name"] = a.get_androidversion_name()
    facts["version_code"] = a.get_androidversion_code()
    facts["min_sdk"] = a.get_min_sdk_version()
    facts["target_sdk"] = a.get_target_sdk_version()
    facts["permissions"] = sorted(a.get_permissions() or [])
    facts["signed"] = {"v1": bool(a.is_signed_v1()), "v2": bool(a.is_signed_v2()),
                       "v3": bool(a.is_signed_v3())}
    t.version = facts["version_name"] or ""

    # manifest-level application flags + exported components
    flags = {"debuggable": None, "allowBackup": None, "usesCleartextTraffic": None,
             "networkSecurityConfig": None}
    exported: list[dict[str, Any]] = []
    try:
        mani = a.get_android_manifest_xml()
        app = mani.find("application")
        if app is not None:
            flags["debuggable"] = _axml_attr(app, "debuggable")
            flags["allowBackup"] = _axml_attr(app, "allowBackup")
            flags["usesCleartextTraffic"] = _axml_attr(app, "usesCleartextTraffic")
            flags["networkSecurityConfig"] = _axml_attr(app, "networkSecurityConfig")
            for kind in ("activity", "activity-alias", "service", "receiver", "provider"):
                for el in app.findall(kind):
                    name = _axml_attr(el, "name")
                    exp = _axml_attr(el, "exported")
                    has_filter = el.find("intent-filter") is not None
                    # exposed if exported=true, or has an intent-filter without exported=false
                    exposed = (exp == "true") or (has_filter and exp != "false")
                    if exposed:
                        exported.append({"type": kind, "name": name,
                                         "exported": exp, "intent_filter": has_filter,
                                         "permission": _axml_attr(el, "permission")})
    except Exception as e:
        facts["manifest_parse_error"] = str(e)
    facts["app_flags"] = flags
    facts["exported_components"] = exported
    try:
        facts["main_activity"] = a.get_main_activity()
    except Exception:
        facts["main_activity"] = None
    facts["counts"] = {"activities": len(a.get_activities() or []),
                       "services": len(a.get_services() or []),
                       "receivers": len(a.get_receivers() or []),
                       "providers": len(a.get_providers() or [])}

    # file inventory + native libs via the zip
    native = {}
    config_files = []
    try:
        with zipfile.ZipFile(str(p)) as zf:
            names = zf.namelist()
            facts["file_count"] = len(names)
            for n in names:
                if n.startswith("lib/") and n.endswith(".so"):
                    abi = n.split("/")[1]
                    native.setdefault(abi, []).append(n.split("/")[-1])
                if n.endswith((".json", ".xml", ".properties", ".cfg", ".env")) and \
                        (n.startswith("assets/") or "network_security" in n or n.startswith("res/xml/")):
                    config_files.append(n)
            # bounded secret sweep over dex + assets
            swept = 0
            blob = bytearray()
            for n in names:
                if swept >= _SCAN_CAP:
                    break
                if n.endswith(".dex") or n.startswith("assets/") or n.endswith((".json", ".js", ".xml", ".properties")):
                    try:
                        data = zf.read(n)
                    except Exception:
                        continue
                    blob.extend(data[: max(0, _SCAN_CAP - swept)])
                    swept += len(data)
            facts["secret_scan_bytes"] = swept
            facts["secret_scan_capped"] = swept >= _SCAN_CAP
            strings = _ascii_strings(bytes(blob))
            joined = "\n".join(strings)
            secrets: dict[str, list[str]] = {}
            for name, rx in _SECRET_PATTERNS.items():
                hits = sorted(set(rx.findall(joined)))
                if hits:
                    secrets[name] = hits[:20]
            if "http_url" in secrets:
                kept = [u for u in secrets["http_url"] if not _PKI_RE.match(u)]
                if kept:
                    secrets["http_url"] = kept[:20]
                else:
                    del secrets["http_url"]
            facts["secret_hits"] = secrets
    except Exception as e:
        facts["zip_error"] = str(e)
    facts["native_libs"] = native
    facts["abis"] = sorted(native.keys())
    facts["config_files"] = config_files[:40]
    t.arch = ",".join(sorted(native.keys()))

    t.recon = facts
    return t
