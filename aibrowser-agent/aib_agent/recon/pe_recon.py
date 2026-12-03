"""Pure-Python executable reconnaissance.

Produces the facts the Security AI Agents doc's 'Executable identification'
category calls for — architecture, runtime, signature presence, binary
protections, packing indicators, imports, embedded secrets — with no external
tool required. External tools (DIE/Ghidra/ILSpy/FLOSS) refine these via the
broker when installed.
"""
from __future__ import annotations

import math
import re
from pathlib import Path
from typing import Any

from ..scope import sha256_file

try:
    import pefile
except Exception:  # pragma: no cover
    pefile = None

from ..models import Target

# Regexes for embedded-secret heuristics (reported as DETECTED, validated later).
_SECRET_PATTERNS = {
    "aws_access_key": re.compile(r"AKIA[0-9A-Z]{16}"),
    "private_key_block": re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH |)PRIVATE KEY-----"),
    "generic_api_key": re.compile(r"(?i)(?:api[_-]?key|secret|token)\s*[:=]\s*['\"][A-Za-z0-9/\+_\-]{16,}['\"]"),
    "password_assignment": re.compile(r"(?i)password\s*[:=]\s*['\"][^'\"]{4,}['\"]"),
    "sql_conn_string": re.compile(r"(?i)(?:server|data source)=[^;]+;.*(?:password|pwd)="),
    "http_url": re.compile(r"http://[A-Za-z0-9\.\-:/]+"),
    "https_url": re.compile(r"https://[A-Za-z0-9\.\-:/]+"),
}


# Known PKI / certificate-revocation / OCSP / timestamp hosts whose http:// URLs
# are expected (not a cleartext-comms vulnerability). Extend as needed.
_PKI_RE = re.compile(
    r"(?i)https?://("
    r"(ocsp|crl\d*|cacerts?|cert|pki|ts|timestamp|aia)\.[^/\s]+"
    r"|[^/\s]*(digicert|sectigo|usertrust|comodoca|verisign|symantec|thawte|"
    r"globalsign|entrust|letsencrypt|geotrust|godaddy|msocsp|amazontrust|"
    r"pki\.goog|quovadis|identrust|certum|actalis|buypass)[^/\s]*"
    r")")


def _is_pki_noise(url: str) -> bool:
    return bool(_PKI_RE.match(url.strip()))


def _entropy(data: bytes) -> float:
    if not data:
        return 0.0
    freq = [0] * 256
    for b in data:
        freq[b] += 1
    n = len(data)
    ent = 0.0
    for c in freq:
        if c:
            p = c / n
            ent -= p * math.log2(p)
    return round(ent, 3)


def _ascii_strings(data: bytes, minlen: int = 5) -> list[str]:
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


# Cap the pure-Python string/entropy scan on very large binaries (e.g. 700MB+
# Electron apps). PE structure is still parsed in full by pefile; only the costly
# byte-wise string sweep is bounded. The cap is recorded so coverage stays honest.
_SCAN_CAP = 160 * 1024 * 1024  # 160 MB


def recon_target(path: str | Path) -> Target:
    p = Path(path)
    raw = p.read_bytes()
    t = Target(
        path=str(p.resolve()),
        name=p.name,
        sha256=sha256_file(p),
        size_bytes=len(raw),
    )
    capped = len(raw) > _SCAN_CAP
    scan_raw = raw[:_SCAN_CAP] if capped else raw
    facts: dict[str, Any] = {
        "file_entropy": _entropy(scan_raw),
        "is_pe": raw[:2] == b"MZ",
        "scan_capped": capped,
        "scan_bytes": len(scan_raw),
    }

    if pefile and facts["is_pe"]:
        facts.update(_pe_facts(raw))
        t.type = "dotnet" if facts.get("is_dotnet") else "native"
        t.arch = facts.get("arch", "")
    else:
        t.type = "unknown"

    # string + secret scan (bounded to scan_raw)
    strings = _ascii_strings(scan_raw)
    facts["string_count"] = len(strings)
    secrets: dict[str, list[str]] = {}
    joined = "\n".join(strings)
    for name, rx in _SECRET_PATTERNS.items():
        hits = rx.findall(joined)
        if hits:
            secrets[name] = sorted(set(hits))[:20]
    # Drop PKI/CRL/OCSP/timestamp URLs from cleartext-HTTP signal: these are http
    # by design (certificate revocation/validation) and are NOT an app vulnerability.
    for key in ("http_url", "https_url"):
        if key in secrets:
            kept = [u for u in secrets[key] if not _is_pki_noise(u)]
            if kept:
                secrets[key] = kept
            else:
                del secrets[key]
    facts["secret_hits"] = secrets
    facts["sample_strings"] = strings[:50]
    t.recon = facts
    return t


def _pe_facts(raw: bytes) -> dict[str, Any]:
    pe = pefile.PE(data=raw, fast_load=False)
    machine = pe.FILE_HEADER.Machine
    arch = {0x14c: "x86", 0x8664: "x64", 0xaa64: "arm64"}.get(machine, hex(machine))

    dllchar = pe.OPTIONAL_HEADER.DllCharacteristics
    protections = {
        "ASLR_dynamic_base": bool(dllchar & 0x0040),
        "DEP_nx_compat": bool(dllchar & 0x0100),
        "SEH": not bool(dllchar & 0x0400),          # 0x400 = NO_SEH
        "CFG_guard": bool(dllchar & 0x4000),
        "high_entropy_aslr": bool(dllchar & 0x0020),
        "force_integrity": bool(dllchar & 0x0080),
    }

    # .NET / CLR detection
    is_dotnet = False
    try:
        d = pe.OPTIONAL_HEADER.DATA_DIRECTORY
        clr = d[pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_COM_DESCRIPTOR"]]
        is_dotnet = clr.VirtualAddress != 0 and clr.Size != 0
    except Exception:
        pass

    # Authenticode signature presence (security directory)
    signed = False
    try:
        sec = pe.OPTIONAL_HEADER.DATA_DIRECTORY[
            pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_SECURITY"]]
        signed = sec.VirtualAddress != 0 and sec.Size != 0
    except Exception:
        pass

    imports: dict[str, list[str]] = {}
    if hasattr(pe, "DIRECTORY_ENTRY_IMPORT"):
        for entry in pe.DIRECTORY_ENTRY_IMPORT:
            dll = entry.dll.decode("ascii", "ignore") if entry.dll else "?"
            funcs = [imp.name.decode("ascii", "ignore")
                     for imp in entry.imports if imp.name][:40]
            imports[dll] = funcs

    sections = []
    for s in pe.sections:
        name = s.Name.rstrip(b"\x00").decode("ascii", "ignore")
        sections.append({
            "name": name,
            "entropy": round(s.get_entropy(), 3),
            "vsize": s.Misc_VirtualSize,
            "rawsize": s.SizeOfRawData,
        })

    high_entropy_sections = [s["name"] for s in sections if s["entropy"] >= 7.2]

    facts = {
        "arch": arch,
        "is_dotnet": is_dotnet,
        "runtime": ".NET (managed)" if is_dotnet else "native",
        "subsystem": pefile.SUBSYSTEM_TYPE.get(
            pe.OPTIONAL_HEADER.Subsystem, str(pe.OPTIONAL_HEADER.Subsystem)),
        "imphash": pe.get_imphash() if hasattr(pe, "get_imphash") else "",
        "compile_timestamp": pe.FILE_HEADER.TimeDateStamp,
        "authenticode_signed": signed,
        "protections": protections,
        "imported_dlls": list(imports.keys()),
        "imports": imports,
        "sections": sections,
        "packing_suspect": bool(high_entropy_sections),
        "high_entropy_sections": high_entropy_sections,
    }
    pe.close()
    return facts
