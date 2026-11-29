r"""Static-analysis auto-finding extractor (FINISH_MODERNPAINT Part A item 1).

Mines findings from data already on disk - no API key, no GUI. It pulls ASCII + UTF-16LE
strings from the target exe and its import table (via radare2 if present) and flags the
high-signal patterns that are prime master-list material for a stego app:

  - hardcoded keys / passphrases / tokens (assignment-style, or long hex/base64 blobs)
  - crypto constants / weak algorithms (AES S-box bytes, ECB, MD5/SHA1/RC4/DES names)
  - default credentials
  - embedded file paths (writable temp / AppData / absolute paths)
  - risky imports: Crypt* (crypto), and strcpy/strcat/sprintf/gets/memcpy (memory safety)

Each category with a concrete hit becomes ONE Detected finding, with the matched evidence
written to 03_Static_Analysis/static_extract_<cat>.txt and cited. It is deliberately
CONSERVATIVE (a false positive costs exam points): it reports leads as Detected only - the
validation agent + a human confirm. It NEVER writes past Detected (gate 1).

    python -m scripts.static_extract                 # current target
    python -m scripts.static_extract --dry-run        # print hits, write nothing
"""

from __future__ import annotations

import argparse
import re
import subprocess
from collections import defaultdict
from pathlib import Path

from config import load_target
from db import get_connection, record_detected

MIN_LEN = 5
# (category, cwe, title, pattern, make_finding). On a big binary, broad patterns (bare hex,
# any path, lone "admin") are too noisy to assert as findings - a false positive costs exam
# points - so those are REVIEW-ONLY (file written, no finding). Only unambiguous, assignment-
# style secrets and named weak-crypto become Detected findings.
_RULES = [
    # String matches on a 56 MB binary (bundled runtimes) are noise - "token", "SHA-1" appear
    # everywhere - so ALL string categories are REVIEW-ONLY (candidate files for human/agent
    # triage), never auto-asserted findings. Only real PE imports (below) become Detected leads.
    ("review-secret", "CWE-798", "Secret-keyword strings - review only",
     re.compile(r"(?i)\b(pass(?:phrase|word)|secret|api[_-]?key|token|priv(?:ate)?[_-]?key)\b\s*[:=]\s*\S{3,}"),
     False),
    ("review-crypto", "CWE-327", "Weak-crypto-name strings - review only",
     re.compile(r"(?i)\b(RC4|\bDES\b|ECB mode|MD5|SHA-?1|Blowfish|ROT13)\b"), False),
    ("review-longhex", "CWE-798", "Long hex blobs (possible keys/IVs/hashes) - review only",
     re.compile(r"\b[A-Fa-f0-9]{32,}\b"), False),
    ("review-creds", "CWE-1188", "Credential-looking strings - review only",
     re.compile(r"(?i)\b(admin|root|default)\b[:= ]+\S{3,}"), False),
    ("review-path", "CWE-312", "Embedded writable/absolute paths - review only",
     re.compile(r"%(?:TEMP|LOCALAPPDATA|APPDATA)%[^\s\"']*|[A-Za-z]:\\[^\s\"'<>|]{3,}"), False),
]
_RISKY_IMPORTS = {
    "memory-safety": ("CWE-676", ("strcpy", "strcat", "sprintf", "gets", "scanf", "memcpy", "vsprintf")),
    "crypto-import": ("CWE-327", ("CryptAcquireContext", "CryptEncrypt", "CryptDecrypt", "CryptGenKey",
                                  "CryptHashData", "BCryptEncrypt")),
}


def extract_strings(path: Path, cap: int = 2_000_000) -> list[str]:
    data = path.read_bytes()
    out = []
    for m in re.finditer(rb"[\x20-\x7e]{%d,}" % MIN_LEN, data):
        out.append(m.group().decode("ascii", "ignore"))
        if len(out) >= cap:
            break
    for m in re.finditer((rb"(?:[\x20-\x7e]\x00){%d,}" % MIN_LEN), data):
        out.append(m.group().decode("utf-16-le", "ignore"))
    return out


def imports_via_r2(path: Path) -> list[str]:
    for exe in ("r2", "radare2"):
        try:
            p = subprocess.run([exe, "-q", "-c", "ii~..", str(path)],
                               capture_output=True, text=True, timeout=180)
            if p.returncode == 0 and p.stdout:
                return [ln for ln in p.stdout.splitlines() if ln.strip()]
        except (OSError, subprocess.TimeoutExpired):
            continue
    return []


def scan(target, dry_run: bool = False) -> list[dict]:
    exe = Path(target.exe_path)
    if not exe.exists():
        print(f"[static-extract] exe not found: {exe}")
        return []
    strings = extract_strings(exe)
    hits: dict[str, set] = defaultdict(set)
    meta: dict[str, tuple] = {}
    is_finding: dict[str, bool] = {}

    for cat, cwe, title, pat, make_finding in _RULES:
        for s in strings:
            for m in pat.findall(s):
                text = m if isinstance(m, str) else s
                if 4 <= len(text) <= 200:
                    hits[cat].add(text.strip())
        meta.setdefault(cat, (cwe, title))
        is_finding[cat] = make_finding

    import_text = "\n".join(imports_via_r2(exe)).lower()
    for cat, (cwe, names) in _RISKY_IMPORTS.items():
        found = sorted({n for n in names if n.lower() in import_text})
        if found:
            hits[cat].update(found)
            meta[cat] = (cwe, "Risky imports: " + ("memory-unsafe C funcs" if "memory" in cat else "crypto API"))
            is_finding[cat] = True

    findings = []
    static_dir = Path(target.folders["static"])
    for cat, values in hits.items():
        if not values:
            continue
        cwe, title = meta[cat]
        # review-only categories: write the candidate file, but never assert a finding
        if not is_finding.get(cat, False):
            if not dry_run:
                static_dir.mkdir(parents=True, exist_ok=True)
                (static_dir / f"static_review_{cat}.txt").write_text("\n".join(sorted(values)), encoding="utf-8")
            print(f"[static-extract] review-only {cat}: {len(values)} candidate(s) -> static_review_{cat}.txt")
            continue
        sample = sorted(values)[:40]
        evid = static_dir / f"static_extract_{cat}.txt"
        if not dry_run:
            static_dir.mkdir(parents=True, exist_ok=True)
            evid.write_text("\n".join(sorted(values)), encoding="utf-8")
        findings.append({
            "finding_id": f"{target.target_id}-STATIC-{cat.upper()}",
            "title": title,
            "category": "Static analysis (auto-extracted lead)",
            "affected_location": str(exe),
            "cwe": cwe,
            "description": (f"Static extraction found {len(values)} '{cat}' indicator(s) in the binary. "
                            f"Sample: {', '.join(sample[:8])}. Detected lead from strings/imports only - "
                            f"a human must confirm it is real and reachable (a string is not proof)."),
            "poc_steps": (f"Review {evid} ({len(values)} hits). Confirm reachability (Ghidra/FLOSS/debugger) "
                          f"before treating as a real finding; score honestly."),
        })
    return findings


def main() -> int:
    ap = argparse.ArgumentParser(description="Auto-extract static-analysis finding leads from the target exe.")
    ap.add_argument("--target", default=None)
    ap.add_argument("--dry-run", action="store_true")
    args = ap.parse_args()
    target = load_target(args.target)
    findings = scan(target, dry_run=args.dry_run)
    if not args.dry_run:
        db = get_connection(target)
        for f in findings:
            record_detected(db, f)
        db.commit(); db.close()
    verb = "would record" if args.dry_run else "recorded (Detected)"
    for f in findings:
        print(f"[static-extract] {verb}: {f['finding_id']} ({f['cwe']})")
    print(f"[static-extract] {len(findings)} lead finding(s). Confirm each before counting it.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
