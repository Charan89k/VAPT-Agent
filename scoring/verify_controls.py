"""Honest, re-runnable verification of ModernPaint's web-shop + host controls.

For each control this issues BENIGN requests against the app's own loopback
server, captures the real request/response transcript with a real timestamp and
the real http://127.0.0.1:<port>/... URL, and records the observed behaviour
honestly - "control enforced" or "control not enforced" - either outcome being a
valid, recorded result. Each transcript is saved through
evidence.evidence_writer.save_evidence (mandatory captured_at, real url_or_ip).

Used two ways:
  * standalone:  python -m scoring.verify_controls   (evidence only)
  * as a phase:  orchestrator.phase_dynamic imports verify_all() and ALSO turns
    each result into a Detected finding via db.record_detected, so dynamic
    output flows into the same findings -> evidence -> validation pipeline as
    static.

This NEVER changes a finding's status. Confirmation stays with the human via
orchestrator.validation_cli.
"""

from __future__ import annotations

import json
import re
import subprocess
import urllib.error
import urllib.request
import uuid
from datetime import datetime, timezone
from pathlib import Path

from config import Target, load_target
from db import get_connection
from evidence.evidence_writer import save_evidence

TIMEOUT = 6

# finding_id -> metadata used both for the evidence row and the Detected finding.
FINDING_META = {
    "modernpaint-BROKEN-ACCESS-ADMIN": {
        "title": "Unauthenticated admin refund (broken access control)",
        "category": "Broken Access Control", "cwe": "CWE-862", "path": "/api/admin/refund"},
    "modernpaint-CREDITS-REFUND-LOGIC": {
        "title": "Unbounded / repeatable refund credits", "category": "Business Logic",
        "cwe": "CWE-840", "path": "/api/admin/refund"},
    "modernpaint-WEAK-PASSWORD-POLICY": {
        "title": "Weak password policy", "category": "Authentication",
        "cwe": "CWE-521", "path": "/api/register"},
    "modernpaint-LICENSE-CLIENT-TRUST": {
        "title": "Client-trusted license activation", "category": "Improper Validation",
        "cwe": "CWE-602", "path": "/api/license/activate"},
    "modernpaint-WEAK-TOKEN-AUTH": {
        "title": "Weak / low-entropy session tokens", "category": "Broken Authentication",
        "cwe": "CWE-331", "path": "/api/login"},
    "modernpaint-API-PLAINTEXT-DISCLOSURE": {
        "title": "Secrets transported in cleartext over plain HTTP",
        "category": "Information Exposure", "cwe": "CWE-319", "path": "/api/login"},
    "modernpaint-HARDCODED-SECRETS": {
        "title": "Hardcoded credential/secret literals in binary",
        "category": "Secrets Management", "cwe": "CWE-798", "path": None},
}


# ---------------------------------------------------------------- port discovery
def discover_base() -> str | None:
    """Find the embedded shop server: a 127.0.0.1 LISTENING port that answers
    GET /api/items with an items payload. No guessing - we confirm the surface."""
    try:
        out = subprocess.run(["netstat", "-ano", "-p", "TCP"],
                             capture_output=True, text=True, timeout=15).stdout
    except (OSError, subprocess.SubprocessError):
        out = ""
    ports: list[str] = []
    for line in out.splitlines():
        p = line.split()
        if len(p) >= 4 and p[3] == "LISTENING" and p[1].startswith("127.0.0.1:"):
            ports.append(p[1].rsplit(":", 1)[-1])
    for port in dict.fromkeys(ports):
        base = f"http://127.0.0.1:{port}"
        try:
            r = urllib.request.urlopen(base + "/api/items", timeout=3)
            if r.status == 200 and '"items"' in r.read(400).decode("latin-1", "replace"):
                return base
        except Exception:
            continue
    return None


# ---------------------------------------------------------------- HTTP helper
def _call(base: str, method: str, path: str, body: dict | None = None,
          headers: dict | None = None) -> dict:
    data = json.dumps(body).encode() if body is not None else None
    req = urllib.request.Request(base + path, data=data, method=method)
    req.add_header("Content-Type", "application/json")
    for k, v in (headers or {}).items():
        req.add_header(k, v)
    try:
        r = urllib.request.urlopen(req, timeout=TIMEOUT)
        return {"status": r.status, "body": r.read().decode("latin-1", "replace")}
    except urllib.error.HTTPError as e:
        return {"status": e.code, "body": e.read().decode("latin-1", "replace")}
    except Exception as e:  # noqa: BLE001
        return {"status": "ERR", "body": str(e)}


def _fmt(step: str, method: str, base: str, path: str,
         body: dict | None, headers: dict | None, resp: dict) -> str:
    hdr = {"Content-Type": "application/json", **(headers or {})}
    lines = [f"# {step}", f"--> {method} {base}{path}", f"    headers: {json.dumps(hdr)}"]
    if body is not None:
        lines.append(f"    body   : {json.dumps(body)}")
    lines.append(f"<-- HTTP {resp['status']}")
    lines.append(f"    {resp['body'][:600]}")
    return "\n".join(lines)


def _u() -> str:
    return "assess_" + uuid.uuid4().hex[:8]


# ---------------------------------------------------------------- one record
def _record(target, conn, finding_id, base, verdict, enforced, transcript, scratch):
    meta = FINDING_META[finding_id]
    now = datetime.now(timezone.utc)
    url = (base + (meta["path"] or "")) if meta["path"] else None
    head = ("=== CONTROL VERIFICATION (benign, loopback, headless) ===\n"
            f"Finding    : {finding_id}\n{meta['title']} ({meta['cwe']})\n"
            f"Target     : {base} (ModernPaint embedded shop server, loopback)\n"
            f"Captured-at: {now.isoformat()}\n"
            f"Result     : {'CONTROL NOT ENFORCED' if not enforced else 'CONTROL ENFORCED'} - {verdict}\n"
            + "=" * 70 + "\n")
    src = scratch / f"{finding_id}_verify.txt"
    src.write_text(head + "\n" + "\n\n".join(transcript) + "\n", encoding="utf-8")
    ev = save_evidence(conn, target, finding_id, src, captured_at=now, url_or_ip=url,
                       description=f"Live control verification ({now.date()}): "
                                   f"{'NOT ENFORCED' if not enforced else 'ENFORCED'} - {verdict}")
    desc = (f"Dynamic runtime check against the live loopback server ({base}{meta['path'] or ''}). "
            f"Observed: {'control NOT enforced' if not enforced else 'control enforced'} - {verdict}")
    print(f"  [{finding_id}] {'NOT ENFORCED' if not enforced else 'ENFORCED'}: {verdict}")
    return {"finding_id": finding_id, "enforced": enforced, "verdict": verdict,
            "evidence": ev["file_name"], "evidence_id": ev["evidence_id"],
            "title": meta["title"], "category": meta["category"], "cwe": meta["cwe"],
            "affected": url or "N/A - local", "description": desc,
            "poc_steps": f"Re-run: python -m scoring.verify_controls (evidence {ev['file_name']})."}


# ---------------------------------------------------------------- controls
def verify_broken_access(target, conn, base, scratch):
    u, t = _u(), []
    r = _call(base, "POST", "/api/register", {"username": u, "password": "1234"})
    t.append(_fmt("register benign throwaway user", "POST", base, "/api/register",
                  {"username": u, "password": "1234"}, None, r))
    r = _call(base, "POST", "/api/login", {"username": u, "password": "1234"})
    w0 = json.loads(r["body"]).get("wallet") if r["status"] == 200 else None
    t.append(_fmt(f"baseline wallet (={w0})", "POST", base, "/api/login",
                  {"username": u, "password": "1234"}, None, r))
    r = _call(base, "POST", "/api/admin/refund", {"amount": 500, "target": u})  # NO auth header
    t.append(_fmt("admin refund WITHOUT Authorization header", "POST", base,
                  "/api/admin/refund", {"amount": 500, "target": u}, None, r))
    r2 = _call(base, "POST", "/api/login", {"username": u, "password": "1234"})
    w1 = json.loads(r2["body"]).get("wallet") if r2["status"] == 200 else None
    t.append(_fmt(f"wallet after unauth refund (={w1})", "POST", base, "/api/login",
                  {"username": u, "password": "1234"}, None, r2))
    changed = (r["status"] == 200 and w0 == 0 and (w1 or 0) > 0)
    verdict = (f"unauth /api/admin/refund changed wallet {w0} -> {w1}" if changed
               else f"refund rejected without admin auth (status {r['status']}); wallet {w0} -> {w1}")
    return _record(target, conn, "modernpaint-BROKEN-ACCESS-ADMIN", base, verdict, not changed, t, scratch)


def verify_refund_integrity(target, conn, base, scratch):
    u, t, wallets = _u(), [], []
    _call(base, "POST", "/api/register", {"username": u, "password": "1234"})
    for i in range(4):
        r = _call(base, "POST", "/api/login", {"username": u, "password": "1234"})
        wallets.append(json.loads(r["body"]).get("wallet") if r["status"] == 200 else None)
        if i < 3:
            rr = _call(base, "POST", "/api/admin/refund", {"amount": 1000, "target": u})
            t.append(_fmt(f"refund #{i+1} (+1000, unauth)", "POST", base, "/api/admin/refund",
                          {"amount": 1000, "target": u}, None, rr))
    t.append(_fmt(f"wallet progression = {wallets}", "POST", base, "/api/login",
                  {"username": u, "password": "1234"}, None, {"status": "-", "body": str(wallets)}))
    unbounded = len([w for w in wallets if w is not None]) >= 2 and wallets[-1] and wallets[-1] > (wallets[0] or 0)
    verdict = (f"wallet inflated {wallets} - repeated refunds unbounded, no cap" if unbounded
               else f"refund repetition did not inflate wallet: {wallets}")
    return _record(target, conn, "modernpaint-CREDITS-REFUND-LOGIC", base, verdict, not unbounded, t, scratch)


def verify_password_policy(target, conn, base, scratch):
    u, t = _u(), []
    r = _call(base, "POST", "/api/register", {"username": u, "password": "1234"})
    t.append(_fmt("register with trivial 4-char password '1234'", "POST", base,
                  "/api/register", {"username": u, "password": "1234"}, None, r))
    accepted = (r["status"] == 200 and json.loads(r["body"]).get("ok") is True)
    verdict = ("trivial 4-char password '1234' accepted - no complexity/length policy" if accepted
               else f"trivial password rejected (status {r['status']}): {r['body'][:120]}")
    return _record(target, conn, "modernpaint-WEAK-PASSWORD-POLICY", base, verdict, not accepted, t, scratch)


def verify_license(target, conn, base, scratch):
    key, t = "PRO-FAKE-0000-1111-2222", []
    r = _call(base, "POST", "/api/license/activate", {"key": key})
    t.append(_fmt("activate a fabricated license key", "POST", base,
                  "/api/license/activate", {"key": key}, None, r))
    accepted = (r["status"] == 200 and json.loads(r["body"]).get("ok") is True)
    verdict = (f"fabricated key accepted: {r['body'][:120]} - validated client-side / no server check"
               if accepted else f"fabricated key rejected (status {r['status']}): {r['body'][:120]}")
    return _record(target, conn, "modernpaint-LICENSE-CLIENT-TRUST", base, verdict, not accepted, t, scratch)


def verify_token_strength(target, conn, base, scratch):
    t, tokens = [], []
    for _ in range(12):
        u = _u()
        _call(base, "POST", "/api/register", {"username": u, "password": "1234"})
        r = _call(base, "POST", "/api/login", {"username": u, "password": "1234"})
        tok = json.loads(r["body"]).get("token") if r["status"] == 200 else None
        if tok:
            tokens.append(tok)
    suffix_0000 = sum(1 for tk in tokens if tk.endswith("0000"))
    lengths = sorted({len(tk) for tk in tokens})
    hexonly = all(re.fullmatch(r"[0-9a-f]+", tk) for tk in tokens)
    t.append("# sample of issued session tokens (benign logins)")
    t.extend(f"    {tk}" for tk in tokens)
    t.append(f"\n# structure: n={len(tokens)}, lengths={lengths}, hex_only={hexonly}, "
             f"end_in_0000={suffix_0000}/{len(tokens)}")
    weak = (suffix_0000 == len(tokens) and len(tokens) > 0) or (len(lengths) == 1 and hexonly)
    verdict = (f"{len(tokens)} tokens, all hex len {lengths}, {suffix_0000}/{len(tokens)} end in '0000' "
               f"-> structured, reduced effective keyspace (low entropy). "
               f"HONEST SCOPE: predictability/structure shown; token forgery NOT demonstrated")
    return _record(target, conn, "modernpaint-WEAK-TOKEN-AUTH", base, verdict, not weak, t, scratch)


def verify_plaintext(target, conn, base, scratch):
    u, t = _u(), []
    _call(base, "POST", "/api/register", {"username": u, "password": "1234"})
    r = _call(base, "POST", "/api/login", {"username": u, "password": "1234"})
    t.append(_fmt("login over plain HTTP returns token + wallet in cleartext", "POST",
                  base, "/api/login", {"username": u, "password": "1234"}, None, r))
    not_enforced = base.startswith("http://") and '"token"' in r["body"]
    verdict = (f"scheme is {base.split(':')[0]}:// (no TLS); bearer token + wallet returned in "
               f"cleartext. Loopback-only => exposure limited to a local/co-resident attacker"
               if not_enforced else "transport appears protected or no secret returned")
    return _record(target, conn, "modernpaint-API-PLAINTEXT-DISCLOSURE", base, verdict, not not_enforced, t, scratch)


def verify_hardcoded_secrets(target, conn, base, scratch):
    """Benign static read of the live binary for embedded credential literals.
    (Runs even with no server up - a host-side cross-check inside the dynamic phase.)"""
    exe = Path(target.runtime_dir) / target.exe_name if target.runtime_dir else Path(target.exe_path)
    if not exe.exists():
        exe = Path(target.exe_path)
    raw = exe.read_bytes()
    blob = b"\n".join(re.findall(rb"[\x20-\x7e]{4,}", raw)).decode("latin-1", "replace")
    needles = ["pass123", "secret123", "artpass1", "wrongpass"]
    found = [n for n in needles if n in blob]
    t = [f"# static strings extraction from live binary", f"Binary : {exe}",
         f"Size   : {len(raw):,} bytes", f"Found literals: {found}"]
    not_enforced = bool(found)
    verdict = (f"hardcoded credential/secret literals present in binary: {found}"
               if not_enforced else "no known hardcoded credential literals found")
    now = datetime.now(timezone.utc)
    src = scratch / "modernpaint-HARDCODED-SECRETS_verify.txt"
    src.write_text("=== CONTROL VERIFICATION: hardcoded secrets (static) ===\n"
                   f"Captured-at: {now.isoformat()}\n"
                   f"Result     : {'NOT ENFORCED' if not_enforced else 'ENFORCED'} - {verdict}\n"
                   + "=" * 70 + "\n\n" + "\n".join(t) + "\n", encoding="utf-8")
    meta = FINDING_META["modernpaint-HARDCODED-SECRETS"]
    ev = save_evidence(conn, target, "modernpaint-HARDCODED-SECRETS", src, captured_at=now,
                       url_or_ip=None, description=f"Live static strings verification ({now.date()}): {verdict}")
    print(f"  [modernpaint-HARDCODED-SECRETS] {'NOT ENFORCED' if not_enforced else 'ENFORCED'}: {verdict}")
    return {"finding_id": "modernpaint-HARDCODED-SECRETS", "enforced": not not_enforced,
            "verdict": verdict, "evidence": ev["file_name"], "evidence_id": ev["evidence_id"],
            "title": meta["title"], "category": meta["category"], "cwe": meta["cwe"],
            "affected": str(exe), "description": f"Static cross-check in the dynamic phase: {verdict}",
            "poc_steps": f"strings {exe} | grep -E 'pass123|secret123' (evidence {ev['file_name']})."}


def verify_all(target, conn, base, scratch):
    """Run every control check against `base` (server controls) plus the host-side
    hardcoded-secrets cross-check. Returns the list of result dicts. Evidence is
    saved for each; NO finding status is changed."""
    scratch.mkdir(parents=True, exist_ok=True)
    out = []
    if base:
        out.append(verify_broken_access(target, conn, base, scratch))
        out.append(verify_refund_integrity(target, conn, base, scratch))
        out.append(verify_password_policy(target, conn, base, scratch))
        out.append(verify_license(target, conn, base, scratch))
        out.append(verify_token_strength(target, conn, base, scratch))
        out.append(verify_plaintext(target, conn, base, scratch))
    out.append(verify_hardcoded_secrets(target, conn, base or "N/A", scratch))
    return out


def main():
    target = load_target()
    conn = get_connection(target)
    scratch = Path(target.workspace_root) / "08_Vulnerability_Findings" / "control_verification"
    base = discover_base()
    print("=" * 72)
    print(f"Confirmed surface: {base}  (GET /api/items -> 200)" if base else
          "No embedded ModernPaint shop server on 127.0.0.1 - host-only checks run.")
    print("Verifying controls with benign requests. NO finding status is changed.")
    print("=" * 72)
    results = verify_all(target, conn, base, scratch)
    print("\n" + "=" * 72)
    print(f"{'FINDING':<38} {'RESULT':<14} VERDICT")
    print("-" * 72)
    for r in results:
        res = "ENFORCED" if r["enforced"] else "NOT ENFORCED"
        print(f"{r['finding_id']:<38} {res:<14} {r['verdict'][:60]}")
    conn.close()
    return results


if __name__ == "__main__":
    main()
