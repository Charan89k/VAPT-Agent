r"""Automated, timestamped evidence capture - no human intervention.

Two automatic capture paths, both writing a real evidence row (save_evidence)
with a captured_at timestamp:

  record_http()   - replay a benign HTTP request against the authorised localhost
                    target and store a timestamped request/response transcript as
                    evidence. Fully automatic (no screen / human needed).
  capture_desktop()- timestamped full-screen grab (evidence.screenshot.capture);
                    automatic but needs a desktop session (GUI proofs).

auto_capture_web(conn, target, port) re-records the confirmed web findings'
evidence automatically, so an assessor gets fresh timestamped proof with no
manual screenshotting.

    python -m evidence.auto_capture --port 47823      # auto-record web findings
"""

from __future__ import annotations

import argparse
import datetime
import http.client
import json
import subprocess
from pathlib import Path

from config import load_target
from db import get_connection
from evidence.evidence_writer import save_evidence


def _now():
    return datetime.datetime.now().astimezone()


def record_http(db_conn, target, finding_id, method, port, path, body=None,
                headers=None, description="") -> dict:
    """Replay one benign HTTP request and auto-save a timestamped transcript as evidence."""
    ts = _now()
    h = dict(headers or {})
    data = None
    if body is not None:
        data = json.dumps(body)
        h.setdefault("Content-Type", "application/json")
    conn = http.client.HTTPConnection("127.0.0.1", int(port), timeout=8)
    conn.request(method, path, body=data, headers=h)
    r = conn.getresponse()
    resp = r.read().decode("latin1", "replace")
    conn.close()
    url = f"http://127.0.0.1:{port}{path}"
    transcript = (
        "=== AUTO-CAPTURED HTTP EVIDENCE (no human intervention) ===\n"
        f"Captured-at : {ts.isoformat()}\n"
        f"Finding     : {finding_id}\n"
        f"Request     : {method} {url}\n"
        f"Req-headers : {json.dumps(h)}\n"
        f"Req-body    : {data or '(none)'}\n\n"
        f"Response    : HTTP {r.status}\n{resp}\n"
    )
    stamp = ts.strftime("%Y%m%d_%H%M%S")
    tmp = target.folders["screenshots"]
    tmp.mkdir(parents=True, exist_ok=True)
    src = tmp / f"_auto_{finding_id}_{stamp}.txt"
    src.write_text(transcript, encoding="utf-8")
    ev = save_evidence(db_conn, target, finding_id, src, captured_at=ts, url_or_ip=url,
                       description=description or f"Auto HTTP evidence ({method} {path})")
    src.unlink(missing_ok=True)
    return {**ev, "status": r.status, "captured_at": ts.isoformat()}


def capture_desktop(db_conn, target, finding_id, note="") -> dict:
    """Automatic full-screen grab with captured_at=now (needs a desktop session)."""
    from evidence.screenshot import capture
    return capture(db_conn, target, finding_id, note=note, delay=0)


def _shop_port(target) -> str | None:
    out = subprocess.run(["tasklist", "/FI", f"IMAGENAME eq {target.exe_name}.exe", "/NH"],
                         capture_output=True, text=True).stdout
    pid = next((l.split()[1] for l in out.splitlines()
                if l.lower().startswith(target.exe_name.lower()) and l.split()[1:2] and l.split()[1].isdigit()), None)
    if not pid:
        return None
    net = subprocess.run(["netstat", "-ano", "-p", "TCP"], capture_output=True, text=True).stdout
    for l in net.splitlines():
        p = l.split()
        if len(p) >= 5 and p[3] == "LISTENING" and p[4] == pid and p[1].startswith("127.0.0.1:"):
            return p[1].rsplit(":", 1)[-1]
    return None


# Known confirmed web findings -> the exact benign request that proves each.
WEB_PROOFS = [
    ("modernpaint-BROKEN-ACCESS-ADMIN", "POST", "/api/admin/refund",
     {"amount": 1, "target": "_auto_probe"}, None, "Unauthenticated admin refund reachable (no token)."),
    ("modernpaint-LICENSE-CLIENT-TRUST", "POST", "/api/license/activate",
     {"key": "PRO-AAAA-BBBB-CCCC-DDDD"}, None, "Forged license key accepted."),
    ("modernpaint-API-PLAINTEXT-DISCLOSURE", "GET", "/api/items", None, None,
     "Catalog served over cleartext http (no TLS)."),
]


def auto_capture_web(db_conn, target, port) -> list[dict]:
    done = []
    for fid, method, path, body, headers, desc in WEB_PROOFS:
        if db_conn.execute("SELECT 1 FROM findings WHERE finding_id=?", (fid,)).fetchone() is None:
            continue
        try:
            ev = record_http(db_conn, target, fid, method, port, path, body, headers, desc)
            print(f"[auto] {fid}: HTTP {ev['status']} -> {ev['file_name']} @ {ev['captured_at']}")
            done.append(ev)
        except Exception as e:  # noqa: BLE001
            print(f"[auto] {fid}: FAILED {e}")
    return done


def main() -> int:
    ap = argparse.ArgumentParser(description="Auto-record timestamped evidence for web findings.")
    ap.add_argument("--target", default=None)
    ap.add_argument("--port", default=None, help="shop server port (auto-detected if omitted)")
    args = ap.parse_args()
    target = load_target(args.target)
    port = args.port or _shop_port(target)
    if not port:
        print("No embedded server port found (open the app's web feature first)."); return 1
    conn = get_connection(target)
    try:
        evs = auto_capture_web(conn, target, port)
        print(f"[auto] recorded {len(evs)} timestamped evidence rows.")
    finally:
        conn.close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
