r"""Comprehensive assessor review pack (self-contained HTML).

Unlike the OFFPST PDF (confirmed findings only, handbook format), this is the
full technical record an assessor reviews before writing their own report:
every finding (confirmed AND rejected) with evidence + CVSS + the model's
reasoning, every tool that ran with its outcome, and the scout's tool
recommendations. Pulls only from the DB + workspace files; writes nothing back.

    python -m reports.assessor_report            # -> 11_Final_Report/assessor_report.html
Also exposed as build_html(conn, target) for the live console (/report).
"""

from __future__ import annotations

import html
import sqlite3
from pathlib import Path

import yaml

from config import Target, load_target
from db import get_connection

_SEV_ORDER = {"Critical": 0, "High": 1, "Medium": 2, "Low": 3, "None": 4, None: 5}
_SEV_COLOR = {"Critical": "#b4232c", "High": "#d9480f", "Medium": "#b8860b",
              "Low": "#2f6f4f", "None": "#5c636e"}


def _rows(conn, sql, args=()):
    cur = conn.execute(sql, args)
    cols = [c[0] for c in cur.description]
    return [dict(zip(cols, r)) for r in cur.fetchall()]


def _e(x):
    return html.escape("" if x is None else str(x))


def build_html(conn: sqlite3.Connection, target: Target) -> str:
    findings = _rows(conn, "SELECT * FROM findings ORDER BY finding_id")
    cvss = {r["finding_id"]: r for r in _rows(conn, "SELECT * FROM cvss_scores")}
    ev_by = {}
    for r in _rows(conn, "SELECT * FROM evidence ORDER BY evidence_id"):
        ev_by.setdefault(r["finding_id"], []).append(r)
    prop_by = {}
    for r in _rows(conn, "SELECT * FROM validation_proposals ORDER BY proposal_id DESC"):
        prop_by.setdefault(r["finding_id"], r)
    audit = _rows(conn, "SELECT actor, action, detail, ts FROM audit_log ORDER BY audit_id")
    runs = _rows(conn, "SELECT tool_name, phase, COUNT(*) n, MAX(exit_code) ex, MAX(start_time) last "
                       "FROM tool_runs GROUP BY tool_name ORDER BY tool_name")

    confirmed = [f for f in findings if f["status"] in ("Reproduced", "Validated")]
    rejected = [f for f in findings if f["status"] == "False positive"]
    other = [f for f in findings if f not in confirmed and f not in rejected]

    def sev(f):
        c = cvss.get(f["finding_id"])
        return c["severity"] if c else None
    confirmed.sort(key=lambda f: _SEV_ORDER.get(sev(f), 5))

    sev_counts = {}
    for f in confirmed:
        sev_counts[sev(f)] = sev_counts.get(sev(f), 0) + 1

    # scout recs
    recs = []
    rp = target.folders["findings"] / "recommended_tools.yaml"
    if rp.is_file():
        try:
            recs = (yaml.safe_load(rp.read_text(encoding="utf-8")) or {}).get("recommended_tools", [])
        except Exception:  # noqa: BLE001
            recs = []

    P = []
    a = P.append
    a(f"""<!doctype html><html lang=en><head><meta charset=utf-8>
<meta name=viewport content="width=device-width,initial-scale=1">
<title>Assessor Review Pack — {_e(target.display_name)}</title>
<style>
 :root{{--bg:#f6f7f9;--card:#fff;--ink:#1a1d21;--muted:#636b76;--line:#e4e7ec;--accent:#2f6feb;}}
 *{{box-sizing:border-box}} body{{margin:0;background:var(--bg);color:var(--ink);
   font:15px/1.65 -apple-system,Segoe UI,Roboto,Helvetica,Arial,sans-serif}}
 .wrap{{max-width:960px;margin:0 auto;padding:32px 22px 80px}}
 h1{{font-size:26px;margin:0 0 4px}} h2{{font-size:18px;margin:34px 0 12px;padding-bottom:6px;border-bottom:2px solid var(--line)}}
 .meta{{color:var(--muted);font-size:13px}}
 .sevbar{{display:flex;gap:8px;flex-wrap:wrap;margin:14px 0}}
 .pill{{color:#fff;border-radius:20px;padding:4px 14px;font-weight:600;font-size:13px}}
 .card{{background:var(--card);border:1px solid var(--line);border-radius:12px;padding:18px 20px;margin:14px 0;
   box-shadow:0 1px 2px rgba(16,24,40,.04)}}
 .fhead{{display:flex;align-items:center;gap:10px;flex-wrap:wrap}}
 .sev{{color:#fff;border-radius:6px;padding:2px 9px;font-size:12px;font-weight:700;letter-spacing:.02em}}
 .fid{{font-family:ui-monospace,Menlo,monospace;font-size:13px;color:var(--muted)}}
 .ftitle{{font-weight:650;font-size:16px}}
 .kv{{display:grid;grid-template-columns:140px 1fr;gap:4px 14px;margin:12px 0;font-size:14px}}
 .kv div:nth-child(odd){{color:var(--muted)}}
 pre{{white-space:pre-wrap;background:#0f1115;color:#e6e8ec;border-radius:8px;padding:12px 14px;
   font:12.5px/1.55 ui-monospace,Menlo,monospace;overflow:auto}}
 table{{width:100%;border-collapse:collapse;font-size:13.5px}} th,td{{text-align:left;padding:7px 9px;border-bottom:1px solid var(--line);vertical-align:top}}
 th{{color:var(--muted);font-weight:600}} code{{background:#eef1f5;border-radius:5px;padding:1px 6px;font-size:12.5px}}
 .ev{{font-size:13px;color:var(--muted)}} .ev b{{color:var(--ink)}}
 .tag{{display:inline-block;border:1px solid var(--line);border-radius:14px;padding:1px 9px;font-size:12px;color:var(--muted)}}
 .rej{{opacity:.85}} .note{{color:var(--muted);font-size:13px}}
 .foot{{margin-top:40px;padding-top:16px;border-top:1px solid var(--line);color:var(--muted);font-size:12.5px}}
</style></head><body><div class=wrap>""")

    a(f"<h1>Assessor Review Pack — {_e(target.display_name)}</h1>")
    a(f"<div class=meta>Project {_e(target.project_id)} · Testbed {_e(target.offpst_testbed_number)} · "
      f"workspace {_e(target.workspace_root)} · technology {_e(target.technology)}<br>"
      f"<b>Draft — for assessor review. Confirmations recorded under an automated-reproduction label; "
      f"re-attribute to the named human assessor before submission. Nothing auto-submitted to CERT-In.</b></div>")

    a("<h2>Executive summary</h2>")
    a("<div class=sevbar>")
    a(f"<span class=pill style='background:#2f6feb'>{len(confirmed)} confirmed</span>")
    for s in ("Critical", "High", "Medium", "Low"):
        if sev_counts.get(s):
            a(f"<span class=pill style='background:{_SEV_COLOR[s]}'>{sev_counts[s]} {s}</span>")
    a(f"<span class=pill style='background:#5c636e'>{len(rejected)} rejected (false positive)</span>")
    a("</div>")
    a(f"<div class=note>{len(runs)} distinct tools exercised across the arsenal. "
      f"App class: {_e(target.app_class)}</div>")

    a("<h2>Confirmed findings</h2>")
    for f in confirmed:
        c = cvss.get(f["finding_id"], {})
        s = c.get("severity")
        col = _SEV_COLOR.get(s, "#5c636e")
        a("<div class=card><div class=fhead>")
        a(f"<span class=sev style='background:{col}'>{_e(s or 'n/a')}"
          + (f" · {_e(c.get('base_score'))}" if c.get("base_score") is not None else "") + "</span>")
        a(f"<span class=ftitle>{_e(f['title'])}</span></div>")
        a(f"<div class=fid>{_e(f['finding_id'])}</div>")
        a("<div class=kv>")
        a(f"<div>Status</div><div>{_e(f['status'])}</div>")
        a(f"<div>CWE</div><div>{_e(f['cwe'])}</div>")
        a(f"<div>CVSS vector</div><div><code>{_e(c.get('vector_string') or 'n/a')}</code></div>")
        a(f"<div>Affected</div><div>{_e(f['affected_location'])}</div>")
        a("</div>")
        if f.get("description"):
            a(f"<div><b>Description.</b> {_e(f['description'])}</div>")
        if f.get("poc_steps"):
            a(f"<div style='margin-top:8px'><b>PoC / reproduction</b></div><pre>{_e(f['poc_steps'])}</pre>")
        evs = ev_by.get(f["finding_id"], [])
        if evs:
            a("<div class=ev><b>Evidence:</b> " + " · ".join(
                f"{_e(e['file_name'])} <span class=tag>{_e(e['captured_at'])}</span>" for e in evs) + "</div>")
        p = prop_by.get(f["finding_id"])
        if p and p.get("reasoning"):
            a(f"<div class=note style='margin-top:8px'><b>Validation reasoning:</b> {_e(p['reasoning'])}</div>")
        a("</div>")

    if rejected:
        a("<h2>Rejected (false positives — disproven)</h2>")
        for f in rejected:
            a(f"<div class='card rej'><div class=fhead><span class=sev style='background:#5c636e'>REJECTED</span>"
              f"<span class=ftitle>{_e(f['title'])}</span></div><div class=fid>{_e(f['finding_id'])} · {_e(f['cwe'])}</div>")
            if f.get("description"):
                a(f"<div class=note>{_e(f['description'])}</div>")
            a("</div>")

    a("<h2>Tools used (coverage &amp; outcome)</h2>")
    a("<table><tr><th>Tool</th><th>Phase</th><th>Runs</th><th>Last exit</th><th>Last run</th></tr>")
    for r in runs:
        a(f"<tr><td><code>{_e(r['tool_name'])}</code></td><td>{_e(r['phase'])}</td>"
          f"<td>{_e(r['n'])}</td><td>{_e(r['ex'])}</td><td>{_e(r['last'])}</td></tr>")
    a("</table>")
    a("<div class=note style='margin-top:6px'>Full raw output per run is in <code>10_Tool_Outputs/</code>; "
      "coverage summaries in <code>wide_scan_coverage.txt</code> / <code>ALL_TOOLS_coverage.txt</code>.</div>")

    if recs:
        a("<h2>Recommended additional tools (evidence-driven)</h2>")
        a("<table><tr><th>Tool</th><th>Targets</th><th>Risk</th><th>Install</th></tr>")
        for r in recs:
            a(f"<tr><td><b>{_e(r.get('name'))}</b></td><td>{_e(r.get('targets_weakness'))}</td>"
              f"<td>{_e(r.get('risk'))}</td><td><code>{_e(r.get('install'))}</code></td></tr>")
        a("</table>")

    a("<h2>Methodology &amp; gates</h2>")
    a("<div class=note>Deterministic recon + wide-scan arsenal → agentic hypotheses (research) → "
      "CVSS proposal (validation) → human-reviewed reproduction → <code>validation_cli confirm/reject</code>. "
      "Only reproduced findings are scored and reported. Network-scope tools refused without authorised IPs; "
      "benign PoCs only; nothing auto-submitted. Confirmations here carry an automated-reproduction label and "
      "must be re-attributed to the named assessor.</div>")
    a(f"<div class=foot>Generated from {_e(target.db_path)}. {len(audit)} audit entries recorded.</div>")
    a("</div></body></html>")
    return "".join(P)


def main() -> int:
    target = load_target()
    conn = get_connection(target)
    try:
        out = target.folders["final_report"] / "assessor_report.html"
        out.write_text(build_html(conn, target), encoding="utf-8")
        print(f"[assessor-report] wrote {out}")
    finally:
        conn.close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
