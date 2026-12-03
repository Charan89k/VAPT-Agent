"""CERT-In OFFPST report (Para VI) for the AI Browser testbed — Markdown + HTML.

A fresh automated run is a DRAFT with 0 Confirmed findings (all Detected). The
Confirmed count reflects human-confirmed findings only. Blank fields -> 'N/A'.
"""
from __future__ import annotations

import html
import time
from pathlib import Path
from typing import Any

from ..models import Finding, Severity
from ..util import write_text

_SEV_ORDER = {Severity.CRITICAL.value: 0, Severity.HIGH.value: 1, Severity.MEDIUM.value: 2,
              Severity.LOW.value: 3, Severity.INFO.value: 4, Severity.NONE.value: 5}

_DEFAULT_MANPOWER = [
    ("Pravallika Ch", "Network/Infra & Offensive VAPT Methodology Owner", "N/A"),
    ("Rahul Kumar Ravikanti", "Web/API, CVSS & Retesting Methodology Owner", "N/A"),
    ("Srinivas K V", "AppSec, SAST/DAST & QA Methodology Owner", "N/A"),
]
_DEFAULT_STANDARDS = [
    ("CERT-In OFFPST Reporting Format", "CVSS v4.0", "OWASP Thick Client ASVS"),
    ("OWASP WSTG / API Top 10", "CVSS v4.0 (FIRST.org)", "CWE / CVE (MITRE / NVD)"),
    ("OWASP Docker Top 10", "CVSS v4.0", "CIS Docker Benchmark"),
]


def _sorted(findings):
    return sorted(findings, key=lambda f: (_SEV_ORDER.get(f.severity, 9), -f.cvss_score))


def _counts(findings):
    c = {s.value: 0 for s in Severity}
    for f in findings:
        c[f.severity] = c.get(f.severity, 0) + 1
    return c


def _poc(f: Finding) -> str:
    parts = []
    if f.poc_steps:
        parts.append("<br>".join(f"{i}. {s}" for i, s in enumerate(f.poc_steps, 1)))
    if f.evidence_ids:
        parts.append(f"Evidence package: {len(f.evidence_ids)} item(s) (manifest {f.id}_manifest.json)")
    return " ".join(parts) if parts else "Detected statically/dynamically; human reproduction required (see coverage)."


def render_markdown(result, settings, meta) -> str:
    org = settings.organisation
    testbed = meta.get("testbed", "Testbed 1 - AI Browser")
    findings = _sorted(result.findings)
    confirmed = [f for f in findings if f.is_confirmed]
    counts = _counts(findings)
    gen = time.strftime("%Y-%m-%d %H:%M:%S %z", time.localtime())
    n_conf = len(confirmed)
    L = []
    L.append("# CERT-In OFFPST 2026 — Vulnerability Assessment Report **[DRAFT]**")
    L.append(f"## Testbed 1: {testbed}\n")
    if n_conf == 0:
        L.append("> **DRAFT — 0 Confirmed.** All entries below are **Detected** (automated). A finding becomes "
                 "**Confirmed** only after human reproduction with evidence via `validation_cli`. Do not submit "
                 "until findings are human-confirmed and GUI/dynamic steps are completed.\n")
    else:
        L.append(f"> **DRAFT — {n_conf} finding(s) human-confirmed; the remainder are Detected and pending "
                 "confirmation.** Confirmed findings were promoted via `validation_cli` with evidence. Do not "
                 "submit until all intended findings are confirmed and GUI/dynamic steps are completed.\n")
    L.append(f"**Organisation:** {org}  ")
    L.append(f"**Generated:** {gen}  ")
    dt = result.desktop_target
    if dt:
        L.append(f"**Desktop target:** `{dt.name}` (SHA-256 `{dt.sha256}`)  ")
    L.append(f"**Scope:** AI Browser desktop client + Dockerised search server + server HTTP API. "
             f"Android/APK out of scope.  ")
    L.append(f"**Planner:** {result.planner}\n")

    L.append("---\n# Part 1: Executive Summary\n")
    L.append("## 1. Overview")
    L.append(f"- **Name of the organisation:** {org}")
    L.append("- **Test setup & activity:** AI-orchestrated VAPT of the AI Browser testbed (two in-scope "
             "components) covering desktop static posture, container/server posture, Docker exposure, "
             "server-side HTTP controls, and the QR pairing/trust flow.\n")
    L.append("### Summary of Findings")
    L.append("| Severity | Detected | Confirmed |")
    L.append("|---|---|---|")
    for s in [Severity.CRITICAL, Severity.HIGH, Severity.MEDIUM, Severity.LOW, Severity.INFO]:
        cc = sum(1 for f in confirmed if f.severity == s.value)
        L.append(f"| {s.value} | {counts.get(s.value, 0)} | {cc} |")
    L.append(f"| **Total** | **{len(findings)}** | **{len(confirmed)}** |\n")
    L.append("### Key Observations & Critical Risks")
    hi = [f for f in findings if f.severity in (Severity.CRITICAL.value, Severity.HIGH.value)]
    if hi:
        for f in hi:
            L.append(f"- **[{f.severity}] (Detected)** {f.title} — {f.component} — CVSS {f.cvss_score}")
    else:
        L.append("- No High/Critical Detected items in this run.")
    L.append("")
    L.append("### Testing Methodology")
    L.append("Truth Labs CERT-In VAPT 7-stage lifecycle. Discovery, validation, and scoring are separated; "
             "automated analysis yields only **Detected**. Promotion to **Validated/Reproduced** is human-gated "
             "(`validation_cli`) and requires real reproduction evidence (NO EVIDENCE = NO COMPLETION). Coverage "
             "gaps are reported separately (see the coverage report) and are not counted as findings.\n")

    L.append("## 2. Technical manpower participated")
    L.append("| S. No. | Name | Designation | Mobile No. |")
    L.append("|---|---|---|---|")
    for i, (n, d, m) in enumerate(meta.get("manpower", _DEFAULT_MANPOWER), 1):
        L.append(f"| {i} | {n} | {d} | {m} |")
    L.append("")
    L.append("## 3. Standards, Frameworks, Severity Scoring & References")
    L.append("| S. No. | Standard / Framework | Severity Score System | Other References |")
    L.append("|---|---|---|---|")
    for i, (a, b, c) in enumerate(meta.get("standards", _DEFAULT_STANDARDS), 1):
        L.append(f"| {i} | {a} | {b} | {c} |")
    L.append("")
    L.append("## 4. Vulnerable Parameter / Location discovered (Detected)")
    L.append("| S. No. | Component | Vulnerable location / parameter | Vulnerability | CWE/CVE | Confidence |")
    L.append("|---|---|---|---|---|---|")
    for i, f in enumerate(findings, 1):
        ref = "; ".join(x for x in [f.cwe, f.cve] if x) or "N/A"
        L.append(f"| {i} | {f.component} | {f.field_or_na('vulnerable_location')} | {f.title} | {ref} | {f.confidence} |")
    L.append("")
    L.append("## 5. Tools / Scripts / Frameworks used")
    L.append("| S. No. | Category | Tools / Scripts / Frameworks | Purpose |")
    L.append("|---|---|---|---|")
    base_tools = [("Recon", "aib_agent PE/.NET recon (pefile)", "Executable identification"),
                  ("Scoring", "CVSS v4.0 (cvss lib)", "Severity scoring"),
                  ("Orchestration", "Claude + aib_agent", "Planning, correlation, reporting"),
                  ("Server-side", "aib_agent HTTP prober (urllib)", "Benign control verification")]
    for i, (cat, tool, purpose) in enumerate(base_tools + meta.get("tools_used", []), 1):
        L.append(f"| {i} | {cat} | {tool} | {purpose} |")
    L.append("")

    L.append("---\n# Part 2: Detailed Report (Detected — pending human confirmation)\n")
    for i, f in enumerate(findings, 1):
        L.append(f"### {i}. {f.title}")
        L.append("")
        L.append("| Field | Detail |")
        L.append("|---|---|")
        L.append(f"| S. No. | {i} |")
        L.append(f"| Component | {f.component} |")
        L.append(f"| Name of Vulnerability | {f.title} |")
        L.append(f"| Vulnerable Point / Error Location | {f.field_or_na('vulnerable_location')} |")
        L.append(f"| Vulnerable Path / Port / URL | {f.field_or_na('path_port_url')} |")
        L.append(f"| Vulnerable Parameter | {f.field_or_na('parameter')} |")
        L.append(f"| CVE / CWE | {('; '.join(x for x in [f.cwe, f.cve] if x) or 'N/A')} |")
        L.append(f"| CVSS v4.0 Score / Vector | {f.cvss_score if f.cvss_vector != 'N/A' else 'N/A'} / {f.field_or_na('cvss_vector')} |")
        L.append(f"| EPSS Score | {f.field_or_na('epss')} |")
        L.append(f"| Severity | {f.severity} |")
        L.append(f"| Confidence | {f.confidence} (human confirmation required for 'Confirmed') |")
        L.append(f"| Description | {f.field_or_na('description')} |")
        L.append(f"| Technical Root Cause | {f.field_or_na('root_cause')} |")
        L.append(f"| Technical Impact | {f.field_or_na('technical_impact')} |")
        L.append(f"| Business Impact | {f.field_or_na('business_impact')} |")
        L.append(f"| Proof of Concept & Steps to Reproduce | {_poc(f)} |")
        L.append(f"| Workaround / Recommendations | {f.field_or_na('remediation')} |")
        L.append(f"| References | {f.field_or_na('references')} |")
        L.append(f"| Retest Status | {f.status} |")
        L.append("")
    L.append("---")
    L.append("_DRAFT generated by the aib_agent (AI Browser VAPT agent). Confirmed count is human-confirmed only. "
             "See the coverage report for areas requiring the running server / GUI / human reproduction._")
    return "\n".join(L)


_CSS = """body{font-family:Segoe UI,Arial,sans-serif;max-width:1000px;margin:2rem auto;color:#1a1a1a;line-height:1.5;padding:0 1rem}
h1{border-bottom:3px solid #06c;padding-bottom:.3rem}h2{margin-top:2rem;color:#048}
.draft{background:#fff3cd;border:1px solid #e0a800;padding:.6rem 1rem;border-radius:6px}
table{border-collapse:collapse;width:100%;margin:1rem 0;font-size:.92rem}th,td{border:1px solid #bbb;padding:6px 9px;text-align:left;vertical-align:top}th{background:#eef2f7}
.sev-Critical{color:#fff;background:#a00;padding:2px 6px;border-radius:3px}.sev-High{color:#fff;background:#e55300;padding:2px 6px;border-radius:3px}
.sev-Medium{background:#f5c000;padding:2px 6px;border-radius:3px}.sev-Low{color:#fff;background:#3a7;padding:2px 6px;border-radius:3px}
.sev-Informational{color:#fff;background:#789;padding:2px 6px;border-radius:3px}
.finding{border:1px solid #ccc;border-radius:6px;padding:0 1rem 1rem;margin:1.2rem 0;background:#fafafa}code{background:#eee;padding:1px 4px;border-radius:3px}.meta{color:#555;font-size:.9rem}"""


def _esc(x): return html.escape(str(x))


def render_html(result, settings, meta) -> str:
    org = settings.organisation
    testbed = meta.get("testbed", "Testbed 1 - AI Browser")
    findings = _sorted(result.findings)
    confirmed = [f for f in findings if f.is_confirmed]
    counts = _counts(findings)
    gen = time.strftime("%Y-%m-%d %H:%M:%S %z", time.localtime())
    H = ["<!doctype html><html><head><meta charset='utf-8'>",
         f"<title>CERT-In OFFPST DRAFT — {_esc(testbed)}</title><style>{_CSS}</style></head><body>"]
    n_conf = len(confirmed)
    H.append("<h1>CERT-In OFFPST 2026 — VAPT Report <span style='color:#e0a800'>[DRAFT]</span></h1>")
    H.append(f"<h2 style='margin-top:.3rem'>Testbed 1: {_esc(testbed)}</h2>")
    if n_conf == 0:
        H.append("<p class='draft'><b>DRAFT — 0 Confirmed.</b> All entries are <b>Detected</b> (automated). "
                 "A finding becomes <b>Confirmed</b> only after human reproduction with evidence via "
                 "<code>validation_cli</code>. Coverage gaps are in the separate coverage report.</p>")
    else:
        H.append(f"<p class='draft'><b>DRAFT — {n_conf} finding(s) human-confirmed</b>; the remainder are "
                 "<b>Detected</b> and pending confirmation. Confirmed findings were promoted via "
                 "<code>validation_cli</code> with evidence. Coverage gaps are in the separate coverage report.</p>")
    H.append(f"<p class='meta'><b>Organisation:</b> {_esc(org)}<br><b>Generated:</b> {_esc(gen)}<br>"
             f"<b>Scope:</b> desktop client + Dockerised search server + server HTTP API (Android out of scope)<br>"
             f"<b>Planner:</b> {_esc(result.planner)}</p>")
    H.append("<h1>Part 1: Executive Summary</h1><h2>Summary of Findings</h2>")
    H.append("<table><tr><th>Severity</th><th>Detected</th><th>Confirmed</th></tr>")
    for s in [Severity.CRITICAL, Severity.HIGH, Severity.MEDIUM, Severity.LOW, Severity.INFO]:
        cc = sum(1 for f in confirmed if f.severity == s.value)
        H.append(f"<tr><td><span class='sev-{_esc(s.value)}'>{_esc(s.value)}</span></td>"
                 f"<td>{counts.get(s.value, 0)}</td><td>{cc}</td></tr>")
    H.append(f"<tr><td><b>Total</b></td><td><b>{len(findings)}</b></td><td><b>{len(confirmed)}</b></td></tr></table>")
    H.append("<h2>Detected Findings (pending human confirmation)</h2>")
    H.append("<table><tr><th>#</th><th>Component</th><th>Location / Parameter</th><th>Vulnerability</th>"
             "<th>CWE</th><th>Severity</th><th>Confidence</th></tr>")
    for i, f in enumerate(findings, 1):
        H.append(f"<tr><td>{i}</td><td>{_esc(f.component)}</td><td>{_esc(f.field_or_na('vulnerable_location'))}</td>"
                 f"<td>{_esc(f.title)}</td><td>{_esc(f.cwe or 'N/A')}</td>"
                 f"<td><span class='sev-{_esc(f.severity)}'>{_esc(f.severity)}</span></td>"
                 f"<td>{_esc(f.confidence)}</td></tr>")
    H.append("</table><h1>Part 2: Detailed Report</h1>")
    for i, f in enumerate(findings, 1):
        H.append(f"<div class='finding'><h2>{i}. {_esc(f.title)} <span class='sev-{_esc(f.severity)}'>{_esc(f.severity)}</span></h2>")
        rows = [("Component", f.component), ("Vulnerable Point / Location", f.field_or_na('vulnerable_location')),
                ("Path / Port / URL", f.field_or_na('path_port_url')), ("Parameter", f.field_or_na('parameter')),
                ("CVE / CWE", "; ".join(x for x in [f.cwe, f.cve] if x) or "N/A"),
                ("CVSS v4.0 Score / Vector", f"{f.cvss_score if f.cvss_vector!='N/A' else 'N/A'} / {f.field_or_na('cvss_vector')}"),
                ("Severity", f.severity), ("Confidence", f"{f.confidence} (human confirmation required)"),
                ("Description", f.field_or_na('description')), ("Technical Root Cause", f.field_or_na('root_cause')),
                ("Technical Impact", f.field_or_na('technical_impact')), ("Business Impact", f.field_or_na('business_impact')),
                ("PoC & Steps", _poc(f)), ("Workaround / Recommendations", f.field_or_na('remediation')),
                ("References", f.field_or_na('references')), ("Retest Status", f.status)]
        H.append("<table>")
        for k, v in rows:
            H.append(f"<tr><th style='width:230px'>{_esc(k)}</th><td>{_esc(v)}</td></tr>")
        H.append("</table></div>")
    H.append("<p class='meta'>DRAFT — aib_agent. Confirmed = human-confirmed only.</p></body></html>")
    return "".join(H)


def render_all(result, settings, meta, out_dir) -> dict[str, str]:
    out = Path(out_dir)
    stem = meta.get("testbed", "AIBrowser").replace(" ", "_")
    paths = {}
    paths["md"] = write_text(out / f"CERTIn_OFFPST_{stem}_DRAFT.md", render_markdown(result, settings, meta))
    paths["html"] = write_text(out / f"CERTIn_OFFPST_{stem}_DRAFT.html", render_html(result, settings, meta))
    return paths
