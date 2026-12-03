"""Render the CERT-In OFFPST report (Para VI) as Markdown + standalone HTML.

Part 1: Executive Summary (overview, summary of findings, key observations,
methodology, manpower, standards, vulnerable-parameter list, tools list).
Part 2: Detailed Report (one block per finding, every mandatory field; blank
fields auto-filled 'N/A').
"""
from __future__ import annotations

import html
import time
from pathlib import Path
from typing import Any

from ..models import Finding, Severity

_SEV_ORDER = {Severity.CRITICAL.value: 0, Severity.HIGH.value: 1,
              Severity.MEDIUM.value: 2, Severity.LOW.value: 3,
              Severity.INFO.value: 4, Severity.NONE.value: 5}

# Default manpower / methodology owners from the Truth Labs methodology doc.
_DEFAULT_MANPOWER = [
    ("Pravallika Ch", "Network/Infra & Offensive VAPT Methodology Owner", "N/A"),
    ("Rahul Kumar Ravikanti", "Web/API, CVSS & Retesting Methodology Owner", "N/A"),
    ("Srinivas K V", "AppSec, SAST/DAST & QA Methodology Owner", "N/A"),
]
_DEFAULT_STANDARDS = [
    ("CERT-In OFFPST Reporting Format", "CVSS v4.0", "OWASP Thick Client ASVS"),
    ("OWASP WSTG", "CVSS v4.0 (FIRST.org)", "CWE / CVE (MITRE / NVD)"),
]


def _sorted(findings: list[Finding]) -> list[Finding]:
    return sorted(findings, key=lambda f: (_SEV_ORDER.get(f.severity, 9), -f.cvss_score))


def _counts(findings: list[Finding]) -> dict[str, int]:
    c = {s.value: 0 for s in Severity}
    for f in findings:
        c[f.severity] = c.get(f.severity, 0) + 1
    return c


# --------------------------------------------------------------------------
# Markdown
# --------------------------------------------------------------------------
def render_markdown(result, settings, meta: dict[str, Any]) -> str:
    org = settings.organisation
    testbed = meta.get("testbed", "Testbed")
    findings = _sorted(result.findings)
    confirmed = [f for f in findings if f.is_confirmed]
    counts = _counts(findings)
    tools_used = meta.get("tools_used", [])
    generated = time.strftime("%Y-%m-%d %H:%M:%S %z", time.localtime())
    L: list[str] = []

    L.append(f"# CERT-In OFFPST 2026 — Vulnerability Assessment Report")
    L.append(f"## Testbed: {testbed}\n")
    L.append(f"**Organisation:** {org}  ")
    L.append(f"**Report generated:** {generated}  ")
    L.append(f"**Target:** `{result.target.name}` (SHA-256 `{result.target.sha256}`)  ")
    L.append(f"**Planner:** {result.planner}\n")

    # ---- Part 1 ----
    L.append("---\n# Part 1: Executive Summary\n")
    L.append("## 1. Overview")
    L.append(f"- **Name of the organisation:** {org}")
    L.append(f"- **Test setup & activity:** AI-orchestrated VAPT of the thick-client target "
             f"`{result.target.name}` in a controlled environment, covering static, filesystem, "
             f"dependency, network and thick-client attack surfaces.\n")
    L.append("### Summary of Findings\n")
    L.append("| Severity | Count |")
    L.append("|---|---|")
    for s in [Severity.CRITICAL, Severity.HIGH, Severity.MEDIUM, Severity.LOW, Severity.INFO]:
        L.append(f"| {s.value} | {counts.get(s.value, 0)} |")
    L.append(f"| **Total findings** | **{len(findings)}** |")
    L.append(f"| **Confirmed (Validated/Reproduced)** | **{len(confirmed)}** |\n")

    L.append("### Key Observations & Critical Risks")
    crit = [f for f in confirmed if f.severity in (Severity.CRITICAL.value, Severity.HIGH.value)]
    if crit:
        for f in crit:
            L.append(f"- **[{f.severity}]** {f.title} — CVSS {f.cvss_score} ({f.cvss_vector})")
    else:
        L.append("- No confirmed High/Critical findings in this run. See detailed findings and coverage notes.")
    L.append("")

    L.append("### Testing Methodology")
    L.append("Assessment follows the Truth Labs CERT-In VAPT 7-stage lifecycle "
             "(scope & recon → attack-surface discovery → vulnerability discovery → "
             "controlled validation → CVSS v4.0 risk rating & QA → reporting → retest). "
             "Discovery, evidence validation, and CVSS scoring are separated; only "
             "Validated/Reproduced findings are counted as confirmed (NO EVIDENCE = NO COMPLETION).\n")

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

    L.append("## 4. Vulnerable Parameter / Location discovered")
    L.append("| S. No. | Vulnerable location / parameter / path | Name of the vulnerability | References (CVE/CWE) |")
    L.append("|---|---|---|---|")
    for i, f in enumerate(findings, 1):
        ref = "; ".join([x for x in [f.cwe, f.cve] if x]) or "N/A"
        loc = f.field_or_na("vulnerable_location")
        L.append(f"| {i} | {loc} | {f.title} | {ref} |")
    L.append("")

    L.append("## 5. Tools / Scripts / Frameworks used")
    L.append("| S. No. | Category | Tools / Scripts / Frameworks | Purpose / Usage |")
    L.append("|---|---|---|---|")
    base_tools = [
        ("Recon", "certin_vapt PE/.NET recon (pefile)", "Executable identification, protections, strings/secrets"),
        ("Scoring", "CVSS v4.0 (cvss lib)", "Severity scoring & vector generation"),
        ("Orchestration", "Claude + certin_vapt agent", "Test planning, correlation, reporting"),
    ]
    for i, (cat, tool, purpose) in enumerate(base_tools + tools_used, 1):
        L.append(f"| {i} | {cat} | {tool} | {purpose} |")
    L.append("")

    # ---- Part 2 ----
    L.append("---\n# Part 2: Detailed Report\n")
    L.append("_Vulnerability Assessment and Verification — all fields completed; "
             "'N/A' where not applicable._\n")
    for i, f in enumerate(findings, 1):
        L.append(f"### {i}. {f.title}")
        L.append("")
        L.append("| Field | Detail |")
        L.append("|---|---|")
        L.append(f"| S. No. | {i} |")
        L.append(f"| Name of Vulnerability | {f.title} |")
        L.append(f"| Vulnerable Point / Error Location | {f.field_or_na('vulnerable_location')} |")
        L.append(f"| Vulnerable Path / Port / URL | {f.field_or_na('path_port_url')} |")
        L.append(f"| Vulnerable Parameter | {f.field_or_na('parameter')} |")
        L.append(f"| CVE / CWE | {('; '.join([x for x in [f.cwe, f.cve] if x]) or 'N/A')} |")
        L.append(f"| CVSS v4.0 Score / Vector | {f.cvss_score if f.cvss_vector != 'N/A' else 'N/A'} "
                 f"/ {f.field_or_na('cvss_vector')} |")
        L.append(f"| EPSS Score | {f.field_or_na('epss')} |")
        L.append(f"| Severity | {f.severity} |")
        L.append(f"| Confidence | {f.confidence} |")
        L.append(f"| Description | {f.field_or_na('description')} |")
        L.append(f"| Technical Root Cause | {f.field_or_na('root_cause')} |")
        L.append(f"| Technical Impact | {f.field_or_na('technical_impact')} |")
        L.append(f"| Business Impact | {f.field_or_na('business_impact')} |")
        poc = _poc_block(f)
        L.append(f"| Proof of Concept & Steps to Reproduce | {poc} |")
        L.append(f"| Workaround / Solutions / Recommendations | {f.field_or_na('remediation')} |")
        L.append(f"| References | {f.field_or_na('references')} |")
        L.append(f"| Retest Status | {f.status} |")
        L.append("")
    L.append("---")
    L.append("_Generated by the certin_vapt AI VAPT Agent. Screenshots referenced in the "
             "evidence package carry exact date/time + URL/IP as required by CERT-In._")
    return "\n".join(L)


def _poc_block(f: Finding) -> str:
    parts = []
    if f.poc_steps:
        parts.append("<br>".join(f"{i}. {s}" for i, s in enumerate(f.poc_steps, 1)))
    if f.evidence_ids:
        parts.append(f"Evidence package: {len(f.evidence_ids)} item(s) in evidence/ "
                     f"(manifest {f.id}_manifest.json)")
    return " ".join(parts) if parts else "See evidence package; manual reproduction step required."


# --------------------------------------------------------------------------
# HTML (standalone, print-to-PDF ready)
# --------------------------------------------------------------------------
_CSS = """
body{font-family:Segoe UI,Arial,sans-serif;max-width:1000px;margin:2rem auto;color:#1a1a1a;line-height:1.5;padding:0 1rem}
h1{border-bottom:3px solid #0b5; padding-bottom:.3rem}
h2{margin-top:2rem;color:#084}
table{border-collapse:collapse;width:100%;margin:1rem 0;font-size:.92rem}
th,td{border:1px solid #bbb;padding:6px 9px;text-align:left;vertical-align:top}
th{background:#f0f4f0}
.sev-Critical{color:#fff;background:#a00;font-weight:700;padding:2px 6px;border-radius:3px}
.sev-High{color:#fff;background:#e55300;font-weight:700;padding:2px 6px;border-radius:3px}
.sev-Medium{color:#000;background:#f5c000;padding:2px 6px;border-radius:3px}
.sev-Low{color:#fff;background:#3a7;padding:2px 6px;border-radius:3px}
.sev-Informational{color:#fff;background:#789;padding:2px 6px;border-radius:3px}
.finding{border:1px solid #ccc;border-radius:6px;padding:0 1rem 1rem;margin:1.2rem 0;background:#fafafa}
code{background:#eee;padding:1px 4px;border-radius:3px}
.meta{color:#555;font-size:.9rem}
"""


def _esc(x: Any) -> str:
    return html.escape(str(x))


def render_html(result, settings, meta: dict[str, Any]) -> str:
    org = settings.organisation
    testbed = meta.get("testbed", "Testbed")
    findings = _sorted(result.findings)
    confirmed = [f for f in findings if f.is_confirmed]
    counts = _counts(findings)
    generated = time.strftime("%Y-%m-%d %H:%M:%S %z", time.localtime())
    H: list[str] = ["<!doctype html><html><head><meta charset='utf-8'>",
                    f"<title>CERT-In OFFPST Report — {_esc(testbed)}</title>",
                    f"<style>{_CSS}</style></head><body>"]
    H.append(f"<h1>CERT-In OFFPST 2026 — VAPT Report</h1>")
    H.append(f"<h2 style='margin-top:.3rem'>Testbed: {_esc(testbed)}</h2>")
    H.append(f"<p class='meta'><b>Organisation:</b> {_esc(org)}<br>"
             f"<b>Generated:</b> {_esc(generated)}<br>"
             f"<b>Target:</b> <code>{_esc(result.target.name)}</code> "
             f"(SHA-256 <code>{_esc(result.target.sha256)}</code>)<br>"
             f"<b>Planner:</b> {_esc(result.planner)}</p>")

    H.append("<h1>Part 1: Executive Summary</h1>")
    H.append("<h2>Summary of Findings</h2><table><tr><th>Severity</th><th>Count</th></tr>")
    for s in [Severity.CRITICAL, Severity.HIGH, Severity.MEDIUM, Severity.LOW, Severity.INFO]:
        H.append(f"<tr><td><span class='sev-{_esc(s.value)}'>{_esc(s.value)}</span></td>"
                 f"<td>{counts.get(s.value, 0)}</td></tr>")
    H.append(f"<tr><td><b>Total</b></td><td><b>{len(findings)}</b></td></tr>")
    H.append(f"<tr><td><b>Confirmed</b></td><td><b>{len(confirmed)}</b></td></tr></table>")

    H.append("<h2>Key Observations &amp; Critical Risks</h2><ul>")
    crit = [f for f in confirmed if f.severity in (Severity.CRITICAL.value, Severity.HIGH.value)]
    if crit:
        for f in crit:
            H.append(f"<li><span class='sev-{_esc(f.severity)}'>{_esc(f.severity)}</span> "
                     f"{_esc(f.title)} — CVSS {f.cvss_score} <code>{_esc(f.cvss_vector)}</code></li>")
    else:
        H.append("<li>No confirmed High/Critical findings in this run; see detailed findings and coverage notes.</li>")
    H.append("</ul>")

    H.append("<h2>Vulnerable Parameter / Location</h2>")
    H.append("<table><tr><th>#</th><th>Location / Parameter</th><th>Vulnerability</th><th>CWE/CVE</th><th>Severity</th></tr>")
    for i, f in enumerate(findings, 1):
        ref = "; ".join([x for x in [f.cwe, f.cve] if x]) or "N/A"
        H.append(f"<tr><td>{i}</td><td>{_esc(f.field_or_na('vulnerable_location'))}</td>"
                 f"<td>{_esc(f.title)}</td><td>{_esc(ref)}</td>"
                 f"<td><span class='sev-{_esc(f.severity)}'>{_esc(f.severity)}</span></td></tr>")
    H.append("</table>")

    H.append("<h1>Part 2: Detailed Report</h1>")
    for i, f in enumerate(findings, 1):
        H.append(f"<div class='finding'><h2>{i}. {_esc(f.title)} "
                 f"<span class='sev-{_esc(f.severity)}'>{_esc(f.severity)}</span></h2>")
        rows = [
            ("Vulnerable Point / Location", f.field_or_na('vulnerable_location')),
            ("Vulnerable Path / Port / URL", f.field_or_na('path_port_url')),
            ("Vulnerable Parameter", f.field_or_na('parameter')),
            ("CVE / CWE", "; ".join([x for x in [f.cwe, f.cve] if x]) or "N/A"),
            ("CVSS v4.0 Score / Vector",
             f"{f.cvss_score if f.cvss_vector != 'N/A' else 'N/A'} / {f.field_or_na('cvss_vector')}"),
            ("EPSS", f.field_or_na('epss')),
            ("Confidence", f.confidence),
            ("Description", f.field_or_na('description')),
            ("Technical Root Cause", f.field_or_na('root_cause')),
            ("Technical Impact", f.field_or_na('technical_impact')),
            ("Business Impact", f.field_or_na('business_impact')),
            ("PoC & Steps to Reproduce", _poc_block(f)),
            ("Workaround / Recommendations", f.field_or_na('remediation')),
            ("References", f.field_or_na('references')),
            ("Retest Status", f.status),
        ]
        H.append("<table>")
        for k, v in rows:
            H.append(f"<tr><th style='width:230px'>{_esc(k)}</th><td>{_esc(v)}</td></tr>")
        H.append("</table></div>")
    H.append("<p class='meta'>Generated by the certin_vapt AI VAPT Agent. "
             "Evidence-package screenshots carry exact date/time + URL/IP per CERT-In.</p>")
    H.append("</body></html>")
    return "".join(H)


def render_all(result, settings, meta: dict[str, Any], out_dir: str | Path) -> dict[str, str]:
    out = Path(out_dir)
    out.mkdir(parents=True, exist_ok=True)
    stem = meta.get("testbed", "report").replace(" ", "_")
    paths: dict[str, str] = {}
    from ..util import write_text
    md_path = out / f"CERTIn_OFFPST_{stem}.md"
    write_text(md_path, render_markdown(result, settings, meta))
    paths["md"] = str(md_path)
    htmlp = out / f"CERTIn_OFFPST_{stem}.html"
    write_text(htmlp, render_html(result, settings, meta))
    paths["html"] = str(htmlp)
    return paths
