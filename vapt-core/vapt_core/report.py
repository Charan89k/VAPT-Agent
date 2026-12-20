"""Client-ready Markdown report (draft). Confirmed findings only in the main
section; unreviewed detections and coverage are listed separately. It is
always marked DRAFT and is never sent anywhere by this code."""
from __future__ import annotations

from pathlib import Path

from .store import RunStore

SEV_ORDER = ["Critical", "High", "Medium", "Low", "None"]


def _block(store: RunStore, f) -> list[str]:
    na = lambda v: v if v else "N/A"  # noqa: E731
    out = [f"### {f.id}: {f.title}", "",
           "| Field | Value |", "|---|---|",
           f"| Severity | {f.severity} ({f.cvss_score}) |",
           f"| CVSS v4.0 vector | `{na(f.cvss_vector)}` |",
           f"| CWE | {na(f.cwe)} |",
           f"| Component | {f.component} |",
           f"| Location | {na(f.location)} |",
           f"| Parameter | {na(f.parameter)} |",
           f"| Status | {f.confidence}"
           + (f" by {f.validation['by']} on {f.validation['at']}" if f.validation.get("by") else "")
           + " |", "",
           f"**Description.** {f.description}", ""]
    if f.poc_steps:
        out += ["**Steps to reproduce.**"] + [f"{i}. {s}" for i, s in enumerate(f.poc_steps, 1)] + [""]
    if f.validation.get("note"):
        out += [f"**Tester's reproduction note.** {f.validation['note']}", ""]
    out += [f"**Recommendation.** {f.remediation}", "",
            "**CVSS rationale.** " + "; ".join(f"{k}: {v}" for k, v in f.cvss_rationale.items()), "",
            "**Evidence.** " + ", ".join(f"`{e['path']}` (sha256 {e['sha256'][:12]}…)"
                                         for e in store.evidence_for(f.id)), ""]
    return out


def render(store: RunStore) -> Path:
    meta = store.meta()
    fs = store.findings()
    sev = lambda f: SEV_ORDER.index(f.severity) if f.severity in SEV_ORDER else 9  # noqa: E731
    confirmed = sorted([f for f in fs if f.is_confirmed], key=sev)
    pending = sorted([f for f in fs if f.confidence == "Detected"], key=sev)
    rejected = [f for f in fs if f.confidence == "False positive"]
    eng = meta.get("engagement", {})
    counts = {s: sum(1 for f in confirmed if f.severity == s) for s in SEV_ORDER}
    lines = [f"# DRAFT: Security assessment of {meta.get('display_name')}", "",
             "> Draft for internal review. Not to be sent to the client until a reviewer signs off.", "",
             "## 1. Summary", "",
             "| | |", "|---|---|",
             f"| Client | {eng.get('client', 'N/A')} |",
             f"| Authorised by | {eng.get('authorised_by', 'N/A')} |",
             f"| Authorisation ref | {eng.get('authorisation_ref', 'N/A')} |",
             f"| Window | {meta.get('started_at')} to {meta.get('finished_at')} |",
             f"| In-scope hosts | {', '.join(meta.get('allowed_hosts', []))} |",
             f"| Requests sent | {meta.get('requests_sent', 0)} (GET/HEAD/OPTIONS only) |", "",
             "Confirmed findings by severity: "
             + ", ".join(f"{s} {n}" for s, n in counts.items()) + ".", "",
             "Methodology: automated non-destructive checks (transport, headers, cookies, CORS, "
             "exposed files, error handling, input reflection, SQL error signals, open redirects) "
             "followed by manual reproduction of each finding by a named tester. CVSS v4.0 scores "
             "are computed with the `cvss` library from metrics justified by evidence.", "",
             "## 2. Confirmed findings", ""]
    if not confirmed:
        lines += ["None confirmed yet. Every automated detection needs a tester to reproduce it.", ""]
    for f in confirmed:
        lines += _block(store, f)
    lines += ["## 3. Detections awaiting review (not findings)", "",
              "| ID | Title | Proposed severity | Location |", "|---|---|---|---|"]
    lines += [f"| {f.id} | {f.title} | {f.severity} ({f.cvss_score}) | {f.location} |" for f in pending] or ["| - | none | | |"]
    lines += ["", "## 4. Coverage", "", "| Area | Component | Status | Detail | To close |",
              "|---|---|---|---|---|"]
    for c in store.coverage():
        lines.append(f"| {c['area']} | {c['component']} | {c['status']} | "
                     f"{c['detail'].replace('|', '/')} | {c['required_step'] or ''} |")
    if rejected:
        lines += ["", "## 5. Rejected as false positives", ""]
        lines += [f"- {f.id} {f.title}: {f.validation.get('note')} ({f.validation.get('by')})" for f in rejected]
    path = store.dir / "report_DRAFT.md"
    path.write_text("\n".join(lines) + "\n", encoding="utf-8")
    return path
