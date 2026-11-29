"""Phase 9 - Reporting (handbook Section 17).

Generates the OFFPST-format assessment report as a DRAFT PDF from the DB:
confirmed findings (report_ready_findings view) with their CVSS v4.0 scores and
evidence screenshots, plus an appendix of NEEDS-REVIEW items that are NOT in the
confirmed count. The output is written to 11_Final_Report and stamped DRAFT -
PENDING HUMAN REVIEW.

`drafted` (from reports/reporting_agent.py) adds Claude-written Section 10 prose:
the Part 1 executive summary and per-finding writeups/remediation. Facts (IDs,
scores, CVE/CWE, locations, evidence) always come from the DB, never from it.

Hard stop (CLAUDE.md): this module NEVER submits, emails, or copies anything to
12_PDF_Submission or to CERT-In. It ends at a human-review checkpoint and says
so. Moving an approved report to submission is a deliberate human action.
"""

from __future__ import annotations

import sqlite3
from datetime import datetime, timezone
from pathlib import Path
from xml.sax.saxutils import escape

from reportlab.lib import colors
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
from reportlab.lib.units import mm
from reportlab.lib.utils import ImageReader
from reportlab.platypus import (
    Image, SimpleDocTemplate, Paragraph, Spacer, Table, TableStyle, PageBreak,
)

from config import Target

DRAFT_BANNER = "DRAFT - PENDING HUMAN REVIEW - NOT FOR SUBMISSION"
IMAGE_SUFFIXES = {".png", ".jpg", ".jpeg"}
IMAGE_WIDTH = 165 * mm


def run(target: Target, db_conn: sqlite3.Connection, drafted: dict | None = None) -> dict:
    confirmed = _rows(db_conn,
        "SELECT finding_id,title,status,severity,cvss_score,cvss_vector,epss_score,cve,cwe,"
        "affected_location,affected_path_port_url,affected_parameter,description,poc_steps,"
        "workaround FROM report_ready_findings")
    needs_review = _rows(db_conn,
        "SELECT finding_id,title,category,affected_location FROM findings "
        "WHERE status='Detected' ORDER BY finding_id")
    evidence: dict[str, list[dict]] = {}
    for ev in _rows(db_conn, "SELECT finding_id,file_name,file_path,captured_at,url_or_ip "
                             "FROM evidence ORDER BY evidence_id"):
        evidence.setdefault(ev["finding_id"], []).append(ev)

    out_dir = target.folders["final_report"]
    out_dir.mkdir(parents=True, exist_ok=True)
    pdf_path = out_dir / f"{target.project_id}_OFFPST_Report_DRAFT.pdf"

    _build_pdf(pdf_path, target, confirmed, needs_review, evidence, drafted)

    print(f"[Phase 9] DRAFT report written: {pdf_path}")
    print(f"[Phase 9] Confirmed findings: {len(confirmed)} | "
          f"Needs-review (NOT counted): {len(needs_review)}")
    print("[Phase 9] HUMAN REVIEW GATE: review the draft, then a human moves the "
          "approved report to 12_PDF_Submission. This tool does NOT submit "
          "or send anything to CERT-In.")
    return {"pdf_path": str(pdf_path), "confirmed": len(confirmed),
            "needs_review": len(needs_review), "submitted": False}


def _rows(db_conn, sql: str) -> list[dict]:
    cur = db_conn.execute(sql)
    cols = [c[0] for c in cur.description]
    return [dict(zip(cols, r)) for r in cur.fetchall()]


def _p(text) -> str:
    """DB and Claude text into reportlab markup: escape it, keep line breaks."""
    return escape(str(text)).replace("\n", "<br/>")


def _image(path: Path) -> Image:
    w, h = ImageReader(str(path)).getSize()
    return Image(str(path), width=IMAGE_WIDTH, height=IMAGE_WIDTH * h / w)


def _build_pdf(path, target: Target, confirmed: list[dict], needs_review: list[dict],
               evidence: dict[str, list[dict]], drafted: dict | None) -> None:
    styles = getSampleStyleSheet()
    styles.add(ParagraphStyle("Draft", parent=styles["Title"], textColor=colors.red, fontSize=13))
    styles.add(ParagraphStyle("Body", parent=styles["BodyText"], fontSize=9, leading=12))
    body = styles["Body"]
    story = []

    story.append(Paragraph("OFFPST Vulnerability Assessment Report", styles["Title"]))
    story.append(Paragraph(DRAFT_BANNER, styles["Draft"]))
    story.append(Spacer(1, 6 * mm))
    meta = [
        ["Project ID", target.project_id],
        ["Target", f"{target.display_name} ({target.target_id})"],
        ["OFFPST Testbed", str(target.offpst_testbed_number or "N/A")],
        ["Report generated", datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")],
        ["Confirmed findings", str(len(confirmed))],
        ["Needs-review (excluded)", str(len(needs_review))],
    ]
    t = Table(meta, colWidths=[55 * mm, 110 * mm])
    t.setStyle(TableStyle([
        ("GRID", (0, 0), (-1, -1), 0.4, colors.grey),
        ("BACKGROUND", (0, 0), (0, -1), colors.whitesmoke),
        ("FONTSIZE", (0, 0), (-1, -1), 9),
    ]))
    story.append(t)
    story.append(Spacer(1, 6 * mm))

    if drafted:
        story.append(Paragraph("Part 1 - Executive Summary", styles["Heading2"]))
        story.append(Paragraph("<i>Drafted by Claude from the confirmed findings; review every line.</i>", body))
        summary = drafted.get("executive_summary", {})
        for label, key in [("Organisation overview", "organisation_overview"),
                           ("Summary of findings", "summary_of_findings"),
                           ("Key risks", "key_risks"), ("Methodology", "methodology")]:
            story.append(Spacer(1, 2 * mm))
            story.append(Paragraph(f"<b>{label}:</b> {_p(summary.get(key) or 'TBD - human review')}", body))
        story.append(Spacer(1, 6 * mm))

    # Summary table of confirmed findings.
    story.append(Paragraph("Confirmed Findings (Validated / Reproduced)", styles["Heading2"]))
    if confirmed:
        head = [["ID", "Title", "Severity", "CVSS v4.0", "CWE"]]
        rows = [[f["finding_id"], Paragraph(_p(f["title"]), body),
                 f["severity"], f"{f['cvss_score']}", f["cwe"]] for f in confirmed]
        st = Table(head + rows, colWidths=[38 * mm, 70 * mm, 22 * mm, 20 * mm, 20 * mm])
        st.setStyle(TableStyle([
            ("GRID", (0, 0), (-1, -1), 0.4, colors.grey),
            ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#22313f")),
            ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
            ("FONTSIZE", (0, 0), (-1, -1), 8),
            ("VALIGN", (0, 0), (-1, -1), "TOP"),
        ]))
        story.append(st)
    else:
        story.append(Paragraph("No findings reached Validated/Reproduced in this run.", body))

    # Part 2: per-finding detail. Claude's writeup replaces only the prose fields.
    writeups = {w["finding_id"]: w for w in (drafted or {}).get("findings", [])}
    for f in confirmed:
        w = writeups.get(f["finding_id"], {})
        story.append(PageBreak())
        story.append(Paragraph(_p(f"{f['finding_id']} - {w.get('name_of_vulnerability') or f['title']}"),
                               styles["Heading2"]))
        for label, key in [("Status", "status"), ("Severity", "severity"),
                           ("CVSS v4.0 score", "cvss_score"), ("CVSS vector", "cvss_vector"),
                           ("EPSS", "epss_score"), ("CWE", "cwe"), ("CVE", "cve"),
                           ("Vulnerable location", "affected_location"),
                           ("Vulnerable path/port/URL", "affected_path_port_url"),
                           ("Vulnerable parameter", "affected_parameter")]:
            story.append(Paragraph(f"<b>{label}:</b> {_p(f.get(key) or 'N/A')}", body))
        for label, key, wkey in [("Description", "description", "description"),
                                 ("PoC / Steps to reproduce", "poc_steps", "poc_steps"),
                                 ("Workaround / Recommendations", "workaround", "remediation")]:
            story.append(Spacer(1, 2 * mm))
            text = w.get(wkey) or f.get(key) or "TBD - human review"
            story.append(Paragraph(f"<b>{label}:</b> {_p(text)}", body))
        story.append(Spacer(1, 2 * mm))
        shots = evidence.get(f["finding_id"], [])
        if not shots:
            story.append(Paragraph("<b>Evidence:</b> none recorded.", body))
        for ev in shots:
            story.append(Paragraph(f"<b>Evidence:</b> {_p(ev['file_name'])} - captured "
                                   f"{_p(ev['captured_at'])} - {_p(ev['url_or_ip'])}", body))
            p = Path(ev["file_path"])
            if p.suffix.lower() in IMAGE_SUFFIXES and p.is_file():
                story.append(_image(p))

    # Needs-review appendix - explicitly excluded from the confirmed count.
    story.append(PageBreak())
    story.append(Paragraph("Appendix A - Needs Review (excluded from findings count)", styles["Heading2"]))
    story.append(Paragraph(
        "These were Detected but NOT reproduced/validated, so per CLAUDE.md Section 9 "
        "they are not reported as confirmed vulnerabilities. A human must assess each.", body))
    if needs_review:
        head = [["ID", "Title", "Category"]]
        rows = [[n["finding_id"], Paragraph(_p(n["title"]), body), n["category"]]
                for n in needs_review]
        at = Table(head + rows, colWidths=[42 * mm, 75 * mm, 53 * mm])
        at.setStyle(TableStyle([("GRID", (0, 0), (-1, -1), 0.4, colors.grey),
                                ("FONTSIZE", (0, 0), (-1, -1), 8),
                                ("VALIGN", (0, 0), (-1, -1), "TOP")]))
        story.append(at)
    else:
        story.append(Paragraph("None.", body))

    SimpleDocTemplate(str(path), pagesize=A4,
                      title=f"{target.project_id} OFFPST Report DRAFT").build(story)
