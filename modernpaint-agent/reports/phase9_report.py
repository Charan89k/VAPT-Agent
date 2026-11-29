"""Phase 9 - Reporting (handbook Section 17).

Generates the OFFPST-format assessment report as a DRAFT PDF from the DB:
confirmed findings (report_ready_findings view) with their CVSS v4.0 scores and
evidence, plus an appendix of NEEDS-REVIEW items that are NOT in the confirmed
count. The output is written to 11_Final_Report and stamped DRAFT - PENDING
HUMAN REVIEW.

Hard stop (CLAUDE.md): this module NEVER submits, emails, or copies anything to
12_PDF_Submission or to CERT-In. It ends at a human-review checkpoint and says
so. Moving an approved report to submission is a deliberate human action.
"""

from __future__ import annotations

import sqlite3
from datetime import datetime, timezone

from reportlab.lib import colors
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
from reportlab.lib.units import mm
from reportlab.platypus import (
    SimpleDocTemplate, Paragraph, Spacer, Table, TableStyle, PageBreak,
)

from config import Target

DRAFT_BANNER = "DRAFT - PENDING HUMAN REVIEW - NOT FOR SUBMISSION"


def run(target: Target, db_conn: sqlite3.Connection) -> dict:
    confirmed = _rows(db_conn,
        "SELECT finding_id,title,status,severity,cvss_score,cvss_vector,cve,cwe,"
        "affected_location,description,poc_steps,workaround FROM report_ready_findings")
    needs_review = _rows(db_conn,
        "SELECT finding_id,title,category,affected_location FROM findings "
        "WHERE status='Detected' ORDER BY finding_id")

    out_dir = target.folders["final_report"]
    out_dir.mkdir(parents=True, exist_ok=True)
    pdf_path = out_dir / f"{target.project_id}_OFFPST_Report_DRAFT.pdf"

    _build_pdf(pdf_path, target, confirmed, needs_review)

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


def _build_pdf(path, target: Target, confirmed: list[dict], needs_review: list[dict]) -> None:
    styles = getSampleStyleSheet()
    styles.add(ParagraphStyle("Draft", parent=styles["Title"], textColor=colors.red, fontSize=13))
    styles.add(ParagraphStyle("Body", parent=styles["BodyText"], fontSize=9, leading=12))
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

    # Summary table of confirmed findings.
    story.append(Paragraph("Confirmed Findings (Validated / Reproduced)", styles["Heading2"]))
    if confirmed:
        head = [["ID", "Title", "Severity", "CVSS v4.0", "CWE"]]
        body = [[f["finding_id"], Paragraph(f["title"], styles["Body"]),
                 f["severity"], f"{f['cvss_score']}", f["cwe"]] for f in confirmed]
        st = Table(head + body, colWidths=[38 * mm, 70 * mm, 22 * mm, 20 * mm, 20 * mm])
        st.setStyle(TableStyle([
            ("GRID", (0, 0), (-1, -1), 0.4, colors.grey),
            ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#22313f")),
            ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
            ("FONTSIZE", (0, 0), (-1, -1), 8),
            ("VALIGN", (0, 0), (-1, -1), "TOP"),
        ]))
        story.append(st)
    else:
        story.append(Paragraph("No findings reached Validated/Reproduced in this run.",
                               styles["Body"]))

    # Per-finding detail.
    for f in confirmed:
        story.append(PageBreak())
        story.append(Paragraph(f"{f['finding_id']} - {f['title']}", styles["Heading2"]))
        for label, key in [("Status", "status"), ("Severity", "severity"),
                           ("CVSS v4.0 score", "cvss_score"), ("CVSS vector", "cvss_vector"),
                           ("CWE", "cwe"), ("CVE", "cve"), ("Affected location", "affected_location")]:
            story.append(Paragraph(f"<b>{label}:</b> {f.get(key)}", styles["Body"]))
        for label, key in [("Description", "description"), ("PoC / Reproduction", "poc_steps"),
                           ("Remediation", "workaround")]:
            story.append(Spacer(1, 2 * mm))
            story.append(Paragraph(f"<b>{label}:</b> {f.get(key) or 'TBD - human review'}", styles["Body"]))
        story.append(Spacer(1, 2 * mm))
        story.append(Paragraph(f"<b>Evidence:</b> see DB evidence table for {f['finding_id']}.",
                               styles["Body"]))

    # Needs-review appendix - explicitly excluded from the confirmed count.
    story.append(PageBreak())
    story.append(Paragraph("Appendix A - Needs Review (excluded from findings count)", styles["Heading2"]))
    story.append(Paragraph(
        "These were Detected but NOT reproduced/validated, so per CLAUDE.md Section 9 "
        "they are not reported as confirmed vulnerabilities. A human must assess each.",
        styles["Body"]))
    if needs_review:
        head = [["ID", "Title", "Category"]]
        body = [[n["finding_id"], Paragraph(n["title"], styles["Body"]), n["category"]]
                for n in needs_review]
        at = Table(head + body, colWidths=[42 * mm, 75 * mm, 53 * mm])
        at.setStyle(TableStyle([("GRID", (0, 0), (-1, -1), 0.4, colors.grey),
                                ("FONTSIZE", (0, 0), (-1, -1), 8),
                                ("VALIGN", (0, 0), (-1, -1), "TOP")]))
        story.append(at)
    else:
        story.append(Paragraph("None.", styles["Body"]))

    SimpleDocTemplate(str(path), pagesize=A4,
                      title=f"{target.project_id} OFFPST Report DRAFT").build(story)
