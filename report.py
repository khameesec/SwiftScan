#!/usr/bin/env python3
"""
report.py — SwiftScan PDF report generator
Uses reportlab to produce a clean, structured PDF report.
"""

import os
import datetime
from reportlab.lib.pagesizes import A4
from reportlab.lib import colors
from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
from reportlab.lib.units import cm
from reportlab.platypus import (
    SimpleDocTemplate, Paragraph, Spacer, Table, TableStyle,
    HRFlowable, PageBreak
)
from reportlab.lib.enums import TA_LEFT, TA_CENTER, TA_RIGHT

# ── Colour palette ─────────────────────────────────────────────────────────

C_PRIMARY   = colors.HexColor("#1a1a2e")
C_ACCENT    = colors.HexColor("#e94560")
C_LIGHT     = colors.HexColor("#f5f5f5")
C_WHITE     = colors.white
C_DARK      = colors.HexColor("#2d2d2d")
C_BORDER    = colors.HexColor("#cccccc")

SEV_COLORS = {
    "Critical": colors.HexColor("#7b0000"),
    "High":     colors.HexColor("#c0392b"),
    "Medium":   colors.HexColor("#d68910"),
    "Low":      colors.HexColor("#1e8449"),
    "Info":     colors.HexColor("#2471a3"),
}

SEV_ORDER = {"Critical": 0, "High": 1, "Medium": 2, "Low": 3, "Info": 4}

# ── Styles ─────────────────────────────────────────────────────────────────

def _styles():
    base = getSampleStyleSheet()
    return {
        "title": ParagraphStyle("title", fontSize=26, textColor=C_WHITE,
                                fontName="Helvetica-Bold", alignment=TA_LEFT,
                                spaceAfter=4),
        "subtitle": ParagraphStyle("subtitle", fontSize=12, textColor=C_WHITE,
                                   fontName="Helvetica", alignment=TA_LEFT),
        "h1": ParagraphStyle("h1", fontSize=16, textColor=C_PRIMARY,
                             fontName="Helvetica-Bold", spaceBefore=16, spaceAfter=6),
        "h2": ParagraphStyle("h2", fontSize=12, textColor=C_PRIMARY,
                             fontName="Helvetica-Bold", spaceBefore=10, spaceAfter=4),
        "body": ParagraphStyle("body", fontSize=9, textColor=C_DARK,
                               fontName="Helvetica", spaceAfter=4, leading=14),
        "code": ParagraphStyle("code", fontSize=8, textColor=C_DARK,
                               fontName="Courier", spaceAfter=4,
                               backColor=C_LIGHT, leftIndent=8, rightIndent=8,
                               borderPad=4, leading=12),
        "label": ParagraphStyle("label", fontSize=8, textColor=colors.HexColor("#666666"),
                                fontName="Helvetica-Bold", spaceAfter=1),
        "finding_title": ParagraphStyle("finding_title", fontSize=11,
                                        fontName="Helvetica-Bold", textColor=C_PRIMARY,
                                        spaceAfter=2),
    }

# ── Header / Footer ────────────────────────────────────────────────────────

def _make_header_footer(canvas, doc):
    canvas.saveState()
    w, h = A4

    # Header bar
    canvas.setFillColor(C_PRIMARY)
    canvas.rect(0, h - 2*cm, w, 2*cm, fill=1, stroke=0)
    canvas.setFillColor(C_WHITE)
    canvas.setFont("Helvetica-Bold", 11)
    canvas.drawString(1.5*cm, h - 1.3*cm, "SwiftScan — Web Vulnerability Report")
    canvas.setFont("Helvetica", 9)
    canvas.drawRightString(w - 1.5*cm, h - 1.3*cm,
                           datetime.datetime.utcnow().strftime("%Y-%m-%d"))

    # Footer
    canvas.setFillColor(C_BORDER)
    canvas.rect(0, 0, w, 1*cm, fill=1, stroke=0)
    canvas.setFillColor(colors.HexColor("#666666"))
    canvas.setFont("Helvetica", 8)
    canvas.drawString(1.5*cm, 0.35*cm, "CONFIDENTIAL — For authorized use only")
    canvas.drawRightString(w - 1.5*cm, 0.35*cm, f"Page {doc.page}")
    canvas.restoreState()

# ── Cover page ─────────────────────────────────────────────────────────────

def _cover(scan, S):
    story = []
    w, h = A4

    # Big colour block (simulated via a full-width table)
    cover_data = [[Paragraph("SwiftScan", S["title"]),
                   Paragraph("Web Vulnerability Scanner", S["subtitle"])]]
    cover_table = Table(cover_data, colWidths=[10*cm, 8*cm])
    cover_table.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (-1, -1), C_PRIMARY),
        ("TOPPADDING",    (0, 0), (-1, -1), 40),
        ("BOTTOMPADDING", (0, 0), (-1, -1), 40),
        ("LEFTPADDING",   (0, 0), (-1, -1), 20),
        ("RIGHTPADDING",  (0, 0), (-1, -1), 20),
        ("VALIGN",        (0, 0), (-1, -1), "MIDDLE"),
    ]))
    story.append(cover_table)
    story.append(Spacer(1, 1*cm))

    # Meta table
    meta = [
        ["Target URL",  scan.get("url", "—")],
        ["Scan ID",     scan.get("id", "—")],
        ["Start Time",  scan.get("start_time", "—")],
        ["End Time",    scan.get("end_time", "—")],
        ["Modules Run", ", ".join(scan.get("modules", []))],
        ["Total Findings", str(len(scan.get("findings", [])))],
    ]
    meta_table = Table(
        [[Paragraph(k, S["label"]), Paragraph(str(v), S["body"])] for k, v in meta],
        colWidths=[5*cm, 12*cm]
    )
    meta_table.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (0, -1), C_LIGHT),
        ("GRID",       (0, 0), (-1, -1), 0.5, C_BORDER),
        ("TOPPADDING",    (0, 0), (-1, -1), 6),
        ("BOTTOMPADDING", (0, 0), (-1, -1), 6),
        ("LEFTPADDING",   (0, 0), (-1, -1), 8),
        ("RIGHTPADDING",  (0, 0), (-1, -1), 8),
    ]))
    story.append(meta_table)
    story.append(Spacer(1, 0.5*cm))

    # Disclaimer
    story.append(Paragraph(
        "⚠ This report was generated automatically by SwiftScan for authorized security "
        "testing purposes only. All findings should be reviewed by a qualified security "
        "professional before remediation actions are taken.",
        S["body"]
    ))
    story.append(PageBreak())
    return story

# ── Executive summary ──────────────────────────────────────────────────────

def _summary(scan, S):
    story = []
    findings = scan.get("findings", [])

    story.append(Paragraph("Executive Summary", S["h1"]))
    story.append(HRFlowable(width="100%", thickness=1, color=C_ACCENT))
    story.append(Spacer(1, 0.3*cm))

    # Severity counts
    counts = {"Critical": 0, "High": 0, "Medium": 0, "Low": 0, "Info": 0}
    for f in findings:
        sev = f.get("severity", "Info")
        counts[sev] = counts.get(sev, 0) + 1

    sev_data = [["Severity", "Count"]] + [
        [Paragraph(sev, ParagraphStyle("s", fontSize=9, fontName="Helvetica-Bold",
                                       textColor=SEV_COLORS.get(sev, C_DARK))),
         Paragraph(str(cnt), S["body"])]
        for sev, cnt in counts.items()
    ]
    sev_table = Table(sev_data, colWidths=[8*cm, 9*cm])
    sev_table.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (-1, 0), C_PRIMARY),
        ("TEXTCOLOR",  (0, 0), (-1, 0), C_WHITE),
        ("FONTNAME",   (0, 0), (-1, 0), "Helvetica-Bold"),
        ("FONTSIZE",   (0, 0), (-1, 0), 9),
        ("GRID",       (0, 0), (-1, -1), 0.5, C_BORDER),
        ("ROWBACKGROUNDS", (0, 1), (-1, -1), [C_WHITE, C_LIGHT]),
        ("TOPPADDING",    (0, 0), (-1, -1), 6),
        ("BOTTOMPADDING", (0, 0), (-1, -1), 6),
        ("LEFTPADDING",   (0, 0), (-1, -1), 10),
    ]))
    story.append(sev_table)
    story.append(Spacer(1, 0.5*cm))

    if not findings:
        story.append(Paragraph("No vulnerabilities were detected during this scan.", S["body"]))
    else:
        story.append(Paragraph(
            f"SwiftScan identified <b>{len(findings)}</b> potential vulnerability(s) across "
            f"the scanned target. The findings are detailed in the sections below, ordered "
            f"by severity. Immediate attention is recommended for Critical and High findings.",
            S["body"]
        ))
    story.append(PageBreak())
    return story

# ── Findings detail ────────────────────────────────────────────────────────

def _findings(scan, S):
    story = []
    findings = scan.get("findings", [])

    if not findings:
        return story

    story.append(Paragraph("Detailed Findings", S["h1"]))
    story.append(HRFlowable(width="100%", thickness=1, color=C_ACCENT))
    story.append(Spacer(1, 0.3*cm))

    sorted_findings = sorted(findings,
                             key=lambda f: SEV_ORDER.get(f.get("severity", "Info"), 4))

    for i, f in enumerate(sorted_findings, 1):
        sev = f.get("severity", "Info")
        sev_color = SEV_COLORS.get(sev, C_DARK)

        # Finding header row
        header_data = [[
            Paragraph(f"#{i} — {f.get('type', 'Unknown')}", S["finding_title"]),
            Paragraph(sev, ParagraphStyle("sev_badge", fontSize=9,
                                          fontName="Helvetica-Bold",
                                          textColor=C_WHITE, alignment=TA_CENTER))
        ]]
        header_table = Table(header_data, colWidths=[14*cm, 3*cm])
        header_table.setStyle(TableStyle([
            ("BACKGROUND", (0, 0), (0, 0), C_LIGHT),
            ("BACKGROUND", (1, 0), (1, 0), sev_color),
            ("TOPPADDING",    (0, 0), (-1, -1), 8),
            ("BOTTOMPADDING", (0, 0), (-1, -1), 8),
            ("LEFTPADDING",   (0, 0), (-1, -1), 10),
            ("VALIGN",        (0, 0), (-1, -1), "MIDDLE"),
            ("BOX", (0, 0), (-1, -1), 0.5, C_BORDER),
        ]))
        story.append(header_table)

        # Detail rows
        details = [
            ("Module",     f.get("module", "—")),
            ("URL",        f.get("url", "—")),
            ("Parameter",  f.get("parameter", f.get("field", "—"))),
            ("Method",     f.get("method", "—")),
            ("Payload",    f.get("payload", f.get("filename", "—"))),
            ("Evidence",   f.get("evidence", "—")),
        ]
        detail_data = [
            [Paragraph(k, S["label"]), Paragraph(str(v), S["body"])]
            for k, v in details if v and v != "—"
        ]
        if detail_data:
            detail_table = Table(detail_data, colWidths=[4*cm, 13*cm])
            detail_table.setStyle(TableStyle([
                ("BACKGROUND", (0, 0), (0, -1), C_LIGHT),
                ("GRID",       (0, 0), (-1, -1), 0.5, C_BORDER),
                ("TOPPADDING",    (0, 0), (-1, -1), 5),
                ("BOTTOMPADDING", (0, 0), (-1, -1), 5),
                ("LEFTPADDING",   (0, 0), (-1, -1), 8),
                ("VALIGN",        (0, 0), (-1, -1), "TOP"),
            ]))
            story.append(detail_table)

        # Response snippet
        snippet = f.get("response_snippet", "")
        if snippet:
            story.append(Spacer(1, 0.2*cm))
            story.append(Paragraph("Response Snippet:", S["label"]))
            story.append(Paragraph(snippet[:400].replace("<", "&lt;").replace(">", "&gt;"),
                                   S["code"]))

        # Remediation
        remedy = f.get("remediation", "")
        if remedy:
            story.append(Spacer(1, 0.2*cm))
            story.append(Paragraph("Recommended Remediation:", S["label"]))
            story.append(Paragraph(remedy, S["body"]))

        story.append(Spacer(1, 0.5*cm))

    return story

# ── Scan log ───────────────────────────────────────────────────────────────

def _scan_log(scan, S):
    story = []
    log = scan.get("log", [])
    if not log:
        return story

    story.append(PageBreak())
    story.append(Paragraph("Scan Log", S["h1"]))
    story.append(HRFlowable(width="100%", thickness=1, color=C_ACCENT))
    story.append(Spacer(1, 0.3*cm))

    log_text = "\n".join(log)
    story.append(Paragraph(
        log_text.replace("\n", "<br/>").replace("<", "&lt;").replace(">", "&gt;"),
        S["code"]
    ))
    return story

# ── Entry point ────────────────────────────────────────────────────────────

def generate_pdf(scan):
    """Generate PDF report for a completed scan. Returns file path."""
    os.makedirs("reports", exist_ok=True)
    path = f"reports/swiftscan_{scan['id']}.pdf"

    doc = SimpleDocTemplate(
        path,
        pagesize=A4,
        leftMargin=1.5*cm,
        rightMargin=1.5*cm,
        topMargin=2.5*cm,
        bottomMargin=1.5*cm,
    )

    S = _styles()
    story = []
    story += _cover(scan, S)
    story += _summary(scan, S)
    story += _findings(scan, S)
    story += _scan_log(scan, S)

    doc.build(story, onFirstPage=_make_header_footer,
              onLaterPages=_make_header_footer)

    return path
