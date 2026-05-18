"""
DataSentinel PDF Report Generator
Generates professional DBOM PDF reports.
Dual GDPR + DPDP Act 2023 compliance.
"""
import json
from datetime import datetime
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
from reportlab.lib.units import mm
from reportlab.lib.colors import HexColor, white, black
from reportlab.platypus import (SimpleDocTemplate, Paragraph, Spacer, Table,
                                 TableStyle, PageBreak, HRFlowable)
from reportlab.lib.enums import TA_LEFT, TA_CENTER, TA_RIGHT

BRAND   = HexColor("#1A56DB")
DARK    = HexColor("#1E293B")
MID     = HexColor("#475569")
MUTED   = HexColor("#94A3B8")
RED     = HexColor("#DC2626")
GREEN   = HexColor("#15803D")
AMBER   = HexColor("#B45309")
BG_BLUE = HexColor("#EFF6FF")
BG_GRAY = HexColor("#F8FAFC")
HDR_BG  = HexColor("#1E3A5F")
ROW_ALT = HexColor("#F1F5F9")

def sev_color(sev):
    return {"CRITICAL": RED, "HIGH": AMBER, "MEDIUM": HexColor("#D97706"), "LOW": GREEN}.get(sev, AMBER)

def generate_report(stats, violations, vendors, output_path):
    doc = SimpleDocTemplate(output_path, pagesize=A4,
        leftMargin=18*mm, rightMargin=18*mm, topMargin=18*mm, bottomMargin=18*mm)

    styles = getSampleStyleSheet()
    normal = ParagraphStyle("n", fontName="Helvetica", fontSize=9, textColor=DARK, spaceAfter=4, leading=13)
    small  = ParagraphStyle("s", fontName="Helvetica", fontSize=8, textColor=MID,  spaceAfter=2, leading=11)
    bold9  = ParagraphStyle("b9",fontName="Helvetica-Bold", fontSize=9, textColor=DARK, spaceAfter=4)
    story  = []

    W = A4[0] - 36*mm

    def section_header(title, color=BRAND):
        story.append(Spacer(1, 6*mm))
        data = [[Paragraph(f"<font color='white'><b>{title}</b></font>", styles["Normal"])]]
        t = Table(data, colWidths=[W])
        t.setStyle(TableStyle([
            ("BACKGROUND", (0,0), (-1,-1), color),
            ("TOPPADDING",  (0,0), (-1,-1), 7),
            ("BOTTOMPADDING",(0,0),(-1,-1), 7),
            ("LEFTPADDING", (0,0), (-1,-1), 10),
        ]))
        story.append(t)
        story.append(Spacer(1, 3*mm))

    # ── COVER ──────────────────────────────────────────────
    story.append(Spacer(1, 20*mm))
    cover = Table([[
        Paragraph("<font color='white'><b><font size='28'>DataSentinel</font></b><br/>"
                  "<font size='13'>Dynamic SBOM &amp; Privacy Audit Platform</font></font>",
                  styles["Normal"]),
    ]], colWidths=[W])
    cover.setStyle(TableStyle([
        ("BACKGROUND", (0,0), (-1,-1), HDR_BG),
        ("TOPPADDING", (0,0), (-1,-1), 16),
        ("BOTTOMPADDING",(0,0),(-1,-1), 16),
        ("LEFTPADDING", (0,0), (-1,-1), 14),
    ]))
    story.append(cover)
    story.append(Spacer(1, 5*mm))

    info = Table([[
        Paragraph(f"<b>Generated:</b> {datetime.now().strftime('%d %b %Y, %H:%M UTC')}", small),
        Paragraph("<b>Classification:</b> Confidential", small),
        Paragraph("<b>Regulations:</b> GDPR + DPDP Act 2023", small),
    ]], colWidths=[W/3]*3)
    info.setStyle(TableStyle([
        ("BACKGROUND",(0,0),(-1,-1), BG_GRAY),
        ("TOPPADDING",(0,0),(-1,-1),6), ("BOTTOMPADDING",(0,0),(-1,-1),6),
        ("LEFTPADDING",(0,0),(-1,-1),8),
        ("GRID",(0,0),(-1,-1),0.3, HexColor("#CBD5E1")),
    ]))
    story.append(info)

    # ── SECTION 1: EXECUTIVE SUMMARY ───────────────────────
    section_header("SECTION 1 — EXECUTIVE SUMMARY")
    risk_score = min(100, stats.get("total_violations",0) * 12 + stats.get("critical_violations",0) * 20)
    risk_label = "CRITICAL" if risk_score >= 80 else "HIGH" if risk_score >= 60 else "MEDIUM" if risk_score >= 40 else "LOW"
    risk_col = sev_color(risk_label)

    summary_data = [
        ["Metric", "Value", "Status"],
        ["Total flows captured", str(stats.get("total_flows", 0)), "Monitored"],
        ["Policy violations detected", str(stats.get("total_violations", 0)), f"{stats.get('critical_violations',0)} Critical"],
        ["Vendors contacted", str(stats.get("total_vendors", 0)), f"{stats.get('unauthorized_vendors',0)} Unauthorized"],
        ["PII categories detected", "8 types", "EMAIL, HEALTH, FINANCIAL + more"],
        ["Overall risk rating", risk_label, f"Score: {risk_score}/100"],
        ["Regulations covered", "GDPR + DPDP Act 2023", "IT Act 2000 + CERT-In 2022"],
    ]
    t = Table(summary_data, colWidths=[W*0.35, W*0.30, W*0.35])
    ts = TableStyle([
        ("BACKGROUND",(0,0),(-1,0), HDR_BG),
        ("TEXTCOLOR",(0,0),(-1,0), white),
        ("FONTNAME",(0,0),(-1,0),"Helvetica-Bold"),
        ("FONTSIZE",(0,0),(-1,-1), 9),
        ("TOPPADDING",(0,0),(-1,-1),5), ("BOTTOMPADDING",(0,0),(-1,-1),5),
        ("LEFTPADDING",(0,0),(-1,-1),8),
        ("ROWBACKGROUNDS",(0,1),(-1,-1),[white, ROW_ALT]),
        ("GRID",(0,0),(-1,-1),0.3, HexColor("#CBD5E1")),
        ("BACKGROUND",(0,5),(-1,5), HexColor("#FEF2F2") if risk_score>=60 else BG_GRAY),
        ("TEXTCOLOR",(1,5),(1,5), risk_col),
        ("FONTNAME",(1,5),(1,5),"Helvetica-Bold"),
    ])
    t.setStyle(ts)
    story.append(t)

    # ── SECTION 2: VENDOR RISK TABLE ───────────────────────
    section_header("SECTION 2 — DATA BILL OF MATERIALS (VENDOR RISK TABLE)")
    story.append(Paragraph("All vendors observed receiving personal data during this monitoring session:", small))
    story.append(Spacer(1, 2*mm))

    vhdr = ["Vendor", "Tier", "PII Sent", "Unauthorized", "Jurisdiction", "Risk"]
    vrows = [vhdr]
    for v in vendors:
        pii = json.loads(v.get("pii_sent","[]")) if isinstance(v.get("pii_sent"), str) else v.get("pii_sent",[])
        unauth = json.loads(v.get("unauthorized_pii","[]")) if isinstance(v.get("unauthorized_pii"), str) else v.get("unauthorized_pii",[])
        vrows.append([
            v.get("vendor_host",""),
            v.get("tier","3rd party"),
            ", ".join(pii[:3]) + ("..." if len(pii)>3 else ""),
            ", ".join(unauth) if unauth else "None",
            v.get("jurisdiction","US"),
            str(v.get("risk_score",50)),
        ])
    vt = Table(vrows, colWidths=[W*0.22, W*0.12, W*0.22, W*0.18, W*0.13, W*0.08], repeatRows=1)
    vt.setStyle(TableStyle([
        ("BACKGROUND",(0,0),(-1,0), HDR_BG),
        ("TEXTCOLOR",(0,0),(-1,0), white),
        ("FONTNAME",(0,0),(-1,0),"Helvetica-Bold"),
        ("FONTSIZE",(0,0),(-1,-1), 8),
        ("TOPPADDING",(0,0),(-1,-1),4), ("BOTTOMPADDING",(0,0),(-1,-1),4),
        ("LEFTPADDING",(0,0),(-1,-1),6),
        ("ROWBACKGROUNDS",(0,1),(-1,-1),[white, ROW_ALT]),
        ("GRID",(0,0),(-1,-1),0.3, HexColor("#CBD5E1")),
    ]))
    story.append(vt)
    story.append(PageBreak())

    # ── SECTION 3: VIOLATIONS ──────────────────────────────
    section_header("SECTION 3 — VIOLATION DETAILS", RED)
    for i, v in enumerate(violations[:15], 1):
        sev = v.get("severity","HIGH")
        sc = sev_color(sev)
        unauth = json.loads(v.get("unauthorized_fields","[]")) if isinstance(v.get("unauthorized_fields"), str) else v.get("unauthorized_fields",[])
        vdata = [
            [Paragraph(f"<b>[{i}] {sev} — {v.get('src_service','')} → {v.get('dst_vendor','')}</b>",
                       ParagraphStyle("vh", fontName="Helvetica-Bold", fontSize=9, textColor=sc))],
            [Paragraph(f"<b>Unauthorized fields:</b> {', '.join(unauth) or 'N/A'}", small)],
            [Paragraph(f"<b>GDPR:</b> {v.get('gdpr_article','')}", small)],
            [Paragraph(f"<b>DPDP Act:</b> {v.get('dpdp_section','')}", small)],
            [Paragraph(f"<b>Remediation:</b> <font color='#15803D'>{v.get('remediation','')}</font>", small)],
        ]
        vt2 = Table(vdata, colWidths=[W])
        vt2.setStyle(TableStyle([
            ("BACKGROUND",(0,0),(-1,0), HexColor("#FEF2F2") if sev=="CRITICAL" else HexColor("#FFFBEB")),
            ("BACKGROUND",(0,1),(-1,-1), BG_GRAY),
            ("TOPPADDING",(0,0),(-1,-1),4), ("BOTTOMPADDING",(0,0),(-1,-1),4),
            ("LEFTPADDING",(0,0),(-1,-1),8),
            ("BOX",(0,0),(-1,-1),0.5, sc),
        ]))
        story.append(vt2)
        story.append(Spacer(1, 2*mm))

    # ── SECTION 4: REMEDIATION CHECKLIST ───────────────────
    section_header("SECTION 4 — REMEDIATION CHECKLIST", HexColor("#15803D"))
    seen = set()
    items = []
    for v in violations:
        rem = v.get("remediation","")
        if rem and rem not in seen:
            seen.add(rem)
            items.append(rem)

    for item in items[:12]:
        story.append(Paragraph(f"☐  {item}", normal))

    story.append(Spacer(1, 6*mm))
    story.append(HRFlowable(width=W, thickness=0.5, color=MUTED))
    story.append(Spacer(1, 2*mm))
    story.append(Paragraph("DataSentinel v1.0 — Automated DBOM Intelligence Platform  |  GDPR + DPDP Act 2023 Dual Compliance",
                           ParagraphStyle("ft", fontName="Helvetica", fontSize=7, textColor=MUTED, alignment=TA_CENTER)))

    doc.build(story)
    print(f"✅ PDF report saved: {output_path}")

if __name__ == "__main__":
    import sys
    sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
    from graph.store import init_db, get_stats, get_all_violations, get_all_vendors
    init_db()
    generate_report(get_stats(), get_all_violations(), get_all_vendors(), "/tmp/test_report.pdf")
