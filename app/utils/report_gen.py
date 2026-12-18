"""
PDF Executive Report Generator
==============================
Creates a professional 1-page security assessment report using ReportLab.
"""

import os
from xml.sax.saxutils import escape
from datetime import datetime
from reportlab.lib.pagesizes import letter
from reportlab.lib import colors
from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
from reportlab.lib.units import inch
from reportlab.platypus import SimpleDocTemplate, Paragraph, Spacer, Table, TableStyle

from app.utils.mitre_map import get_mitre_info
from app.utils.risk_calculator import RiskCalculator


def generate_report(alerts: list, output_path: str = "runtime/reports/executive_summary.pdf"):
    """Generate PDF report from the current alert list."""
    os.makedirs(os.path.dirname(os.path.abspath(output_path)), exist_ok=True)

    calc = RiskCalculator()
    score = calc.calculate(alerts)
    level = calc.get_level(score)
    color = calc.get_color(score)

    doc = SimpleDocTemplate(output_path, pagesize=letter,
                            rightMargin=0.75*inch, leftMargin=0.75*inch,
                            topMargin=0.75*inch, bottomMargin=0.75*inch)
    styles = getSampleStyleSheet()

    title_style = ParagraphStyle("Title", parent=styles["Title"], fontSize=18, textColor=colors.HexColor("#00d4ff"), spaceAfter=12)
    h2 = ParagraphStyle("H2", parent=styles["Heading2"], textColor=colors.HexColor("#00d4ff"), spaceBefore=12, spaceAfter=6)
    body = ParagraphStyle("Body", parent=styles["Normal"], fontSize=10, leading=14)

    story = []
    story.append(Paragraph("HYBRID SECURITY CENTER", title_style))
    story.append(Paragraph("Executive Security Assessment Report", ParagraphStyle("Sub", parent=styles["Heading2"], textColor=colors.white, backColor=colors.HexColor("#161b22"), borderPadding=6, spaceAfter=12)))
    story.append(Spacer(1, 12))

    # Summary table
    summary_data = [
        ["Report Date", datetime.now().strftime("%Y-%m-%d %H:%M:%S")],
        ["Risk Score", f"{score} / 100"],
        ["Threat Level", level.upper()],
        ["Total Alerts", str(len(alerts))],
        ["Course", "Introduction to Cybersecurity"],
    ]
    summary_table = Table(summary_data, colWidths=[1.5*inch, 4.5*inch])
    summary_table.setStyle(TableStyle([
        ("BACKGROUND", (0,0), (0,-1), colors.HexColor("#161b22")),
        ("TEXTCOLOR", (0,0), (0,-1), colors.HexColor("#00d4ff")),
        ("TEXTCOLOR", (1,0), (1,-1), colors.HexColor("#e6edf3")),
        ("FONTNAME", (0,0), (0,-1), "Helvetica-Bold"),
        ("FONTNAME", (1,0), (1,-1), "Helvetica"),
        ("FONTSIZE", (0,0), (-1,-1), 10),
        ("BOTTOMPADDING", (0,0), (-1,-1), 6),
        ("TOPPADDING", (0,0), (-1,-1), 6),
        ("GRID", (0,0), (-1,-1), 0.5, colors.HexColor("#30363d")),
    ]))
    story.append(summary_table)
    story.append(Spacer(1, 16))

    # Risk gauge text
    story.append(Paragraph(f"Overall Risk Level: <font color='{color}'><b>{level.upper()}</b></font>", body))
    story.append(Spacer(1, 12))

    # Alerts table (F7: capped at 25 rows so the one-page report stays
    # one page even with a long alert history).
    story.append(Paragraph("Detected Threats", h2))
    alert_rows = [["Time", "Source", "Type", "Severity", "MITRE ID", "Technique"]]
    for a in alerts[-25:]:  # F7: last 25 alerts (capped table)
        mitre = get_mitre_info(a.get("type", ""))
        # F7: alerts flagged by the demo/injection pipeline carry
        # simulated=True - mark them in the table so readers never
        # mistake synthetic data for real detections.
        type_label = str(a.get("type", ""))
        if a.get("simulated"):
            type_label += " (simulated)"
        alert_rows.append([
            escape(str(a.get("timestamp", ""))),
            escape(str(a.get("source", "HOST"))),
            escape(type_label),
            escape(str(a.get("severity", ""))),
            mitre["mitre_id"],
            mitre["technique"][:30] + "..." if len(mitre["technique"]) > 30 else mitre["technique"],
        ])

    alert_table = Table(alert_rows, colWidths=[0.7*inch, 0.7*inch, 1.1*inch, 0.8*inch, 0.7*inch, 2.0*inch], repeatRows=1)
    alert_table.setStyle(TableStyle([
        ("BACKGROUND", (0,0), (-1,0), colors.HexColor("#161b22")),
        ("TEXTCOLOR", (0,0), (-1,0), colors.HexColor("#00d4ff")),
        ("FONTNAME", (0,0), (-1,0), "Helvetica-Bold"),
        ("FONTSIZE", (0,0), (-1,-1), 8),
        ("GRID", (0,0), (-1,-1), 0.4, colors.HexColor("#30363d")),
        ("ROWBACKGROUNDS", (0,1), (-1,-1), [colors.HexColor("#0a0a0f"), colors.HexColor("#161b22")]),
        ("TEXTCOLOR", (0,1), (-1,-1), colors.HexColor("#e6edf3")),
    ]))
    story.append(alert_table)
    story.append(Spacer(1, 16))

    # F7 Limitations box: keep the report honest about what the data is.
    limitations_style = ParagraphStyle("Limit", parent=body, fontSize=8, leading=11, textColor=colors.HexColor("#8b949e"))
    limitations_box = Table([[Paragraph(
        "<b>Scope:</b> This report may include alerts from live packet capture "
        "and simulated endpoint/demo events. Alerts marked '(simulated)' were "
        "injected by the demo or test pipeline, not detected on a real network. "
        "ML-based detection is "
        "disabled by default, and MITRE ATT&CK mappings are approximate "
        "educational justifications (verify at attack.mitre.org). The risk "
        "score discounts repeat alerts of the same incident (F7 scoring).",
        limitations_style)]], colWidths=[6.5*inch])
    limitations_box.setStyle(TableStyle([
        ("BOX", (0,0), (-1,-1), 0.8, colors.HexColor("#30363d")),
        ("BACKGROUND", (0,0), (-1,-1), colors.HexColor("#161b22")),
        ("LEFTPADDING", (0,0), (-1,-1), 8),
        ("RIGHTPADDING", (0,0), (-1,-1), 8),
        ("TOPPADDING", (0,0), (-1,-1), 8),
        ("BOTTOMPADDING", (0,0), (-1,-1), 8),
    ]))
    story.append(limitations_box)
    story.append(Spacer(1, 12))

    story.append(Paragraph("Recommendations: Isolate affected hosts, block identified IPs at the firewall, and rotate credentials exposed by infostealer activity.", body))

    doc.build(story)
    print(f"[+] PDF report generated: {output_path}")
    return output_path
