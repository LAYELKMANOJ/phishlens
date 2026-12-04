"""PDF security report generator using ReportLab."""

from __future__ import annotations

from io import BytesIO
from typing import Any

from reportlab.lib import colors
from reportlab.lib.pagesizes import letter
from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
from reportlab.lib.units import inch
from reportlab.platypus import Paragraph, SimpleDocTemplate, Spacer, Table, TableStyle

THREAT_COLORS = {
    "Low": colors.HexColor("#059669"),
    "Moderate": colors.HexColor("#D97706"),
    "High": colors.HexColor("#EA580C"),
    "Critical": colors.HexColor("#DC2626"),
}


def generate_scan_pdf(scan_data: dict[str, Any]) -> bytes:
    """Render a structured cybersecurity analysis report as PDF bytes."""
    buffer = BytesIO()
    doc = SimpleDocTemplate(
        buffer,
        pagesize=letter,
        rightMargin=0.65 * inch,
        leftMargin=0.65 * inch,
        topMargin=0.65 * inch,
        bottomMargin=0.65 * inch,
    )

    styles = getSampleStyleSheet()
    title_style = ParagraphStyle(
        "PhishLensTitle",
        parent=styles["Heading1"],
        fontSize=20,
        textColor=colors.HexColor("#0F172A"),
        spaceAfter=4,
    )
    subtitle_style = ParagraphStyle(
        "PhishLensSubtitle",
        parent=styles["Normal"],
        fontSize=10,
        textColor=colors.HexColor("#475569"),
        spaceAfter=14,
    )
    section_style = ParagraphStyle(
        "SectionHeader",
        parent=styles["Heading2"],
        fontSize=13,
        textColor=colors.HexColor("#0F172A"),
        spaceBefore=12,
        spaceAfter=6,
    )
    body_style = ParagraphStyle(
        "BodyTextClean",
        parent=styles["Normal"],
        fontSize=9.5,
        leading=13.5,
        textColor=colors.HexColor("#1E293B"),
    )

    threat_level = scan_data.get("threat_level", "Low")
    accent = THREAT_COLORS.get(threat_level, colors.HexColor("#0284C7"))

    elements: list[Any] = [
        Paragraph("PhishLens Security Analysis Report", title_style),
        Paragraph(
            f"Report ID: PL-{scan_data['id']} &nbsp;|&nbsp; Scan Type: {scan_data['scan_type'].upper()} "
            f"&nbsp;|&nbsp; Generated: {scan_data['created_at']}",
            subtitle_style,
        ),
    ]

    # Summary KPI table
    summary_rows = [
        ["Target Analyzed", Paragraph(str(scan_data["target_input"])[:220], body_style)],
        ["AI Risk Score", f"{scan_data['risk_score']} / 100"],
        ["Threat Level", f"{threat_level} ({scan_data['verdict']})"],
        ["ML Predictor Probability", f"{round(float(scan_data['ml_probability']) * 100, 1)}%"],
        ["Rule Engine Score", f"{scan_data['rule_score']} / 100"],
    ]
    if scan_data.get("sender_email"):
        summary_rows.insert(1, ["Sender Email", str(scan_data["sender_email"])])

    summary_table = Table(summary_rows, colWidths=[1.8 * inch, 5.2 * inch])
    summary_table.setStyle(
        TableStyle(
            [
                ("BACKGROUND", (0, 0), (0, -1), colors.HexColor("#F1F5F9")),
                ("TEXTCOLOR", (0, 0), (0, -1), colors.HexColor("#334155")),
                ("FONTNAME", (0, 0), (0, -1), "Helvetica-Bold"),
                ("FONTSIZE", (0, 0), (-1, -1), 9.5),
                ("TEXTCOLOR", (1, 2), (1, 2), accent),
                ("FONTNAME", (1, 2), (1, 2), "Helvetica-Bold"),
                ("BOX", (0, 0), (-1, -1), 0.75, colors.HexColor("#CBD5E1")),
                ("INNERGRID", (0, 0), (-1, -1), 0.5, colors.HexColor("#E2E8F0")),
                ("VALIGN", (0, 0), (-1, -1), "MIDDLE"),
                ("LEFTPADDING", (0, 0), (-1, -1), 8),
                ("RIGHTPADDING", (0, 0), (-1, -1), 8),
                ("TOPPADDING", (0, 0), (-1, -1), 6),
                ("BOTTOMPADDING", (0, 0), (-1, -1), 6),
            ]
        )
    )
    elements.append(summary_table)
    elements.append(Spacer(1, 10))

    elements.append(Paragraph("Executive Summary", section_style))
    elements.append(Paragraph(str(scan_data["summary"]), body_style))

    # Threat indicators
    indicators = scan_data.get("indicators", [])
    elements.append(Paragraph(f"Detected Threat Indicators ({len(indicators)})", section_style))
    if indicators:
        ind_rows = [["Severity", "Indicator", "Details / Evidence"]]
        for ind in indicators:
            detail_text = f"{ind['description']}"
            if ind.get("evidence"):
                detail_text += f" <i>(Evidence: {ind['evidence']})</i>"
            ind_rows.append(
                [
                    ind["severity"].upper(),
                    Paragraph(f"<b>{ind['title']}</b><br/>{ind['category']}", body_style),
                    Paragraph(detail_text, body_style),
                ]
            )
        ind_table = Table(ind_rows, colWidths=[0.85 * inch, 2.0 * inch, 4.15 * inch])
        ind_table.setStyle(
            TableStyle(
                [
                    ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#0F172A")),
                    ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
                    ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold"),
                    ("FONTSIZE", (0, 0), (-1, -1), 8.5),
                    ("BOX", (0, 0), (-1, -1), 0.75, colors.HexColor("#CBD5E1")),
                    ("INNERGRID", (0, 0), (-1, -1), 0.5, colors.HexColor("#E2E8F0")),
                    ("VALIGN", (0, 0), (-1, -1), "TOP"),
                    ("LEFTPADDING", (0, 0), (-1, -1), 6),
                    ("RIGHTPADDING", (0, 0), (-1, -1), 6),
                    ("TOPPADDING", (0, 0), (-1, -1), 5),
                    ("BOTTOMPADDING", (0, 0), (-1, -1), 5),
                ]
            )
        )
        elements.append(ind_table)
    else:
        elements.append(Paragraph("No high-risk indicators triggered during analysis.", body_style))

    # Recommendations
    elements.append(Paragraph("Security Recommendations", section_style))
    for rec in scan_data.get("recommendations", []):
        elements.append(Paragraph(f"• {rec}", body_style))
        elements.append(Spacer(1, 3))

    # Extracted features snapshot
    features = scan_data.get("features", {})
    if features:
        elements.append(Paragraph("Extracted Feature Snapshot", section_style))
        feat_items = [
            (str(k).replace("_", " ").title(), str(v))
            for k, v in list(features.items())[:14]
        ]
        feat_rows = [["Feature", "Value", "Feature", "Value"]]
        for i in range(0, len(feat_items), 2):
            left = feat_items[i]
            right = feat_items[i + 1] if i + 1 < len(feat_items) else ("", "")
            feat_rows.append([left[0], left[1], right[0], right[1]])
        feat_table = Table(feat_rows, colWidths=[1.8 * inch, 1.7 * inch, 1.8 * inch, 1.7 * inch])
        feat_table.setStyle(
            TableStyle(
                [
                    ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#E2E8F0")),
                    ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold"),
                    ("FONTSIZE", (0, 0), (-1, -1), 8),
                    ("BOX", (0, 0), (-1, -1), 0.5, colors.HexColor("#CBD5E1")),
                    ("INNERGRID", (0, 0), (-1, -1), 0.4, colors.HexColor("#E2E8F0")),
                    ("LEFTPADDING", (0, 0), (-1, -1), 5),
                    ("TOPPADDING", (0, 0), (-1, -1), 4),
                    ("BOTTOMPADDING", (0, 0), (-1, -1), 4),
                ]
            )
        )
        elements.append(feat_table)

    elements.append(Spacer(1, 14))
    elements.append(
        Paragraph(
            f"<b>Disclaimer:</b> {scan_data.get('disclaimer', '')}",
            ParagraphStyle(
                "Disclaimer",
                parent=styles["Normal"],
                fontSize=8,
                textColor=colors.HexColor("#64748B"),
            ),
        )
    )

    doc.build(elements)
    return buffer.getvalue()
