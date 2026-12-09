from datetime import datetime, timezone
from io import BytesIO
from xml.sax.saxutils import escape

from reportlab.lib import colors
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import getSampleStyleSheet
from reportlab.lib.units import mm
from reportlab.platypus import Paragraph, SimpleDocTemplate, Spacer, Table, TableStyle

from .analytics import SEVERITIES

MAX_DETAIL = 200


def build_pdf(df, summary: dict, who: str) -> bytes:
    st = getSampleStyleSheet()
    # Paragraph parses inline markup, so every value is escaped before it is rendered.
    P = lambda t, s="BodyText": Paragraph(escape(str(t)), st[s])
    grid = TableStyle([("GRID", (0, 0), (-1, -1), 0.25, colors.HexColor("#b9b9b2")),
                       ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#ebeae4")),
                       ("VALIGN", (0, 0), (-1, -1), "TOP")])
    today = datetime.now(timezone.utc).strftime("%Y-%m-%d")
    story = [P("Findings report", "Title"), P(f"Prepared for {who} on {today}"), Spacer(1, 6 * mm),
             P(f"{summary['total']} findings, {summary['open']} not fixed, mean CVSS {summary['mean_cvss']}"),
             Spacer(1, 4 * mm)]
    sev = [["Severity", "Count"]] + [[s.capitalize(), summary["by_severity"][s]] for s in SEVERITIES]
    story += [Table(sev, colWidths=[40 * mm, 25 * mm], style=grid), Spacer(1, 8 * mm)]
    rows = [["Severity", "CVSS", "Title", "Target", "Status"]]
    for r in df.itertuples():
        rows.append([r.severity.capitalize(), f"{float(r.cvss):.1f}", P(r.title), P(r.target), r.status])
    story.append(Table(rows, colWidths=[22 * mm, 14 * mm, 70 * mm, 48 * mm, 20 * mm], repeatRows=1, style=grid))
    for r in list(df.itertuples())[:MAX_DETAIL]:
        story += [Spacer(1, 8 * mm), P(f"{r.title} ({r.severity}, CVSS {float(r.cvss):.1f})", "Heading3"),
                  P(f"Target: {r.target}"),
                  P("Detection: " + (r.detection or "Not recorded")),
                  P("Remediation: " + (r.remediation or "Not recorded"))]
    buf = BytesIO()
    SimpleDocTemplate(buf, pagesize=A4, leftMargin=18 * mm, rightMargin=18 * mm, topMargin=18 * mm,
                      bottomMargin=18 * mm, title="Autopwn-AI findings report").build(story)
    return buf.getvalue()
