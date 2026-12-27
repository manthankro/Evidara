"""Local PDF rendering; no remote resources or third-party report processing."""

from io import BytesIO
from xml.sax.saxutils import escape

from reportlab.lib import colors
from reportlab.lib.styles import getSampleStyleSheet
from reportlab.lib.units import inch
from reportlab.platypus import Paragraph, SimpleDocTemplate, Spacer


def render_pdf(report: dict) -> bytes:
    output = BytesIO()
    styles = getSampleStyleSheet()
    document = SimpleDocTemplate(output, title="Evidara website snapshot",
                                 author="Evidara", leftMargin=42, rightMargin=42)
    story = []

    def text(value, style="BodyText"):
        story.append(Paragraph(escape(str(value)), styles[style]))
        story.append(Spacer(1, 8))

    text("Evidara | Website snapshot", "Title")
    text(report["domain"], "Heading1")
    text(f"Observed findings score: {report['score']}/100 | Grade {report['grade']}")
    text(f"Scanned: {report['created_at']} | Link expires: {report['expires_at']}")
    text("Private report: share only with authorized people. Saved PDF copies do not expire automatically.")
    text("A point-in-time check of selected public signals, not a penetration test, compliance assessment, or guarantee of security. Unavailable checks are not passes.")
    analysis = report.get("analysis")
    if analysis:
        text("Priority summary", "Heading2")
        text(analysis["headline_en"], "Heading3")
        for line in analysis["summary_en"]:
            text(line)
        for step in analysis["fix_first"]:
            text(f"{step['rank']}. {step['title']} ({step['severity']}) - {step['effort']}")
        for note in analysis["coverage"]["notes"]:
            text("Not fully checked: " + note)
        text("Limits: " + " ".join(analysis["limits"]))
    for item in report["findings"]:
        text(f"{item['severity'].upper()} | {item['title']}", "Heading2")
        text(f"Confidence: {item['confidence']} | Check: {item['check_id']}")
        text(item["explanation"])
        text("What to do: " + item["fix"])
        text("Best next contact: " + item["owner"])
    if not report["findings"]:
        text("No findings were returned. This does not establish that the site is secure.")

    def footer(canvas, doc):
        canvas.setFillColor(colors.HexColor("#0b2a4a"))
        canvas.setFont("Helvetica", 9)
        canvas.drawString(42, 0.4 * inch, f"Evidara | Private snapshot | Page {doc.page}")

    document.build(story, onFirstPage=footer, onLaterPages=footer)
    return output.getvalue()
