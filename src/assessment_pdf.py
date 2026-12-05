import json
import sys
from xml.sax.saxutils import escape
from reportlab.lib.styles import getSampleStyleSheet
from reportlab.lib.pagesizes import A4
from reportlab.platypus import SimpleDocTemplate, Paragraph, Spacer

styles = getSampleStyleSheet()
story = [Paragraph("Cryptographic inventory assessment", styles["Title"])]
for line in json.load(sys.stdin):
    story.extend([Paragraph(escape(line), styles["BodyText"]), Spacer(1, 5)])
SimpleDocTemplate(sys.argv[1], pagesize=A4, title="Buoy inventory assessment",
                  invariant=1).build(story)
