"""PDF incident report for one scan."""
import io
from xml.sax.saxutils import escape

from reportlab.graphics.shapes import Drawing, Rect, String
from reportlab.lib import colors
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
from reportlab.lib.units import mm
from reportlab.platypus import CondPageBreak, KeepTogether, Paragraph, SimpleDocTemplate, Spacer, Table, TableStyle

from . import __version__
from .intel import THREATS

MAX_DETAILED = 15  # incidents written out in full; the rest appear in the table only
SEV = {"Critical": "#d32f2f", "High": "#ef6c00", "Medium": "#f9a825", "Low": "#2e7d32"}
INK, MUTED, LINE = colors.HexColor("#14213d"), colors.HexColor("#5b6b8c"), colors.HexColor("#d5dbe8")

_base = getSampleStyleSheet()
BODY = ParagraphStyle("b", parent=_base["BodyText"], fontSize=9.5, leading=13, textColor=INK)
SMALL = ParagraphStyle("s", parent=BODY, fontSize=8, leading=10.5, textColor=MUTED)
H1 = ParagraphStyle("h1", parent=BODY, fontSize=26, leading=30, fontName="Helvetica-Bold")
H2 = ParagraphStyle("h2", parent=BODY, fontSize=13, leading=16, fontName="Helvetica-Bold", spaceBefore=10, spaceAfter=4)
H3 = ParagraphStyle("h3", parent=BODY, fontSize=10.5, leading=13, fontName="Helvetica-Bold", spaceBefore=6)


def p(text, style=BODY):
    return Paragraph(escape(str(text)), style)


def h2(text):
    return [CondPageBreak(40 * mm), p(text, H2)]  # a heading never sits alone at the foot of a page


def _timeline(tl):
    series = tl["series"]
    n = max((len(v) for v in series.values()), default=0)
    w, h = 170 * mm, 38 * mm
    d = Drawing(w, h + 10)
    d.add(Rect(0, 8, w, h, fillColor=colors.HexColor("#f4f6fb"), strokeColor=LINE))
    if n:
        totals = [sum(series[s][i] for s in series if i < len(series[s])) for i in range(n)]
        top = max(totals) or 1
        bw = w / n
        for i in range(n):
            y = 8
            for sev in ("Low", "Medium", "High", "Critical"):
                v = series.get(sev, [0] * n)[i]
                if v:
                    seg = (h - 4) * v / top
                    d.add(Rect(i * bw + 0.6, y, bw - 1.2, seg, fillColor=colors.HexColor(SEV[sev]), strokeColor=None))
                    y += seg
    d.add(String(0, 0, str(tl["start"]), fontSize=7, fillColor=MUTED))
    d.add(String(w, 0, str(tl["end"]), fontSize=7, fillColor=MUTED, textAnchor="end"))
    return d


def _table(rows, widths, head=True):
    t = Table(rows, colWidths=widths, repeatRows=1 if head else 0, hAlign="LEFT")
    style = [("FONTSIZE", (0, 0), (-1, -1), 8.5), ("TEXTCOLOR", (0, 0), (-1, -1), INK),
             ("GRID", (0, 0), (-1, -1), 0.4, LINE), ("VALIGN", (0, 0), (-1, -1), "MIDDLE"),
             ("TOPPADDING", (0, 0), (-1, -1), 3), ("BOTTOMPADDING", (0, 0), (-1, -1), 3)]
    if head:
        style += [("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#e9eef8")), ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold")]
    t.setStyle(TableStyle(style))
    return t


def _footer(canvas, doc):
    canvas.saveState()
    canvas.setFont("Helvetica", 7.5)
    canvas.setFillColor(MUTED)
    canvas.drawString(18 * mm, 10 * mm, f"CYBERHAWK v{__version__} · model predictions, verify in your logs before acting")
    canvas.drawRightString(A4[0] - 18 * mm, 10 * mm, f"Page {doc.page}")
    canvas.restoreState()


def build_pdf(scan):
    s, incidents = scan["summary"], scan["incidents"]
    out = io.BytesIO()
    doc = SimpleDocTemplate(out, pagesize=A4, leftMargin=18 * mm, rightMargin=18 * mm, topMargin=16 * mm,
                            bottomMargin=18 * mm, title=f"CYBERHAWK scan #{scan['id']}", author="CYBERHAWK")
    story = [p("CYBERHAWK", H1), p("Incident report", ParagraphStyle("t", parent=BODY, fontSize=13, textColor=MUTED)),
             Spacer(1, 4), p(f"Scan #{scan['id']} · {scan['name']} · {scan.get('created', '')} (UTC)", SMALL), Spacer(1, 8)]

    counts = {k: sum(1 for i in incidents if i["severity"] == k) for k in SEV}
    story.append(_table([["Flows analysed", "Suspicious flows", "Incidents", "Critical", "High"],
                         [f"{s['flows']:,}", f"{s['alerts']:,}", f"{s['incidents']:,}", counts["Critical"], counts["High"]]],
                        [34 * mm] * 5))
    if s.get("incidents_kept"):
        story.append(p(f"Only the {s['incidents_kept']:,} highest-priority of {s['incidents']:,} incidents are kept in this "
                       "scan, so the severity counts above cover those.", SMALL))

    story += [*h2("Activity over time"), _timeline(scan["timeline"]),
              p("Each bar is a time slice; colour shows the highest severity of the incidents in it "
                "(red critical, orange high, yellow medium, green low).", SMALL)]

    hit = [t for t in scan["tactics"] if t["incidents"]]
    if hit:
        story += [*h2("Attack stages seen (MITRE ATT&CK)"),
                  _table([["Stage", "Incidents", "Flows"]] + [[t["name"], t["incidents"], f"{t['flows']:,}"] for t in hit],
                         [90 * mm, 30 * mm, 30 * mm])]

    if not incidents:
        story += [*h2("Result"), p("No incidents were found. That does not prove the network is clean: the model only "
                                      "recognises the attack types it was trained on, plus statistical oddities.")]
    else:
        story += [*h2("Incidents")]
        rows = [["#", "Severity", "Threat", "Source", "Flows", "Risk", "Status"]]
        for i in incidents[:60]:
            rows.append([i["id"], i["severity"], i["name"], i["source"], i["flows"], i["risk"], i["status"]])
        t = _table(rows, [9 * mm, 19 * mm, 48 * mm, 34 * mm, 14 * mm, 12 * mm, 22 * mm])
        t.setStyle(TableStyle([("TEXTCOLOR", (1, r), (1, r), colors.HexColor(SEV[incidents[r - 1]["severity"]]))
                               for r in range(1, len(rows))] + [("FONTNAME", (1, 1), (1, -1), "Helvetica-Bold")]))
        story.append(t)
        if len(incidents) > 60:
            story.append(p(f"{len(incidents) - 60} more incidents are in the dashboard and its CSV export.", SMALL))

        story.extend(h2(f"Top {min(MAX_DETAILED, len(incidents))} incidents in detail"))
        for inc in incidents[:MAX_DETAILED]:
            info = THREATS[inc["type"]]
            block = [p(f"#{inc['id']} {inc['name']} · {inc['severity']}", H3),
                     p(f"Source {inc['source']} sent {inc['flows']} suspicious flow(s) to {', '.join(inc['targets'])} "
                       f"over {inc['ports']} port(s). Seen {str(inc['first_seen'])[:19]} to {str(inc['last_seen'])[:19]}. "
                       f"Risk {inc['risk']}/100. Status: {inc['status']}."),
                     p(f"What it means: {info['meaning']}"), p(f"MITRE ATT&CK: {inc['mitre']}", SMALL)]
            if inc.get("evidence"):
                block.append(p("Why it was flagged (strongest example flow): " + "; ".join(
                    f"{e['feature']} {e['value']:g} (normal {e['normal']:g})" for e in inc["evidence"])))
            block.append(p("Suggested actions: " + "; ".join(f"({n}) {a}" for n, a in enumerate(info["actions"], 1)) + "."))
            story.append(KeepTogether(block))

    story += [Spacer(1, 10), *h2("About this report"),
              p("Findings are predictions from a machine-learning model, not proof of an attack. Benchmark scores in the "
                "README come from a lab dataset and a synthetic one; real networks differ. Confirm every incident in "
                "your own logs before acting.", SMALL)]
    doc.build(story, onFirstPage=_footer, onLaterPages=_footer)
    return out.getvalue()
