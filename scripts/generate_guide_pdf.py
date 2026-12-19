#!/usr/bin/env python3
"""
NexusThreatNet v3.0.0 - Plain-English User & Executive Guide Generator
Generates an illustrated, non-technical PDF guide with vector architecture diagrams,
real dual-node live UI screenshots, and a complete tab-by-tab / button-by-button manual.
Output: docs/NexusThreatNet_User_Guide.pdf
"""

import os
import sys
from xml.sax.saxutils import escape

from reportlab.graphics.shapes import Drawing, Line, Polygon, Rect, String
from reportlab.lib import colors
from reportlab.lib.enums import TA_CENTER, TA_LEFT
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
from reportlab.lib.units import mm
from reportlab.pdfgen import canvas
from reportlab.platypus import (
    HRFlowable,
    Image as RLImage,
    KeepTogether,
    PageBreak,
    Paragraph,
    SimpleDocTemplate,
    Spacer,
    Table,
    TableStyle,
)

# Color Palette - Restraint, Authority, Readability
NAVY = colors.HexColor("#0F172A")
NAVY_MID = colors.HexColor("#1E293B")
STEEL = colors.HexColor("#0369A1")
STEEL_SOFT = colors.HexColor("#F0F9FF")
EMERALD = colors.HexColor("#047857")
EMERALD_SOFT = colors.HexColor("#ECFDF5")
AMBER = colors.HexColor("#B45309")
AMBER_SOFT = colors.HexColor("#FFFBEB")
SLATE_BG = colors.HexColor("#F8FAFC")
SLATE_LINE = colors.HexColor("#CBD5E1")
TEXT_MAIN = colors.HexColor("#1E293B")
TEXT_MUTED = colors.HexColor("#475569")
INDIGO = colors.HexColor("#3730A3")
INDIGO_SOFT = colors.HexColor("#EEF2FF")
WHITE = colors.white

USABLE_W = 178 * mm  # A4 210mm - 2*16mm margins
DEFAULT_ASSETS_DIR = (
    r"C:\Users\Ayush\.gemini\antigravity\brain\729ecd66-56e0-4959-8c81-b6e7d764b9f3\scratch\pdf_assets"
)


class NumberedCanvas(canvas.Canvas):
    """Adds clean running header and Page X of Y footer."""

    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self._saved_page_states = []

    def showPage(self):
        self._saved_page_states.append(dict(self.__dict__))
        self._startPage()

    def save(self):
        num_pages = len(self._saved_page_states)
        for state in self._saved_page_states:
            self.__dict__.update(state)
            self._draw_chrome(num_pages)
            super().showPage()
        super().save()

    def _draw_chrome(self, page_count):
        width, height = A4
        pnum = self._pageNumber
        self.saveState()
        if pnum == 1:
            self.setFont("Helvetica", 8)
            self.setFillColor(TEXT_MUTED)
            self.drawCentredString(
                width / 2.0,
                11 * mm,
                f"NexusThreatNet v3.0.0  |  Plain-English User & Executive Guide  |  Page 1 of {page_count}",
            )
            self.restoreState()
            return

        self.setStrokeColor(SLATE_LINE)
        self.setLineWidth(0.55)
        self.line(16 * mm, height - 13 * mm, width - 16 * mm, height - 13 * mm)
        self.setFont("Helvetica-Bold", 8)
        self.setFillColor(NAVY_MID)
        self.drawString(16 * mm, height - 10.8 * mm, "NexusThreatNet v3.0.0 - User & Executive Guide")
        self.setFont("Helvetica", 8)
        self.setFillColor(STEEL)
        self.drawRightString(width - 16 * mm, height - 10.8 * mm, "Zero-Knowledge Threat Intelligence")

        self.line(16 * mm, 14 * mm, width - 16 * mm, 14 * mm)
        self.setFont("Helvetica", 8)
        self.setFillColor(TEXT_MUTED)
        self.drawString(16 * mm, 9.5 * mm, "English Edition  |  Apache License 2.0  |  11/11 Automated Suites Passing")
        self.drawRightString(width - 16 * mm, 9.5 * mm, f"Page {pnum} of {page_count}")
        self.restoreState()


def build_styles():
    base = getSampleStyleSheet()
    return {
        "hero_kicker": ParagraphStyle(
            "hero_kicker", parent=base["Normal"], fontName="Helvetica-Bold",
            fontSize=8.5, leading=11, textColor=colors.HexColor("#BAE6FD"), spaceAfter=5,
        ),
        "hero_title": ParagraphStyle(
            "hero_title", parent=base["Title"], fontName="Helvetica-Bold",
            fontSize=24, leading=29, textColor=WHITE, alignment=TA_LEFT, spaceAfter=6,
        ),
        "hero_sub": ParagraphStyle(
            "hero_sub", parent=base["Normal"], fontName="Helvetica",
            fontSize=10.8, leading=15, textColor=colors.HexColor("#E2E8F0"), spaceAfter=2,
        ),
        "h1": ParagraphStyle(
            "h1", parent=base["Heading1"], fontName="Helvetica-Bold",
            fontSize=14.5, leading=19, textColor=NAVY, spaceBefore=8, spaceAfter=4,
        ),
        "h2": ParagraphStyle(
            "h2", parent=base["Heading2"], fontName="Helvetica-Bold",
            fontSize=11, leading=14.5, textColor=STEEL, spaceBefore=8, spaceAfter=3.5,
        ),
        "body": ParagraphStyle(
            "body", parent=base["Normal"], fontName="Helvetica",
            fontSize=9.2, leading=13.5, textColor=TEXT_MAIN, spaceAfter=4.5,
        ),
        "th": ParagraphStyle(
            "th", parent=base["Normal"], fontName="Helvetica-Bold",
            fontSize=8.2, leading=11, textColor=WHITE,
        ),
        "td": ParagraphStyle(
            "td", parent=base["Normal"], fontName="Helvetica",
            fontSize=8.1, leading=11.3, textColor=TEXT_MAIN,
        ),
        "td_bold": ParagraphStyle(
            "td_bold", parent=base["Normal"], fontName="Helvetica-Bold",
            fontSize=8.1, leading=11.3, textColor=NAVY,
        ),
        "td_code": ParagraphStyle(
            "td_code", parent=base["Normal"], fontName="Courier-Bold",
            fontSize=7.5, leading=10.3, textColor=INDIGO,
        ),
        "callout_title": ParagraphStyle(
            "callout_title", parent=base["Normal"], fontName="Helvetica-Bold",
            fontSize=9.2, leading=12.5, textColor=NAVY, spaceAfter=2.5,
        ),
        "callout_body": ParagraphStyle(
            "callout_body", parent=base["Normal"], fontName="Helvetica",
            fontSize=8.7, leading=12.6, textColor=TEXT_MAIN,
        ),
        "kpi_num": ParagraphStyle(
            "kpi_num", parent=base["Normal"], fontName="Helvetica-Bold",
            fontSize=14, leading=17, textColor=STEEL, alignment=TA_CENTER,
        ),
        "kpi_lbl": ParagraphStyle(
            "kpi_lbl", parent=base["Normal"], fontName="Helvetica",
            fontSize=7.8, leading=10, textColor=TEXT_MUTED, alignment=TA_CENTER,
        ),
        "tab_title": ParagraphStyle(
            "tab_title", parent=base["Normal"], fontName="Helvetica-Bold",
            fontSize=9.8, leading=13, textColor=WHITE,
        ),
        "tab_sub": ParagraphStyle(
            "tab_sub", parent=base["Normal"], fontName="Helvetica",
            fontSize=8.2, leading=11, textColor=colors.HexColor("#BAE6FD"),
        ),
        "fig_cap": ParagraphStyle(
            "fig_cap", parent=base["Normal"], fontName="Helvetica-Oblique",
            fontSize=8.0, leading=11, textColor=TEXT_MUTED, alignment=TA_CENTER,
            spaceBefore=3, spaceAfter=8,
        ),
    }


def make_callout(title, body_html, accent=STEEL, bg=STEEL_SOFT, styles=None):
    tbl = Table(
        [[[Paragraph(title, styles["callout_title"]), Paragraph(body_html, styles["callout_body"])]]],
        colWidths=[USABLE_W],
    )
    tbl.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (-1, -1), bg),
        ("LINEBEFORE", (0, 0), (0, -1), 4, accent),
        ("BOX", (0, 0), (-1, -1), 0.5, SLATE_LINE),
        ("TOPPADDING", (0, 0), (-1, -1), 7.5),
        ("BOTTOMPADDING", (0, 0), (-1, -1), 7.5),
        ("LEFTPADDING", (0, 0), (-1, -1), 10),
        ("RIGHTPADDING", (0, 0), (-1, -1), 10),
    ]))
    return tbl


def make_table(headers, rows, col_widths, styles, header_bg=NAVY):
    data = [[Paragraph(h, styles["th"]) for h in headers]]
    for row in rows:
        data.append([
            cell if isinstance(cell, Paragraph)
            else Paragraph(str(cell), styles["td_bold"] if idx == 0 else styles["td"])
            for idx, cell in enumerate(row)
        ])
    tbl = Table(data, colWidths=col_widths, repeatRows=1)
    tbl.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (-1, 0), header_bg),
        ("ROWBACKGROUNDS", (0, 1), (-1, -1), [WHITE, SLATE_BG]),
        ("GRID", (0, 0), (-1, -1), 0.45, SLATE_LINE),
        ("VALIGN", (0, 0), (-1, -1), "TOP"),
        ("TOPPADDING", (0, 0), (-1, -1), 4.8),
        ("BOTTOMPADDING", (0, 0), (-1, -1), 4.8),
        ("LEFTPADDING", (0, 0), (-1, -1), 6),
        ("RIGHTPADDING", (0, 0), (-1, -1), 6),
    ]))
    return tbl


def make_section(label, title, subtitle, styles):
    return [
        Paragraph(f"<font color='#0369A1'>{escape(label)}.</font> {escape(title)}", styles["h1"]),
        Paragraph(f"<i>{escape(subtitle)}</i>", styles["callout_body"]),
        HRFlowable(width="100%", thickness=1.1, color=STEEL, spaceBefore=2, spaceAfter=6),
    ]


# ---------------------------------------------------------------------------
# Vector Diagrams (ReportLab Drawing)
# ---------------------------------------------------------------------------
def _arrow(d, x1, y1, x2, y2, color=STEEL, width=1.6):
    d.add(Line(x1, y1, x2, y2, strokeColor=color, strokeWidth=width))
    # Right-pointing arrowhead
    if x2 > x1:
        d.add(Polygon([x2, y2, x2 - 6, y2 + 3.5, x2 - 6, y2 - 3.5], fillColor=color, strokeColor=color))
    elif x2 < x1:
        d.add(Polygon([x2, y2, x2 + 6, y2 + 3.5, x2 + 6, y2 - 3.5], fillColor=color, strokeColor=color))
    elif y2 < y1:
        d.add(Polygon([x2, y2, x2 - 3.5, y2 + 6, x2 + 3.5, y2 + 6], fillColor=color, strokeColor=color))


def diagram_zk_concept():
    """Diagram 1: Private Bank A -> Sealed Groth16 ZK Proof -> Banks B, C, D."""
    w, h = 504, 152
    d = Drawing(w, h)
    # Background panel
    d.add(Rect(0, 0, w, h, rx=6, ry=6, fillColor=SLATE_BG, strokeColor=SLATE_LINE, strokeWidth=0.7))

    # Left: Bank A Private Enclave
    d.add(Rect(14, 24, 138, 108, rx=6, ry=6, fillColor=NAVY, strokeColor=STEEL, strokeWidth=1.4))
    d.add(String(83, 114, "BANK A (PRIVATE)", textAnchor="middle", fontName="Helvetica-Bold", fontSize=9, fillColor=WHITE))
    d.add(Rect(24, 36, 118, 66, rx=4, ry=4, fillColor=colors.HexColor("#1E293B"), strokeColor=colors.HexColor("#475569"), strokeWidth=0.7))
    d.add(String(83, 86, "KEPT SECRET INSIDE:", textAnchor="middle", fontName="Helvetica-Bold", fontSize=7, fillColor=colors.HexColor("#FCD34D")))
    d.add(String(83, 72, "- Bank name & branch", textAnchor="middle", fontName="Helvetica", fontSize=7.2, fillColor=WHITE))
    d.add(String(83, 59, "- Secret org key (sk)", textAnchor="middle", fontName="Helvetica", fontSize=7.2, fillColor=WHITE))
    d.add(String(83, 46, "- Internal IPs & logs", textAnchor="middle", fontName="Helvetica", fontSize=7.2, fillColor=WHITE))

    # Center: Sealed Math Envelope (Groth16 Proof)
    _arrow(d, 154, 78, 186, 78, color=STEEL, width=2)
    d.add(Rect(189, 34, 128, 88, rx=6, ry=6, fillColor=STEEL_SOFT, strokeColor=STEEL, strokeWidth=1.6))
    d.add(String(253, 104, "SEALED ZK PROOF", textAnchor="middle", fontName="Helvetica-Bold", fontSize=8.5, fillColor=NAVY))
    d.add(String(253, 90, "(Groth16 on BN128)", textAnchor="middle", fontName="Helvetica", fontSize=7, fillColor=STEEL))
    d.add(String(253, 73, "SENT ON NETWORK:", textAnchor="middle", fontName="Helvetica-Bold", fontSize=6.8, fillColor=EMERALD))
    d.add(String(253, 60, "1. Valid member proof", textAnchor="middle", fontName="Helvetica", fontSize=7.1, fillColor=TEXT_MAIN))
    d.add(String(253, 48, "2. Anti-spam nullifier", textAnchor="middle", fontName="Helvetica", fontSize=7.1, fillColor=TEXT_MAIN))
    d.add(String(253, 37, "3. Threat type & sev.", textAnchor="middle", fontName="Helvetica", fontSize=7.1, fillColor=TEXT_MAIN))

    # Right: Peer Banks B, C, D
    _arrow(d, 319, 98, 353, 114, color=EMERALD, width=1.6)
    _arrow(d, 319, 78, 353, 78, color=EMERALD, width=1.6)
    _arrow(d, 319, 58, 353, 42, color=EMERALD, width=1.6)

    for idx, (lbl, y) in enumerate([("BANK B VERIFIES", 98), ("BANK C VERIFIES", 62), ("BANK D VERIFIES", 26)]):
        d.add(Rect(356, y, 134, 30, rx=4, ry=4, fillColor=EMERALD_SOFT, strokeColor=EMERALD, strokeWidth=1.1))
        d.add(String(423, y + 17, lbl, textAnchor="middle", fontName="Helvetica-Bold", fontSize=7.6, fillColor=NAVY))
        d.add(String(423, y + 6, "Math OK | Sender Hidden", textAnchor="middle", fontName="Helvetica", fontSize=6.6, fillColor=EMERALD))

    # Bottom caption line inside diagram
    d.add(String(252, 9, "Result: All peers trust the alert and block the attack immediately without learning who was breached.",
                 textAnchor="middle", fontName="Helvetica-Oblique", fontSize=7.2, fillColor=TEXT_MUTED))
    return d


def diagram_six_step_flow():
    """Diagram 2: 6-stage horizontal lifecycle pipeline."""
    w, h = 504, 108
    d = Drawing(w, h)
    d.add(Rect(0, 0, w, h, rx=6, ry=6, fillColor=SLATE_BG, strokeColor=SLATE_LINE, strokeWidth=0.7))

    steps = [
        ("1. DETECT", "Sensor, Canary,\nFile, or Analyst", NAVY),
        ("2. PROVE", "Local Groth16\nZK Witness", STEEL),
        ("3. SIGN", "Ed25519 P2P &\nML-DSA-87 Seal", INDIGO),
        ("4. VERIFY", "Root, Nullifier\n& Math Check", EMERALD),
        ("5. DEFEND", "SIEM Rules &\nSOAR Playbook", AMBER),
        ("6. AUDIT", "SHA-256 Chain\n& 3-of-5 MPC", NAVY_MID),
    ]
    box_w = 68
    gap = 13
    start_x = 15
    y = 28
    bh = 58

    for i, (head, desc, clr) in enumerate(steps):
        x = start_x + i * (box_w + gap)
        d.add(Rect(x, y, box_w, bh, rx=5, ry=5, fillColor=WHITE, strokeColor=clr, strokeWidth=1.3))
        d.add(Rect(x, y + bh - 18, box_w, 18, rx=4, ry=4, fillColor=clr, strokeColor=clr, strokeWidth=0.5))
        d.add(String(x + box_w / 2, y + bh - 12.5, head, textAnchor="middle", fontName="Helvetica-Bold", fontSize=7.0, fillColor=WHITE))
        lines = desc.split("\n")
        d.add(String(x + box_w / 2, y + 23, lines[0], textAnchor="middle", fontName="Helvetica", fontSize=6.8, fillColor=TEXT_MAIN))
        d.add(String(x + box_w / 2, y + 12, lines[1], textAnchor="middle", fontName="Helvetica", fontSize=6.8, fillColor=TEXT_MUTED))
        if i < len(steps) - 1:
            _arrow(d, x + box_w + 1, y + bh / 2, x + box_w + gap - 1, y + bh / 2, color=STEEL, width=1.3)

    d.add(String(252, 10, "End-to-end pipeline: raw private data stays in Step 1-2; verified math proofs travel across Step 3-6.",
                 textAnchor="middle", fontName="Helvetica-Oblique", fontSize=7.2, fillColor=TEXT_MUTED))
    return d


def diagram_four_layers():
    """Diagram 3: 4-Layer Security Defense Stack."""
    w, h = 504, 126
    d = Drawing(w, h)
    d.add(Rect(0, 0, w, h, rx=6, ry=6, fillColor=SLATE_BG, strokeColor=SLATE_LINE, strokeWidth=0.7))

    layers = [
        ("LAYER 4 - GOVERNANCE", "3-of-5 Threshold MPC Voting, Consortium Root Updates, Reputation Slashing", NAVY),
        ("LAYER 3 - CRYPTO & CUSTODY", "Ed25519 Signed P2P, NIST FIPS 204 ML-DSA-87 Seals, AES-256-GCM Encrypted Vault", INDIGO),
        ("LAYER 2 - ZERO-KNOWLEDGE", "5 Compiled Groth16 Circuits (BN128), Poseidon Merkle Trees, Nullifier Replay Guard", STEEL),
        ("LAYER 1 - ACCESS & AUDIT", "RBAC API Keys (90-Day TTL, Rotate), OIDC RS256 JWT, SHA-256 Hash-Chained Audit Log", EMERALD),
    ]
    y = 92
    for title, detail, clr in layers:
        d.add(Rect(16, y, 148, 22, rx=3, ry=3, fillColor=clr, strokeColor=clr, strokeWidth=0.5))
        d.add(String(90, y + 7.5, title, textAnchor="middle", fontName="Helvetica-Bold", fontSize=7.1, fillColor=WHITE))
        d.add(Rect(168, y, 320, 22, rx=3, ry=3, fillColor=WHITE, strokeColor=SLATE_LINE, strokeWidth=0.6))
        d.add(String(178, y + 7.5, detail, textAnchor="start", fontName="Helvetica", fontSize=7.4, fillColor=TEXT_MAIN))
        y -= 26
    return d


def make_figure(img_path, caption_text, styles, width_mm=174):
    """Places a real UI screenshot inside a clean border with a numbered caption."""
    if not os.path.exists(img_path):
        return Paragraph(f"[Image missing: {escape(img_path)}]", styles["callout_body"])
    from PIL import Image as PILImage
    with PILImage.open(img_path) as im:
        iw, ih = im.size
    target_w = width_mm * mm
    target_h = target_w * (ih / float(iw))
    rl_img = RLImage(img_path, width=target_w, height=target_h)
    frame = Table([[rl_img]], colWidths=[target_w + 2 * mm])
    frame.setStyle(TableStyle([
        ("BOX", (0, 0), (-1, -1), 0.7, SLATE_LINE),
        ("BACKGROUND", (0, 0), (-1, -1), NAVY),
        ("TOPPADDING", (0, 0), (-1, -1), 1 * mm),
        ("BOTTOMPADDING", (0, 0), (-1, -1), 1 * mm),
        ("LEFTPADDING", (0, 0), (-1, -1), 1 * mm),
        ("RIGHTPADDING", (0, 0), (-1, -1), 1 * mm),
    ]))
    return KeepTogether([frame, Paragraph(caption_text, styles["fig_cap"])])


def add_tab_block(story, tab_num, name, panel_title, summary, rows, styles):
    banner = Table(
        [[[
            Paragraph(f"TAB {tab_num}: {escape(name)}  --  {escape(panel_title)}", styles["tab_title"]),
            Paragraph(summary, styles["tab_sub"]),
        ]]],
        colWidths=[USABLE_W],
    )
    banner.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (-1, -1), NAVY_MID),
        ("LINEBEFORE", (0, 0), (0, -1), 4, STEEL),
        ("TOPPADDING", (0, 0), (-1, -1), 5.5),
        ("BOTTOMPADDING", (0, 0), (-1, -1), 5.5),
        ("LEFTPADDING", (0, 0), (-1, -1), 9),
        ("RIGHTPADDING", (0, 0), (-1, -1), 9),
    ]))

    trows = [[
        Paragraph("Button / Input / Element", styles["th"]),
        Paragraph("Control", styles["th"]),
        Paragraph("What It Does (Plain English)", styles["th"]),
    ]]
    for ctrl, ctype, desc in rows:
        trows.append([
            Paragraph(f"<b>{escape(ctrl)}</b>", styles["td_bold"]),
            Paragraph(escape(ctype), styles["td_code"]),
            Paragraph(desc, styles["td"]),
        ])
    tbl = Table(trows, colWidths=[46 * mm, 24 * mm, 108 * mm], repeatRows=1)
    tbl.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (-1, 0), STEEL),
        ("ROWBACKGROUNDS", (0, 1), (-1, -1), [WHITE, SLATE_BG]),
        ("GRID", (0, 0), (-1, -1), 0.45, SLATE_LINE),
        ("VALIGN", (0, 0), (-1, -1), "TOP"),
        ("TOPPADDING", (0, 0), (-1, -1), 4.0),
        ("BOTTOMPADDING", (0, 0), (-1, -1), 4.0),
        ("LEFTPADDING", (0, 0), (-1, -1), 5.5),
        ("RIGHTPADDING", (0, 0), (-1, -1), 5.5),
    ]))
    story.append(KeepTogether([banner, tbl, Spacer(1, 6)]))


def create_english_guide_pdf(output_path, assets_dir):
    styles = build_styles()
    doc = SimpleDocTemplate(
        output_path,
        pagesize=A4,
        leftMargin=16 * mm,
        rightMargin=16 * mm,
        topMargin=18 * mm,
        bottomMargin=18 * mm,
        title="NexusThreatNet v3.0.0 - Plain-English User & Executive Guide",
        author="Aayushchejara",
    )

    story = []

    # =====================================================================
    # PAGE 1: COVER PAGE
    # =====================================================================
    hero = Table([[[
        Paragraph("PRIVACY-PRESERVING CYBER THREAT INTELLIGENCE  |  VERSION 3.0.0", styles["hero_kicker"]),
        Paragraph("NexusThreatNet User &amp; Executive Guide", styles["hero_title"]),
        Paragraph(
            "A plain-English illustrated briefing explaining what NexusThreatNet is, why banks and organizations need it, how it works step by step, real live dual-node screenshots, and what every button does.",
            styles["hero_sub"],
        ),
    ]]], colWidths=[USABLE_W])
    hero.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (-1, -1), NAVY),
        ("LINEABOVE", (0, 0), (-1, 0), 4, STEEL),
        ("LINEBELOW", (0, -1), (-1, -1), 4, EMERALD),
        ("TOPPADDING", (0, 0), (-1, -1), 20),
        ("BOTTOMPADDING", (0, 0), (-1, -1), 20),
        ("LEFTPADDING", (0, 0), (-1, -1), 16),
        ("RIGHTPADDING", (0, 0), (-1, -1), 16),
    ]))
    story.append(hero)
    story.append(Spacer(1, 10))

    kpi = Table([[
        [Paragraph("5 Circuits", styles["kpi_num"]), Paragraph("Compiled Groth16 ZK Proofs", styles["kpi_lbl"])],
        [Paragraph("12 Tabs", styles["kpi_num"]), Paragraph("SOC Command Center UI", styles["kpi_lbl"])],
        [Paragraph("ML-DSA-87", styles["kpi_num"]), Paragraph("NIST FIPS 204 Attestation", styles["kpi_lbl"])],
        [Paragraph("11 / 11", styles["kpi_num"]), Paragraph("Automated Test Suites Passing", styles["kpi_lbl"])],
    ]], colWidths=[44.5 * mm] * 4)
    kpi.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (-1, -1), SLATE_BG),
        ("BOX", (0, 0), (-1, -1), 0.7, SLATE_LINE),
        ("INNERGRID", (0, 0), (-1, -1), 0.7, SLATE_LINE),
        ("TOPPADDING", (0, 0), (-1, -1), 9),
        ("BOTTOMPADDING", (0, 0), (-1, -1), 9),
    ]))
    story.append(kpi)
    story.append(Spacer(1, 10))

    story.append(make_callout(
        "ONE-MINUTE SUMMARY",
        "When a bank, hospital, or company gets attacked online, staying silent helps the attacker hit the next organization with the exact same trick. Yet sharing raw alert details can expose the victim's name, internal servers, or customer panic.<br/><br/>"
        "<b>NexusThreatNet solves this trade-off with mathematics.</b> It lets trusted organizations prove an attack warning is real and comes from an approved member -- while keeping the sender's identity, secret keys, and internal network details locked inside their own machine.",
        accent=EMERALD, bg=EMERALD_SOFT, styles=styles,
    ))
    story.append(Spacer(1, 10))

    story.append(Paragraph("Reading Map (Contents)", styles["h2"]))
    toc_rows = [
        ["Section 1", "What Is NexusThreatNet?", "Executives &amp; Board", "Plain-language overview, sealed-envelope diagram, and MISP/ISAC comparison."],
        ["Section 2", "Why Organizations Need It", "Risk, Legal &amp; CISO", "Five real-world scenarios across banks, regulators, healthcare, and software teams."],
        ["Section 3", "How It Works Step by Step", "Operations &amp; Management", "Visual 6-stage defense flow and 4-layer security architecture diagrams."],
        ["Section 4", "Live Walkthrough (Screenshots)", "Everyone", "Actual side-by-side Bank Alpha to Bank Beta demo captures with explanations."],
        ["Section 5", "What Is Built Inside", "Technical Reviewers", "All 5 Circom circuits (exact R1CS counts), modules, and honest scope table."],
        ["Section 6", "Dashboard Button Manual", "All Operators", "Every header badge, all 12 tabs, input boxes, and buttons explained simply."],
        ["Section 7", "Running, Deploying &amp; CLI", "IT &amp; DevOps", "1-click Windows launchers, 2-node demo, Docker TLS deploy, and CLI commands."],
        ["Section 8", "Verification &amp; Security Notes", "Auditors &amp; Security", "Test suite results, dependency audit notes, caveats, and 5-minute demo script."],
    ]
    story.append(make_table(
        ["Section", "Title", "Best For", "What You Will Learn"],
        toc_rows, [21 * mm, 46 * mm, 33 * mm, 78 * mm], styles,
    ))
    story.append(Spacer(1, 10))

    story.append(make_callout(
        "IMPORTANT HONESTY &amp; SCOPE NOTICE",
        "This guide documents an engineering prototype and reference architecture (Apache License 2.0). All five Groth16 circuits, Ed25519 P2P gossip, ML-DSA-87 attestations, RBAC, hash-chained audit logs, TAXII 2.1/STIX 2.1 endpoints, static binary analyzer, and the 12-tab UI run locally out of the box. Production deployments must replace the single-contributor dev trusted setup (<b>pot14_final.ptau</b>) with a multi-party ceremony, attach hardware HSM/KMS custody, and complete an independent external security audit.",
        accent=AMBER, bg=AMBER_SOFT, styles=styles,
    ))
    story.append(PageBreak())

    # =====================================================================
    # PAGE 2: SECTION 1 - WHAT IS IT? + DIAGRAM 1
    # =====================================================================
    story.extend(make_section(
        "SECTION 1",
        "What Is NexusThreatNet?",
        "Helping defenders warn each other immediately without exposing who was hit",
        styles,
    ))
    story.append(Paragraph(
        "Imagine ten banks in the same city. Late at night, a thief tests a new way to pick a lock at <b>Bank A</b>. Bank A catches the attempt. "
        "Normally, Bank A faces a painful choice: if it publicly announces <i>\"We were targeted,\"</i> customers may panic, competitors may exploit the news, "
        "and legal teams worry about premature disclosure. If Bank A stays quiet, the same thief breaks into <b>Bank B, Bank C, and Bank D</b> the very next day.",
        styles["body"],
    ))
    story.append(Paragraph(
        "Security teams call this the <b>Cooperation vs. Secrecy Problem</b>. NexusThreatNet uses a mathematical tool called a <b>Zero-Knowledge Proof (Groth16 zk-SNARK)</b> "
        "to break that deadlock: Bank A keeps all sensitive secrets locked inside its own server and broadcasts only a tiny, verifiable math proof.",
        styles["body"],
    ))
    story.append(Spacer(1, 4))
    story.append(diagram_zk_concept())
    story.append(Paragraph(
        "Diagram 1: Zero-knowledge threat sharing. Bank A proves consortium membership mathematically without sending its name, key, or internal logs.",
        styles["fig_cap"],
    ))

    story.append(make_callout(
        "THE SEALED-ENVELOPE ANALOGY (NO MATH BACKGROUND NEEDED)",
        "1. <b>Secret stays home:</b> Bank A puts its bank name, secret key, branch server ID, and raw internal logs inside a locked vault on its own computer.<br/>"
        "2. <b>Math seal is created:</b> NexusThreatNet produces a short cryptographic seal (Groth16 proof) plus an anti-duplicate ticket (called a <i>nullifier</i>) and the threat severity/category.<br/>"
        "3. <b>Peers verify blindly:</b> Banks B, C, and D check the math seal automatically. They are 100% sure an approved consortium member sent a genuine alert -- yet nobody learns which bank sent it.",
        accent=STEEL, bg=STEEL_SOFT, styles=styles,
    ))
    story.append(Spacer(1, 6))

    story.append(Paragraph("How It Compares With Traditional Threat Sharing", styles["h2"]))
    cmp_rows = [
        ["Sender Identity", "Account or organization name visible to central clearinghouse", "Groth16 Merkle proof verifies membership without disclosing identity"],
        ["Spam / Replay Defense", "Manual account quotas and moderator review", "Deterministic Poseidon nullifier rejects duplicate reports mathematically"],
        ["Suspicious File/IP Check", "Lookup server sees every indicator an analyst searches", "Blind IOC circuit checks match privately inside the witness"],
        ["Patch Compliance Proof", "Requires sharing host lists, IP scans, or agent exports", "Fleet patch circuit proves compliance receipts without hostnames or IPs"],
        ["Future Quantum Risk", "Classical signatures only", "Adds Node 24 / OpenSSL 3.5+ NIST FIPS 204 ML-DSA-87 block seals"],
        ["Operational Output", "Often manual ticketing after reading a feed", "Built-in TAXII 2.1, Sigma, Suricata, YARA-L, Splunk, KQL, and SOAR rules"],
    ]
    story.append(make_table(["Dimension", "Policy-Based Sharing (MISP / ISACs / TLP 2.0)", "NexusThreatNet Layer"], cmp_rows, [36 * mm, 66 * mm, 76 * mm], styles))

    story.append(PageBreak())

    # =====================================================================
    # PAGE 3: SECTION 2 (USE CASES) + SECTION 3 (FLOW & 4-LAYER DIAGRAMS)
    # =====================================================================
    story.extend(make_section(
        "SECTION 2",
        "Why Banks, Companies, and Hospitals Need It",
        "Five practical situations where verifiable privacy protects both business reputation and infrastructure",
        styles,
    ))
    uc_rows = [
        ["Banks &amp; Payment Networks", "Zero-day banking trojan or C2 IP",
         "Bank A shares a verified warning anonymously. Partner banks automatically receive Sigma/Splunk rules and local SOAR containment playbooks without exposing Bank A to public breach rumours."],
        ["Compliance &amp; Audit Teams", "SEC Form 8-K, EU DORA/NIS2, RBI checks",
         "Using Circuit 3 (Fleet Patch Attestation), an organization proves patch receipts meet a deadline without handing auditors internal server inventories, hostnames, or IP addresses."],
        ["Cloud &amp; Internal Security", "Stolen API keys or decoy traps",
         "Teams plant fake credentials (honeytokens / canaries). If an intruder touches a decoy, Circuit 4 creates an intrusion proof without exposing the real trap value or victim architecture."],
        ["Bug Bounty Programs", "Unpatched exploit verification",
         "A researcher proves a real vulnerability exists on a target binary hash (Circuit 5) so escrow approval can proceed without exposing raw exploit payloads prematurely."],
        ["Hospitals &amp; Telecom", "Sensitive suspicious indicator lookups",
         "Analysts run a Blind IOC Query (Circuit 1) to confirm whether an observed IP or file hash exists in the known threat cluster without sending the raw search value externally."],
    ]
    story.append(make_table(["Organization / Team", "Real-Life Situation", "How NexusThreatNet Helps"], uc_rows, [38 * mm, 42 * mm, 98 * mm], styles))
    story.append(Spacer(1, 8))

    story.extend(make_section(
        "SECTION 3",
        "How It Works Step by Step",
        "From initial detection to peer verification, automated defense rules, and tamper-evident audit logs",
        styles,
    ))
    story.append(diagram_six_step_flow())
    story.append(Paragraph("Diagram 2: Six-stage lifecycle from private detection to shared verification and governance.", styles["fig_cap"]))

    story.append(Paragraph("Defense-in-Depth: Four Security Layers", styles["h2"]))
    story.append(diagram_four_layers())
    story.append(Paragraph("Diagram 3: Security architecture stack protecting node access, proof privacy, transport integrity, and governance.", styles["fig_cap"]))

    story.append(make_callout(
        "PRACTICAL POSITIONING NOTE",
        "Existing ecosystems such as <b>MISP, OpenCTI, OASIS STIX/TAXII 2.1, TLP 2.0, and sector ISACs</b> already solve legal trust and wide distribution well. NexusThreatNet is designed as a <b>complementary cryptographic layer</b> alongside those workflows -- not an overnight replacement for legal governance or sector clearinghouses.",
        accent=INDIGO, bg=INDIGO_SOFT, styles=styles,
    ))

    story.append(PageBreak())

    # =====================================================================
    # PAGES 4-6: SECTION 4 - REAL LIVE WALKTHROUGH WITH SCREENSHOTS!
    # =====================================================================
    story.extend(make_section(
        "SECTION 4",
        "Real Live Walkthrough: Two Independent Banks",
        "Actual screenshots captured from two separate running nodes (Bank Alpha :4001 and Bank Beta :4002) over P2P WebSockets",
        styles,
    ))
    story.append(Paragraph(
        "In this live test, <b>Bank Alpha</b> (left screen) and <b>Bank Beta</b> (right screen) run as two completely separate processes with separate encrypted vaults and secret keys. They share only public consortium commitments, producing the exact same Merkle root.",
        styles["body"],
    ))

    story.append(make_figure(
        os.path.join(assets_dir, "dual_connected.png"),
        "Figure 1: Both independent nodes logged in side by side. Notice identical MERKLE ROOT values, LIVE SSE status, 5/5 Groth16 circuits ready, ML-DSA-87 active, and 0 threats on both ledgers.",
        styles, width_mm=174,
    ))
    story.append(make_figure(
        os.path.join(assets_dir, "dual_prepare_clean.png"),
        "Figure 2: Side A (Bank Alpha) selects MITRE tactic T10 (Exfiltration), enters suspect IP 185.220.101.47 and campaign label 'SWIFT Payment Trojan C2 Beacon', Severity 5, and prepares to click 'Mint & Commit ZK Proof'.",
        styles, width_mm=174,
    ))

    story.append(PageBreak())

    story.append(make_figure(
        os.path.join(assets_dir, "dual_received_verify.png"),
        "Figure 3: Result without refreshing Side B. Bank Beta automatically receives THT-17DCDDDF over signed Ed25519 P2P gossip (881 ms math verify). Only VERIFIED, Nullifier, and Block hash appear -- Bank Alpha's name is absent from Bank Beta's UI and ledger JSON.",
        styles, width_mm=174,
    ))
    story.append(make_figure(
        os.path.join(assets_dir, "dual_splunk_modal.png"),
        "Figure 4: On Side B (Bank Beta), clicking 'Splunk' opens a ready-to-copy SPL detection query derived from the verified anonymous threat. Identical one-click exports exist for Sigma, Suricata, Chronicle YARA-L, and Sentinel KQL.",
        styles, width_mm=174,
    ))

    story.append(PageBreak())

    story.append(make_figure(
        os.path.join(assets_dir, "dual_soar_containment.png"),
        "Figure 5: Opening Side B's SOAR tab confirms automatic rule generation across four containment subsystems (EDGE_FIREWALL_WAF, EDR_FALCON_DEFENDER, IDENTITY_ACCESS_ZTNA, INCIDENT_DISPATCH) immediately after verifying the incoming P2P proof.",
        styles, width_mm=174,
    ))
    story.append(make_figure(
        os.path.join(assets_dir, "dual_blind_match.png"),
        "Figure 6: Side B runs a private Blind Query on 185.220.101.47. Circuit 1 returns 'MATCH VERIFIED (47ms)' along with a cryptographic attestation hash without transmitting the queried indicator externally.",
        styles, width_mm=174,
    ))

    story.append(PageBreak())

    story.append(make_figure(
        os.path.join(assets_dir, "dual_pqc_audit.png"),
        "Figure 7: Side A displays the NIST FIPS 204 ML-DSA-87 post-quantum attestation keyring (left), while Side B clicks 'Verify Chain' under IAM & Audit to confirm the SHA-256 hash-chained audit trail is intact (right).",
        styles, width_mm=174,
    ))

    # =====================================================================
    # SECTION 5: WHAT IS BUILT INSIDE (EXACT VERIFIED METRICS)
    # =====================================================================
    story.extend(make_section(
        "SECTION 5",
        "What Is Built Inside the System",
        "Compiled Circom Groth16 circuits, core security modules, and honest deployment scope",
        styles,
    ))
    story.append(Paragraph("5.1 Five Compiled Zero-Knowledge Circuits (circuits/*.circom)", styles["h2"]))
    circuit_rows = [
        ["anonymous_reporter", "6 / 24", "6,889 / 6,899", "Proves consortium membership, commits threat, emits anti-replay nullifier"],
        ["blind_ioc_match", "3 / 22", "5,816 / 5,830", "Checks indicator membership in threat cluster without disclosing the query"],
        ["fleet_patch_attestation", "4 / 8", "5,193 / 5,192", "Verifies host patch timestamps against cutoff and auditor nonce"],
        ["honeytoken_deception", "6 / 26", "7,482 / 7,496", "Proves decoy canary breach without leaking credential or org identity"],
        ["exploit_poc_attestation", "7 / 27", "7,291 / 7,298", "Proof-of-Exploit escrow verification without disclosing raw exploit bytes"],
    ]
    story.append(make_table(
        ["Circuit", "Pub / Priv Inputs", "Constraints / Wires", "Plain-English Function"],
        circuit_rows, [40 * mm, 26 * mm, 32 * mm, 80 * mm], styles,
    ))
    story.append(Paragraph("<i>Exact metrics collected from build/*.r1cs via snarkjs r1cs info.</i>", styles["callout_body"]))

    story.append(Paragraph("5.2 Core Platform Modules", styles["h2"]))
    mod_rows = [
        ["core/zk_engine.js, merkle_tree.js", "Groth16 prover/verifier (snarkjs) and depth-10 Poseidon Merkle accumulators (1,024 leaves)."],
        ["p2p/mesh_network.js", "Ed25519-signed WebSocket gossip with timestamp/nonce replay checks and bounded sync."],
        ["core/pqc_hybrid.js", "Native Node.js 24 / OpenSSL 3.5+ NIST FIPS 204 ML-DSA-87 signing and encrypted keyring."],
        ["core/security_manager.js, state_store.js", "RBAC API keys (90-day TTL, rotate, revoke), OIDC RS256 JWT, CSRF, CSP, SHA-256 audit chain."],
        ["core/hsm_enclave.js, mpc_governance.js", "HKDF-SHA256 + AES-256-GCM software keystore, ECDSA seals, 3-of-5 MPC governance voting."],
        ["soar/playbook_runner.js", "4-subsystem playbook generation (WAF, EDR, ZTNA, Dispatch); optional HMAC webhooks."],
        ["ai/threat_analyzer.js, threat_graph.js", "Markov next-stage kill-chain forecasting, attack path tracing, actor correlation."],
        ["agent/active_deception.js, live_sensor.js", "Canary honeytokens, DNS/beacon sniffer, autonomous proof submission pipeline."],
        ["integrations/*", "Static binary analyzer (PE/ELF/Mach-O/PDF/ZIP, 10 MB cap), TAXII 2.1, STIX 2.1, Sigma/SPL/KQL/YARA-L."],
        ["contracts/Verifier.sol, NexusThreatLedger.sol", "Solidity Groth16 verifier and consortium threat ledger smart contracts."],
    ]
    story.append(make_table(["Module Path", "Responsibility"], mod_rows, [62 * mm, 116 * mm], styles))

    story.append(Spacer(1, 6))
    story.append(Paragraph("5.3 Honest Scope: Local Out-of-the-Box vs. External Production Infrastructure", styles["h2"]))
    scope_rows = [
        ["Works Locally Today", "All 5 Groth16 circuits, P2P mesh, ML-DSA-87 signing, RBAC/audit chain, static binary dissector, TAXII 2.1/STIX 2.1 server, Knowledge Graph/MITRE v15, and 12-tab UI."],
        ["Needs External Systems for Production", "Multi-party Powers of Tau ceremony, external third-party ZK/security audit, FIPS 140-3 physical HSM (PKCS#11) or cloud KMS, live WAF/EDR webhooks, external IPFS/object store, Tor/mixnet relay if hiding peer IPs, and EVM chain deployment."],
    ]
    story.append(make_table(["Category", "Details"], scope_rows, [48 * mm, 130 * mm], styles, header_bg=INDIGO))

    story.append(PageBreak())

    # =====================================================================
    # SECTION 6: COMPLETE DASHBOARD BUTTON-BY-BUTTON MANUAL
    # =====================================================================
    story.extend(make_section(
        "SECTION 6",
        "Dashboard Manual: Every Tab, Input, and Button",
        "Plain-English guide to every screen element at http://localhost:4000/",
        styles,
    ))
    story.append(Paragraph("6.0 Top Header, Telemetry Strip, and Executive Metric Cards", styles["h2"]))
    top_rows = [
        ["Sign In Required", "Button", "Opens the login modal. Paste your scoped API key to unlock authenticated actions, live SSE updates, and Terminate Session (logout)."],
        ["IAM &amp; Audit (Header Pill)", "Shortcut", "Jumps straight to Tab 9 (IAM &amp; Audit) to manage API keys and verify the audit log chain."],
        ["Submit Threat Proof / Inspect Binary / PQC Shield", "Hero Buttons", "Quick navigation buttons to Tab 1 (Threats), Tab 7 (Binary Upload), and Tab 11 (PQC Shield)."],
        ["Telemetry Strip (6 Badges)", "Status Bar", "Shows CIRCUITS (5/5 Groth16), MERKLE ROOT (active consortium root), QUANTUM (ML-DSA-87 Active), LEDGER (HASH-CHAIN VALID), STREAM (LIVE SSE / Standby), and FEED (OASIS TAXII 2.1)."],
        ["4 KPI Cards", "Counters", "Verified Proofs (ledger entries), Consortium (enrolled members), Containment (SOAR actions executed), and Posture (ENFORCED)."],
    ]
    story.append(make_table(["Element", "Type", "What It Does"], top_rows, [48 * mm, 24 * mm, 106 * mm], styles))
    story.append(Spacer(1, 6))

    add_tab_block(story, "1", "Threats", "Verified Threat Ledger, Broadcast, Blind Query & Fleet Patch",
        "Primary console for reading verified alerts, broadcasting anonymous proofs, checking indicators privately, and proving patch compliance.", [
        ("Refresh", "Button", "Reloads the latest verified threats from the node ledger."),
        ("Search & All / Sev 5 / Sev 4 / Sev 3", "Filters", "Searches by description, tactic, or ID, and filters by severity level."),
        ("Attribution / SOAR / ZK Calldata", "Card Buttons", "Opens kill-chain attribution, linked SOAR actions, or raw Groth16 proof points (pi_a, pi_b, pi_c, nullifier, root)."),
        ("Sigma / Suricata / YARA-L / Splunk / KQL", "Rule Buttons", "Generates ready-to-copy detection rules for common SIEM and IDS platforms in one click."),
        ("Mint & Commit ZK Proof", "Submit Button", "Hashes the indicator locally, synthesizes a Groth16 proof, strips sender name before P2P broadcast, and commits the alert."),
        ("Ingest External Peer Proof JSON", "Modal Button", "Lets you paste a proof JSON received out-of-band and run Verify &amp; Commit External Proof."),
        ("Blind Query / Register IOC", "PSI Buttons", "Blind Query checks threat-cluster membership privately (Circuit 1). Register IOC inserts a new indicator into the cluster."),
        ("Check-In Host / Prove Fleet Compliance", "Compliance", "Records host patch receipts for a CVE and nonce (default 778899) and generates a Circuit 3 compliance proof."),
    ], styles)

    add_tab_block(story, "2", "SOAR", "Autonomous Containment Playbook Log",
        "Records automated response rules generated across four defense subsystems whenever a threat proof is verified.", [
        ("Refresh", "Button", "Fetches the latest SOAR playbook execution history."),
        ("4 Subsystem Cards", "Audit Feed", "Displays generated actions for EDGE_FIREWALL_WAF, EDR_FALCON_DEFENDER, IDENTITY_ACCESS_ZTNA, and INCIDENT_DISPATCH."),
    ], styles)

    add_tab_block(story, "3", "Attribution", "Kill-Chain Attribution & Forecasting",
        "Estimates next attack stages using Markov probabilities and maps observed patterns to known threat actor profiles.", [
        ("Refresh", "Button", "Recomputes AI threat overview and kill-chain probability forecasts."),
        ("Actor Profiles & Executive Brief", "Panel", "Shows similarity indicators (e.g., APT29, Lazarus Group, Volt Typhoon) and a concise CISO summary."),
    ], styles)

    add_tab_block(story, "4", "Honeytokens", "Canary Decoys & Intrusion Webhook",
        "Deploys fake decoy credentials and tests intrusion alerts backed by Circuit 4 zero-knowledge proofs.", [
        ("Refresh", "Button", "Updates the list of armed decoy canaries and trigger history."),
        ("Arm Decoy", "Button", "Registers a new canary decoy trap using the entered name and type."),
        ("Process Intrusion Alert", "Button", "Simulates a canary trigger from an adversary IP and generates a verified Circuit 4 proof."),
    ], styles)

    add_tab_block(story, "5", "TAXII / STIX", "OASIS TAXII 2.1 Server & STIX 2.1 Ingestion",
        "Standards-based interoperability for exchanging threat intelligence bundles with SIEMs and external feeds.", [
        ("Query Feed", "Button", "Queries authenticated local TAXII 2.1 objects and previews the returned JSON bundle."),
        ("Parse & Map to BN128", "Button", "Parses a pasted STIX 2.1 bundle and maps indicator fields onto the BN128 curve field."),
    ], styles)

    add_tab_block(story, "6", "Network", "Captured Anomalous Flows & Packet Flow Analyzer",
        "Inspects DNS queries, protocols, and packet timing intervals to detect potential command-and-control beaconing.", [
        ("Captured Anomalous Flows", "Feed", "Lists anomalous network flow records detected by the node sensor."),
        ("Inspect & Attest Flow", "Button", "Scores entered flow parameters (DNS, IPs, protocol, intervals) and attests anomalies as ZK proofs."),
    ], styles)

    add_tab_block(story, "7", "Binary Upload", "Static Binary Forensic Dissector",
        "Safely inspects suspicious files (up to 10 MB) without executing them on the server.", [
        ("Drop Executable or Click to Browse", "Drop Zone", "Accepts PE32, PE32+, ELF, Mach-O, PDF, or ZIP files and displays structural headers, sections, entropy, and risk telemetry."),
    ], styles)

    add_tab_block(story, "8", "HSM & MPC", "Key Custody, 3-of-5 MPC Governance, Consortium & Encrypted Vault",
        "Manages consortium membership, multi-party voting, software enclave seals, and encrypted forensic bundles.", [
        ("Issue ECDSA Seal", "Button", "Creates an ECDSA attestation seal via the enclave key custody bridge."),
        ("Submit Proposal / Cast Vote", "MPC Buttons", "Creates governance proposals (UPDATE_CONSORTIUM_ROOT, SLASH_MALICIOUS_NODE, EXPAND_CONSORTIUM) and collects 3-of-5 share votes."),
        ("Refresh / Enroll", "Consortium", "Reloads reputation scores and enrolls a new member org ID, name, and public commitment."),
        ("Refresh / Pin Encrypted Bundle / Decrypt", "Vault Buttons", "Encrypts forensic JSON with HKDF-SHA256 + AES-256-GCM (Pin) and decrypts authorized records on demand."),
    ], styles)

    add_tab_block(story, "9", "IAM & Audit", "API Key Lifecycle, Security Posture & Audit Trail",
        "Controls role-based access, key rotation, health probes, and tamper-evident audit verification.", [
        ("Refresh / Issue Key", "IAM Buttons", "Creates a scoped API key with role (ANALYST / SENSOR / AUDITOR / ADMIN) and expiry TTL (90 / 30 / 365 / 0 days)."),
        ("Rotate / Revoke", "Key Actions", "Rotate issues a fresh replacement key; Revoke immediately disables an active key."),
        ("Verify Chain", "Audit Button", "Walks every entry in the SHA-256 hash-chained audit log to confirm zero tampering."),
        ("Metrics", "Ops Button", "Displays /healthz, /readyz, and authenticated Prometheus /metrics output."),
    ], styles)

    add_tab_block(story, "10", "Bounty Escrow", "Circuit 5 Proof-of-Exploit Verification",
        "Allows researchers to verify vulnerability claims before disclosing full exploit source code.", [
        ("Verify Exploit & Release Escrow", "Button", "Evaluates target software, SHA-256 hash, vulnerability class, and severity via Circuit 5 ZK proof."),
    ], styles)

    add_tab_block(story, "11", "PQC Shield", "NIST FIPS 204 ML-DSA-87 Attestations",
        "Provides post-quantum lattice signing and parameter inspection powered by Node.js 24 / OpenSSL 3.5+.", [
        ("Sign Threat Block", "Button", "Applies an ML-DSA-87 lattice signature to a threat block for the selected organization."),
        ("Inspect Parameters", "Button", "Shows provisioned keyring fingerprints and ML-DSA-87 algorithm parameters."),
    ], styles)

    add_tab_block(story, "12", "Graph & MITRE", "Attack Topology Mesh, Path Tracer & ATT&CK v15 Heatmap",
        "Visualizes entity relationships, shortest lateral-movement paths, and tactic coverage across MITRE ATT&amp;CK v15.", [
        ("Refresh / Reset", "Graph", "Redraws the topology mesh with latest events or resets the view."),
        ("Trace Attack Path", "Button", "Highlights a discovered multi-hop path between selected Start and Target nodes."),
        ("MITRE ATT&CK v15 Heatmap", "Grid", "Displays technique coverage and event frequency across all 14 enterprise tactics."),
    ], styles)

    story.append(PageBreak())

    # =====================================================================
    # SECTION 7: LAUNCHERS, DEPLOYMENT & CLI
    # =====================================================================
    story.extend(make_section(
        "SECTION 7",
        "How to Run, Test, Deploy, and Use the CLI",
        "Quick-start instructions for local evaluation, dual-node demos, containers, and automation",
        styles,
    ))
    story.append(Paragraph("7.1 Launchers and Deployment Options", styles["h2"]))
    run_rows = [
        ["Single Node (Windows)", "Start_NexusThreatNet.bat", "Checks Node 24+, starts local server on http://localhost:4000/, and opens the UI once /readyz returns 200."],
        ["2-Node Live P2P Demo", "Demo_2Banks_Live.bat", "Starts Bank Alpha (http://localhost:4001/) and Bank Beta (http://127.0.0.1:4002/) with isolated vaults and shared Merkle root. Distinct hostnames keep browser cookies separate."],
        ["Manual Node Start", "npm start", "Runs node node/threat_node.js directly (requires Node.js >= 24.0.0)."],
        ["Automated Audit", "npm run audit", "Runs all 11 verification suites via scripts/run_full_system_audit.js."],
        ["Docker + Caddy TLS 1.3", "Deploy_Enterprise.sh / .ps1", "Provisions .env secrets, RBAC keys, non-root containers, persistent volumes, and automatic HTTPS proxy."],
    ]
    story.append(make_table(["Option", "Launcher / Command", "What Happens"], run_rows, [42 * mm, 48 * mm, 88 * mm], styles))
    story.append(Spacer(1, 6))

    story.append(Paragraph("7.2 CLI Reference (node cli/nexusthreat.js &lt;command&gt;)", styles["h2"]))
    cli_rows = [
        ["status | report | query | register-ioc", "Core Operations", "Inspect node status, submit anonymous ZK reports, run blind IOC queries, or register IOCs."],
        ["audit-fleet | bounty-prove", "Compliance &amp; Escrow", "Generate Circuit 3 fleet compliance proofs and Circuit 5 exploit proofs."],
        ["canaries | trip-canary", "Active Deception", "List armed decoy honeytokens and test intrusion alerts."],
        ["reputation | hsm-status | security-audit", "Trust &amp; Security", "Check reputation leaderboard, enclave status, and audit hash-chain integrity."],
        ["storage-list | soar-audit", "Vault &amp; SOAR", "List encrypted vault bundles and inspect SOAR execution logs."],
        ["sniffer-test | binary-inspect | taxii-info", "Sensors &amp; Feeds", "Test flow anomaly checks, dissect PE/ELF/PDF files statically, and inspect TAXII metadata."],
        ["sigma | chronicle | splunk", "Rule Export", "Export Sigma, Google Chronicle YARA-L, or Splunk SPL detection rules to stdout."],
        ["ai-analyze | mitre-matrix | threat-graph | attack-path", "Analytics &amp; Graph", "Run attribution analysis, print MITRE matrix, export graph stats, or trace attack paths."],
        ["pqc-keyring | pqc-sign | help", "Post-Quantum &amp; Help", "Inspect ML-DSA-87 keyring, sign threat data, or print command usage."],
    ]
    story.append(make_table(["Commands", "Group", "Purpose"], cli_rows, [56 * mm, 32 * mm, 90 * mm], styles))

    story.append(Spacer(1, 8))

    # =====================================================================
    # SECTION 8: VERIFICATION RESULTS, SECURITY NOTES & 5-MIN DEMO
    # =====================================================================
    story.extend(make_section(
        "SECTION 8",
        "Verification Summary & Security Notes",
        "Measured test output, dependency security posture, and a five-minute executive demo checklist",
        styles,
    ))
    story.append(Paragraph("8.1 Latest Automated Test Run (npm run audit: 11/11 PASSED in 37.03s)", styles["h2"]))
    story.append(Paragraph(
        "Host: <b>Intel Core i7-8650U CPU @ 1.90GHz</b>, <b>7.9 GB RAM</b>, <b>Node.js v24.16.0</b>. Verified after upgrading direct dependency <b>ws</b> to <b>8.23.4</b>.",
        styles["body"],
    ))
    audit_rows = [
        ["1. Core ZK Engine &amp; Tamper Tests", "4,517 ms", "PASS - anonymous_reporter &amp; blind_ioc_match proofs; tamper rejected"],
        ["2. Multi-Node P2P Gossip Cluster", "6,714 ms", "PASS - 3-node Ed25519-signed WebSocket gossip synchronization"],
        ["3. Solidity Verifier &amp; Calldata Export", "2,207 ms", "PASS - NexusThreatLedger.sol / Verifier.sol calldata checks"],
        ["4. Fleet Patch Compliance Attestation", "1,783 ms", "PASS - Circuit 3 compliance proof verified without host leakage"],
        ["5. Autonomous Sensor &amp; P2P Ingestion", "6,472 ms", "PASS - Sensor detection, proving, and peer verification"],
        ["6. IAM, RBAC, TAXII 2.1, SOAR, Probes &amp; OIDC", "7,615 ms", "PASS - Auth, TTL/rotate, OIDC RS256, audit chain, probes, metrics"],
        ["7. Honeytoken Deception &amp; Slashing", "2,371 ms", "PASS - Circuit 4 canary intrusion proof and slashing check"],
        ["8. Sniffer, Binary Analyzer, MPC, HSM &amp; Vault", "2,563 ms", "PASS - Static binary checks, 3-of-5 MPC, AES-256-GCM vault"],
        ["9. Proof-of-Exploit Escrow Circuit", "2,566 ms", "PASS - Circuit 5 exploit escrow verification"],
        ["10. ML-DSA-87 Post-Quantum Attestation", "117 ms", "PASS - Sign, verify, and bit-flip tamper rejection"],
        ["11. Knowledge Graph &amp; MITRE ATT&amp;CK v15", "102 ms", "PASS - Centrality ranking, path search, 14-tactic heatmap"],
    ]
    story.append(make_table(["Suite", "Duration", "Outcome"], audit_rows, [62 * mm, 22 * mm, 94 * mm], styles, header_bg=EMERALD))
    story.append(Spacer(1, 5))

    story.append(make_callout(
        "HONEST DEPENDENCY &amp; SECURITY AUDIT NOTES (npm audit --omit=dev)",
        "<b>Direct runtime dependency patched:</b> Top-level <b>ws</b> (used by <i>p2p/mesh_network.js</i>) has been upgraded to <b>8.23.4</b>, resolving three high-severity advisories (GHSA-58qx-3vcg-4xpx, GHSA-96hv-2xvq-fx4p, GHSA-37g9-w4hg-h9qr) on the direct server package.<br/>"
        "<b>Remaining transitive advisories (not directly invoked at runtime):</b> <i>circomlibjs 0.1.7</i> pulls in <i>ethers@5</i> -&gt; <i>@ethersproject/*</i> -&gt; <i>elliptic</i> and a nested unused <i>ws</i> copy; <i>snarkjs</i> pulls in <i>bfj</i> -&gt; <i>jsonpath</i> -&gt; <i>underscore</i>. Upgrading <i>circomlibjs</i> to 0.2.0 is a breaking change and was intentionally held back pending compatibility testing. See <b>SECURITY.md</b> and <b>docs/THREAT_MODEL.md</b> for full details.",
        accent=AMBER, bg=AMBER_SOFT, styles=styles,
    ))
    story.append(Spacer(1, 6))

    story.append(Paragraph("8.2 Five-Minute Live Demo Script", styles["h2"]))
    demo_rows = [
        ["Minute 1", "Run Demo_2Banks_Live.bat. Open http://localhost:4001/ (Bank Alpha) and http://127.0.0.1:4002/ (Bank Beta) side by side and sign in with the printed demo keys."],
        ["Minute 2", "On Bank Alpha, submit a test indicator (e.g., 185.220.101.47) via 'Mint &amp; Commit ZK Proof' and show local Groth16 proving completes in under ~2.5 s."],
        ["Minute 3", "Point to Bank Beta without refreshing: the verified threat card arrives live via P2P SSE with zero mention of Bank Alpha anywhere."],
        ["Minute 4", "Click 'Splunk' on Bank Beta for the ready detection rule, then open Tab 2 (SOAR) to inspect the four generated containment playbooks."],
        ["Minute 5", "Run a private Blind Query on Tab 1, check ML-DSA-87 on Tab 11 (PQC Shield), and click 'Verify Chain' on Tab 9 (IAM &amp; Audit)."],
    ]
    story.append(make_table(["Time", "Action"], demo_rows, [22 * mm, 156 * mm], styles))

    doc.build(story, canvasmaker=NumberedCanvas)
    print(f"[OK] English PDF generated at: {output_path}")


if __name__ == "__main__":
    project_root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    assets = sys.argv[1] if len(sys.argv) > 1 else DEFAULT_ASSETS_DIR
    out_pdf = os.path.join(project_root, "docs", "NexusThreatNet_User_Guide.pdf")
    os.makedirs(os.path.dirname(out_pdf), exist_ok=True)
    create_english_guide_pdf(out_pdf, assets)
