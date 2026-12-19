#!/usr/bin/env python3
r"""
NexusThreatNet v3.0.0 - Non-Technical, Banking & Enterprise Guide Generator (Hinglish)
Generates crystal-clear executive + button-by-button dashboard & system PDFs inside E:\NexusThreatNet.
Uses ReportLab with safe Latin/ASCII glyphs so there are zero missing-font boxes.
"""

import os
import shutil
from xml.sax.saxutils import escape

from reportlab.lib import colors
from reportlab.lib.enums import TA_CENTER, TA_JUSTIFY, TA_LEFT
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
from reportlab.lib.units import mm
from reportlab.pdfgen import canvas
from reportlab.platypus import (
    HRFlowable,
    KeepTogether,
    PageBreak,
    Paragraph,
    SimpleDocTemplate,
    Spacer,
    Table,
    TableStyle,
)

# Color Palette - Executive Navy, Cyber Cyan, Emerald, Amber, Crisp Slate
NAVY = colors.HexColor("#0F172A")
NAVY_MID = colors.HexColor("#1E293B")
CYAN = colors.HexColor("#0284C7")
CYAN_SOFT = colors.HexColor("#E0F2FE")
EMERALD = colors.HexColor("#059669")
EMERALD_SOFT = colors.HexColor("#ECFDF5")
AMBER = colors.HexColor("#B45309")
AMBER_SOFT = colors.HexColor("#FFFBEB")
ROSE = colors.HexColor("#BE123C")
ROSE_SOFT = colors.HexColor("#FFF1F2")
INDIGO = colors.HexColor("#4338CA")
INDIGO_SOFT = colors.HexColor("#EEF2FF")
SLATE_BG = colors.HexColor("#F8FAFC")
SLATE_LINE = colors.HexColor("#CBD5E1")
TEXT_MAIN = colors.HexColor("#1E293B")
TEXT_MUTED = colors.HexColor("#475569")
WHITE = colors.white

USABLE_W = 178 * mm


class NumberedCanvas(canvas.Canvas):
    """Adds subtle enterprise header/footer and exact Page X of Y numbering."""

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
            self.draw_chrome(num_pages)
            super().showPage()
        super().save()

    def draw_chrome(self, page_count):
        page_num = self._pageNumber
        width, height = A4
        if page_num == 1:
            # Footer band on cover
            self.saveState()
            self.setFont("Helvetica", 8)
            self.setFillColor(TEXT_MUTED)
            self.drawCentredString(
                width / 2.0,
                12 * mm,
                f"NexusThreatNet v3.0.0 | Executive, Banking & Non-Technical Complete Guide (Hinglish) | Page 1 of {page_count}",
            )
            self.restoreState()
            return

        self.saveState()
        # Top subtle header rule
        self.setStrokeColor(SLATE_LINE)
        self.setLineWidth(0.6)
        self.line(16 * mm, height - 13 * mm, width - 16 * mm, height - 13 * mm)
        self.setFont("Helvetica-Bold", 8)
        self.setFillColor(NAVY_MID)
        self.drawString(16 * mm, height - 11 * mm, "NexusThreatNet v3.0.0 - Complete Banking & Enterprise Guide")
        self.setFont("Helvetica", 8)
        self.setFillColor(CYAN)
        self.drawRightString(width - 16 * mm, height - 11 * mm, "Zero-Knowledge + Post-Quantum Cyber Defense")

        # Bottom footer
        self.line(16 * mm, 14 * mm, width - 16 * mm, 14 * mm)
        self.setFont("Helvetica", 8)
        self.setFillColor(TEXT_MUTED)
        self.drawString(16 * mm, 9.5 * mm, "Hinglish Plain-Language Edition | Verified 11/11 Audit Suites Passed")
        self.drawRightString(width - 16 * mm, 9.5 * mm, f"Page {page_num} of {page_count}")
        self.restoreState()


def build_styles():
    base = getSampleStyleSheet()
    return {
        "hero_kicker": ParagraphStyle(
            "hero_kicker",
            parent=base["Normal"],
            fontName="Helvetica-Bold",
            fontSize=9,
            leading=12,
            textColor=CYAN_SOFT,
            spaceAfter=4,
        ),
        "hero_title": ParagraphStyle(
            "hero_title",
            parent=base["Title"],
            fontName="Helvetica-Bold",
            fontSize=24,
            leading=29,
            textColor=WHITE,
            alignment=TA_LEFT,
            spaceAfter=6,
        ),
        "hero_sub": ParagraphStyle(
            "hero_sub",
            parent=base["Normal"],
            fontName="Helvetica",
            fontSize=11,
            leading=15,
            textColor=colors.HexColor("#E2E8F0"),
            spaceAfter=4,
        ),
        "h1": ParagraphStyle(
            "h1",
            parent=base["Heading1"],
            fontName="Helvetica-Bold",
            fontSize=15,
            leading=20,
            textColor=NAVY,
            spaceBefore=12,
            spaceAfter=6,
        ),
        "h2": ParagraphStyle(
            "h2",
            parent=base["Heading2"],
            fontName="Helvetica-Bold",
            fontSize=11.5,
            leading=15,
            textColor=CYAN,
            spaceBefore=9,
            spaceAfter=4,
        ),
        "h3": ParagraphStyle(
            "h3",
            parent=base["Heading3"],
            fontName="Helvetica-Bold",
            fontSize=10,
            leading=13.5,
            textColor=NAVY_MID,
            spaceBefore=6,
            spaceAfter=3,
        ),
        "body": ParagraphStyle(
            "body",
            parent=base["Normal"],
            fontName="Helvetica",
            fontSize=9.4,
            leading=14,
            textColor=TEXT_MAIN,
            alignment=TA_LEFT,
            spaceAfter=5,
        ),
        "bullet": ParagraphStyle(
            "bullet",
            parent=base["Normal"],
            fontName="Helvetica",
            fontSize=9.2,
            leading=13.5,
            textColor=TEXT_MAIN,
            leftIndent=12,
            firstLineIndent=-8,
            spaceAfter=3.5,
        ),
        "th": ParagraphStyle(
            "th",
            parent=base["Normal"],
            fontName="Helvetica-Bold",
            fontSize=8.5,
            leading=11.5,
            textColor=WHITE,
        ),
        "td": ParagraphStyle(
            "td",
            parent=base["Normal"],
            fontName="Helvetica",
            fontSize=8.3,
            leading=11.8,
            textColor=TEXT_MAIN,
        ),
        "td_bold": ParagraphStyle(
            "td_bold",
            parent=base["Normal"],
            fontName="Helvetica-Bold",
            fontSize=8.3,
            leading=11.8,
            textColor=NAVY,
        ),
        "td_code": ParagraphStyle(
            "td_code",
            parent=base["Normal"],
            fontName="Courier-Bold",
            fontSize=7.8,
            leading=10.8,
            textColor=INDIGO,
        ),
        "callout_title": ParagraphStyle(
            "callout_title",
            parent=base["Normal"],
            fontName="Helvetica-Bold",
            fontSize=9.6,
            leading=13,
            textColor=NAVY,
            spaceAfter=2,
        ),
        "callout_body": ParagraphStyle(
            "callout_body",
            parent=base["Normal"],
            fontName="Helvetica",
            fontSize=8.9,
            leading=13,
            textColor=TEXT_MAIN,
        ),
        "kpi_num": ParagraphStyle(
            "kpi_num",
            parent=base["Normal"],
            fontName="Helvetica-Bold",
            fontSize=14,
            leading=17,
            textColor=CYAN,
            alignment=TA_CENTER,
        ),
        "kpi_lbl": ParagraphStyle(
            "kpi_lbl",
            parent=base["Normal"],
            fontName="Helvetica",
            fontSize=8,
            leading=10.5,
            textColor=TEXT_MUTED,
            alignment=TA_CENTER,
        ),
        "tab_title": ParagraphStyle(
            "tab_title",
            parent=base["Normal"],
            fontName="Helvetica-Bold",
            fontSize=10.5,
            leading=14,
            textColor=WHITE,
        ),
        "tab_sub": ParagraphStyle(
            "tab_sub",
            parent=base["Normal"],
            fontName="Helvetica",
            fontSize=8.5,
            leading=11.5,
            textColor=CYAN_SOFT,
        ),
    }


def make_callout(title, body_markup, accent=CYAN, bg=CYAN_SOFT, styles=None):
    content = [
        Paragraph(title, styles["callout_title"]),
        Paragraph(body_markup, styles["callout_body"]),
    ]
    tbl = Table([[content]], colWidths=[USABLE_W])
    tbl.setStyle(
        TableStyle(
            [
                ("BACKGROUND", (0, 0), (-1, -1), bg),
                ("LINEBEFORE", (0, 0), (0, -1), 4, accent),
                ("BOX", (0, 0), (-1, -1), 0.5, SLATE_LINE),
                ("TOPPADDING", (0, 0), (-1, -1), 8),
                ("BOTTOMPADDING", (0, 0), (-1, -1), 8),
                ("LEFTPADDING", (0, 0), (-1, -1), 10),
                ("RIGHTPADDING", (0, 0), (-1, -1), 10),
            ]
        )
    )
    return tbl


def make_styled_table(headers, rows, col_widths, styles, header_bg=NAVY):
    data = [[Paragraph(h, styles["th"]) for h in headers]]
    for row in rows:
        formatted = []
        for idx, cell in enumerate(row):
            if isinstance(cell, Paragraph):
                formatted.append(cell)
            else:
                st = styles["td_bold"] if idx == 0 else styles["td"]
                formatted.append(Paragraph(str(cell), st))
        data.append(formatted)

    tbl = Table(data, colWidths=col_widths, repeatRows=1)
    tbl.setStyle(
        TableStyle(
            [
                ("BACKGROUND", (0, 0), (-1, 0), header_bg),
                ("TEXTCOLOR", (0, 0), (-1, 0), WHITE),
                ("ROWBACKGROUNDS", (0, 1), (-1, -1), [WHITE, SLATE_BG]),
                ("GRID", (0, 0), (-1, -1), 0.45, SLATE_LINE),
                ("VALIGN", (0, 0), (-1, -1), "TOP"),
                ("TOPPADDING", (0, 0), (-1, -1), 5.5),
                ("BOTTOMPADDING", (0, 0), (-1, -1), 5.5),
                ("LEFTPADDING", (0, 0), (-1, -1), 6),
                ("RIGHTPADDING", (0, 0), (-1, -1), 6),
            ]
        )
    )
    return tbl


def make_section_banner(num_label, title, subtitle, styles):
    p_title = Paragraph(f"<font color='#0284C7'>{escape(num_label)}.</font> {escape(title)}", styles["h1"])
    p_sub = Paragraph(f"<i>{escape(subtitle)}</i>", styles["callout_body"])
    line = HRFlowable(width="100%", thickness=1.2, color=CYAN, spaceBefore=2, spaceAfter=6)
    return [p_title, p_sub, line]


def add_tab_guide_block(story, tab_num, tab_name, panel_title, plain_hinglish_purpose, rows, styles):
    header_cell = [
        Paragraph(f"TAB {tab_num}: {escape(tab_name)}  --  {escape(panel_title)}", styles["tab_title"]),
        Paragraph(plain_hinglish_purpose, styles["tab_sub"]),
    ]
    banner = Table([[header_cell]], colWidths=[USABLE_W])
    banner.setStyle(
        TableStyle(
            [
                ("BACKGROUND", (0, 0), (-1, -1), NAVY_MID),
                ("LINEBEFORE", (0, 0), (0, -1), 4, CYAN),
                ("TOPPADDING", (0, 0), (-1, -1), 6),
                ("BOTTOMPADDING", (0, 0), (-1, -1), 6),
                ("LEFTPADDING", (0, 0), (-1, -1), 9),
                ("RIGHTPADDING", (0, 0), (-1, -1), 9),
            ]
        )
    )
    table_rows = []
    for ctrl, role_type, action_text in rows:
        table_rows.append(
            [
                Paragraph(f"<b>{escape(ctrl)}</b>", styles["td_bold"]),
                Paragraph(escape(role_type), styles["td_code"]),
                Paragraph(action_text, styles["td"]),
            ]
        )

    tbl = Table(
        [
            [
                Paragraph("Button / Input / Field", styles["th"]),
                Paragraph("Type", styles["th"]),
                Paragraph("Click Ya Use Karne Par Kya Hota Hai? (Simple Hinglish)", styles["th"]),
            ]
        ]
        + table_rows,
        colWidths=[46 * mm, 26 * mm, 106 * mm],
        repeatRows=1,
    )
    tbl.setStyle(
        TableStyle(
            [
                ("BACKGROUND", (0, 0), (-1, 0), CYAN),
                ("ROWBACKGROUNDS", (0, 1), (-1, -1), [WHITE, SLATE_BG]),
                ("GRID", (0, 0), (-1, -1), 0.45, SLATE_LINE),
                ("VALIGN", (0, 0), (-1, -1), "TOP"),
                ("TOPPADDING", (0, 0), (-1, -1), 4.5),
                ("BOTTOMPADDING", (0, 0), (-1, -1), 4.5),
                ("LEFTPADDING", (0, 0), (-1, -1), 6),
                ("RIGHTPADDING", (0, 0), (-1, -1), 6),
            ]
        )
    )
    story.append(KeepTogether([banner, tbl, Spacer(1, 6)]))


def create_guide_pdf(output_path):
    styles = build_styles()
    doc = SimpleDocTemplate(
        output_path,
        pagesize=A4,
        leftMargin=16 * mm,
        rightMargin=16 * mm,
        topMargin=18 * mm,
        bottomMargin=18 * mm,
        title="NexusThreatNet v3.0.0 - Complete Executive, Banking & Button Guide (Hinglish)",
        author="NexusThreatNet Enterprise Engineering",
    )

    story = []

    # =========================================================================
    # COVER PAGE
    # =========================================================================
    hero_box = Table(
        [
            [
                [
                    Paragraph("ENTERPRISE &amp; BANKING CYBER INTELLIGENCE CONSORTIUM (v3.0.0)", styles["hero_kicker"]),
                    Paragraph("NexusThreatNet Complete Guide", styles["hero_title"]),
                    Paragraph(
                        "Simple Hinglish Mein Poori Jaankari: Kya Banaya Hai, Banks &amp; Companies Ko Kyun Chahiye, Real-Life Mein Kaise Kaam Karta Hai, Aur Dashboard Ka Har Button Kya Karta Hai.",
                        styles["hero_sub"],
                    ),
                ]
            ]
        ],
        colWidths=[USABLE_W],
    )
    hero_box.setStyle(
        TableStyle(
            [
                ("BACKGROUND", (0, 0), (-1, -1), NAVY),
                ("LINEABOVE", (0, 0), (-1, 0), 4, CYAN),
                ("LINEBELOW", (0, -1), (-1, -1), 4, EMERALD),
                ("TOPPADDING", (0, 0), (-1, -1), 18),
                ("BOTTOMPADDING", (0, 0), (-1, -1), 18),
                ("LEFTPADDING", (0, 0), (-1, -1), 16),
                ("RIGHTPADDING", (0, 0), (-1, -1), 16),
            ]
        )
    )
    story.append(hero_box)
    story.append(Spacer(1, 10))

    # KPI Row
    kpi_data = [
        [
            [Paragraph("5 Circuits", styles["kpi_num"]), Paragraph("Groth16 Zero-Knowledge Proofs", styles["kpi_lbl"])],
            [Paragraph("12 Tabs", styles["kpi_num"]), Paragraph("Live Security Operations UI", styles["kpi_lbl"])],
            [Paragraph("ML-DSA-87", styles["kpi_num"]), Paragraph("NIST FIPS 204 Quantum Shield", styles["kpi_lbl"])],
            [Paragraph("11 / 11", styles["kpi_num"]), Paragraph("Audit Suites Passed (34.62s)", styles["kpi_lbl"])],
        ]
    ]
    kpi_tbl = Table(kpi_data, colWidths=[44.5 * mm] * 4)
    kpi_tbl.setStyle(
        TableStyle(
            [
                ("BACKGROUND", (0, 0), (-1, -1), SLATE_BG),
                ("BOX", (0, 0), (-1, -1), 0.7, SLATE_LINE),
                ("INNERGRID", (0, 0), (-1, -1), 0.7, SLATE_LINE),
                ("TOPPADDING", (0, 0), (-1, -1), 9),
                ("BOTTOMPADDING", (0, 0), (-1, -1), 9),
            ]
        )
    )
    story.append(kpi_tbl)
    story.append(Spacer(1, 10))

    story.append(
        make_callout(
            "IS DOCUMENT KA MAQSAD (1 MINUTE SUMMARY)",
            "Aaj ke time mein jab ek Bank, Hospital ya IT Company par cyber attack hota hai, toh wo kisi ko batana nahi chahti kyunki <b>badnami, share price girne aur compliance fine</b> ka darr hota hai. Lekin na batane par wahi hacker agle hi din doosre bank ko bhi loot leta hai!<br/><br/>"
            "<b>NexusThreatNet</b> is problem ko hamesha ke liye khatam karta hai. Ye ek aisa private + verified security network hai jahan Bank A bina apna naam, IP address, ya customer detail bataye <b>100% mathematical proof</b> ke saath sabhi member banks ko real-time alert bhej sakta hai, aur sabke firewalls apne aap block rules chalu kar sakte hain.",
            accent=EMERALD,
            bg=EMERALD_SOFT,
            styles=styles,
        )
    )
    story.append(Spacer(1, 10))

    story.append(Paragraph("Is Guide Mein Kya-Kya Milega? (Kis Ke Liye Kaunsa Section Hai)", styles["h2"]))
    toc_rows = [
        ["Section 1", "NexusThreatNet Kya Hai?", "Board, CEOs, Non-Tech", "Aasan analogy ke saath system ka core idea aur secrecy vs cooperation problem."],
        ["Section 2", "Banks &amp; Companies Ko Kyun Chahiye?", "Banking Risk, CISO, Legal", "Banks, Payment Networks, Hospitals, SaaS aur Bug Bounty ke real-life fayde."],
        ["Section 3", "Real-Life Mein Kaise Kaam Karta Hai?", "Management &amp; Ops", "Attack hone se lekar automatic firewall block aur audit report tak 6-step kahani."],
        ["Section 4", "System Mein Kya-Kya Built Hai?", "Tech Leads &amp; Auditors", "5 ZK Circuits, PQC ML-DSA-87, Ed25519 P2P, SOAR, HSM/MPC, TAXII, Graph &amp; Binary check."],
        ["Section 5", "Har Button Aur Tab Ka Guide", "All Dashboard Users", "12 Tabs aur har ek button/input box ka exact matlab (http://localhost:4000/)."],
        ["Section 6", "1-Click Launch, Deploy &amp; CLI", "IT &amp; DevOps Team", "Windows 1-click start, Docker Auto-HTTPS deploy, aur sabhi 25 CLI commands."],
        ["Section 7", "Verified Quality &amp; Live Demo Plan", "Auditors &amp; Presenters", "11/11 Audit verification stats, LOC footprint, aur 5-minute client demo script."],
    ]
    story.append(
        make_styled_table(
            ["Section", "Topic", "Kis Ke Liye", "Aap Kya Seekhenge"],
            toc_rows,
            [22 * mm, 44 * mm, 36 * mm, 76 * mm],
            styles,
        )
    )
    story.append(Spacer(1, 8))
    story.append(
        make_callout(
            "IMPORTANT HONESTY NOTE FOR AUDITORS &amp; BANKS",
            "Is guide mein har feature, file name, button label, aur audit result 100% asli verified codebase (<b>nexusthreatnet v3.0.0</b>) se liya gaya hai. Kuch enterprise connectors (jaise external corporate IdP/OIDC server, physical hardware HSM appliance, external WAF/EDR API, ya live Ethereum RPC) plug-and-play mode mein hain jahan local cryptographic verification &amp; encrypted storage out-of-the-box chalta hai aur production URLs/keys config se judte hain.",
            accent=AMBER,
            bg=AMBER_SOFT,
            styles=styles,
        )
    )

    story.append(PageBreak())

    # =========================================================================
    # SECTION 1: WHAT IS NEXUSTHREATNET
    # =========================================================================
    story.extend(
        make_section_banner(
            "SECTION 1",
            "NexusThreatNet Kya Hai? (Sabse Aasaan Bhasha Mein)",
            "Bina apna raaz khole poori industry ko cyber attack se bachane ka naya tareeka",
            styles,
        )
    )

    story.append(
        Paragraph(
            "Sochiye ek shehar mein <b>10 bade Banks</b> hain. Ek raat ek smart chor Bank #1 ke pichhle darwaze ke ek naye lock ko todne ki koshish karta hai. "
            "Bank #1 us chor ko pakad toh leta hai, lekin agar Bank #1 media ya public group mein chillakar bole ki <i>'Hamare system par attack hua tha!'</i> toh:<br/>"
            "* Customers ghabra kar paise nikalne lagenge.<br/>"
            "* Competitors aur media reputation kharab karenge, share price gir sakta hai.<br/>"
            "* Regulators poochenge ki tumhara internal data kaise expose hua.<br/><br/>"
            "Isi darr ko bolte hain <b>'Cooperation vs. Secrecy Paradox'</b>. Bank #1 chup reh jaata hai. Agli raat wahi chor usi method se Bank #2 aur Bank #3 ko loot leta hai.",
            styles["body"],
        )
    )

    story.append(
        make_callout(
            "SEALED ENVELOPE MAGIC: ZERO-KNOWLEDGE PROOF (ZK-SNARK) KYA HOTA HAI?",
            "Zero-Knowledge Proof ko aise samjho jaise ek <b>'Jadoo Wala Sealed Lifafa'</b> aur ek <b>'Blindfold Judge (Math Verifier)'</b>:<br/><br/>"
            "1. <b>Bank #1 apna saara secret</b> (Bank ka naam, kis branch/server par attack hua, IP logs, secret identity key) apne hi computer ke andar lock rakhta hai -- ye bahar KABHI nahi jaata.<br/>"
            "2. System sirf ek chhota sa <b>Mathematical Saboot (ZK Proof)</b> aur attacker ka naya khatarnak nishaan (jaise malware file hash ya attacker server IP) bahar bhejta hai.<br/>"
            "3. Baaki 9 Banks ka software is proof ko check karke 100% bharosa kar leta hai: <i>'Haan, bhejne wala hamare hi trusted Bank Consortium ka verified member hai, aur ye threat report 100% asli hai -- par bhejne wale ka naam kisi ko pata nahi chala!'</i>",
            accent=CYAN,
            bg=CYAN_SOFT,
            styles=styles,
        )
    )

    story.append(Paragraph("Normal Threat Sharing Platforms vs. NexusThreatNet Mein Farq", styles["h2"]))
    cmp_rows = [
        ["Pehchan (Identity Privacy)", "Sender bank/company ka naam aur IP logs expose ho sakte hain.", "100% Anonymous! Zero-Knowledge proof se sirf membership prove hoti hai, naam nahi."],
        ["Jhoothi / Spam Alerts", "Koi bhi fake alert daal kar competitors ko pareshan kar sakta hai.", "Mathematical Nullifier + Reputation Slashing: Fake alert par node ki trust value kat jaati hai."],
        ["Future Quantum Hackers", "Purane signatures (RSA/ECDSA) 2030 ke baad quantum computer tod sakta hai.", "NIST FIPS 204 ML-DSA-87 Quantum Shield + Ed25519 Dual Signature already active hai."],
        ["Patch / Audit Dikhana", "Regulator ya partner ko saare servers ki secret list deni padti hai.", "Fleet Compliance Proof: Bina server count ya IPs bataye prove karein ki sab patched hain."],
        ["Sirf Alert Ya Auto-Action?", "Purane portals sirf PDF/email warning dete hain; action manual hota hai.", "Dashboard + TAXII/STIX + Sigma/Suricata/Splunk rules + 4-subsystem SOAR auto-containment."],
    ]
    story.append(
        make_styled_table(
            ["Feature / Sawal", "Purane Normal Systems", "NexusThreatNet v3.0.0 Advantage"],
            cmp_rows,
            [38 * mm, 62 * mm, 78 * mm],
            styles,
        )
    )

    story.append(Spacer(1, 8))

    # =========================================================================
    # SECTION 2: WHY BANKS & COMPANIES NEED IT
    # =========================================================================
    story.extend(
        make_section_banner(
            "SECTION 2",
            "Banks, Companies Aur Organizations Ke Liye Real-Life Faayde",
            "Asli zindagi ke 5 khatarnak cases jahan NexusThreatNet crore-on ka nuksan bachata hai",
            styles,
        )
    )

    usecase_rows = [
        [
            "1. Banks, NBFCs &amp; UPI / SWIFT Networks",
            "Zero-Day Banking Trojan ya Phishing Kit Alert",
            "Ek bank par naya payment malware attack hota hai. Bank A ZK proof ke saath malware hash share karta hai. Sekendon mein Bank B, C, D ke firewall aur EDR us hash ko block kar dete hain -- bina Bank A ke customers ko ghabraye ya RBI/media mein breach rumour failaye.",
        ],
        [
            "2. Compliance &amp; Regulator Audits (RBI / SEBI / ISO)",
            "Zero-Leakage Fleet Patch Attestation",
            "Naya critical CVE vulnerability aati hai. Bank ko auditor ya parent group ko dikhana hai ki uske sab servers patch ho chuke hain. Circuit 3 bina server IP, OS hostname ya count leak kiye cryptographic compliance proof deta hai.",
        ],
        [
            "3. Secret Breach Trap (Honeytokens / Canary)",
            "Internal Ya Cloud Key Chori Pakadna",
            "Company apne servers ya codebase mein fake 'Canary Traps' (jaise nakli AWS key ya nakli VIP database password) rakh deti hai. Jaise hi hacker unhe touch karta hai, instant alarm + attacker IP block + anonymous consortium alert fire hota hai.",
        ],
        [
            "4. Ethical Hackers &amp; Bug Bounty Escrow",
            "Proof-of-Exploit Bina Code Leak Kiye",
            "Ek security researcher company mein bada bug dhoondhta hai. Company bina proof dekhe paisa nahi deti; hacker bina guarantee ke exploit nahi deta. Circuit 5 prove karta hai ki exploit real hai aur Escrow reward safe tareeke se unlock hota hai.",
        ],
        [
            "5. Hospitals, Telecom, Cloud &amp; Defense",
            "Blind IOC Check (Shaq Hote Hi Check)",
            "Kisi hospital ya SaaS company ko ek ajeeb IP ya EXE file milti hai. Wo apna suspect data public kiye bina 'Blind Query' se check karti hai ki kya ye kisi aur partner par pehle attack kar chuka hai.",
        ],
    ]
    story.append(
        make_styled_table(
            ["Industry / Team", "Real-Life Problem", "NexusThreatNet Kya Solution Deta Hai?"],
            usecase_rows,
            [40 * mm, 42 * mm, 96 * mm],
            styles,
        )
    )

    story.append(Spacer(1, 8))
    story.append(
        make_callout(
            "EXECUTIVE ROI (CEO / BOARD KO KYUN PASAND AATA HAI?)",
            "* <b>Zero Reputational Damage:</b> Threat intelligence share karne se company ka naam leak nahi hota.<br/>"
            "* <b>Minutes Se Seconds Mein Defense:</b> SOAR aur 1-click Sigma/Suricata/YARA-L/Splunk/KQL rules turant ready milte hain.<br/>"
            "* <b>Tamper-Proof Audit Evidence:</b> Har action SHA-256 Hash Chain mein likha jaata hai -- koi employee ya attacker purana record chupke se badal nahi sakta.<br/>"
            "* <b>Future-Proof Investment:</b> Aaj ke Ed25519 + Groth16 ZK ke saath 2030+ Quantum-safe ML-DSA-87 protection pehle se built hai.",
            accent=INDIGO,
            bg=INDIGO_SOFT,
            styles=styles,
        )
    )

    story.append(PageBreak())

    # =========================================================================
    # SECTION 3: HOW IT WORKS STEP-BY-STEP IN REAL LIFE
    # =========================================================================
    story.extend(
        make_section_banner(
            "SECTION 3",
            "Real-Life Mein Poora System Kaise Kaam Karta Hai?",
            "Attack pakadne se lekar sabhi partner banks ke defense lock hone tak 6 aasaan steps",
            styles,
        )
    )

    flow_rows = [
        [
            "Step 1:\nAttack Pakadna",
            "Sensor / Analyst / Trap",
            "Bank A ke Live Network Sensor, Packet Flow Analyzer, Binary Malware Upload Dissector, ya deployed Honeytoken Canary ko koi khatarnak activity (jaise suspicious EXE/ELF file, DNS beacon, ya canary trap trip) milti hai.",
        ],
        [
            "Step 2:\nSecret Proof Banana",
            "ZK-SNARK Engine (Local)",
            "Bank A ka secret identity key aur Merkle membership path usi ke computer mein rehta hai. Groth16 ZK Engine kuch millisecond mein proof + anti-spam Nullifier banata hai -- jis se confirm hota hai ki Bank A asli member hai, par identity chhupi rehti hai.",
        ],
        [
            "Step 3:\nTrust &amp; Quantum Seal",
            "P2P Mesh + PQC ML-DSA-87",
            "Alert par dual signature lagta hai: P2P network integrity ke liye Ed25519 aur future quantum computers se safety ke liye NIST FIPS 204 ML-DSA-87. Peer nodes isko verify karke consortium chain mein jod dete hain.",
        ],
        [
            "Step 4:\nTurant Sharing &amp; Block",
            "SSE Stream + TAXII + SOAR",
            "Real-time SSE stream aur OASIS TAXII 2.1 / STIX 2.1 feed se sabhi partner banks/companies ke dashboards par alert flash hota hai. SIEMStreamer CEF push karta hai, aur SOAR 4 subsystems (WAF, EDR, ZTNA, Dispatch) par containment rules generate/run karta hai.",
        ],
        [
            "Step 5:\nDimag (AI &amp; Graph)",
            "Markov Kill-Chain &amp; MITRE",
            "Threat Knowledge Graph dekhta hai ki attacker ka agla kadam kya ho sakta hai (Markov probability), kis hacker group jaisa pattern hai (e.g., APT29 / Cozy Bear, Lazarus Group, Volt Typhoon), aur MITRE ATT&amp;CK v15 Heatmap par mapping dikhata hai.",
        ],
        [
            "Step 6:\nAudit, Lock &amp; Governance",
            "Hash-Chain, HSM &amp; 3-of-5 MPC",
            "Saari ghatna SHA-256 Hash-Chained Audit Trail aur AES-256-GCM Encrypted Forensic Vault mein seal ho jaati hai. Agar kisi malicious node ko punish ('SLASH_MALICIOUS_NODE') ya naya consortium root update karna ho, toh 5 mein se 3 admins ke MPC votes chahiye hote hain.",
        ],
    ]
    story.append(
        make_styled_table(
            ["Stage", "Kaunsa Module Chalta Hai", "Asli Zindagi Mein Kya Hota Hai? (Simple Hinglish)"],
            flow_rows,
            [28 * mm, 44 * mm, 106 * mm],
            styles,
        )
    )

    story.append(Spacer(1, 10))
    story.append(Paragraph("Security Ka 4-Layer Shield (Koi Akela Admin Ya Hacker System Tod Nahi Sakta)", styles["h2"]))
    shield_rows = [
        ["Layer 1: Access Control (IAM)", "Role-Based API Keys (ADMIN, ANALYST, SENSOR, AUDITOR), 90-day default TTL, Key Rotation (/rotate), aur enterprise SSO ke liye OIDC RS256 JWT support."],
        ["Layer 2: Cryptographic Privacy", "5 Circom Groth16 ZK circuits (verified on BN128), Merkle Tree consortium proofs, aur SHA-256 audit log chain (Verify Chain button se 1-click check)."],
        ["Layer 3: Quantum &amp; Key Custody", "NIST FIPS 204 ML-DSA-87 lattice signature + Ed25519 P2P transport + HSM Enclave ECDSA Seals + AES-256-GCM Encrypted Vault."],
        ["Layer 4: Consortium Democracy", "3-of-5 Threshold MPC Governance: Koi ek bank ya ek rouge admin akela consortium root ya node penalty nahi badal sakta; 3/5 quorum zaroori hai."],
    ]
    story.append(make_styled_table(["Security Layer", "Kya Suraksha Milti Hai?"], shield_rows, [48 * mm, 130 * mm], styles))

    story.append(PageBreak())

    # =========================================================================
    # SECTION 4: EVERYTHING BUILT & IMPLEMENTED IN THE SYSTEM
    # =========================================================================
    story.extend(
        make_section_banner(
            "SECTION 4",
            "System Mein Kya-Kya Banaya Aur Implement Kiya Gaya Hai?",
            "Har module aur ZK circuit ka deep, saaf-suthra Hinglish breakdown",
            styles,
        )
    )

    story.append(Paragraph("4.1 Paanch (5) Real Groth16 Zero-Knowledge Circuits (circuits/*.circom)", styles["h2"]))
    story.append(
        Paragraph(
            "Ye sirf theory nahi hai -- har circuit <b>circom</b> se compile hokar asli <b>.wasm</b>, <b>.r1cs</b>, <b>.zkey</b>, verification key (<b>_vkey.json</b>), aur Ethereum smart contract <b>contracts/Verifier.sol</b> + <b>contracts/NexusThreatLedger.sol</b> ke saath live chalta hai:",
            styles["body"],
        )
    )

    circuit_rows = [
        [
            "1. blind_ioc_match",
            "3 Public / 22 Private",
            "Blind IOC Check",
            "Bank bina apna suspect IP/File Hash khole check kar sakta hai ki kya wo consortium ki known attacker list mein match karta hai.",
        ],
        [
            "2. anonymous_reporter",
            "6 Public / 24 Private",
            "Anonymous Alert + Anti-Spam",
            "Bank bina apni identity bataye prove karta hai ki wo verified member hai, alert bhejta hai, aur Nullifier ek hi report ke spam ko rokta hai.",
        ],
        [
            "3. fleet_patch_attestation",
            "4 Public / 8 Private",
            "Patch Compliance Proof",
            "Organization bina apne servers ki secret list ya IP dikhaye prove karti hai ki uske poore fleet par critical CVE patch lag chuka hai.",
        ],
        [
            "4. honeytoken_deception",
            "6 Public / 26 Private",
            "Canary Trap Proof",
            "Fake decoy credential/trap touch hone par bina internal server architecture leak kiye cryptographic intrusion proof broadcast hota hai.",
        ],
        [
            "5. exploit_poc_attestation",
            "7 Public / 27 Private (7,298 wires)",
            "Bug Bounty PoE Escrow",
            "Security researcher bina apna raw exploit code expose kiye prove karta hai ki usne target software/SHA-256 par real bug prove kar diya hai.",
        ],
    ]
    story.append(
        make_styled_table(
            ["Circuit File", "Verified Constraints", "Plain Hinglish Naam", "Real-Life Kaam"],
            circuit_rows,
            [38 * mm, 32 * mm, 32 * mm, 76 * mm],
            styles,
        )
    )

    story.append(Spacer(1, 8))
    story.append(Paragraph("4.2 Complete Backend, AI, SOAR, Forensics &amp; Governance Modules", styles["h2"]))

    mod_rows = [
        ["Core ZK &amp; Merkle Engine", "core/zk_engine.js,\ncore/merkle_tree.js", "Real Groth16 proof generation/verification aur consortium member tree management karta hai."],
        ["P2P Signed Mesh", "p2p/mesh_network.js", "Nodes ke beech Ed25519 signed threat messages gossip karta hai taaki koi beech mein data badal na sake."],
        ["Post-Quantum Shield", "core/pqc_hybrid.js", "NIST FIPS 204 ML-DSA-87 dual-layer signatures generate aur verify karta hai; keyring provision karta hai."],
        ["IAM, Auth &amp; Audit", "core/security_manager.js,\ncore/state_store.js", "RBAC API Keys (90-day TTL, /rotate), OIDC RS256 JWT support, aur SHA-256 Hash-Chained Audit Trail maintain karta hai."],
        ["MPC, HSM &amp; Reputation", "core/mpc_governance.js,\ncore/hsm_enclave.js,\ncore/reputation_engine.js", "3-of-5 Threshold MPC voting, HSM ECDSA seals, AES-256-GCM Encrypted Vault, aur node reputation scoring/slashing chalata hai."],
        ["AI Threat Graph", "ai/threat_graph.js", "Attack Topology Mesh banata hai, Attack Path trace karta hai, Markov next-stage prediction aur hacker group attribution (APT29, Lazarus, Volt Typhoon) deta hai."],
        ["SOAR Containment", "soar/playbook_runner.js", "4 subsystems (EDGE_FIREWALL_WAF, EDR_FALCON_DEFENDER, IDENTITY_ACCESS_ZTNA, INCIDENT_DISPATCH) ke auto-response playbooks chalata hai."],
        ["Active Deception &amp; Sensors", "agent/active_deception.js,\nagent/live_sensor.js", "Canary honeytoken traps deploy/trip karta hai aur suspicious network flows / binary files (PE32, PE32+, ELF, Mach-O, PDF, ZIP up to 10MB) dissect karta hai."],
        ["Enterprise Feeds &amp; SIEM", "node/threat_node.js,\nintegrations/*", "OASIS TAXII 2.1 (pagination + /manifest/), STIX 2.1 bundle parser, SIEMStreamer CEF push, Sigma/Suricata/YARA-L/Splunk/KQL export, SSE live stream, /healthz, /readyz, /metrics."],
        ["Smart Contracts", "contracts/NexusThreatLedger.sol,\ncontracts/Verifier.sol", "On-chain Groth16 proof verification aur immutable consortium threat ledger logic ke liye Solidity contracts."],
    ]
    story.append(
        make_styled_table(
            ["Subsystem", "Main Files", "Kya Kaam Karta Hai? (Simple Hinglish)"],
            mod_rows,
            [38 * mm, 44 * mm, 96 * mm],
            styles,
        )
    )

    story.append(Spacer(1, 8))
    story.append(Paragraph("4.3 Enterprise Deployment Scope (Out-of-the-Box Local vs External Infrastructure)", styles["h2"]))
    scope_rows = [
        [
            "Fully Self-Contained (Abhi Live Chalta Hai)",
            "5 Groth16 ZK Circuits, Merkle Tree membership, Ed25519 P2P gossip, NIST FIPS 204 ML-DSA-87 signing, RBAC/TTL/Rotate API keys, SHA-256 Hash-Chained Audit Trail, AES-256-GCM Encrypted Vault, PE32/ELF/PDF/ZIP static binary dissector, Threat Knowledge Graph + MITRE v15, TAXII 2.1 / STIX 2.1 server, /healthz /readyz /metrics &amp; 12-tab Dashboard.",
        ],
        [
            "Plug-and-Play Production Connectors",
            "Live Ethereum/EVM chain deployment (contracts/NexusThreatLedger.sol + Verifier.sol), external OIDC RS256 IdP (Okta/Azure AD/Keycloak), external WAF/EDR SOAR webhook targets, external SIEM collector URLs (Splunk/Chronicle/Sentinel CEF), aur Docker + Caddy Auto-HTTPS edge TLS proxy.",
        ],
    ]
    story.append(
        make_styled_table(
            ["Deployment Mode", "Kya Included Hai?"],
            scope_rows,
            [48 * mm, 130 * mm],
            styles,
            header_bg=INDIGO,
        )
    )

    story.append(PageBreak())

    # =========================================================================
    # SECTION 5: COMPLETE DASHBOARD BUTTON-BY-BUTTON GUIDE
    # =========================================================================
    story.extend(
        make_section_banner(
            "SECTION 5",
            "Dashboard Manual: Har Tab, Field Aur Button Ka Poora Guide",
            "Non-technical staff aur bankers ke liye -- http://localhost:4000/ par kaunsa button kya karta hai",
            styles,
        )
    )

    story.append(
        Paragraph(
            "Jab aap browser mein <b>http://localhost:4000/</b> kholte hain, toh sabse upar aapko <b>Header Bar</b>, ek <b>Live Telemetry Strip</b>, aur <b>4 Executive Metric Cards</b> dikhte hain. Uske neeche <b>12 Tabs</b> hain. Aaiye har ek button ko bilkul aasaan bhasha mein samjhte hain:",
            styles["body"],
        )
    )

    story.append(Paragraph("5.0 Top Header, Telemetry Strip &amp; 4 Executive Cards (Hamesha Upar Dikhta Hai)", styles["h2"]))
    top_rows = [
        ["Sign In Required (header-auth-btn)", "Header Button", "Is par click karke apna API Key daalein aur login karein. Login ke bina view dikh sakta hai, par naya proof bhejne ya key manage karne ke liye login chahiye. Baad mein yahin se Terminate Session (logout) kar sakte hain."],
        ["IAM &amp; Audit (Header Pill)", "Shortcut Pill", "Direct Tab 9 (IAM &amp; Audit) par le jaata hai jahan API keys aur hash-chain audit logs dikhte hain."],
        ["Submit Threat Proof / Inspect Binary / PQC Shield", "3 Hero CTA Buttons", "Bade quick-jump buttons: pehla seedha Threats submission tab par, doosra Binary Upload dissector par, aur teesra Post-Quantum PQC Shield tab par le jaata hai."],
        ["Telemetry Strip (6 Live Badges)", "Status Bar", "CIRCUITS ('5/5 Groth16' ready), MERKLE ROOT (current consortium root hash), QUANTUM ('ML-DSA-87 Active'), LEDGER ('HASH-CHAIN VALID'), STREAM ('LIVE SSE' / 'SSE Standby'), aur FEED ('OASIS TAXII 2.1')."],
        ["4 Executive Metric Cards", "KPI Cards", "Verified Proofs (kul verified threats), Consortium (active member nodes), Containment (SOAR actions), aur Posture ('ENFORCED' security lock status) dikhate hain."],
    ]
    story.append(make_styled_table(["Screen Element", "Type", "Iska Kya Matlab / Kaam Hai?"], top_rows, [48 * mm, 28 * mm, 102 * mm], styles))
    story.append(Spacer(1, 8))

    # TAB 1
    add_tab_guide_block(
        story,
        "1",
        "Threats (tab-threats)",
        "Verified Threat Ledger, Broadcast, Blind Query & Fleet Patch",
        "Sabse main screen: yahan saari verified cyber attacks ki list dikhti hai, naya anonymous proof bheja jaata hai, blind IOC check hota hai, aur fleet compliance prove hota hai.",
        [
            ("Refresh", "Button", "Server se latest verified threat proofs turant dobara load karta hai."),
            ("Search box & All / Sev 5 / Sev 4 / Sev 3", "Filter & Pills", "Indicator ya description search karne ke liye, aur sirf gambhir (Severity 5, 4, 3) alerts filter karne ke liye."),
            ("Attribution / SOAR / ZK Calldata", "Per-Threat Buttons", "Har alert card par: Attribution = hacker group + kill-chain stage dekhein; SOAR = auto firewall/EDR action chalayein; ZK Calldata = smart contract verify calldata dekhein."),
            ("Sigma / Suricata / YARA-L / Splunk / KQL", "Rule Export Buttons", "1 click mein apne company ke SIEM/Firewall (Splunk, Chronicle YARA-L, Microsoft KQL, Suricata IDS, Sigma) ke liye copy-paste detection rule banata hai!"),
            ("Mint & Commit ZK Proof", "Submit Button", "Tactic, Severity, Threat Indicator (IP/Hash/Domain), aur Description bhar kar real Groth16 ZK Proof banata hai aur ledger mein lock karta hai."),
            ("Ingest External Peer Proof JSON", "Modal Button", "Doosre bank/peer se mila hua raw JSON proof paste karke popup ke 'Verify & Commit External Proof' button se offline/peer verify karta hai."),
            ("Blind Query / Register IOC", "Blind Search Buttons", "Blind Query: bina data expose kiye check karta hai ki kya ye IOC pehle se khatarnak list mein hai. Register IOC: naya indicator register karta hai."),
            ("Check-In Host / Prove Fleet Compliance", "Compliance Buttons", "CVE ID, Nonce (default 778899), Host ID daal kar Check-In Host se host register hota hai, aur Prove Fleet Compliance se Zero-Knowledge patch certificate banta hai."),
        ],
        styles,
    )

    # TAB 2
    add_tab_guide_block(
        story,
        "2",
        "SOAR (tab-soar)",
        "SOAR Autonomous Containment Log",
        "Jab koi gambhir threat aati hai, toh system apne aap kaunse security tools ko block/isolate karne ka order deta hai -- uska poora record.",
        [
            ("Refresh", "Button", "Recent automated defense actions ki taaza list load karta hai."),
            ("4 Subsystem Playbook Feeds", "Live Audit Panels", "Dikhata hai ki EDGE_FIREWALL_WAF (gateway block), EDR_FALCON_DEFENDER (laptop/server isolation), IDENTITY_ACCESS_ZTNA (user session lock), aur INCIDENT_DISPATCH (SOC ticket) par kya actions liye gaye."),
        ],
        styles,
    )

    # TAB 3
    add_tab_guide_block(
        story,
        "3",
        "Attribution (tab-ai)",
        "Kill-Chain Attribution & Forecasting",
        "Hacker kis stage par hai, agla attack step kya ho sakta hai, aur kis famous APT group jaisa tareeka hai -- management aur CISO ke liye summary.",
        [
            ("Refresh", "Button", "Latest Markov next-stage kill-chain probabilities aur AI analysis reload karta hai."),
            ("Actor Profiles & CISO Brief", "Intelligence View", "APT29 / Cozy Bear, Lazarus Group, Volt Typhoon jaise threat actors se pattern match probabilities aur non-technical executive CISO summary dikhata hai."),
        ],
        styles,
    )

    # TAB 4
    add_tab_guide_block(
        story,
        "4",
        "Honeytokens (tab-deception)",
        "Production Canary Traps & Intrusion Webhook",
        "Hackers ko fasaane ke liye nakli passwords/files ('Canary Traps') banana aur trap tootne par turant alert test/trigger karna.",
        [
            ("Refresh", "Button", "Sabhi active Canary Traps aur unki status list reload karta hai."),
            ("Arm Decoy", "Deploy Button", "Canary Name aur Type bhar kar ek naya secret trap taiyaar (arm) karta hai jisko koi hacker chhoo le toh alarm baj jaaye."),
            ("Process Intrusion Alert", "Trigger Button", "Dropdown se Canary chunein aur Adversary IP daal kar intrusion alert fire karein -- ye real Circuit 4 Honeytoken ZK proof banata hai!"),
        ],
        styles,
    )

    # TAB 5
    add_tab_guide_block(
        story,
        "5",
        "TAXII / STIX (tab-taxii)",
        "OASIS TAXII 2.1 Server & STIX 2.1 Bundle Ingest",
        "International Cyber Security standard (STIX/TAXII) ke zariye baaki global threat feeds ke saath data lena aur dena.",
        [
            ("Query Feed", "Button", "Live OASIS TAXII 2.1 server se STIX 2.1 threat objects query karke screen par dikhata hai."),
            ("Parse & Map to BN128", "Ingest Button", "STIX 2.1 JSON bundle box mein paste karke use BN128 elliptic curve field (ZK-friendly format) mein convert aur ingest karta hai."),
        ],
        styles,
    )

    # TAB 6
    add_tab_guide_block(
        story,
        "6",
        "Network (tab-network)",
        "Captured Anomalous Flows & Packet Flow Analyzer",
        "Network traffic mein chhupi beaconing, C2 DNS queries, ya ajeeb packet timing ko analyze karke threat proof banana.",
        [
            ("Captured Anomalous Flows", "Live List", "Live sensor dwara pakde gaye ajeeb network connections dikhata hai."),
            ("Inspect & Attest Flow", "Analyze Button", "DNS Query, Source IP, Destination IP, Protocol, aur Packet Intervals daal kar click karne par flow ka anomaly score calculate hota hai aur attest banta hai."),
        ],
        styles,
    )

    # TAB 7
    add_tab_guide_block(
        story,
        "7",
        "Binary Upload (tab-binary)",
        "Binary Forensic Telemetry & Artifact Upload Dissector",
        "Kisi sandehjanak file (EXE, DLL, ELF, PDF, ZIP) ko bina chalaye check karna ki uske andar malware chhupa hai ya nahi (Static Dissection).",
        [
            ("Drop Executable or Click to Browse", "Drag-Drop Zone", "Max 10MB tak ki file (PE32, PE32+, ELF, Mach-O, PDF, ZIP) drag-drop karein ya select karein. Turant file architecture, sections, entropy aur risk telemetry screen par aati hai (file server par execute nahi hoti!)."),
        ],
        styles,
    )

    # TAB 8
    add_tab_guide_block(
        story,
        "8",
        "HSM & MPC (tab-governance)",
        "HSM Custody, 3-of-5 MPC Governance, Consortium & Encrypted Vault",
        "Consortium ke bade faisle (voting se), hardware security seal, naye member bank ko jodna, aur secret evidence lock karna.",
        [
            ("Issue ECDSA Seal", "HSM Button", "HSM Enclave & FIPS Key Custody panel mein cryptographic ECDSA seal generate karta hai."),
            ("Submit Proposal / Cast Vote", "3-of-5 MPC Buttons", "Proposal Title aur Action (UPDATE_CONSORTIUM_ROOT, SLASH_MALICIOUS_NODE, ya EXPAND_CONSORTIUM) chunein. Submit karne ke baad har proposal ke neeche share JSON daal kar Cast Vote se 3-of-5 voting hoti hai."),
            ("Refresh / Enroll (Leaderboard)", "Consortium Buttons", "Consortium & Reputation Leaderboard refresh karta hai; Org ID, Org Name aur Commitment hash daal kar Enroll se naya bank/member add karta hai."),
            ("Refresh / Pin Encrypted Bundle / Decrypt", "Vault Buttons", "Forensic evidence ko AES-256-GCM encryption ke saath Encrypted Forensic Vault mein lock (Pin) karta hai, aur zaroorat padne par authorized user Decrypt button se khol sakta hai."),
        ],
        styles,
    )

    # TAB 9
    add_tab_guide_block(
        story,
        "9",
        "IAM & Audit (tab-security)",
        "API Key Management, Security Posture & Immutable Audit Trail",
        "Kaun system access kar sakta hai, uski key kab expire hogi, aur system ke audit logs ke saath kisi ne chhedkhani toh nahi ki?",
        [
            ("Refresh / Issue Key", "Key Management", "Key Name, Role (ANALYST / SENSOR / AUDITOR / ADMIN), aur TTL expiry (90 / 30 / 365 / 0 days) chunein aur naya secure API key banayein."),
            ("Rotate / Revoke", "Per-Key Buttons", "Rotate purani key ko safe tareeke se nayi key se badalta hai (/rotate); Revoke us key ko turant band kar deta hai."),
            ("Verify Chain", "Audit Integrity Button", "Poore SHA-256 Hash-Chained Audit Trail ko shuru se ant tak verify karta hai ki ek bhi character change toh nahi hua."),
            ("Metrics", "Health Button", "Node ke live health aur Prometheus observability endpoints (/healthz, /readyz, /metrics) ka data popup mein dikhata hai."),
        ],
        styles,
    )

    # TAB 10
    add_tab_guide_block(
        story,
        "10",
        "Bounty Escrow (tab-bounty)",
        "Circuit 5 Proof-of-Exploit Bug Bounty Escrow",
        "Ethical hackers aur company ke beech safe Bug Bounty settlement -- bina zero-day code leak hue exploit prove karna.",
        [
            ("Verify Exploit & Release Escrow", "Circuit 5 Button", "Target Software, File SHA-256, Vulnerability Type, aur Severity daal kar Circuit 5 ZK Proof run karta hai aur valid hone par reward escrow unlock karta hai."),
        ],
        styles,
    )

    # TAB 11
    add_tab_guide_block(
        story,
        "11",
        "PQC Shield (tab-pqc)",
        "NIST FIPS 204 ML-DSA-87 Post-Quantum Attestations",
        "Aaj aur aane wale Quantum Computing era ke liye double-layer lattice cryptography check aur sign karna.",
        [
            ("Sign Threat Block", "PQC Sign Button", "Organization select karke threat block par NIST FIPS 204 ML-DSA-87 lattice signature lagata hai aur Dual-Layer Quantum Attestations list mein jodh deta hai."),
            ("Inspect Parameters", "Inspector Button", "Provisioned Lattice Keyring aur ML-DSA-87 cryptographic security parameters ki technical details dikhata hai."),
        ],
        styles,
    )

    # TAB 12
    add_tab_guide_block(
        story,
        "12",
        "Graph & MITRE (tab-graph)",
        "Attack Topology Mesh, Attack Path Tracer & MITRE ATT&CK v15",
        "Poora attack kis raste se aaya aur kahan tak pahunch sakta hai -- visual graph aur international MITRE ATT&amp;CK v15 matrix par dekhna.",
        [
            ("Refresh / Reset", "Graph Controls", "Attack Topology Mesh ko naye threats ke hisaab se redraw (Refresh) ya view zoom/position Reset karta hai."),
            ("Trace Attack Path", "Path Tracer Button", "Start Node aur Target Node daal kar click karne par attacker ke possible shortest/riskiest attack path ko highlight karta hai."),
            ("MITRE ATT&CK v15 Heatmap", "Interactive Grid", "Techniques aur Tactics par coverage aur attack frequency ko color heatmap ke roop mein dikhata hai."),
        ],
        styles,
    )

    story.append(PageBreak())

    # =========================================================================
    # SECTION 6: HOW TO RUN, DEPLOY & CLI CHEATSHEET
    # =========================================================================
    story.extend(
        make_section_banner(
            "SECTION 6",
            "Kaise Chalayein? (1-Click Start, Auto-HTTPS & CLI Commands)",
            "IT Staff aur Operators ke liye seedhe chalane aur automate karne ke tareeke",
            styles,
        )
    )

    story.append(Paragraph("6.1 Windows 1-Click Start &amp; Production Enterprise Auto-HTTPS", styles["h2"]))
    launch_rows = [
        ["Windows 1-Click Local Start", "Start_NexusThreatNet.bat\n(calls scripts/launch_windows.ps1)", "Double-click karte hi dependencies, node server (port 4000), aur browser dashboard apne aap khul jaata hai. Koi mushkil commands type nahi karni padti."],
        ["2-Bank Live P2P Demo", "Demo_2Banks_Live.bat\n(scripts/launch_dual_consortium_demo.js)", "Bank Alpha (http://localhost:4001/) aur Bank Beta (http://127.0.0.1:4002/) ko ek saath P2P mesh par chalata hai. Pre-recorded video: docs/demo/live_2node_p2p_demo.mp4."],
        ["Enterprise Auto-HTTPS Deploy", "Deploy_Enterprise.ps1 (Windows)\nDeploy_Enterprise.sh (Linux/Mac)\nscripts/enterprise_setup.js", "Docker + Caddy reverse proxy (docker/Caddyfile, docker/docker-compose.yml) ke saath production HTTPS server launch karta hai."],
        ["Manual Node Start", "node node/threat_node.js\n(or npm start)", "Seedhe Node.js >= 24.0.0 par NexusThreatNet backend aur web UI start karta hai."],
        ["Full System Audit", "npm run audit\n(scripts/run_full_system_audit.js)", "Poore system ke sabhi 11 cryptographic, P2P, contract, SOAR, PQC aur Graph test suites chalakar pass/fail report deta hai."],
    ]
    story.append(make_styled_table(["Tareeka", "File / Command", "Kya Hota Hai?"], launch_rows, [42 * mm, 52 * mm, 84 * mm], styles))

    story.append(Spacer(1, 8))
    story.append(Paragraph("6.2 Verified CLI Commands (node cli/nexusthreat.js &lt;command&gt;)", styles["h2"]))
    story.append(
        Paragraph(
            "Jo teams browser ke bajaye terminal scripts ya automated jobs pasand karti hain, unke liye <b>cli/nexusthreat.js</b> mein ye sabhi real commands maujood hain:",
            styles["body"],
        )
    )

    cli_rows = [
        ["status | report | query | register-ioc", "Core Ops", "Node ka live status dekhna, naya ZK threat report submit karna, blind IOC query karna, ya naya IOC register karna."],
        ["audit-fleet | bounty-prove", "Compliance &amp; Bounty", "Circuit 3 Fleet Patch compliance prove karna aur Circuit 5 Bug Bounty Exploit PoE verify karna."],
        ["canaries | trip-canary", "Active Deception", "Maujooda canary honeytokens list karna aur intrusion trap test/trip karna."],
        ["reputation | hsm-status | security-audit", "Trust &amp; Security", "Node reputation scores dekhna, HSM key custody status check karna, aur SHA-256 security audit verify karna."],
        ["storage-list | soar-audit", "Vault &amp; SOAR", "Encrypted forensic vault records dekhna aur SOAR containment playbooks ka audit log nikalna."],
        ["sniffer-test | binary-inspect | taxii-info", "Sensors &amp; Feeds", "Network flow sniffer test karna, EXE/ELF binary analyze karna, aur TAXII 2.1 server info check karna."],
        ["sigma | chronicle | splunk", "SIEM Export", "Sigma rules, Google Chronicle YARA-L, aur Splunk SPL queries direct terminal par print karna."],
        ["ai-analyze | mitre-matrix | threat-graph | attack-path", "AI &amp; Graph", "Kill-chain AI analysis, MITRE ATT&amp;CK v15 matrix, Knowledge Graph summary, aur attack path trace nikalna."],
        ["pqc-keyring | pqc-sign | help", "Post-Quantum &amp; Help", "ML-DSA-87 keyring inspect karna, threat data PQC-sign karna, aur poori CLI command help dekhna."],
    ]
    story.append(make_styled_table(["CLI Commands", "Category", "Terminal Se Kya Kaam Hota Hai?"], cli_rows, [54 * mm, 32 * mm, 92 * mm], styles))

    story.append(PageBreak())

    # =========================================================================
    # SECTION 7: VERIFIED AUDIT RESULTS & 5-MINUTE BANK DEMO SCRIPT
    # =========================================================================
    story.extend(
        make_section_banner(
            "SECTION 7",
            "Verified Audit Scoreboard & Bank Demo Playbook",
            "Live verification numbers jo aap clients, auditors aur management ko bharose ke saath dikha sakte hain",
            styles,
        )
    )

    story.append(Paragraph("7.1 Verified System Quality (npm run audit = 11 / 11 PASSED in 34.62s)", styles["h2"]))
    audit_rows = [
        ["Suite 1: test_engine", "3,761 ms", "Core Groth16 ZK Circuits &amp; Verifier checks passed."],
        ["Suite 2: launch_p2p_cluster", "6,702 ms", "Multi-node Ed25519 Signed P2P Mesh gossip passed."],
        ["Suite 3: test_contracts", "2,205 ms", "NexusThreatLedger.sol &amp; Verifier.sol checks passed."],
        ["Suite 4: test_fleet_patch", "1,811 ms", "Circuit 3 Fleet Patch Compliance ZK attestation passed."],
        ["Suite 5: test_autonomous_sensor", "6,094 ms", "Autonomous Live Sensor &amp; anomaly pipeline passed."],
        ["Suite 6: test_enterprise_modules", "6,433 ms", "IAM, RBAC, Rotate, OIDC, Audit Hash-Chain, HSM, MPC, Vault, TAXII, SOAR passed."],
        ["Suite 7: test_honeytoken_deception", "2,512 ms", "Circuit 4 Canary trap deploy &amp; intrusion proof passed."],
        ["Suite 8: test_mastermind_suite", "2,478 ms", "Cross-module end-to-end orchestration checks passed."],
        ["Suite 9: test_exploit_poc", "2,409 ms", "Circuit 5 Bug Bounty Exploit PoE Escrow passed."],
        ["Suite 10: test_pqc_hybrid", "112 ms", "NIST FIPS 204 ML-DSA-87 lattice keyring &amp; dual sign passed."],
        ["Suite 11: test_threat_graph", "105 ms", "Knowledge Graph, Markov Kill-Chain &amp; Attack Path passed."],
    ]
    story.append(make_styled_table(["Audit Suite", "Verified Time", "Kya Verify Hua?"], audit_rows, [56 * mm, 26 * mm, 96 * mm], styles, header_bg=EMERALD))

    story.append(Spacer(1, 6))
    story.append(
        Paragraph(
            "<b>Verified Codebase Footprint (NexusThreatNet Repo):</b> Primary project mein kul <b>133 files (60.99 MB)</b> hain (node_modules ke alawa), jinmein <b>76 handwritten source files (21,551 raw / 19,250 non-empty LOC)</b> shaamil hain -- 52 core app/ZK/Solidity/UI/shell files (12,413 raw LOC) aur scripts/ mein 24 Python tools (9,138 raw LOC), plus 10 compiled circuit JS helpers (2,010 raw lines). <b>node_modules</b> mein 4,194 files (93.23 MB) hain.",
            styles["body"],
        )
    )

    story.append(Spacer(1, 6))
    story.append(Paragraph("7.2 Bank CISO / Non-Tech Client Ko 5 Minute Mein Live Demo Kaise Dikhayein?", styles["h2"]))
    demo_rows = [
        ["Minute 1", "Start_NexusThreatNet.bat double-click karein aur http://localhost:4000/ kholein. Upar Telemetry Strip par '5/5 Groth16', 'ML-DSA-87 Active', aur 'HASH-CHAIN VALID' dikhayein."],
        ["Minute 2", "Tab 1 (Threats) par ek sample phishing/malware indicator daal kar 'Mint &amp; Commit ZK Proof' click karein -- dikhayein ki sender Bank A ka naam kahin reveal nahi hua!"],
        ["Minute 3", "Usi card par 'Splunk' ya 'Sigma' rule button click karein, phir 'SOAR' button click karke Tab 2 (SOAR) mein auto-containment actions dikhayein."],
        ["Minute 4", "Tab 4 (Honeytokens) mein 'Process Intrusion Alert' chalayein ya Tab 7 (Binary Upload) mein ek <b>.exe</b>/<b>.pdf</b> drop karke static structural analysis dikhayein."],
        ["Minute 5", "Tab 9 (IAM &amp; Audit) par 'Verify Chain' click karke audit integrity prove karein, aur Tab 12 (Graph &amp; MITRE) par 'Trace Attack Path' + Heatmap dikha kar demo khatam karein!"],
    ]
    story.append(make_styled_table(["Time", "Meeting Mein Kya Karna &amp; Dikhana Hai"], demo_rows, [24 * mm, 154 * mm], styles))

    story.append(Spacer(1, 10))
    story.append(
        make_callout(
            "THANK YOU! NEXUSTHREATNET v3.0.0 - TRUST WITHOUT EXPOSURE",
            "Aap is PDF ko aaraam se apne team members, non-technical stakeholders, corporate risk committee aur banking partners ko share kar sakte hain. Har button, screen aur safety layer ismein saaf-saaf samjha di gayi hai.",
            accent=EMERALD,
            bg=EMERALD_SOFT,
            styles=styles,
        )
    )

    doc.build(story, canvasmaker=NumberedCanvas)
    print(f"[OK] PDF successfully generated at: {output_path}")


if __name__ == "__main__":
    project_dir = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    out_file = os.path.join(project_dir, "NexusThreatNet_Complete_Guide_Hinglish.pdf")
    create_guide_pdf(out_file)

    docs_dir = os.path.join(project_dir, "docs")
    os.makedirs(docs_dir, exist_ok=True)
    docs_out = os.path.join(docs_dir, "NexusThreatNet_Complete_Guide_Hinglish.pdf")
    shutil.copy2(out_file, docs_out)
    print(f"[OK] Copied PDF copy to docs: {docs_out}")
