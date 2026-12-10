"""A stored report as a PDF file (Reports › a report › Download PDF; attached to mailed reports when set).

Made with fpdf2 - no browser, no external program. Everything that shapes the file is a setting under
Settings › Search, maps & export: paper size, orientation, rows per table, whether the AI analysis is printed, a
footer text and the font. The default font is DejaVu Sans (installed in the image) so names in any script print;
when no font file is found the built-in Helvetica is used and characters outside Latin-1 become "?".
"""
from __future__ import annotations

import logging
import os
import re
from datetime import datetime
from typing import Any

from . import report_layout as rl

log = logging.getLogger(__name__)

FONT_CANDIDATES = (
    "/usr/share/fonts/truetype/dejavu/DejaVuSans.ttf",
    "/usr/share/fonts/dejavu/DejaVuSans.ttf",
    "/usr/share/fonts/TTF/DejaVuSans.ttf",
    "/usr/share/fonts/truetype/noto/NotoSans-Regular.ttf",
    "/usr/share/fonts/truetype/liberation/LiberationSans-Regular.ttf",
)
ACCENT = (37, 99, 235)
MUTED = (110, 116, 128)
SEVERITY_RGB = {"critical": (162, 28, 175), "high": (185, 28, 28), "medium": (180, 83, 9), "low": (14, 116, 144),
                "info": (71, 85, 105)}


def find_font(path: str = "") -> tuple[str, str] | None:
    """(regular, bold) font files: the configured one, else the first installed candidate. Bold: the file next to
    it named ...-Bold / ...Bold, else the regular file again."""
    for cand in ([path.strip()] if path and path.strip() else []) + list(FONT_CANDIDATES):
        if os.path.isfile(cand):
            base, ext = os.path.splitext(cand)
            for bold in (base + "-Bold" + ext, re.sub(r"-Regular$", "", base) + "-Bold" + ext, base + "Bold" + ext):
                if os.path.isfile(bold):
                    return cand, bold
            return cand, cand
    return None


def markdown_lines(text: str) -> list[tuple[str, str]]:
    """The AI's markdown as (style, text) lines for print: 'h' heading, 'b' bullet, 'p' paragraph, '' blank."""
    out: list[tuple[str, str]] = []
    for raw in (text or "").replace("\r", "").split("\n"):
        line = raw.strip()
        if not line:
            if out and out[-1][0]:
                out.append(("", ""))
            continue
        if re.fullmatch(r"[-*_]{3,}", line) or re.fullmatch(r"\|?[\s:|-]+\|?", line):
            continue  # rules and the separator row of a table
        plain = re.sub(r"\*\*(.+?)\*\*|__(.+?)__|`(.+?)`", lambda m: m.group(1) or m.group(2) or m.group(3), line)
        plain = re.sub(r"\[([^\]]+)\]\([^)]+\)", r"\1", plain)
        if m := re.match(r"#{1,6}\s+(.*)", plain):
            out.append(("h", m.group(1)))
        elif m := re.match(r"(?:[-*+]|\d+[.)])\s+(.*)", plain):
            out.append(("b", m.group(1)))
        elif plain.startswith("|"):
            out.append(("p", "   ".join(c.strip() for c in plain.strip("|").split("|"))))
        else:
            out.append(("p", plain))
    while out and not out[-1][0]:
        out.pop()
    return out


def render(report: dict[str, Any], settings: Any) -> bytes:
    """The PDF of a report row (title, created_at, period_h, data, ai_summary)."""
    from fpdf import FPDF
    from fpdf.enums import XPos, YPos
    from fpdf.fonts import FontFace

    data = report.get("data") or {}
    lay = rl.layout(data)
    tz = getattr(settings, "timezone", "") or "UTC"
    max_rows = max(1, int(getattr(settings, "pdf_max_rows", 15) or 15))
    footer_text = str(getattr(settings, "pdf_footer", "") or "")
    fonts = find_font(getattr(settings, "pdf_font_path", "") or "")
    unicode_ok = fonts is not None

    def t(value: Any) -> str:
        s = str(value if value is not None else "")
        s = "".join(ch if ch >= " " or ch == "\n" else " " for ch in s)
        return s if unicode_ok else s.encode("latin-1", "replace").decode("latin-1")

    class Doc(FPDF):
        def footer(self) -> None:
            self.set_y(-12)
            self.set_font(FAMILY, "", 8)
            self.set_text_color(*MUTED)
            left = " · ".join(x for x in (footer_text, "Looking Glass") if x)
            self.cell(0, 5, t(left), new_x=XPos.LMARGIN, new_y=YPos.TOP)
            self.cell(0, 5, f"{self.page_no()} / {{nb}}", align="R")

    pdf = Doc(orientation="L" if getattr(settings, "pdf_orientation", "portrait") == "landscape" else "P",
              unit="mm", format="letter" if getattr(settings, "pdf_page", "A4") == "Letter" else "A4")
    FAMILY = "helvetica"
    if fonts:
        try:
            pdf.add_font("body", "", fonts[0])
            pdf.add_font("body", "B", fonts[1])
            FAMILY = "body"
        except Exception as exc:  # noqa: BLE001 - not a usable font file: the built-in one
            log.warning("PDF font %s cannot be used (%s): using Helvetica", fonts[0], exc)
            unicode_ok = False
    pdf.set_margins(14, 14, 14)
    pdf.set_auto_page_break(True, margin=16)
    pdf.alias_nb_pages()
    pdf.set_title(t(report.get("title") or "Report"))
    pdf.set_creator("Looking Glass")
    pdf.add_page()
    width = pdf.w - pdf.l_margin - pdf.r_margin

    # ---- head
    pdf.set_font(FAMILY, "B", 17)
    pdf.multi_cell(width, 8, t(report.get("title") or "Report"), new_x=XPos.LMARGIN, new_y=YPos.NEXT, align="L")
    hours = report.get("period_h") or data.get("hours") or 0
    days = hours / 24
    sub = data.get("subtitle") or (f"last {days:g} day{'s' if days != 1 else ''}" if hours >= 24 else f"last {hours:g} hours")
    cats = data.get("categories") or []
    if data.get("layout") != "sections" and cats and len(cats) < len(rl.ALL_CATEGORIES):
        sub += " · covers " + " + ".join(cats)
    created = rl.fmt_time(report.get("created_at") or datetime.now().astimezone(), tz)
    pdf.set_font(FAMILY, "", 9)
    pdf.set_text_color(*MUTED)
    pdf.multi_cell(width, 5, t(f"{sub} · created {created}"), new_x=XPos.LMARGIN, new_y=YPos.NEXT, align="L")
    pdf.set_text_color(0, 0, 0)
    pdf.ln(3)

    # ---- the numbers on top: boxes, as many per row as fit
    kpis = lay["kpis"]
    if kpis:
        per_row = 6 if pdf.w > 250 else 4
        gap, box_h = 3, 17
        box_w = (width - gap * (per_row - 1)) / per_row
        for i, k in enumerate(kpis):
            col = i % per_row
            if col == 0 and i:
                pdf.ln(box_h + gap)
            if col == 0 and pdf.get_y() + box_h > pdf.h - 18:
                pdf.add_page()
            x, y = pdf.l_margin + col * (box_w + gap), pdf.get_y()
            pdf.set_draw_color(205, 210, 220)
            pdf.rect(x, y, box_w, box_h)
            pdf.set_xy(x + 2, y + 2)
            pdf.set_font(FAMILY, "B", 12)
            value = k.get("v")
            pdf.cell(box_w - 4, 6, t(rl.cell(value, k.get("fmt", "")) if not isinstance(value, str) else value))
            delta = rl.change(value, k.get("prev")) if k.get("prev") is not None else ""
            pdf.set_xy(x + 2, y + 8)
            pdf.set_font(FAMILY, "", 7.5)
            pdf.set_text_color(*MUTED)
            pdf.cell(box_w - 4, 4, t(str(k.get("l") or "")[:34]))
            if delta:
                pdf.set_xy(x + 2, y + 12)
                pdf.cell(box_w - 4, 4, t(f"{delta} vs the period before"[:36]))
            pdf.set_text_color(0, 0, 0)
            pdf.set_xy(pdf.l_margin, y)
        pdf.ln(box_h + 5)

    def heading(text: str) -> None:
        if pdf.get_y() > pdf.h - 40:
            pdf.add_page()
        pdf.set_font(FAMILY, "B", 12)
        pdf.set_text_color(*ACCENT)
        pdf.multi_cell(width, 7, t(text), new_x=XPos.LMARGIN, new_y=YPos.NEXT, align="L")
        pdf.set_text_color(0, 0, 0)

    # ---- AI analysis
    ai = report.get("ai_summary") or ""
    if ai and getattr(settings, "pdf_include_ai", True):
        heading("AI analysis")
        for style, text in markdown_lines(ai):
            if not style:
                pdf.ln(2)
                continue
            pdf.set_font(FAMILY, "B" if style == "h" else "", 10 if style == "h" else 9)
            pdf.set_x(pdf.l_margin + (3 if style == "b" else 0))
            bullet = ("• " if unicode_ok else "- ") if style == "b" else ""
            pdf.multi_cell(width - (3 if style == "b" else 0), 4.6, t(bullet + text), new_x=XPos.LMARGIN, new_y=YPos.NEXT, align="L")
        pdf.ln(4)

    # ---- the tables
    head_style = FontFace(emphasis="BOLD", fill_color=(236, 239, 244))
    skip_empty = bool(getattr(settings, "pdf_skip_empty", True))
    empty: list[str] = []
    for sec in lay["sections"]:
        rows, cols = sec.get("rows") or [], sec.get("cols") or []
        note = str(sec.get("note") or "")
        if not rows and not sec.get("text") and not note and skip_empty:
            empty.append(str(sec.get("title") or ""))
            continue
        heading(str(sec.get("title") or ""))
        if sec.get("text"):
            pdf.set_font(FAMILY, "", 9)
            pdf.multi_cell(width, 4.6, t(sec["text"]), new_x=XPos.LMARGIN, new_y=YPos.NEXT, align="L")
        if not rows or not cols:
            if not sec.get("text"):
                pdf.set_font(FAMILY, "", 9)
                pdf.set_text_color(*MUTED)
                pdf.multi_cell(width, 5, t(note or "Nothing in this period."), new_x=XPos.LMARGIN, new_y=YPos.NEXT, align="L")
                pdf.set_text_color(0, 0, 0)
            pdf.ln(3)
            continue
        shown = rows[:max_rows]
        texts = [[rl.cell(r.get(c["k"]), c.get("fmt", ""), tz)[:140] for c in cols] for r in shown]
        # column widths from the content: numbers narrow, text shares what is left
        weights = []
        for i, c in enumerate(cols):
            longest = max([len(str(c["l"]))] + [len(row[i]) for row in texts])
            weights.append(max(5, min(longest, 14 if c.get("num") else 46)))
        pdf.set_font(FAMILY, "", 8)
        pdf.set_draw_color(205, 210, 220)
        with pdf.table(col_widths=tuple(weights), width=width, line_height=4.4, text_align=tuple(
                "RIGHT" if c.get("num") else "LEFT" for c in cols), headings_style=head_style, borders_layout="HORIZONTAL_LINES",
                padding=0.8) as table:
            hrow = table.row()
            for c in cols:
                hrow.cell(t(c["l"]))
            for r, row in zip(shown, texts):
                line = table.row()
                for c, text in zip(cols, row):
                    rgb = SEVERITY_RGB.get(str(r.get(c["k"]))) if c["k"] == "severity" else None
                    if rgb:
                        line.cell(t(text), style=FontFace(color=rgb, emphasis="BOLD"))
                    else:
                        line.cell(t(text))
        more = len(rows) - len(shown)
        if more > 0 or note:
            pdf.set_font(FAMILY, "", 7.5)
            pdf.set_text_color(*MUTED)
            parts = ([f"{more} more row{'s' if more != 1 else ''} on the report page"] if more > 0 else []) + ([note] if note else [])
            pdf.multi_cell(width, 4, t(" · ".join(parts)), new_x=XPos.LMARGIN, new_y=YPos.NEXT, align="L")
            pdf.set_text_color(0, 0, 0)
        pdf.ln(4)
    if empty:  # Settings › PDF: leave out empty tables - named in one line instead of a heading each
        pdf.set_font(FAMILY, "", 8)
        pdf.set_text_color(*MUTED)
        pdf.multi_cell(width, 4.2, t("Nothing in this period: " + ", ".join(empty) + "."), new_x=XPos.LMARGIN, new_y=YPos.NEXT, align="L")
        pdf.set_text_color(0, 0, 0)
    return bytes(pdf.output())


def filename(report: dict[str, Any]) -> str:
    """'looking-glass-weekly-security-report-12.pdf'."""
    slug = re.sub(r"[^a-z0-9]+", "-", str(report.get("title") or "report").lower()).strip("-")[:60] or "report"
    return f"looking-glass-{slug}-{report.get('id', '')}.pdf".replace("--", "-")
