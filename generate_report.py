# -*- coding: utf-8 -*-
"""Fresh generator for exray_Mini_Project_Report.docx following the VMSBUTU template."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import matplotlib.pyplot as plt
from matplotlib.patches import FancyArrowPatch, FancyBboxPatch
from docx import Document
from docx.enum.table import WD_ALIGN_VERTICAL, WD_TABLE_ALIGNMENT
from docx.enum.text import WD_ALIGN_PARAGRAPH
from docx.oxml import OxmlElement, parse_xml
from docx.oxml.ns import nsdecls, qn
from docx.shared import Inches, Pt, RGBColor

from core.analyzer import analyze_file

ROOT = Path(__file__).resolve().parent
ASSETS_DIR = ROOT / "report_assets"
OUT_DOCX = ROOT / "exray_Mini_Project_Report.docx"

FONT_BODY = "Times New Roman"
FONT_HINDI = "Nirmala UI"
FONT_CODE = "Consolas"

NAVY_HEX = "1B365D"
SLATE_ALT_HEX = "F7F9FC"
CODE_BG_HEX = "F4F6F8"
BORDER_HEX = "CBD5E1"

NAVY_RGB = RGBColor(0x1B, 0x36, 0x5D)
BLACK_RGB = RGBColor(0x00, 0x00, 0x00)
DARK_TEXT_RGB = RGBColor(0x11, 0x18, 0x27)
MUTED_RGB = RGBColor(0x47, 0x55, 0x69)
WHITE_RGB = RGBColor(0xFF, 0xFF, 0xFF)

HINDI_UNIV_NAME = "वीर माधो सिंह भंडारी उत्तराखण्ड प्रौद्योगिकी विश्वविद्यालय, देहरादून"

# Default page numbers (synchronized via Step 4 verification)
PAGE_NUMS: dict[str, str] = {
    "cert": "2",
    "profile": "3",
    "ack": "4",
    "abstract": "5",
    "objectives": "6",
    "toc": "7",
    "lists": "8",
    "abbr": "9",
    "ch1": "10",
    "ch2": "11",
    "ch3": "12",
    "ch4": "13",
    "ch5": "15",
    "ch6": "17",
    "refs": "18",
    "appx": "19",
    "t2_1": "11",
    "t3_1": "12",
    "t4_1": "14",
    "t5_1": "15",
    "t5_2": "16",
    "f4_1": "13",
    "f4_2": "13",
    "f5_1": "16",
    "f5_2": "16",
}


# ---------------------------------------------------------------------------
# High-resolution academic diagrams (10 x 4.1 in @ 300 DPI)
# ---------------------------------------------------------------------------
def _draw_box(
    ax: Any,
    x: float,
    y: float,
    w: float,
    h: float,
    title: str,
    subtitle: str = "",
    facecolor: str = "#F8FAFC",
    edgecolor: str = "#1B365D",
    title_color: str = "#1B365D",
    sub_color: str = "#334155",
    lw: float = 1.25,
    title_size: float = 8.8,
    sub_size: float = 7.1,
) -> None:
    patch = FancyBboxPatch(
        (x, y),
        w,
        h,
        boxstyle="round,pad=0.015,rounding_size=0.10",
        facecolor=facecolor,
        edgecolor=edgecolor,
        linewidth=lw,
        zorder=2,
    )
    ax.add_patch(patch)
    if subtitle:
        ax.text(
            x + w / 2,
            y + h * 0.65,
            title,
            ha="center",
            va="center",
            fontsize=title_size,
            fontweight="bold",
            color=title_color,
            family="DejaVu Sans",
            zorder=3,
        )
        ax.text(
            x + w / 2,
            y + h * 0.28,
            subtitle,
            ha="center",
            va="center",
            fontsize=sub_size,
            color=sub_color,
            family="DejaVu Sans",
            zorder=3,
        )
    else:
        ax.text(
            x + w / 2,
            y + h / 2,
            title,
            ha="center",
            va="center",
            fontsize=title_size,
            fontweight="bold",
            color=title_color,
            family="DejaVu Sans",
            zorder=3,
        )


def _draw_arrow(
    ax: Any,
    x1: float,
    y1: float,
    x2: float,
    y2: float,
    color: str = "#334155",
    label: str = "",
    lx_offset: float = 0.0,
    ly_offset: float = 0.0,
) -> None:
    arr = FancyArrowPatch(
        (x1, y1),
        (x2, y2),
        arrowstyle="-|>,head_width=0.28,head_length=0.40",
        mutation_scale=13,
        color=color,
        linewidth=1.25,
        shrinkA=2,
        shrinkB=2,
        zorder=4,
    )
    ax.add_patch(arr)
    if label:
        ax.text(
            (x1 + x2) / 2 + lx_offset,
            (y1 + y2) / 2 + ly_offset,
            label,
            ha="center",
            va="center",
            fontsize=6.9,
            color="#475569",
            family="DejaVu Sans",
            bbox=dict(boxstyle="round,pad=0.10", facecolor="#FFFFFF", edgecolor="none"),
            zorder=5,
        )


def generate_architecture_diagram(out_path: Path) -> None:
    """Create Figure 4.1: High-Level System Architecture Diagram (300 DPI)."""
    fig, ax = plt.subplots(figsize=(10.0, 4.1), dpi=300)
    fig.patch.set_facecolor("#FFFFFF")
    ax.set_facecolor("#FFFFFF")
    ax.set_xlim(0, 12)
    ax.set_ylim(0, 5.25)
    ax.axis("off")

    ax.text(
        6.0,
        5.02,
        "exray — High-Level Modular System Architecture (100% Offline)",
        ha="center",
        va="center",
        fontsize=11,
        fontweight="bold",
        color="#1B365D",
    )

    _draw_box(
        ax,
        0.5,
        4.05,
        6.6,
        0.72,
        "Presentation Layer: Streamlit Workbench (app.py)",
        "CSS Conic-Gradient Score Ring · 5 Interactive Tabs · Altair Entropy Chart · x64 Syntax Highlighting",
        facecolor="#E8EEF5",
        edgecolor="#1B365D",
    )
    _draw_box(
        ax,
        7.5,
        4.05,
        4.0,
        0.72,
        "Standalone CLI Interface",
        "python -m core.analyzer <target.exe> [--json | --md]",
        facecolor="#E8EEF5",
        edgecolor="#1B365D",
    )

    _draw_box(
        ax,
        1.0,
        3.12,
        10.0,
        0.62,
        "Core Orchestration Layer (core/analyzer.py)",
        "analyze_bytes() / analyze_file() · Defensive PEFormatError Guard · Unified Telemetry Builder",
        facecolor="#1B365D",
        edgecolor="#1B365D",
        title_color="#FFFFFF",
        sub_color="#E2E8F0",
    )
    _draw_arrow(ax, 3.8, 4.05, 3.8, 3.74)
    _draw_arrow(ax, 9.5, 4.05, 9.5, 3.74)

    mod_bg = FancyBboxPatch(
        (0.42, 1.50),
        11.16,
        1.34,
        boxstyle="round,pad=0.015,rounding_size=0.10",
        facecolor="#F8FAFC",
        edgecolor="#94A3B8",
        linestyle="--",
        linewidth=0.9,
        zorder=1,
    )
    ax.add_patch(mod_bg)
    ax.text(
        0.55,
        2.86,
        "  Static Analysis Engines (core/)  ",
        ha="left",
        va="center",
        fontsize=7.5,
        fontweight="bold",
        color="#475569",
        bbox=dict(boxstyle="round,pad=0.08", facecolor="#FFFFFF", edgecolor="#CBD5E1", linewidth=0.7),
        zorder=6,
    )

    modules = [
        ("pe_parser.py", "Headers, ASLR/CFG\nSections & Overlay"),
        ("entropy.py", "Shannon H(X)\nByte Distribution"),
        ("imports.py", "IAT & Two-Tier\nCRT Filter"),
        ("yara_engine.py", "yara-x Compiler\nCached Scanner"),
        ("disasm.py", "Capstone x86/x64\nEP Instructions"),
        ("strings.py", "ASCII/UTF-16LE\nIOC Extractor"),
    ]
    box_w, gap, start_x = 1.70, 0.12, 0.60
    for idx, (m_title, m_sub) in enumerate(modules):
        mx = start_x + idx * (box_w + gap)
        _draw_box(
            ax,
            mx,
            1.62,
            box_w,
            1.02,
            m_title,
            m_sub,
            facecolor="#FFFFFF",
            edgecolor="#1B365D",
            lw=1.05,
            title_size=7.9,
            sub_size=6.6,
        )
        _draw_arrow(ax, mx + box_w / 2, 3.12, mx + box_w / 2, 2.66)

    _draw_box(
        ax,
        0.5,
        0.26,
        5.3,
        0.86,
        "Decision & Scoring Layer (core/scoring.py)",
        "Layer 1: Local Watchlist (known_hashes.txt)\nLayer 2: Additive 0-100 Ledger + YARA (triage.yar)",
        facecolor="#FEF9E7",
        edgecolor="#B45309",
        title_color="#92400E",
    )
    _draw_box(
        ax,
        6.2,
        0.26,
        5.3,
        0.86,
        "Reporting & Export Layer (core/exporter.py)",
        "Machine-Readable Telemetry (.json)\nAnalyst Triage Report (.md)",
        facecolor="#ECFDF5",
        edgecolor="#047857",
        title_color="#065F46",
    )
    _draw_arrow(ax, 3.15, 1.50, 3.15, 1.14)
    _draw_arrow(ax, 8.85, 1.50, 8.85, 1.14)
    _draw_arrow(ax, 5.8, 0.69, 6.2, 0.69)

    plt.tight_layout(pad=0.15)
    plt.savefig(out_path, dpi=300, bbox_inches="tight", facecolor="#FFFFFF")
    plt.close(fig)


def generate_dfd_diagram(out_path: Path) -> None:
    """Create Figure 4.2: Level-1 Data Flow Diagram (300 DPI)."""
    fig, ax = plt.subplots(figsize=(10.0, 4.1), dpi=300)
    fig.patch.set_facecolor("#FFFFFF")
    ax.set_facecolor("#FFFFFF")
    ax.set_xlim(0, 12)
    ax.set_ylim(0, 5.25)
    ax.axis("off")

    ax.text(
        6.0,
        5.02,
        "exray — Level-1 Data Flow Diagram (DFD)",
        ha="center",
        va="center",
        fontsize=11,
        fontweight="bold",
        color="#1B365D",
    )

    _draw_box(
        ax,
        0.35,
        3.70,
        2.25,
        0.88,
        "External Entity:\nSecurity Analyst",
        "Uploads PE / CLI Target",
        facecolor="#EFF6FF",
        edgecolor="#1D4ED8",
        title_color="#1E3A8A",
    )
    _draw_box(
        ax,
        3.45,
        3.70,
        3.0,
        0.88,
        "1.0 PE Validation &\nHeader Extraction",
        "pefile.PE() · SHA-256 · Sections",
        facecolor="#F8FAFC",
        edgecolor="#1B365D",
    )
    _draw_box(
        ax,
        7.35,
        3.70,
        4.25,
        0.88,
        "2.0 Parallel Static Feature Engines",
        "2.1 Entropy · 2.2 IAT · 2.3 YARA-X · 2.4 Capstone · 2.5 Strings",
        facecolor="#F8FAFC",
        edgecolor="#1B365D",
    )

    _draw_box(
        ax,
        0.45,
        1.95,
        3.1,
        0.78,
        "D1: SHA-256 Watchlist",
        "data/known_hashes.txt",
        facecolor="#FEF3C7",
        edgecolor="#B45309",
        title_color="#92400E",
    )
    _draw_box(
        ax,
        4.35,
        1.90,
        3.3,
        0.88,
        "3.0 White-Box Scoring Engine",
        "Layer-1 Match (100) / Layer-2 Ledger (0-100)",
        facecolor="#1B365D",
        edgecolor="#1B365D",
        title_color="#FFFFFF",
        sub_color="#E2E8F0",
    )
    _draw_box(
        ax,
        8.45,
        1.95,
        3.1,
        0.78,
        "D2: YARA-X Rule Store",
        "rules/triage.yar (6 Rules)",
        facecolor="#FEF3C7",
        edgecolor="#B45309",
        title_color="#92400E",
    )

    _draw_box(
        ax,
        1.0,
        0.25,
        4.4,
        0.85,
        "4.0 Interactive Workbench UI",
        "CSS Score Ring · Section Map · Altair Chart · Disasm",
        facecolor="#ECFDF5",
        edgecolor="#047857",
        title_color="#065F46",
    )
    _draw_box(
        ax,
        6.6,
        0.25,
        4.4,
        0.85,
        "5.0 Deterministic Report Exporter",
        "exray_<file>_report.json & .md Downloads / CLI",
        facecolor="#ECFDF5",
        edgecolor="#047857",
        title_color="#065F46",
    )

    _draw_arrow(ax, 2.60, 4.14, 3.45, 4.14, label="Raw Bytes", ly_offset=0.18)
    _draw_arrow(ax, 6.45, 4.14, 7.35, 4.14, label="Parsed PE", ly_offset=0.18)
    _draw_arrow(ax, 10.0, 2.73, 10.0, 3.70, label="Compiled Rules", lx_offset=0.68)
    _draw_arrow(ax, 3.55, 2.34, 4.35, 2.34, label="Hashes", ly_offset=0.17)
    _draw_arrow(ax, 4.95, 3.70, 5.25, 2.78, label="Headers/Entropy", lx_offset=-0.72)
    _draw_arrow(ax, 8.20, 3.70, 6.75, 2.78, label="IAT & YARA", lx_offset=0.62)
    _draw_arrow(ax, 5.25, 1.90, 3.45, 1.10, label="Report Dict", lx_offset=-0.52)
    _draw_arrow(ax, 6.75, 1.90, 8.55, 1.10, label="Telemetry", lx_offset=0.52)

    plt.tight_layout(pad=0.15)
    plt.savefig(out_path, dpi=300, bbox_inches="tight", facecolor="#FFFFFF")
    plt.close(fig)


# ---------------------------------------------------------------------------
# Strict XML Font Helpers (Times New Roman + Nirmala UI Devanagari Complex Script)
# ---------------------------------------------------------------------------
def _force_rpr_font(rpr: Any, font_name: str = FONT_BODY) -> None:
    rfonts = rpr.find(qn("w:rFonts"))
    if rfonts is None:
        rfonts = OxmlElement("w:rFonts")
        rpr.insert(0, rfonts)
    for attr in ("w:ascii", "w:hAnsi", "w:cs", "w:eastAsia"):
        rfonts.set(qn(attr), font_name)


def _configure_styles(doc: Document) -> None:
    for style_name, size, bold, color in (
        ("Normal", 12, False, DARK_TEXT_RGB),
        ("List Bullet", 12, False, DARK_TEXT_RGB),
        ("List Number", 12, False, DARK_TEXT_RGB),
        ("Heading 1", 16, True, NAVY_RGB),
        ("Heading 2", 14, True, NAVY_RGB),
        ("Heading 3", 14, True, NAVY_RGB),
    ):
        if style_name in doc.styles:
            st = doc.styles[style_name]
            st.font.name = FONT_BODY
            st.font.size = Pt(size)
            st.font.bold = bold
            st.font.color.rgb = color
            _force_rpr_font(st.element.get_or_add_rPr(), FONT_BODY)


def _style_run(
    run: Any,
    *,
    font_name: str = FONT_BODY,
    size: float = 12.0,
    bold: bool = False,
    italic: bool = False,
    color: RGBColor = DARK_TEXT_RGB,
) -> Any:
    run.font.name = font_name
    run.font.size = Pt(size)
    run.bold = bold
    run.italic = italic
    run.font.color.rgb = color
    _force_rpr_font(run._r.get_or_add_rPr(), font_name)
    return run


def add_hindi_line(doc: Document, text: str, size_pt: float = 12.0, bold: bool = True) -> Any:
    """Render Devanagari Hindi text cleanly using Nirmala UI with explicit Complex Script XML."""
    p = doc.add_paragraph()
    p.alignment = WD_ALIGN_PARAGRAPH.CENTER
    p.paragraph_format.line_spacing = 1.15
    p.paragraph_format.space_before = Pt(0)
    p.paragraph_format.space_after = Pt(3)

    run = p.add_run(text)
    run.font.name = FONT_HINDI
    run.font.size = Pt(size_pt)
    run.bold = bold
    run.font.color.rgb = BLACK_RGB

    rpr = run._r.get_or_add_rPr()
    _force_rpr_font(rpr, FONT_HINDI)

    # Set Complex Script size, bold, LTR direction, and Hindi locale cleanly
    half_pts = str(int(round(size_pt * 2)))
    for tag_name in ("w:sz", "w:szCs"):
        node = rpr.find(qn(tag_name))
        if node is None:
            node = OxmlElement(tag_name)
            rpr.append(node)
        node.set(qn("w:val"), half_pts)

    if bold:
        for b_tag in ("w:b", "w:bCs"):
            if rpr.find(qn(b_tag)) is None:
                rpr.append(OxmlElement(b_tag))

    rtl_node = rpr.find(qn("w:rtl"))
    if rtl_node is None:
        rtl_node = OxmlElement("w:rtl")
        rpr.append(rtl_node)
    rtl_node.set(qn("w:val"), "0")

    lang_node = rpr.find(qn("w:lang"))
    if lang_node is None:
        lang_node = OxmlElement("w:lang")
        rpr.append(lang_node)
    lang_node.set(qn("w:val"), "en-IN")
    lang_node.set(qn("w:eastAsia"), "en-IN")
    lang_node.set(qn("w:bidi"), "hi-IN")
    return p


def _set_cell_shading(cell: Any, fill_hex: str) -> None:
    shading = parse_xml(f'<w:shd {nsdecls("w")} w:fill="{fill_hex}"/>')
    cell._tc.get_or_add_tcPr().append(shading)


def _set_cell_margins(cell: Any, top: int = 55, bottom: int = 55, left: int = 95, right: int = 95) -> None:
    tc_pr = cell._tc.get_or_add_tcPr()
    tc_mar = OxmlElement("w:tcMar")
    for side, val in (("top", top), ("bottom", bottom), ("left", left), ("right", right)):
        node = OxmlElement(f"w:{side}")
        node.set(qn("w:w"), str(val))
        node.set(qn("w:type"), "dxa")
        tc_mar.append(node)
    tc_pr.append(tc_mar)


def _set_table_borders(table: Any, color: str = BORDER_HEX, sz: str = "4", val: str = "single") -> None:
    tbl_pr = table._tbl.tblPr
    borders = parse_xml(
        f'<w:tblBorders {nsdecls("w")}>'
        f'<w:top w:val="{val}" w:sz="{sz}" w:space="0" w:color="{color}"/>'
        f'<w:bottom w:val="{val}" w:sz="{sz}" w:space="0" w:color="{color}"/>'
        f'<w:left w:val="{val}" w:sz="{sz}" w:space="0" w:color="{color}"/>'
        f'<w:right w:val="{val}" w:sz="{sz}" w:space="0" w:color="{color}"/>'
        f'<w:insideH w:val="{val}" w:sz="{sz}" w:space="0" w:color="{color}"/>'
        f'<w:insideV w:val="{val}" w:sz="{sz}" w:space="0" w:color="{color}"/>'
        f"</w:tblBorders>"
    )
    tbl_pr.append(borders)


def _set_row_cant_split(row: Any) -> None:
    row._tr.get_or_add_trPr().append(OxmlElement("w:cantSplit"))


def _set_row_header(row: Any) -> None:
    row._tr.get_or_add_trPr().append(OxmlElement("w:tblHeader"))


def _add_bottom_border(paragraph: Any, color: str = NAVY_HEX, sz: str = "8") -> None:
    p_pr = paragraph._p.get_or_add_pPr()
    p_bdr = parse_xml(
        f'<w:pBdr {nsdecls("w")}>'
        f'<w:bottom w:val="single" w:sz="{sz}" w:space="3" w:color="{color}"/>'
        f"</w:pBdr>"
    )
    p_pr.append(p_bdr)


def _add_top_border(paragraph: Any, color: str = "000000", sz: str = "10") -> None:
    p_pr = paragraph._p.get_or_add_pPr()
    p_bdr = parse_xml(
        f'<w:pBdr {nsdecls("w")}>'
        f'<w:top w:val="single" w:sz="{sz}" w:space="6" w:color="{color}"/>'
        f"</w:pBdr>"
    )
    p_pr.append(p_bdr)


def _add_page_number_field(run: Any) -> None:
    fld_begin = parse_xml(r'<w:fldChar %s w:fldCharType="begin"/>' % nsdecls("w"))
    instr = parse_xml(r'<w:instrText %s xml:space="preserve"> PAGE </w:instrText>' % nsdecls("w"))
    fld_sep = parse_xml(r'<w:fldChar %s w:fldCharType="separate"/>' % nsdecls("w"))
    fld_end = parse_xml(r'<w:fldChar %s w:fldCharType="end"/>' % nsdecls("w"))
    run._r.append(fld_begin)
    run._r.append(instr)
    run._r.append(fld_sep)
    run._r.append(fld_end)


def _add_body_para(
    doc: Document,
    text: str = "",
    *,
    align: Any = WD_ALIGN_PARAGRAPH.JUSTIFY,
    space_after: float = 4.0,
    space_before: float = 0.0,
    line_spacing: float = 1.15,
    bold_prefix: str = "",
    size: float = 12.0,
    italic: bool = False,
    bold: bool = False,
    color: RGBColor = DARK_TEXT_RGB,
) -> Any:
    p = doc.add_paragraph()
    p.alignment = align
    p.paragraph_format.line_spacing = line_spacing
    p.paragraph_format.space_before = Pt(space_before)
    p.paragraph_format.space_after = Pt(space_after)
    if bold_prefix:
        _style_run(p.add_run(bold_prefix), size=size, bold=True, color=color)
    if text:
        _style_run(p.add_run(text), size=size, bold=bold, italic=italic, color=color)
    return p


def _add_bullet(doc: Document, bold_prefix: str, text: str) -> Any:
    p = doc.add_paragraph(style="List Bullet")
    p.alignment = WD_ALIGN_PARAGRAPH.JUSTIFY
    p.paragraph_format.line_spacing = 1.15
    p.paragraph_format.space_before = Pt(0)
    p.paragraph_format.space_after = Pt(3)
    if bold_prefix:
        _style_run(p.add_run(bold_prefix), size=12.0, bold=True)
    _style_run(p.add_run(text), size=12.0)
    return p


def _add_h1(doc: Document, title: str, *, page_break: bool = True) -> Any:
    if page_break:
        doc.add_page_break()
    p = doc.add_paragraph(style="Heading 1")
    p.alignment = WD_ALIGN_PARAGRAPH.LEFT
    p.paragraph_format.space_before = Pt(0)
    p.paragraph_format.space_after = Pt(8)
    p.paragraph_format.keep_with_next = True
    _style_run(p.add_run(title.upper()), size=16.0, bold=True, color=NAVY_RGB)
    _add_bottom_border(p, color=NAVY_HEX, sz="8")
    return p


def _add_h2(doc: Document, title: str) -> Any:
    p = doc.add_paragraph(style="Heading 2")
    p.alignment = WD_ALIGN_PARAGRAPH.LEFT
    p.paragraph_format.space_before = Pt(7)
    p.paragraph_format.space_after = Pt(3)
    p.paragraph_format.keep_with_next = True
    _style_run(p.add_run(title), size=14.0, bold=True, color=NAVY_RGB)
    return p


def _add_code_box(doc: Document, code_text: str, font_name: str = FONT_CODE, size: float = 8.0) -> None:
    tbl = doc.add_table(rows=1, cols=1)
    tbl.alignment = WD_TABLE_ALIGNMENT.CENTER
    _set_table_borders(tbl, color=BORDER_HEX, sz="4")
    cell = tbl.cell(0, 0)
    cell.width = Inches(6.42)
    _set_cell_shading(cell, CODE_BG_HEX)
    _set_cell_margins(cell, top=55, bottom=55, left=95, right=95)
    p = cell.paragraphs[0]
    p.alignment = WD_ALIGN_PARAGRAPH.LEFT
    p.paragraph_format.line_spacing = 1.06
    p.paragraph_format.space_before = Pt(0)
    p.paragraph_format.space_after = Pt(0)
    _style_run(p.add_run(code_text.strip()), font_name=font_name, size=size, color=DARK_TEXT_RGB)


def _add_styled_table(
    doc: Document,
    caption: str,
    headers: list[str],
    rows: list[list[str]],
    col_widths: list[float] | None = None,
    *,
    cell_size: float = 10.0,
    hdr_size: float = 10.5,
    pad_v: int = 48,
) -> None:
    if caption:
        cap_p = doc.add_paragraph()
        cap_p.alignment = WD_ALIGN_PARAGRAPH.LEFT
        cap_p.paragraph_format.space_before = Pt(5)
        cap_p.paragraph_format.space_after = Pt(2)
        cap_p.paragraph_format.keep_with_next = True
        _style_run(cap_p.add_run(caption), size=11.0, bold=True, color=NAVY_RGB)

    tbl = doc.add_table(rows=1 + len(rows), cols=len(headers))
    tbl.alignment = WD_TABLE_ALIGNMENT.CENTER
    _set_table_borders(tbl, color=BORDER_HEX, sz="4")

    hdr_row = tbl.rows[0]
    _set_row_header(hdr_row)
    _set_row_cant_split(hdr_row)
    for c_idx, h_text in enumerate(headers):
        cell = hdr_row.cells[c_idx]
        if col_widths:
            cell.width = Inches(col_widths[c_idx])
        _set_cell_shading(cell, NAVY_HEX)
        _set_cell_margins(cell, top=pad_v + 8, bottom=pad_v + 8, left=90, right=90)
        cell.vertical_alignment = WD_ALIGN_VERTICAL.CENTER
        p = cell.paragraphs[0]
        p.alignment = WD_ALIGN_PARAGRAPH.LEFT
        p.paragraph_format.line_spacing = 1.1
        p.paragraph_format.space_after = Pt(0)
        _style_run(p.add_run(h_text), size=hdr_size, bold=True, color=WHITE_RGB)

    for r_idx, row_vals in enumerate(rows):
        row = tbl.rows[r_idx + 1]
        _set_row_cant_split(row)
        bg = SLATE_ALT_HEX if r_idx % 2 == 1 else "FFFFFF"
        for c_idx, val in enumerate(row_vals):
            cell = row.cells[c_idx]
            if col_widths:
                cell.width = Inches(col_widths[c_idx])
            _set_cell_shading(cell, bg)
            _set_cell_margins(cell, top=pad_v, bottom=pad_v, left=90, right=90)
            cell.vertical_alignment = WD_ALIGN_VERTICAL.TOP
            p = cell.paragraphs[0]
            p.alignment = WD_ALIGN_PARAGRAPH.LEFT
            p.paragraph_format.line_spacing = 1.12
            p.paragraph_format.space_after = Pt(0)
            _style_run(p.add_run(val), size=cell_size, color=DARK_TEXT_RGB)


def _add_figure(doc: Document, img_path: Path, caption: str, width_in: float = 5.4) -> None:
    p_img = doc.add_paragraph()
    p_img.alignment = WD_ALIGN_PARAGRAPH.CENTER
    p_img.paragraph_format.space_before = Pt(4)
    p_img.paragraph_format.space_after = Pt(2)
    p_img.paragraph_format.keep_with_next = True
    p_img.add_run().add_picture(str(img_path), width=Inches(width_in))

    p_cap = doc.add_paragraph()
    p_cap.alignment = WD_ALIGN_PARAGRAPH.CENTER
    p_cap.paragraph_format.space_before = Pt(0)
    p_cap.paragraph_format.space_after = Pt(4)
    _style_run(p_cap.add_run(caption), size=11.0, bold=True, italic=True, color=NAVY_RGB)


def _build_cover_page(doc: Document) -> None:
    """Page 1: Match the uploaded VMSBUTU template Cover Page layout on 1 single page."""
    p_logo = doc.add_paragraph()
    p_logo.alignment = WD_ALIGN_PARAGRAPH.CENTER
    p_logo.paragraph_format.space_before = Pt(4)
    p_logo.paragraph_format.space_after = Pt(8)
    logo_path = ASSETS_DIR / "university_logo.png"
    if logo_path.exists():
        p_logo.add_run().add_picture(str(logo_path), width=Inches(1.45))
    else:
        _style_run(p_logo.add_run("[INSERT UNIVERSITY LOGO HERE]"), size=11, bold=True, color=MUTED_RGB)

    _add_body_para(
        doc,
        "VEER MADHO SINGH BHANDARI UTTARAKHAND TECHNICAL UNIVERSITY",
        align=WD_ALIGN_PARAGRAPH.CENTER, size=14.0, bold=True, color=NAVY_RGB, space_after=8,
    )
    _add_body_para(
        doc,
        "MINI PROJECT REPORT",
        align=WD_ALIGN_PARAGRAPH.CENTER, size=16.0, bold=True, color=BLACK_RGB, space_after=4,
    )
    _add_body_para(
        doc,
        "ON",
        align=WD_ALIGN_PARAGRAPH.CENTER, size=12.0, bold=True, color=MUTED_RGB, space_after=4,
    )
    _add_body_para(
        doc,
        "exray: Offline Windows PE Static Triage & Anti-Debug Workbench",
        align=WD_ALIGN_PARAGRAPH.CENTER, size=14.0, bold=True, color=NAVY_RGB, space_after=10,
    )
    _add_body_para(
        doc,
        "A report submitted in partial fulfillment of the requirements for the award of the degree of",
        align=WD_ALIGN_PARAGRAPH.CENTER, size=12.0, italic=True, color=DARK_TEXT_RGB, space_after=4,
    )
    _add_body_para(
        doc,
        "BACHELOR OF TECHNOLOGY",
        align=WD_ALIGN_PARAGRAPH.CENTER, size=13.0, bold=True, color=NAVY_RGB, space_after=2,
    )
    _add_body_para(
        doc,
        "IN",
        align=WD_ALIGN_PARAGRAPH.CENTER, size=12.0, bold=True, color=BLACK_RGB, space_after=2,
    )
    _add_body_para(
        doc,
        "COMPUTER SCIENCE AND ENGINEERING",
        align=WD_ALIGN_PARAGRAPH.CENTER, size=13.0, bold=True, color=BLACK_RGB, space_after=18,
    )

    _add_body_para(
        doc,
        "SUBMITTED BY",
        align=WD_ALIGN_PARAGRAPH.CENTER, size=12.0, bold=True, color=MUTED_RGB, space_after=3,
    )
    _add_body_para(
        doc,
        "Himanshu Rana",
        align=WD_ALIGN_PARAGRAPH.CENTER, size=13.0, bold=True, color=NAVY_RGB, space_after=2,
    )
    p_roll = _add_body_para(doc, align=WD_ALIGN_PARAGRAPH.CENTER, size=12.0, space_after=16)
    _style_run(p_roll.add_run("Roll No.: "), size=12.0)
    _style_run(p_roll.add_run("[Enter Roll No.]"), size=12.0, bold=True, color=NAVY_RGB)

    _add_body_para(
        doc,
        "UNDER THE SUPERVISION OF",
        align=WD_ALIGN_PARAGRAPH.CENTER, size=12.0, bold=True, color=MUTED_RGB, space_after=3,
    )
    _add_body_para(
        doc,
        "[Enter Project Supervisor Name]",
        align=WD_ALIGN_PARAGRAPH.CENTER, size=12.5, bold=True, color=NAVY_RGB, space_after=2,
    )
    _add_body_para(
        doc,
        "[Enter Supervisor Designation]",
        align=WD_ALIGN_PARAGRAPH.CENTER, size=12.0, italic=True, color=MUTED_RGB, space_after=2,
    )
    _add_body_para(
        doc,
        "Department of Computer Science and Engineering",
        align=WD_ALIGN_PARAGRAPH.CENTER, size=12.0, color=DARK_TEXT_RGB, space_after=16,
    )

    p_dur = _add_body_para(doc, align=WD_ALIGN_PARAGRAPH.CENTER, size=12.0, space_after=18)
    _style_run(p_dur.add_run("Academic Duration / Session: "), size=12.0, bold=True)
    _style_run(p_dur.add_run("2026 – 2027"), size=12.0, bold=True, color=NAVY_RGB)

    # Bottom university footer block (exact template order + Devanagari Nirmala UI line)
    p_bot_univ = _add_body_para(
        doc,
        "VEER MADHO SINGH BHANDARI UTTARAKHAND TECHNICAL UNIVERSITY",
        align=WD_ALIGN_PARAGRAPH.CENTER, size=12.0, bold=True, color=BLACK_RGB, space_before=6, space_after=3,
    )
    _add_top_border(p_bot_univ, color="000000", sz="10")

    add_hindi_line(doc, HINDI_UNIV_NAME, size_pt=12.0, bold=True)

    _add_body_para(
        doc,
        "DEPARTMENT OF COMPUTER SCIENCE AND ENGINEERING",
        align=WD_ALIGN_PARAGRAPH.CENTER, size=11.5, bold=True, color=DARK_TEXT_RGB, space_after=2,
    )
    _add_body_para(
        doc,
        "FACULTY OF TECHNOLOGY | Dehradun, India",
        align=WD_ALIGN_PARAGRAPH.CENTER, size=11.5, color=MUTED_RGB, space_after=0,
    )


def generate_report(
    page_map: dict[str, str] | None = None,
    output_path: Path = OUT_DOCX,
) -> None:
    pm = {**PAGE_NUMS, **(page_map or {})}

    ASSETS_DIR.mkdir(exist_ok=True)
    fig_arch = ASSETS_DIR / "fig_4_1_architecture.png"
    fig_dfd = ASSETS_DIR / "fig_4_2_dfd.png"
    fig_clean = ASSETS_DIR / "fig_5_1_clean_app.png"
    fig_mock = ASSETS_DIR / "fig_5_2_protected_mock.png"

    generate_architecture_diagram(fig_arch)
    generate_dfd_diagram(fig_dfd)

    clean_rep = analyze_file(ROOT / "samples" / "clean_app.exe")
    mock_rep = analyze_file(ROOT / "samples" / "protected_mock.exe")
    triage_yar_lines = (ROOT / "rules" / "triage.yar").read_text(encoding="utf-8").splitlines()
    rep_yara = "\n".join(triage_yar_lines[13:51])

    doc = Document()
    _configure_styles(doc)

    # A4 Setup
    section = doc.sections[0]
    section.page_width = Inches(8.27)
    section.page_height = Inches(11.69)
    section.top_margin = Inches(0.75)
    section.bottom_margin = Inches(0.75)
    section.left_margin = Inches(1.0)
    section.right_margin = Inches(0.8)
    section.different_first_page_header_footer = True

    # Header & Footer from Page 2 onward
    hdr_p = section.header.paragraphs[0]
    hdr_p.alignment = WD_ALIGN_PARAGRAPH.RIGHT
    _style_run(
        hdr_p.add_run("exray: Offline Windows PE Static Triage & Anti-Debug Workbench"),
        size=9.5, italic=True, color=MUTED_RGB,
    )
    _add_bottom_border(hdr_p, color=BORDER_HEX, sz="4")

    ftr_p = section.footer.paragraphs[0]
    ftr_p.alignment = WD_ALIGN_PARAGRAPH.CENTER
    _style_run(ftr_p.add_run("Page "), size=9.5, color=MUTED_RGB)
    r_pg = ftr_p.add_run()
    _style_run(r_pg, size=9.5, color=MUTED_RGB)
    _add_page_number_field(r_pg)

    # PAGE 1: COVER PAGE
    _build_cover_page(doc)

    # PAGE 2: CERTIFICATE
    _add_h1(doc, "CERTIFICATE")
    _add_body_para(
        doc,
        "DEPARTMENT OF COMPUTER SCIENCE AND ENGINEERING\n"
        "VEER MADHO SINGH BHANDARI UTTARAKHAND TECHNICAL UNIVERSITY",
        align=WD_ALIGN_PARAGRAPH.CENTER, size=12.0, bold=True, color=NAVY_RGB, space_after=16,
    )

    p_cert = _add_body_para(doc, space_after=10)
    _style_run(p_cert.add_run("This is to certify that the Mini Project Report entitled "))
    _style_run(p_cert.add_run('"exray: Offline Windows PE Static Triage & Anti-Debug Workbench"'), bold=True)
    _style_run(p_cert.add_run(" submitted by "))
    _style_run(p_cert.add_run("Himanshu Rana"), bold=True)
    _style_run(p_cert.add_run(" (Roll No.: "))
    _style_run(p_cert.add_run("[Enter Roll No.]"), bold=True, color=NAVY_RGB)
    _style_run(
        p_cert.add_run(
            ") in partial fulfillment of the requirements for the award of the degree of "
            "Bachelor of Technology in Computer Science and Engineering is an authentic record of "
            "work carried out under my supervision and guidance."
        )
    )
    _add_body_para(
        doc,
        "To the best of my knowledge, the matter embodied in this report has not been submitted "
        "to any other University / Institute for the award of any degree or diploma.",
        space_after=48,
    )

    sig_tbl = doc.add_table(rows=1, cols=2)
    sig_tbl.alignment = WD_TABLE_ALIGNMENT.CENTER
    _set_table_borders(sig_tbl, color="FFFFFF", sz="0", val="none")
    left_sig, right_sig = sig_tbl.rows[0].cells
    left_sig.width = Inches(3.2)
    right_sig.width = Inches(3.2)

    lp = left_sig.paragraphs[0]
    lp.alignment = WD_ALIGN_PARAGRAPH.LEFT
    lp.paragraph_format.line_spacing = 1.25
    _style_run(lp.add_run("___________________________\n"), size=12.0)
    _style_run(lp.add_run("[Supervisor Signature]\n"), size=11.0, bold=True)
    _style_run(lp.add_run("[Enter Project Supervisor Name]\n"), size=12.0, bold=True, color=NAVY_RGB)
    _style_run(lp.add_run("Project Guide, Dept. of CSE"), size=11.0, color=MUTED_RGB)

    rp = right_sig.paragraphs[0]
    rp.alignment = WD_ALIGN_PARAGRAPH.RIGHT
    rp.paragraph_format.line_spacing = 1.25
    _style_run(rp.add_run("___________________________\n"), size=12.0)
    _style_run(rp.add_run("[HOD Signature]\n"), size=11.0, bold=True)
    _style_run(rp.add_run("[Enter HOD Name]\n"), size=12.0, bold=True, color=NAVY_RGB)
    _style_run(rp.add_run("Head of Department, Dept. of CSE"), size=11.0, color=MUTED_RGB)

    # PAGE 3: PROJECT PROFILE & OVERVIEW
    _add_h1(doc, "PROJECT PROFILE & OVERVIEW")
    _add_styled_table(
        doc,
        "Project Profile Summary",
        ["Attribute", "Specification"],
        [
            ["Project Title", "exray: Offline Windows PE Static Triage & Anti-Debug Workbench"],
            ["Student / Roll No.", "Himanshu Rana / [Enter Roll No.]"],
            ["Domain / Technology Stack", "Cybersecurity, Static Binary Analysis, Reverse Engineering | Python 3.11.9, pefile 2024.8.26, Capstone 5.0.9, YARA-X 1.25.0, Streamlit 1.67.0, Altair 6.3.0, MinGW-w64 GCC 15.2.0"],
            ["Problem Background", "Tier-1 SOC analysts and reverse engineers need fast, deterministic, air-gapped pre-execution inspection of unknown Windows PE binaries before invoking heavy decompilers or exposing confidential samples to cloud scanners."],
            ["Target Audience / Beneficiaries", "Tier-1 SOC analysts, malware researchers, air-gapped incident response teams, and reverse-engineering students."],
            ["Key Deliverables", "Decoupled analysis engine (core/), 6 YARA-X rules (rules/triage.yar), SHA-256 watchlist (data/known_hashes.txt), dark-mode Streamlit workbench (app.py), CLI runner, JSON/Markdown exporter, unittest suite (tests/test_analyzer.py), and compiled C++ targets (clean_app.exe, protected_mock.exe)."],
        ],
        col_widths=[1.80, 4.65], pad_v=65,
    )

    # PAGE 4: ACKNOWLEDGEMENT
    _add_h1(doc, "ACKNOWLEDGEMENT")
    p_ack1 = _add_body_para(doc)
    _style_run(p_ack1.add_run("I would like to express my sincere gratitude to my project guide, "))
    _style_run(p_ack1.add_run("[Enter Project Supervisor Name]"), bold=True, color=NAVY_RGB)
    _style_run(
        p_ack1.add_run(
            ", for their valuable guidance, continuous support, and constructive feedback "
            "throughout the duration of this mini project."
        )
    )
    p_ack2 = _add_body_para(doc)
    _style_run(p_ack2.add_run("I extend my deep gratitude to the Head of Department, "))
    _style_run(p_ack2.add_run("[Enter HOD Name]"), bold=True, color=NAVY_RGB)
    _style_run(
        p_ack2.add_run(
            ", and the faculty members of the Department of Computer Science and Engineering, "
            "Veer Madho Singh Bhandari Uttarakhand Technical University, for providing the "
            "necessary infrastructure and environment to carry out this project work."
        )
    )
    _add_body_para(
        doc,
        "Finally, I would like to thank my peers and family for their unwavering encouragement and support.",
        space_after=30,
    )
    p_sign = _add_body_para(doc, align=WD_ALIGN_PARAGRAPH.RIGHT, space_after=0)
    _style_run(p_sign.add_run("Himanshu Rana\n"), bold=True, color=NAVY_RGB)
    _style_run(p_sign.add_run("Roll No.: "))
    _style_run(p_sign.add_run("[Enter Roll No.]"), bold=True, color=NAVY_RGB)

    # PAGE 5: ABSTRACT
    _add_h1(doc, "ABSTRACT")
    _add_body_para(
        doc,
        "Pre-execution triage of unknown Windows Portable Executable (PE) binaries is a critical "
        "bottleneck in Security Operations Centers (SOCs) and malware research. Cloud reputation "
        "platforms expose sensitive internal binaries to external upload risks, while full "
        "decompilers such as Ghidra impose heavy startup overhead. Existing lightweight triage "
        "utilities frequently rely on opaque scoring rules or legacy signature bindings. This "
        "project presents exray, a 100% offline, deterministic Windows PE/PE32+ static triage "
        "and anti-debug workbench built in Python.",
    )
    _add_body_para(
        doc,
        "exray strictly decouples its six-stage analysis engine (core/) from a dark-mode "
        "Streamlit workstation (app.py) and exposes a standalone CLI (python -m core.analyzer). "
        "The pipeline extracts DOS/NT headers, mitigations (ASLR, DEP/NX, No-SEH, CFG), overlay "
        "telemetry, and section anomalies via pefile; computes exact whole-file and per-section "
        "Shannon entropy H(X); classifies Import Address Table (IAT) symbols across six threat "
        "categories; scans bytes with cached Rust-backed YARA-X rules; disassembles up to 45 "
        "entry-point x86/x64 instructions via Capstone; and extracts ASCII/UTF-16LE IOCs. Findings "
        "feed an auditable 0–100 risk ledger with deterministic JSON and Markdown export.",
    )
    _add_body_para(
        doc,
        "During experimental validation using compiled MinGW-w64 C++ targets, a CRT "
        "pseudo-relocation false positive (VirtualProtect/VirtualQuery) was diagnosed and "
        "resolved via two-tier memory classification, lowering clean_app.exe (31,232 bytes) from "
        "15/100 to 0/100 (LOW RISK), while protected_mock.exe (55,808 bytes, .rdata entropy "
        "7.783, 3 YARA-X hits, 5 flagged APIs) scored 100/100 (HIGH RISK). All 7 automated "
        "unit tests pass offline in 0.101 seconds.",
    )
    p_kw = _add_body_para(doc, space_after=4)
    _style_run(p_kw.add_run("Keywords: "), bold=True, color=NAVY_RGB)
    _style_run(
        p_kw.add_run("Static Malware Triage, Portable Executable (PE), Shannon Entropy, YARA-X, Reverse Engineering"),
        italic=True,
    )

    # PAGE 6: PROJECT OBJECTIVES
    _add_h1(doc, "PROJECT OBJECTIVES")
    _add_body_para(
        doc,
        "The primary engineering objectives and technical capabilities developed through exray are:",
    )
    objectives = [
        ("1. Modular & Deterministic Architecture: ", "Design a strictly decoupled static PE triage engine (core/) with zero external APIs, supporting both a Streamlit workbench UI and standalone CLI execution."),
        ("2. Mathematical Packer & Anomaly Detection: ", "Compute exact whole-file and per-section Shannon entropy H(X), raw-to-virtual size ratio checks, overlay entropy, and RWX section permission flags."),
        ("3. Two-Tier IAT & YARA-X Classification: ", "Distinguish benign compiler CRT memory imports from high-confidence process injection and anti-debug APIs, paired with cached Rust-backed YARA-X signature scanning."),
        ("4. Entry-Point Disassembly & Precision UI: ", "Translate AddressOfEntryPoint RVAs to raw file offsets for Capstone x86/x64 decoding with multi-token syntax highlighting, CSS radial score ring, and proportional section layout."),
        ("5. Defensive Parsing & Automated Validation: ", "Handle non-PE files, zero-import binaries, and unmapped entry points cleanly, verified via automated unit tests against compiled benign and mock-protected C++ executables."),
    ]
    for prefix, desc in objectives:
        _add_body_para(doc, desc, bold_prefix=prefix, space_after=6)

    # PAGE 7: TABLE OF CONTENTS
    _add_h1(doc, "TABLE OF CONTENTS")
    _add_styled_table(
        doc,
        "Table of Contents",
        ["Section / Chapter", "Title / Description", "Page No."],
        [
            ["Preliminary", "Certificate", pm["cert"]],
            ["Preliminary", "Project Profile & Overview", pm["profile"]],
            ["Preliminary", "Acknowledgement", pm["ack"]],
            ["Preliminary", "Abstract", pm["abstract"]],
            ["Preliminary", "Project Objectives", pm["objectives"]],
            ["Preliminary", "Table of Contents", pm["toc"]],
            ["Lists", "List of Tables & List of Figures", pm["lists"]],
            ["Lists", "List of Abbreviations", pm["abbr"]],
            ["Chapter 1", "Introduction", pm["ch1"]],
            ["Chapter 2", "Literature Review & Problem Formulation", pm["ch2"]],
            ["Chapter 3", "System Requirement Analysis (SRS)", pm["ch3"]],
            ["Chapter 4", "System Design & Architecture", pm["ch4"]],
            ["Chapter 5", "Implementation & Testing", pm["ch5"]],
            ["Chapter 6", "Conclusion & Future Scope", pm["ch6"]],
            ["References", "References (IEEE Format)", pm["refs"]],
            ["Appendix", "Appendix A (YARA-X Rules) & Appendix B (CLI / JSON Schema)", pm["appx"]],
        ],
        col_widths=[1.25, 4.35, 0.85], pad_v=40,
    )

    # PAGE 8: LIST OF TABLES & LIST OF FIGURES (COMBINED ON 1 PAGE)
    _add_h1(doc, "LIST OF TABLES & LIST OF FIGURES")
    _add_styled_table(
        doc,
        "List of Tables",
        ["Table No.", "Table Caption / Description", "Page No."],
        [
            ["Table 2.1", "Comparative Literature Review of Existing Approaches", pm["t2_1"]],
            ["Table 3.1", "Hardware and Software Minimum Requirements", pm["t3_1"]],
            ["Table 4.1", "White-Box Additive Risk Scoring Ledger Weights", pm["t4_1"]],
            ["Table 5.1", "Test Cases and Validation Results (unittest)", pm["t5_1"]],
            ["Table 5.2", "Quantitative Telemetry: clean_app.exe vs. protected_mock.exe", pm["t5_2"]],
        ],
        col_widths=[1.05, 4.55, 0.85], pad_v=46,
    )
    _add_styled_table(
        doc,
        "List of Figures",
        ["Figure No.", "Figure Caption / Description", "Page No."],
        [
            ["Figure 4.1", "High-Level System Architecture Diagram", pm["f4_1"]],
            ["Figure 4.2", "Data Flow Diagram (DFD Level-1)", pm["f4_2"]],
            ["Figure 5.1", "exray Workbench — clean_app.exe (0 / 100 LOW RISK)", pm["f5_1"]],
            ["Figure 5.2", "exray Workbench — protected_mock.exe (100 / 100 HIGH RISK)", pm["f5_2"]],
        ],
        col_widths=[1.05, 4.55, 0.85], pad_v=46,
    )

    # PAGE 9: LIST OF ABBREVIATIONS (COMPACT 4-COLUMN TABLE)
    _add_h1(doc, "LIST OF ABBREVIATIONS")
    _add_styled_table(
        doc,
        "Technical Abbreviations and Acronyms",
        ["Abbreviation", "Full Expansion", "Abbreviation", "Full Expansion"],
        [
            ["API", "Application Programming Interface", "PE", "Portable Executable"],
            ["ASLR", "Address Space Layout Randomization", "RVA", "Relative Virtual Address"],
            ["CFG", "Control Flow Guard", "RWX", "Read-Write-Execute Permissions"],
            ["CRT", "C Runtime Library", "SHA-256", "Secure Hash Algorithm (256-bit)"],
            ["DEP / NX", "Data Execution Prevention / No-Execute", "SOC", "Security Operations Center"],
            ["DFD", "Data Flow Diagram", "SRS", "Software Requirement Specification"],
            ["DLL", "Dynamic Link Library", "UI / UX", "User Interface / User Experience"],
            ["EP", "Entry Point (AddressOfEntryPoint)", "UML", "Unified Modeling Language"],
            ["IAT", "Import Address Table", "VA", "Virtual Address"],
            ["IOC", "Indicator of Compromise", "YARA", "Pattern Matching Engine"],
        ],
        col_widths=[0.95, 2.27, 0.95, 2.28], pad_v=52,
    )

    # PAGE 10: CHAPTER 1 — INTRODUCTION
    _add_h1(doc, "CHAPTER 1: INTRODUCTION")
    _add_h2(doc, "1.1 Background & Motivation")
    _add_body_para(
        doc,
        "Static malware triage precedes dynamic sandbox detonation and deep reverse engineering in Ghidra or IDA Pro. In SOC operations, analysts inspect numerous unknown Windows PE files daily; premature execution risks host infection, while heavy decompilers waste analyst time on benign utilities. Air-gapped defense and enterprise teams also cannot upload confidential artifacts to cloud scanners like VirusTotal due to IP and OpSec leakage. exray delivers a zero-telemetry, 100% offline static triage workbench.",
    )
    _add_h2(doc, "1.2 Problem Statement")
    _add_body_para(
        doc,
        "Conventional triage relies on fragmented scripts or closed-source GUIs whose flags lack point-by-point auditability. Naive import scanners also trigger false positives on MinGW-w64 binaries because GCC's CRT runtime imports VirtualProtect and VirtualQuery for relocations. exray solves this via a decoupled Python engine featuring CRT-aware two-tier API classification, YARA-X scanning, Capstone disassembly, and a white-box 0–100 risk ledger.",
    )
    _add_h2(doc, "1.3 Project Scope")
    _add_body_para(
        doc,
        "exray analyzes PE32 (x86) and PE32+ (x64) .exe, .dll, .sys, and .bin binaries offline without executing code or contacting external APIs. Static heuristics measure pre-execution risk: legitimate packed/DRM binaries may trigger elevated entropy (false positives), whereas runtime-only downloaders may exhibit minimal static footprints (false negatives).",
    )
    _add_h2(doc, "1.4 Report Organization")
    _add_body_para(
        doc,
        "Chapter 2 reviews related triage systems; Chapter 3 defines SRS requirements; Chapter 4 details architecture, DFD, and scoring design; Chapter 5 documents core implementations, the MinGW CRT fix, and test results; Chapter 6 covers conclusions and future scope.",
    )

    # PAGES 11–12: CHAPTER 2 — LITERATURE REVIEW
    _add_h1(doc, "CHAPTER 2: LITERATURE REVIEW & PROBLEM FORMULATION")
    _add_h2(doc, "2.1 Existing Systems")
    _add_bullet(doc, "PEStudio: ", "Windows-only GUI triage utility inspecting PE headers, blacklisted APIs, and optional VirusTotal lookups.")
    _add_bullet(doc, "Detect It Easy (DIE): ", "Cross-platform signature-based packer and compiler identifier with visual section entropy graphs.")
    _add_bullet(doc, "NSA Ghidra: ", "Enterprise reverse-engineering framework offering control-flow graphs and C decompilation across architectures.")
    _add_bullet(doc, "VirusTotal: ", "Cloud multi-engine AV aggregator and behavioral sandbox used for external hash and binary lookups.")

    _add_h2(doc, "2.2 Limitations of Existing Work")
    _add_body_para(
        doc,
        "Cloud platforms risk data leakage on sensitive internal samples; closed-source tools like PEStudio lack an auditable scoring ledger and scriptable Python CLI/JSON API; Ghidra imposes heavy project startup overhead unsuitable for 1-second Tier-1 triage; and legacy libyara bindings lag behind modern Rust-backed YARA-X.",
    )
    _add_h2(doc, "2.3 Proposed System Advantages")
    _add_body_para(
        doc,
        "exray executes 100% offline with zero heavy runtimes, itemizes every risk point in a white-box ledger, embeds Rust-backed yara-x, eliminates MinGW CRT false positives, and provides unified Streamlit UI, CLI, JSON, and Markdown outputs.",
    )
    _add_styled_table(
        doc,
        "Table 2.1: Comparative Literature Review of Existing Approaches",
        ["Tool / System", "Mode", "Primary Focus", "Scoring Transparency", "Key Limitation vs. exray"],
        [
            ["PEStudio", "Offline Windows GUI", "PE Triage & API Blacklist", "Opaque heuristic flags", "Closed-source; no Python CLI/JSON library"],
            ["Detect It Easy", "Offline GUI / CLI", "Packer / Compiler Signatures", "Signature match only", "No IAT capability tiers or risk ledger"],
            ["NSA Ghidra", "Heavyweight Desktop", "Deep Decompilation & RE", "N/A (Manual analysis)", "Slow startup for rapid Tier-1 triage"],
            ["VirusTotal", "Cloud Multi-Engine", "AV Consensus & Sandbox", "Detection ratio (x/70)", "Upload leakage risk in air-gapped networks"],
            ["exray (Ours)", "Offline Web UI + CLI", "Static PE Triage & Anti-Debug", "White-box 0–100 ledger", "Scoped strictly to static PE32/PE32+ analysis"],
        ],
        col_widths=[1.05, 1.12, 1.38, 1.25, 1.65], pad_v=46,
    )

    # PAGE 12/13: CHAPTER 3 — SYSTEM REQUIREMENT ANALYSIS
    _add_h1(doc, "CHAPTER 3: SYSTEM REQUIREMENT ANALYSIS")
    _add_h2(doc, "3.1 Functional Requirements")
    frs = [
        ("FR-1 (Defensive Parsing): ", "Accept .exe/.dll/.sys/.bin buffers via UI or CLI, returning structured error dicts on non-PE/malformed inputs."),
        ("FR-2 (Headers & Mitigations): ", "Extract MD5, SHA-1, SHA-256, Imphash, PE32/PE32+ architecture, anomalous timestamps, overlays, and ASLR/DEP/CFG flags."),
        ("FR-3 (Shannon Entropy): ", "Compute whole-file and per-section H(X) rounded to 3 decimals (Normal <6.0, Elevated 6.0–6.999, Packed >=7.0)."),
        ("FR-4 (Two-Tier IAT Engine): ", "Classify 6 threat API categories while logging standalone CRT VirtualProtect/VirtualQuery as informational (0 pts)."),
        ("FR-5 (YARA-X & Disassembly): ", "Scan bytes via cached yara-x rules and disassemble up to 45 EP instructions via Capstone x86/x64."),
        ("FR-6 (Strings, Scoring & Export): ", "Extract ASCII/UTF-16LE IOCs, compute 0–100 white-box risk score, and export JSON/Markdown reports."),
    ]
    for prefix, desc in frs:
        _add_body_para(doc, desc, bold_prefix=prefix, space_after=3)

    _add_h2(doc, "3.2 Non-Functional Requirements")
    _add_body_para(
        doc,
        "exray enforces zero outbound network calls (air-gapped security), sub-second triage latency via in-memory rule caching, fault-tolerant handling of importless or unmapped-EP binaries, and deterministic reproducibility across runs.",
    )
    _add_h2(doc, "3.3 Hardware & Software Specifications")
    _add_styled_table(
        doc,
        "Table 3.1: Hardware and Software Minimum Requirements",
        ["Component", "Minimum Requirement", "Verified Development Environment"],
        [
            ["OS / CPU", "Windows 10+ / Linux x64, Dual-core 2.0 GHz", "Windows 11 (10.0.26300 AMD64), 16-thread CPU"],
            ["RAM / Storage", "4 GB RAM / 500 MB free space", "16 GB RAM / NVMe SSD"],
            ["Python & Core", "Python 3.10+, pefile, capstone, yara-x", "Python 3.11.9, pefile 2024.8.26, capstone 5.0.9, yara-x 1.25.0"],
            ["UI & Compiler", "Streamlit, Altair, MinGW-w64 g++", "streamlit 1.67.0, altair 6.3.0, w64devkit GCC 15.2.0"],
        ],
        col_widths=[1.35, 2.35, 2.75], pad_v=42,
    )

    # CHAPTER 4 — SYSTEM DESIGN & ARCHITECTURE
    _add_h1(doc, "CHAPTER 4: SYSTEM DESIGN & ARCHITECTURE")
    _add_h2(doc, "4.1 System Architecture")
    _add_body_para(
        doc,
        "exray decouples presentation (app.py) and CLI entry (python -m core.analyzer) from six independent analysis modules (pe_parser.py, entropy.py, imports.py, yara_engine.py, disasm.py, strings.py). core/analyzer.py orchestrates execution into pure Python dictionaries consumed by scoring.py and exporter.py.",
    )
    _add_figure(doc, fig_arch, "Figure 4.1: High-Level System Architecture Diagram", width_in=5.4)

    _add_h2(doc, "4.2 UML & Data Flow Diagrams")
    _add_body_para(
        doc,
        "Figure 4.2 traces target bytes from analyst upload through PE validation and SHA-256 watchlist lookup (Process 1.0 & D1), across the five parallel feature engines (Process 2.0 & D2), into the white-box scoring ledger (Process 3.0) to drive the UI (4.0) and JSON/Markdown exports (5.0).",
    )
    _add_figure(doc, fig_dfd, "Figure 4.2: Data Flow Diagram (DFD Level-1)", width_in=5.4)

    _add_h2(doc, "4.3 Data & Scoring Design")
    _add_body_para(
        doc,
        "For air-gapped portability, exray executes statelessly in RAM without an external RDBMS, storing configuration in human-readable flat files (data/known_hashes.txt and rules/triage.yar). Scoring follows Table 4.1 (0–25 LOW RISK, 26–55 MEDIUM RISK, 56–100 HIGH RISK, Watchlist = 100 KNOWN MALWARE).",
    )
    _add_styled_table(
        doc,
        "Table 4.1: White-Box Additive Risk Scoring Ledger Weights",
        ["Rule Category", "Trigger Condition", "Points", "Cap / Notes"],
        [
            ["Layer 1: Watchlist", "Exact SHA-256 match in data/known_hashes.txt", "100", "Verdict: KNOWN MALWARE"],
            ["Layer 2: Entropy", "Any section Shannon entropy >= 7.0", "+30", "Packed / encrypted payload"],
            ["Layer 2: Permissions", "Any section with simultaneous Write + Execute (RWX)", "+20", "Unpacker / shellcode stub"],
            ["Layer 2: Structure", "Non-.bss Raw/Virtual size anomaly OR overlay >= 7.0", "+10", "Structural anomaly"],
            ["Layer 2: IAT APIs", "+15 per distinct flagged threat API category", "+15 ea", "Capped at +45"],
            ["Layer 2: YARA-X", "+10 per matched rule in rules/triage.yar", "+10 ea", "Capped at +30"],
            ["Layer 2: Mitigations", "Missing both ASLR (0x0040) and DEP/NX (0x0100)", "+10", "Legacy unhardened binary"],
            ["Layer 2: Timestamp", "Zeroed, pre-1995, or future TimeDateStamp", "+5", "Timestomping indicator"],
        ],
        col_widths=[1.35, 2.80, 0.70, 1.60], pad_v=38,
    )

    # CHAPTER 5 — IMPLEMENTATION & TESTING
    _add_h1(doc, "CHAPTER 5: IMPLEMENTATION & TESTING")
    _add_h2(doc, "5.1 Implementation Details")
    _add_body_para(
        doc,
        "core/pe_parser.py decodes Optional Header DllCharacteristics mitigations, overlays, and section permissions while exempting pure .bss sections (IMAGE_SCN_CNT_UNINITIALIZED_DATA) from RawSize=0 anomaly flags. core/entropy.py computes Shannon entropy H(X) = -SUM(p(xi) * log2(p(xi))). core/yara_engine.py compiles and caches rules/triage.yar via yara_x.compile(), while core/disasm.py resolves AddressOfEntryPoint via pe.get_offset_from_rva() for Capstone x86/x64 decoding. In app.py, because st.html() strips inline <svg> via DOMPurify, the radial score ring uses pure CSS conic-gradient and icons/logo embed as base64 <img> tags, paired with a flexbox section map, Altair entropy chart, and x64 syntax highlighting.",
    )
    _add_body_para(
        doc,
        "Under MinGW-w64 GCC, benign clean_app.exe initially scored 15/100 because GCC's CRT pseudo-reloc.c imports KERNEL32!VirtualProtect and VirtualQuery. Restructuring core/imports.py into a two-tier model—requiring remote-process APIs (VirtualAllocEx, WriteProcessMemory, CreateRemoteThread, etc.) or VirtualAlloc paired with VirtualProtect/LoadLibrary+GetProcAddress for Process Injection, while logging standalone VirtualProtect/VirtualQuery as informational (0 points)—dropped clean_app.exe to 0/100 (LOW RISK) while protected_mock.exe kept 100/100 (HIGH RISK).",
        bold_prefix="MinGW CRT False-Positive Resolution: ",
    )

    _add_h2(doc, "5.2 Testing Strategy & Test Cases")
    _add_body_para(
        doc,
        "Automated verification in tests/test_analyzer.py (unittest) validates YARA-X compilation, clean/mock PE targets, non-PE rejection, unmapped EP/zero-import resilience, SHA-256 watchlist matching (EICAR), and JSON/Markdown exporters. All 7 tests pass in 0.101 s.",
    )
    _add_styled_table(
        doc,
        "Table 5.1: Test Cases and Validation Results (unittest)",
        ["ID", "Test Case", "Input / Condition", "Observed Result", "Status"],
        [
            ["TC-01", "test_yara_rules_compile_cleanly", "rules/triage.yar (6 rules)", "yara_x.compile() succeeds cleanly", "PASS"],
            ["TC-02", "test_clean_binary_scores_low_risk", "samples/clean_app.exe (30.5 KB)", "0/100 LOW RISK, 0 flagged APIs, CRT logged", "PASS"],
            ["TC-03", "test_protected_mock_triggers_...", "samples/protected_mock.exe (54.5 KB)", "100/100 HIGH RISK, .rdata H=7.783, 3 YARA hits", "PASS"],
            ["TC-04", "test_non_pe_bytes_return_clean_error", "Plain ASCII text (notes.txt)", "Returns clean {'error': ...} dict", "PASS"],
            ["TC-05", "test_unmapped_entry_point_...", "Synthetic PE32+ (EP=0x9000, 0 IAT)", "zero_imports=True, disasm=False, 0 crashes", "PASS"],
            ["TC-06", "test_watchlist_match_returns_...", "EICAR SHA-256 (275a021b...fd0f)", "100/100 KNOWN MALWARE (TEST_EICAR_REF)", "PASS"],
            ["TC-07", "test_exporters_produce_valid_...", "clean_app.exe report dict", "Valid JSON & structured Markdown generated", "PASS"],
        ],
        col_widths=[0.55, 1.65, 1.50, 2.20, 0.55], pad_v=30,
    )

    _add_h2(doc, "5.3 Results & Screenshots")
    _add_styled_table(
        doc,
        "Table 5.2: Quantitative Telemetry — clean_app.exe vs. protected_mock.exe",
        ["Metric", "samples/clean_app.exe", "samples/protected_mock.exe"],
        [
            ["Size / Arch / Sections", f"{clean_rep['file_metadata']['size_bytes']:,} B / x64 (PE32+) / 9", f"{mock_rep['file_metadata']['size_bytes']:,} B / x64 (PE32+) / 9"],
            ["Whole / Max Entropy", f"{clean_rep['file_metadata']['whole_file_entropy']:.3f} / {clean_rep['headers']['max_section_entropy']:.3f} (.text)", f"{mock_rep['file_metadata']['whole_file_entropy']:.3f} / {mock_rep['headers']['max_section_entropy']:.3f} (.rdata)"],
            ["Flagged APIs / YARA Hits", f"{clean_rep['imports']['flagged_api_count']} flagged / {clean_rep['yara']['match_count']} YARA", f"{mock_rep['imports']['flagged_api_count']} flagged (3 cats) / {mock_rep['yara']['match_count']} YARA"],
            ["Final Score & Verdict", f"{clean_rep['risk']['score']} / 100 ({clean_rep['risk']['verdict']})", f"{mock_rep['risk']['score']} / 100 ({mock_rep['risk']['verdict']})"],
        ],
        col_widths=[1.75, 2.25, 2.45], pad_v=36,
    )
    if fig_clean.exists():
        _add_figure(doc, fig_clean, "Figure 5.1: exray Workbench — clean_app.exe (0 / 100 LOW RISK)", width_in=4.95)
    if fig_mock.exists():
        _add_figure(doc, fig_mock, "Figure 5.2: exray Workbench — protected_mock.exe (100 / 100 HIGH RISK)", width_in=4.95)

    # CHAPTER 6 — CONCLUSION & FUTURE SCOPE
    _add_h1(doc, "CONCLUSION & FUTURE SCOPE")
    _add_h2(doc, "6.1 Conclusion")
    _add_body_para(
        doc,
        "exray fulfills all project objectives by delivering an offline, deterministic Windows PE static triage workbench integrating pefile inspection, Shannon entropy analytics, two-tier CRT-aware IAT classification, Rust-backed YARA-X rules, Capstone disassembly, and a transparent 0–100 risk ledger across both a dark-mode Streamlit UI and standalone CLI.",
    )
    _add_h2(doc, "6.2 Key Learnings")
    _add_body_para(
        doc,
        "Key engineering outcomes include mastering PE32+ header structures, RVA-to-offset translation, entropy mathematics, YARA-X compilation caching, DOMPurify-safe CSS/base64 UI rendering, and practical false-positive tuning against MinGW compiler internals.",
    )
    _add_h2(doc, "6.3 Future Scope")
    _add_bullet(doc, "Cross-Platform Binaries: ", "Extend parsing to Linux ELF and macOS Mach-O executables via LIEF while reusing entropy, YARA-X, and Capstone modules.")
    _add_bullet(doc, "Authenticode Verification: ", "Validate embedded PKCS#7 digital signatures locally to reduce false positives on signed commercial binaries.")
    _add_bullet(doc, "Sandbox Telemetry Correlation: ", "Add optional offline ingestion of Sysmon/API-Monitor JSON traces to pair static predictions with dynamic execution logs.")

    # REFERENCES
    _add_h1(doc, "REFERENCES")
    refs = [
        '[1] Microsoft Corporation, "PE Format — Win32 Apps Technical Specification," Microsoft Learn, 2024. https://learn.microsoft.com/en-us/windows/win32/debug/pe-format',
        '[2] C. E. Shannon, "A Mathematical Theory of Communication," Bell System Technical Journal, vol. 27, no. 3, pp. 379–423, July 1948.',
        '[3] E. Carrera, "pefile: Python module to read and work with Portable Executable (PE) files," v2024.8.26, 2024. https://github.com/erocarrera/pefile',
        '[4] Nguyen Anh Quynh, "Capstone: The Ultimate Disassembly Framework (v5.0)," https://www.capstone-engine.org/',
        '[5] VirusTotal, "YARA-X: A faster, safer, Rust-powered re-implementation of YARA," 2024. https://virustotal.github.io/yara-x/',
        '[6] National Security Agency (NSA), "Ghidra Software Reverse Engineering Framework," https://ghidra-sre.org/',
        '[7] M. Sikorski and A. Honig, Practical Malware Analysis, 1st ed. San Francisco, CA: No Starch Press, 2012.',
        '[8] Snowflake Inc., "Streamlit Documentation," https://docs.streamlit.io/',
    ]
    for ref in refs:
        p = _add_body_para(doc, ref, align=WD_ALIGN_PARAGRAPH.JUSTIFY, space_after=3)
        p.paragraph_format.left_indent = Inches(0.32)
        p.paragraph_format.first_line_indent = Inches(-0.32)

    # APPENDIX (MAX 1 PAGE)
    _add_h1(doc, "APPENDIX")
    _add_h2(doc, "Appendix A: Core YARA-X Triage Rules (rules/triage.yar)")
    _add_code_box(doc, rep_yara, font_name=FONT_CODE, size=8.0)

    _add_h2(doc, "Appendix B: CLI Execution & JSON Telemetry Schema")
    cli_and_json = (
        "$ .\\venv\\Scripts\\python.exe -m core.analyzer samples\\protected_mock.exe\n"
        "VERDICT: HIGH RISK (SCORE: 100 / 100) | MAX ENTROPY: 7.783 | YARA-X: 3/6\n\n"
        + json.dumps(
            {
                "filename": mock_rep["filename"],
                "sha256": mock_rep["file_metadata"]["sha256"],
                "architecture": mock_rep["headers"]["architecture"],
                "max_section_entropy": mock_rep["headers"]["max_section_entropy"],
                "risk": {
                    "score": mock_rep["risk"]["score"],
                    "verdict": mock_rep["risk"]["verdict"],
                },
            },
            indent=2,
        )
    )
    _add_code_box(doc, cli_and_json, font_name=FONT_CODE, size=8.0)

    doc.save(output_path)
    print(f"Generated {output_path} ({output_path.stat().st_size:,} bytes)")


if __name__ == "__main__":
    import argparse

    parser = argparse.ArgumentParser()
    parser.add_argument("--out", default=str(OUT_DOCX))
    args = parser.parse_args()
    generate_report(output_path=Path(args.out))
