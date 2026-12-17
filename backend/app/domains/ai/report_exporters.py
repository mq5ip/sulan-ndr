"""Pure-stdlib Word (.docx) and PDF exporters for AI reports.

The report body is the saved Markdown report, parsed into headings, paragraphs,
lists and tables.  DOCX uses hand-written WordprocessingML + zipfile; PDF uses
built-in CJK Type0 font STSong-Light (UniGB-UCS2-H) with a ToUnicode CMap and
does not depend on any system font or third-party package.
"""
from __future__ import annotations

import re
import zipfile
from datetime import datetime, timezone
from io import BytesIO
from typing import Any
from xml.sax.saxutils import escape as _xml_escape

DOCX_MEDIA_TYPE = "application/vnd.openxmlformats-officedocument.wordprocessingml.document"
PDF_MEDIA_TYPE = "application/pdf"

_XML_DECL = '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
_TABLE_SEP_RE = re.compile(r"^:?-{2,}:?$")


# ---------------------------------------------------------------------------
# Markdown block parsing (shared by both exporters)
# ---------------------------------------------------------------------------
def _clean_text(value: Any) -> str:
    """Remove characters that are illegal in XML/PDF text (controls, lone surrogates)."""
    s = "" if value is None else str(value)
    s = s.replace("\r\n", "\n").replace("\r", "\n").replace("\t", " ")
    out = []
    for ch in s:
        code = ord(ch)
        if code in (0xFFFE, 0xFFFF):
            continue
        if 0xD800 <= code <= 0xDFFF:
            continue
        if ch != "\n" and code < 0x20:
            continue
        out.append(ch)
    return "".join(out)


def _split_row(line: str) -> list[str]:
    s = line.strip()
    if s.startswith("|"):
        s = s[1:]
    if s.endswith("|"):
        s = s[:-1]
    return [c.strip() for c in s.split("|")]


def _is_separator(line: str) -> bool:
    cells = _split_row(line)
    return bool(cells) and all(_TABLE_SEP_RE.match(c.replace(" ", "")) for c in cells)


def parse_markdown_blocks(markdown: str) -> list[dict[str, Any]]:
    """Parse the subset of Markdown produced by report_service._render_markdown()."""
    text = _clean_text(markdown or "")
    lines = text.split("\n")
    blocks: list[dict[str, Any]] = []
    in_advice = False
    i = 0
    while i < len(lines):
        raw = lines[i]
        s = raw.strip()
        if not s:
            i += 1
            continue
        if s.startswith("|") and i + 1 < len(lines) and _is_separator(lines[i + 1]):
            header = _split_row(s)
            cols = len(header)
            i += 2
            rows: list[list[str]] = []
            while i < len(lines) and lines[i].strip().startswith("|"):
                cells = _split_row(lines[i])
                if len(cells) < cols:
                    cells += [""] * (cols - len(cells))
                rows.append(cells[:cols])
                i += 1
            blocks.append({"type": "table", "header": header, "rows": rows})
            continue
        m = re.match(r"^(#{1,6})\s+(.*)$", s)
        if m:
            level = len(m.group(1))
            heading = m.group(2).strip()
            if level == 2:
                in_advice = any(k in heading for k in ("研判建议", "处置建议", "整改建议"))
            blocks.append({"type": "heading", "level": level, "text": heading, "advice": in_advice and level >= 2})
            i += 1
            continue
        m = re.match(r"^[-*+]\s+(.*)$", s)
        if m:
            blocks.append({"type": "bullet", "text": m.group(1).strip(), "advice": in_advice})
            i += 1
            continue
        m = re.match(r"^(\d+)[.)]\s+(.*)$", s)
        if m:
            blocks.append({"type": "ordered", "number": int(m.group(1)), "text": m.group(2).strip(), "advice": in_advice})
            i += 1
            continue
        blocks.append({"type": "paragraph", "text": s, "advice": in_advice})
        i += 1
    return blocks


def _plain(text: Any) -> str:
    return _clean_text(text).replace("**", "").replace("`", "")


# ---------------------------------------------------------------------------
# DOCX (WordprocessingML)
# ---------------------------------------------------------------------------
_DOCX_FONT = "Microsoft YaHei"
_DOCX_TOTAL_WIDTH = 9746  # A4 with 0.75in side margins, in twips


def _esc_attr(value: Any) -> str:
    return _xml_escape(_clean_text(value), {'"': "&quot;"})


def _docx_runs(text: Any, *, size: int | None = None, color: str | None = None, bold: bool | None = None) -> str:
    """Render inline **bold** spans as separate runs; size is half-points."""
    raw = _clean_text(text)
    parts = re.split(r"(\*\*[^*]+\*\*)", raw)
    out: list[str] = []
    for part in parts:
        if not part:
            continue
        is_bold = bool(bold)
        if part.startswith("**") and part.endswith("**") and len(part) > 4:
            part = part[2:-2]
            is_bold = True
        part = part.replace("`", "")
        if not part:
            continue
        rpr = []
        if is_bold:
            rpr.append("<w:b/><w:bCs/>")
        if color:
            rpr.append(f'<w:color w:val="{color}"/>')
        if size:
            rpr.append(f'<w:sz w:val="{size}"/><w:szCs w:val="{size}"/>')
        rpr_xml = "<w:rPr>" + "".join(rpr) + "</w:rPr>" if rpr else ""
        out.append(f'<w:r>{rpr_xml}<w:t xml:space="preserve">{_xml_escape(part)}</w:t></w:r>')
    return "".join(out)


def _docx_p(runs: str, ppr: str = "") -> str:
    return "<w:p>" + ("<w:pPr>" + ppr + "</w:pPr>" if ppr else "") + runs + "</w:p>"


def _display_units(text: Any) -> int:
    return sum(2 if ord(ch) > 0x7F else 1 for ch in str(text))


def _table_widths(header: list[str], rows: list[list[str]]) -> list[int]:
    cols = max(1, len(header))
    weights: list[float] = []
    for j in range(cols):
        samples = [header[j] if j < len(header) else ""] + [r[j] if j < len(r) else "" for r in rows[:60]]
        m = max((_display_units(s) for s in samples), default=4)
        weights.append(float(max(7, min(24, m))))
    total = sum(weights) or 1.0
    widths = [max(520, int(_DOCX_TOTAL_WIDTH * w / total)) for w in weights]
    diff = _DOCX_TOTAL_WIDTH - sum(widths)
    widths[-1] += diff
    return widths


def _docx_cell(text: Any, width: int, *, header: bool = False, alt: bool = False) -> str:
    shading = "1F3864" if header else ("F2F5F9" if alt else "FFFFFF")
    color = "FFFFFF" if header else "1F2937"
    ppr = '<w:spacing w:before="30" w:after="30" w:line="240" w:lineRule="auto"/>'
    runs = _docx_runs(text, size=17 if header else 16, color=color, bold=True if header else None)
    if not runs:
        runs = _docx_runs("-", size=16, color=color)
    return (
        "<w:tc><w:tcPr>"
        f'<w:tcW w:w="{width}" w:type="dxa"/><w:shd w:val="clear" w:color="auto" w:fill="{shading}"/>'
        "</w:tcPr>"
        "<w:p><w:pPr>" + ppr + "</w:pPr>" + runs + "</w:p></w:tc>"
    )


def _docx_table(header: list[str], rows: list[list[str]]) -> str:
    cols = max(1, len(header))
    header = [(header[j] if j < len(header) else "") for j in range(cols)]
    norm_rows = [[(r[j] if j < len(r) else "") for j in range(cols)] for r in rows]
    widths = _table_widths(header, norm_rows)
    borders = "".join(
        f'<w:{side} w:val="single" w:sz="4" w:space="0" w:color="BFC7D1"/>'
        for side in ("top", "left", "bottom", "right", "insideH", "insideV")
    )
    out = [
        "<w:tbl><w:tblPr>"
        '<w:tblW w:w="5000" w:type="pct"/><w:tblLayout w:type="fixed"/>'
        "<w:tblBorders>" + borders + "</w:tblBorders>",
        '<w:tblCellMar><w:top w:w="40" w:type="dxa"/><w:left w:w="70" w:type="dxa"/>'
        '<w:bottom w:w="40" w:type="dxa"/><w:right w:w="70" w:type="dxa"/></w:tblCellMar>'
        "</w:tblPr><w:tblGrid>" + "".join(f'<w:gridCol w:w="{w}"/>' for w in widths) + "</w:tblGrid>",
        '<w:tr><w:trPr><w:tblHeader/><w:cantSplit/></w:trPr>'
        + "".join(_docx_cell(header[j], widths[j], header=True) for j in range(cols)) + "</w:tr>",
    ]
    for idx, row in enumerate(norm_rows):
        out.append(
            '<w:tr><w:trPr><w:cantSplit/></w:trPr>'
            + "".join(_docx_cell(row[j], widths[j], alt=bool(idx % 2)) for j in range(cols)) + "</w:tr>"
        )
    out.append("</w:tbl>")
    out.append('<w:p><w:pPr><w:spacing w:before="0" w:after="40"/></w:pPr></w:p>')
    return "".join(out)


_DOCX_STYLES = """<w:styles xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main">
<w:docDefaults><w:rPrDefault><w:rPr><w:rFonts w:ascii="Calibri" w:hAnsi="Calibri" w:eastAsia="Microsoft YaHei" w:cs="Calibri"/><w:sz w:val="21"/><w:szCs w:val="21"/><w:lang w:val="en-US" w:eastAsia="zh-CN"/></w:rPr></w:rPrDefault>
<w:pPrDefault><w:pPr><w:spacing w:after="120" w:line="300" w:lineRule="auto"/></w:pPr></w:pPrDefault></w:docDefaults>
<w:style w:type="paragraph" w:default="1" w:styleId="Normal"><w:name w:val="Normal"/><w:qFormat/></w:style>
<w:style w:type="paragraph" w:styleId="Title"><w:name w:val="Title"/><w:basedOn w:val="Normal"/><w:next w:val="Normal"/><w:qFormat/><w:pPr><w:spacing w:before="120" w:after="260"/></w:pPr><w:rPr><w:b/><w:bCs/><w:color w:val="15324F"/><w:sz w:val="40"/><w:szCs w:val="40"/></w:rPr></w:style>
<w:style w:type="paragraph" w:styleId="Heading1"><w:name w:val="heading 1"/><w:basedOn w:val="Normal"/><w:next w:val="Normal"/><w:qFormat/><w:pPr><w:keepNext/><w:keepLines/><w:pBdr><w:bottom w:val="single" w:sz="8" w:space="3" w:color="1F3864"/></w:pBdr><w:spacing w:before="300" w:after="140"/><w:outlineLvl w:val="0"/></w:pPr><w:rPr><w:b/><w:bCs/><w:color w:val="1F3864"/><w:sz w:val="29"/><w:szCs w:val="29"/></w:rPr></w:style>
<w:style w:type="paragraph" w:styleId="Heading2"><w:name w:val="heading 2"/><w:basedOn w:val="Normal"/><w:next w:val="Normal"/><w:qFormat/><w:pPr><w:keepNext/><w:keepLines/><w:spacing w:before="200" w:after="80"/><w:outlineLvl w:val="1"/></w:pPr><w:rPr><w:b/><w:bCs/><w:color w:val="2E5C7F"/><w:sz w:val="24"/><w:szCs w:val="24"/></w:rPr></w:style>
<w:style w:type="paragraph" w:styleId="Heading3"><w:name w:val="heading 3"/><w:basedOn w:val="Normal"/><w:next w:val="Normal"/><w:qFormat/><w:pPr><w:keepNext/><w:spacing w:before="160" w:after="60"/><w:outlineLvl w:val="2"/></w:pPr><w:rPr><w:b/><w:bCs/><w:color w:val="2E5C7F"/><w:sz w:val="22"/><w:szCs w:val="22"/></w:rPr></w:style>
<w:style w:type="paragraph" w:styleId="AdviceHeading"><w:name w:val="Advice Heading"/><w:basedOn w:val="Heading1"/><w:next w:val="Normal"/><w:qFormat/><w:pPr><w:keepNext/><w:pBdr><w:bottom w:val="single" w:sz="14" w:space="4" w:color="C0392B"/></w:pBdr><w:shd w:val="clear" w:color="auto" w:fill="FDEBD8"/><w:spacing w:before="320" w:after="160"/></w:pPr><w:rPr><w:b/><w:bCs/><w:color w:val="A93226"/><w:sz w:val="31"/><w:szCs w:val="31"/></w:rPr></w:style>
<w:style w:type="paragraph" w:styleId="TableText"><w:name w:val="Table Text"/><w:basedOn w:val="Normal"/><w:pPr><w:spacing w:before="20" w:after="20" w:line="240" w:lineRule="auto"/></w:pPr><w:rPr><w:sz w:val="16"/><w:szCs w:val="16"/></w:rPr></w:style>
</w:styles>"""


def _docx_document_body(blocks: list[dict[str, Any]]) -> str:
    out: list[str] = []
    for b in blocks:
        typ = b["type"]
        if typ == "heading":
            level = int(b.get("level") or 2)
            text = _clean_text(b.get("text") or "").replace("**", "")
            style = {1: "Title", 2: "AdviceHeading" if b.get("advice") else "Heading1", 3: "Heading2"}.get(level, "Heading3")
            out.append(_docx_p(_docx_runs(text), f'<w:pStyle w:val="{style}"/>'))
        elif typ == "paragraph":
            if b.get("advice"):
                ppr = ('<w:keepLines/><w:pBdr><w:left w:val="single" w:sz="18" w:space="8" w:color="C0392B"/></w:pBdr>'
                       '<w:shd w:val="clear" w:color="auto" w:fill="FFF4E5"/><w:spacing w:before="40" w:after="100" w:line="320" w:lineRule="auto"/>'
                       '<w:ind w:left="220" w:right="120"/>')
                out.append(_docx_p(_docx_runs(b["text"]), ppr))
            else:
                out.append(_docx_p(_docx_runs(b["text"]), '<w:spacing w:after="120" w:line="320" w:lineRule="auto"/>'))
        elif typ == "bullet":
            color = "A93226" if b.get("advice") else None
            prefix = _docx_runs("• ", color=color, bold=True)
            ppr = '<w:spacing w:before="0" w:after="60" w:line="300" w:lineRule="auto"/><w:ind w:left="420" w:hanging="240"/>'
            out.append(_docx_p(prefix + _docx_runs(b["text"]), ppr))
        elif typ == "ordered":
            if b.get("advice"):
                prefix_text = f"建议 {b.get('number')}： "
                prefix = ('<w:r><w:rPr><w:b/><w:bCs/><w:color w:val="A93226"/></w:rPr>'
                          '<w:t xml:space="preserve">' + _xml_escape(prefix_text) + "</w:t></w:r>")
                ppr = ('<w:keepLines/><w:pBdr><w:left w:val="single" w:sz="18" w:space="8" w:color="C0392B"/></w:pBdr>'
                       '<w:shd w:val="clear" w:color="auto" w:fill="FFF4E5"/><w:spacing w:before="60" w:after="120" w:line="320" w:lineRule="auto"/>'
                       '<w:ind w:left="220" w:right="120"/>')
                out.append(_docx_p(prefix + _docx_runs(b["text"], color="1F2937"), ppr))
            else:
                prefix = _docx_runs(f"{b.get('number')}. ")
                ppr = '<w:spacing w:before="0" w:after="60" w:line="300" w:lineRule="auto"/><w:ind w:left="420" w:hanging="280"/>'
                out.append(_docx_p(prefix + _docx_runs(b["text"]), ppr))
        elif typ == "table":
            out.append(_docx_table(b.get("header") or [], b.get("rows") or []))
    return "".join(out)


def _zip_add(zf: zipfile.ZipFile, name: str, data: str | bytes) -> None:
    payload = data.encode("utf-8") if isinstance(data, str) else data
    info = zipfile.ZipInfo(name, date_time=(2026, 1, 1, 0, 0, 0))
    info.compress_type = zipfile.ZIP_DEFLATED
    info.external_attr = 0o600 << 16
    zf.writestr(info, payload)


def build_docx(markdown: str, *, title: str | None = None) -> bytes:
    """Return a valid .docx file for a Markdown report."""
    blocks = parse_markdown_blocks(markdown)
    doc_title = title or next((b["text"] for b in blocks if b["type"] == "heading" and b.get("level") == 1), "溯澜 NDR 安全报告")
    body = _docx_document_body(blocks)
    sect = ('<w:sectPr><w:pgSz w:w="11906" w:h="16838"/>'
            '<w:pgMar w:top="1134" w:right="1134" w:bottom="1134" w:left="1134" w:header="720" w:footer="720" w:gutter="0"/></w:sectPr>')
    document = (
        _XML_DECL + '<w:document xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main" '
        'xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships"><w:body>'
        + body + sect + "</w:body></w:document>"
    )
    content_types = (
        _XML_DECL + '<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types">'
        '<Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/>'
        '<Default Extension="xml" ContentType="application/xml"/>'
        '<Override PartName="/word/document.xml" ContentType="application/vnd.openxmlformats-officedocument.wordprocessingml.document.main+xml"/>'
        '<Override PartName="/word/styles.xml" ContentType="application/vnd.openxmlformats-officedocument.wordprocessingml.styles+xml"/>'
        '<Override PartName="/docProps/core.xml" ContentType="application/vnd.openxmlformats-package.core-properties+xml"/>'
        "</Types>"
    )
    root_rels = (
        _XML_DECL + '<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">'
        '<Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument" Target="word/document.xml"/>'
        '<Relationship Id="rId2" Type="http://schemas.openxmlformats.org/package/2006/relationships/metadata/core-properties" Target="docProps/core.xml"/>'
        "</Relationships>"
    )
    doc_rels = (
        _XML_DECL + '<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">'
        '<Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/styles" Target="styles.xml"/>'
        "</Relationships>"
    )
    core = (
        _XML_DECL + '<cp:coreProperties xmlns:cp="http://schemas.openxmlformats.org/package/2006/metadata/core-properties" '
        'xmlns:dc="http://purl.org/dc/elements/1.1/" xmlns:dcterms="http://purl.org/dc/terms/" '
        'xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance">'
        f"<dc:title>{_xml_escape(_clean_text(doc_title))}</dc:title>"
        "<dc:creator>溯澜 NDR</dc:creator><cp:lastModifiedBy>溯澜 NDR</cp:lastModifiedBy>"
        "</cp:coreProperties>"
    )
    buf = BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        _zip_add(zf, "[Content_Types].xml", content_types)
        _zip_add(zf, "_rels/.rels", root_rels)
        _zip_add(zf, "docProps/core.xml", core)
        _zip_add(zf, "word/document.xml", document)
        _zip_add(zf, "word/styles.xml", _XML_DECL + _DOCX_STYLES)
        _zip_add(zf, "word/_rels/document.xml.rels", doc_rels)
    return buf.getvalue()


# ---------------------------------------------------------------------------
# PDF (Type0 CID font STSong-Light + ToUnicode CMap)
# ---------------------------------------------------------------------------
_PAGE_W, _PAGE_H = 595.28, 841.89
_MARGIN_L = 48.0
_CONTENT_W = _PAGE_W - 2 * _MARGIN_L
_TOP_MARGIN = 54.0
_BOTTOM_MARGIN = 56.0
_BOTTOM_LIMIT = _PAGE_H - _BOTTOM_MARGIN

_INK = (0.13, 0.16, 0.20)
_MUTED = (0.40, 0.44, 0.48)
_NAVY = (0.10, 0.20, 0.33)
_STEEL = (0.21, 0.35, 0.48)
_RULE = (0.78, 0.82, 0.86)
_GRID = (0.78, 0.81, 0.84)
_ADVICE_RED = (0.68, 0.19, 0.13)
_ADVICE_BG = (1.0, 0.95, 0.89)
_ALT_BG = (0.95, 0.97, 0.985)
_WHITE = (1.0, 1.0, 1.0)

# ASCII widths (1/1000 em) for Adobe-GB1 CIDs 1..95 == U+0020..U+007E, matching STSong-Light.
_ASCII_WIDTHS = (
    207, 270, 342, 467, 462, 797, 710, 239, 374, 374, 423, 605, 238, 375, 238, 334,
    462, 462, 462, 462, 462, 462, 462, 462, 462, 462, 238, 238, 605, 605, 605, 344,
    748, 684, 560, 695, 739, 563, 511, 729, 793, 318, 312, 666, 526, 896, 758, 772,
    544, 772, 628, 465, 607, 753, 711, 972, 647, 620, 607, 374, 333, 374, 606, 500,
    239, 417, 503, 427, 529, 415, 264, 444, 518, 241, 230, 495, 228, 793, 527, 524,
    524, 504, 338, 336, 277, 517, 450, 652, 466, 452, 407, 370, 258, 370, 605,
)


def _unit_width(ch: str, size: float) -> float:
    code = ord(ch)
    if 32 <= code <= 126:
        return size * _ASCII_WIDTHS[code - 32] / 1000.0
    return size


def _text_width(text: str, size: float) -> float:
    return sum(_unit_width(ch, size) for ch in text)


def _pdf_safe(text: Any) -> str:
    s = _clean_text(text)
    return "".join("?" if ord(ch) > 0xFFFF else ch for ch in s)


_NO_LINE_START = "，。、；：！？）》」』】〉…％%!?,.;:)"
_NO_LINE_END = "（《「『【〈("


def _wrap_text(text: Any, size: float, max_width: float) -> list[str]:
    """Greedy wrap: CJK breaks per char, Latin at spaces when possible, long tokens split.

    Closing punctuation never starts a line and opening punctuation never ends one.
    """
    s = _pdf_safe(text)
    lines: list[str] = []
    for para in s.split("\n"):
        if not para:
            lines.append("")
            continue
        cur = ""
        curw = 0.0
        for ch in para:
            w = _unit_width(ch, size)
            if cur and curw + w > max_width + 1e-6:
                if (ch in _NO_LINE_START or cur[-1] in _NO_LINE_END) and len(cur) > 1:
                    carry = cur[-1]
                    lines.append(cur[:-1].rstrip())
                    cur = carry
                    curw = _text_width(carry, size)
                cut = -1
                lo = max(0, len(cur) - 26)
                for k in range(len(cur) - 1, lo - 1, -1):
                    if cur[k] == " ":
                        cut = k
                        break
                if cut > 0 and _text_width(cur[cut + 1:], size) + w <= max_width:
                    carry = cur[cut + 1:]
                    lines.append(cur[:cut])
                    cur = carry
                    curw = _text_width(carry, size)
                elif curw + w > max_width + 1e-6:
                    lines.append(cur)
                    cur = ""
                    curw = 0.0
            if not cur and ch == " ":
                continue
            cur += ch
            curw += w
        if cur or not lines:
            lines.append(cur)
    return lines or [""]


def _text_op(text: str, x: float, baseline_top: float, size: float, color: tuple[float, float, float], used: set[str]) -> str:
    if not text:
        return ""
    for ch in text:
        used.add(ch)
    hexstr = "".join(f"{ord(ch):04X}" for ch in text)
    y = _PAGE_H - baseline_top
    return f"BT /F1 {size:.2f} Tf {color[0]:.3f} {color[1]:.3f} {color[2]:.3f} rg 1 0 0 1 {x:.2f} {y:.2f} Tm <{hexstr}> Tj ET"


def _rect_op(x: float, top: float, w: float, h: float, color: tuple[float, float, float]) -> str:
    y = _PAGE_H - top - h
    return f"q {color[0]:.3f} {color[1]:.3f} {color[2]:.3f} rg {x:.2f} {y:.2f} {w:.2f} {h:.2f} re f Q"


def _line_op(x1: float, top1: float, x2: float, top2: float, color: tuple[float, float, float], width: float = 0.6) -> str:
    y1 = _PAGE_H - top1
    y2 = _PAGE_H - top2
    return f"q {color[0]:.3f} {color[1]:.3f} {color[2]:.3f} RG {width:.2f} w {x1:.2f} {y1:.2f} m {x2:.2f} {y2:.2f} l S Q"


class _PdfLayout:
    def __init__(self, *, title: str, report_uid: str) -> None:
        self.title = title
        self.report_uid = report_uid
        self.pages: list[list[str]] = []
        self.ops: list[str] = []
        self.used: set[str] = set()
        self.y = _TOP_MARGIN
        self.new_page()

    def new_page(self) -> None:
        self.ops = []
        self.pages.append(self.ops)
        self.y = _TOP_MARGIN

    def ensure_space(self, height: float) -> None:
        if self.y + height > _BOTTOM_LIMIT and self.y > _TOP_MARGIN + 1:
            self.new_page()

    def text(self, text: str, x: float, baseline_top: float, size: float, color: tuple[float, float, float]) -> None:
        op = _text_op(text, x, baseline_top, size, color, self.used)
        if op:
            self.ops.append(op)

    def rect(self, x: float, top: float, w: float, h: float, color: tuple[float, float, float]) -> None:
        self.ops.append(_rect_op(x, top, w, h, color))

    def line(self, x1: float, top1: float, x2: float, top2: float, color: tuple[float, float, float], width: float = 0.6) -> None:
        self.ops.append(_line_op(x1, top1, x2, top2, color, width))


def _pdf_paragraph(pdf: _PdfLayout, text: str, *, size: float = 10.5, color: tuple[float, float, float] = _INK,
                   x: float = _MARGIN_L, width: float = _CONTENT_W, line_height: float | None = None) -> None:
    lh = line_height or size * 1.62
    for ln in _wrap_text(text, size, width):
        pdf.ensure_space(lh)
        pdf.text(ln.rstrip(), x, pdf.y + size, size, color)
        pdf.y += lh


def _pdf_advice_box(pdf: _PdfLayout, lines: list[str], *, size: float, lh: float, label: str | None = None) -> None:
    height = len(lines) * lh + 14.0
    pdf.ensure_space(height + 6.0)
    top = pdf.y
    pdf.rect(_MARGIN_L, top, _CONTENT_W, height, _ADVICE_BG)
    pdf.rect(_MARGIN_L, top, 3.5, height, _ADVICE_RED)
    tx = _MARGIN_L + 40.0
    yy = top + 7.0
    if label:
        pdf.text(label, _MARGIN_L + 11.0, yy + size, 9.0, _ADVICE_RED)
    for ln in lines:
        pdf.text(ln.rstrip(), tx, yy + size, size, _INK)
        yy += lh
    pdf.y = top + height + 5.0


def _pdf_heading(pdf: _PdfLayout, text: str, level: int, advice: bool = False) -> None:
    text = _plain(text)
    if level == 1:
        pdf.rect(_MARGIN_L, pdf.y, 46.0, 4.0, _NAVY)
        pdf.y += 12.0
        size = 19.0
        lh = size * 1.42
        for ln in _wrap_text(text, size, _CONTENT_W):
            pdf.ensure_space(lh)
            pdf.text(ln, _MARGIN_L, pdf.y + size + 2.0, size, _NAVY)
            pdf.y += lh
        pdf.y += 8.0
        pdf.line(_MARGIN_L, pdf.y, _MARGIN_L + _CONTENT_W, pdf.y, _RULE, 0.8)
        pdf.y += 10.0
        return
    if level == 2:
        size = 13.5 if not advice else 14.5
        lh = size * 1.55
        lines = _wrap_text(text, size, _CONTENT_W - (30.0 if not advice else 26.0))
        band_h = len(lines) * lh + 8.0
        pdf.y += 10.0
        pdf.ensure_space(band_h + 52.0)
        top = pdf.y
        if advice:
            pdf.rect(_MARGIN_L, top, _CONTENT_W, band_h, _ADVICE_BG)
            pdf.rect(_MARGIN_L, top, 4.0, band_h, _ADVICE_RED)
            pdf.line(_MARGIN_L, top + band_h, _MARGIN_L + _CONTENT_W, top + band_h, _ADVICE_RED, 1.1)
            x = _MARGIN_L + 14.0
            color = _ADVICE_RED
        else:
            pdf.rect(_MARGIN_L, top + 3.0, 4.0, lh - 7.0, _NAVY)
            x = _MARGIN_L + 12.0
            color = _NAVY
        yy = top + 4.0
        for ln in lines:
            pdf.text(ln, x, yy + size, size, color)
            yy += lh
        pdf.y = top + band_h
        if not advice:
            pdf.y += 2.0
            pdf.line(_MARGIN_L, pdf.y, _MARGIN_L + _CONTENT_W, pdf.y, _RULE, 0.6)
            pdf.y += 3.0
        pdf.y += 2.0
        return
    size = 11.3 if level == 3 else 10.8
    lh = size * 1.5
    lines = _wrap_text(text, size, _CONTENT_W - 8.0)
    pdf.y += 6.0
    pdf.ensure_space(lh + 34.0)
    for ln in lines:
        pdf.ensure_space(lh)
        pdf.text(ln, _MARGIN_L + 4.0, pdf.y + size, size, _STEEL)
        pdf.y += lh
    pdf.y += 2.0


def _pdf_table(pdf: _PdfLayout, header: list[str], rows: list[list[str]]) -> None:
    cols = max(1, len(header))
    header = [_plain(header[j] if j < len(header) else "") for j in range(cols)]
    norm = [[_plain(r[j] if j < len(r) else "") for j in range(cols)] for r in rows]
    weights: list[float] = []
    for j in range(cols):
        samples = [header[j]] + [r[j] for r in norm[:60]]
        m = max((_display_units(s) for s in samples), default=4)
        weights.append(float(max(7, min(24, m))))
    total = sum(weights) or 1.0
    widths = [_CONTENT_W * w / total for w in weights]
    xs = [_MARGIN_L]
    for w in widths:
        xs.append(xs[-1] + w)
    size = 8.0
    lh = size * 1.34
    pad_x = 3.0
    pad_y = 3.2

    def layout_row(cells: list[str]) -> tuple[list[list[str]], float]:
        wrapped = [_wrap_text(cells[j], size, max(8.0, widths[j] - 2 * pad_x)) for j in range(cols)]
        nlines = max((len(w) for w in wrapped), default=1)
        return wrapped, nlines * lh + 2 * pad_y

    def draw_row(top: float, wrapped: list[list[str]], h: float, *, is_header: bool, alt: bool) -> None:
        if is_header:
            pdf.rect(_MARGIN_L, top, _CONTENT_W, h, _NAVY)
        elif alt:
            pdf.rect(_MARGIN_L, top, _CONTENT_W, h, _ALT_BG)
        color = _WHITE if is_header else _INK
        for j in range(cols):
            yy = top + pad_y
            for ln in wrapped[j]:
                pdf.text(ln.rstrip(), xs[j] + pad_x, yy + size, size, color)
                yy += lh
        for xb in xs:
            pdf.line(xb, top, xb, top + h, _GRID, 0.45)
        pdf.line(_MARGIN_L, top + h, _MARGIN_L + _CONTENT_W, top + h, _GRID, 0.45)

    hw, hh = layout_row(header)
    pdf.y += 4.0
    pdf.ensure_space(hh + 24.0)
    top = pdf.y
    pdf.line(_MARGIN_L, top, _MARGIN_L + _CONTENT_W, top, _GRID, 0.45)
    draw_row(top, hw, hh, is_header=True, alt=False)
    pdf.y = top + hh
    for idx, row in enumerate(norm):
        wrapped, h = layout_row(row)
        if pdf.y + h > _BOTTOM_LIMIT and pdf.y > _TOP_MARGIN + 1:
            pdf.new_page()
            top = pdf.y
            pdf.line(_MARGIN_L, top, _MARGIN_L + _CONTENT_W, top, _GRID, 0.45)
            draw_row(top, hw, hh, is_header=True, alt=False)
            pdf.y = top + hh
        draw_row(pdf.y, wrapped, h, is_header=False, alt=bool(idx % 2))
        pdf.y += h
    pdf.y += 10.0


def _finalize_pdf_pages(pdf: _PdfLayout) -> None:
    total = len(pdf.pages)
    for idx, ops in enumerate(pdf.pages):
        if idx > 0:
            left = "溯澜 NDR · 安全报告"
            right = pdf.report_uid or ""
            ops.append(_text_op(left, _MARGIN_L, 30.0, 7.5, _MUTED, pdf.used))
            rw = _text_width(right, 7.5)
            ops.append(_text_op(right, _PAGE_W - _MARGIN_L - rw, 30.0, 7.5, _MUTED, pdf.used))
            ops.append(_line_op(_MARGIN_L, 36.0, _MARGIN_L + _CONTENT_W, 36.0, _RULE, 0.5))
        ops.append(_line_op(_MARGIN_L, 804.0, _MARGIN_L + _CONTENT_W, 804.0, _RULE, 0.5))
        left = "溯澜 NDR · 安全报告" + ((" · " + pdf.report_uid) if pdf.report_uid else "")
        ops.append(_text_op(left, _MARGIN_L, 818.0, 7.8, _MUTED, pdf.used))
        pn = f"第 {idx + 1} 页 / 共 {total} 页"
        pw = _text_width(pn, 7.8)
        ops.append(_text_op(pn, _PAGE_W - _MARGIN_L - pw, 818.0, 7.8, _MUTED, pdf.used))


def _pdf_tounicode(used: set[str]) -> bytes:
    codes = sorted({ord(ch) for ch in used if 0 < ord(ch) <= 0xFFFF})
    lines = [
        "/CIDInit /ProcSet findresource begin",
        "12 dict begin",
        "begincmap",
        "/CIDSystemInfo << /Registry (Adobe) /Ordering (UCS) /Supplement 0 >> def",
        "/CMapName /Adobe-Identity-UCS def",
        "/CMapType 2 def",
        "1 begincodespacerange",
        "<0000> <FFFF>",
        "endcodespacerange",
    ]
    for start in range(0, len(codes), 100):
        chunk = codes[start:start + 100]
        lines.append(f"{len(chunk)} beginbfchar")
        for code in chunk:
            h = f"{code:04X}"
            lines.append(f"<{h}> <{h}>")
        lines.append("endbfchar")
    lines += ["endcmap", "CMapName currentdict /CMap defineresource pop", "end", "end"]
    return ("\n".join(lines) + "\n").encode("ascii", "replace")


class _PdfWriter:
    def __init__(self) -> None:
        self.objects: list[bytes] = []

    def add(self, body: bytes) -> int:
        self.objects.append(body)
        return len(self.objects)

    def set(self, oid: int, body: bytes) -> None:
        self.objects[oid - 1] = body

    def add_stream(self, data: bytes, extra: str = "") -> int:
        head = f"<< /Length {len(data)} {extra}>>\n".encode("ascii")
        return self.add(head + b"stream\n" + data + b"\nendstream")

    def finish(self, root_id: int, info_id: int) -> bytes:
        out = bytearray(b"%PDF-1.4\n%\xe2\xe3\xcf\xd3\n")
        offsets = [0] * (len(self.objects) + 1)
        for i, body in enumerate(self.objects, 1):
            offsets[i] = len(out)
            out += f"{i} 0 obj\n".encode("ascii") + body + b"\nendobj\n"
        xref = len(out)
        out += f"xref\n0 {len(self.objects) + 1}\n".encode("ascii")
        out += b"0000000000 65535 f \n"
        for i in range(1, len(self.objects) + 1):
            out += f"{offsets[i]:010d} 00000 n \n".encode("ascii")
        out += (
            f"trailer\n<< /Size {len(self.objects) + 1} /Root {root_id} 0 R /Info {info_id} 0 R >>\n"
            f"startxref\n{xref}\n%%EOF\n"
        ).encode("ascii")
        return bytes(out)


def build_pdf(markdown: str, *, title: str | None = None, report_uid: str | None = None) -> bytes:
    """Return a valid PDF for a Markdown report (no external fonts/dependencies)."""
    blocks = parse_markdown_blocks(markdown)
    doc_title = title or next((b["text"] for b in blocks if b["type"] == "heading" and b.get("level") == 1), "溯澜 NDR 安全报告")
    pdf = _PdfLayout(title=_plain(doc_title), report_uid=_pdf_safe(report_uid or ""))
    seen_section = False
    for b in blocks:
        typ = b["type"]
        if typ == "heading":
            level = int(b.get("level") or 2)
            if level >= 2:
                seen_section = True
            _pdf_heading(pdf, b["text"], level, bool(b.get("advice")))
        elif typ == "bullet":
            if not seen_section:
                # document metadata bullets right below the title
                for ln in _wrap_text(_plain(b["text"]), 8.8, _CONTENT_W - 8):
                    pdf.ensure_space(13.5)
                    pdf.text(ln, _MARGIN_L + 4, pdf.y + 8.8, 8.8, _MUTED)
                    pdf.y += 13.5
            else:
                size = 10.3
                lh = 15.8
                txt = _plain(b["text"])
                lines = _wrap_text(txt, size, _CONTENT_W - 22)
                for i, ln in enumerate(lines):
                    pdf.ensure_space(lh)
                    if i == 0:
                        pdf.rect(_MARGIN_L + 8.5, pdf.y + 5.6, 3.2, 3.2, _ADVICE_RED if b.get("advice") else _STEEL)
                    pdf.text(ln.rstrip(), _MARGIN_L + 22, pdf.y + size, size, _INK)
                    pdf.y += lh
                pdf.y += 2.0
        elif typ == "ordered":
            txt = _plain(b["text"])
            if b.get("advice"):
                size = 10.4
                lh = 16.2
                lines = _wrap_text(txt, size, _CONTENT_W - 62)
                _pdf_advice_box(pdf, lines, size=size, lh=lh, label=f"建议{b.get('number')}")
            else:
                size = 10.3
                lh = 15.8
                lines = _wrap_text(txt, size, _CONTENT_W - 26)
                for i, ln in enumerate(lines):
                    pdf.ensure_space(lh)
                    if i == 0:
                        pdf.text(f"{b.get('number')}.", _MARGIN_L + 6, pdf.y + size, size, _MUTED)
                    pdf.text(ln.rstrip(), _MARGIN_L + 26, pdf.y + size, size, _INK)
                    pdf.y += lh
                pdf.y += 2.0
        elif typ == "paragraph":
            txt = _plain(b["text"])
            if b.get("advice"):
                size = 10.4
                lh = 16.2
                lines = _wrap_text(txt, size, _CONTENT_W - 52)
                _pdf_advice_box(pdf, lines, size=size, lh=lh)
            else:
                _pdf_paragraph(pdf, txt)
                pdf.y += 3.0
        elif typ == "table":
            _pdf_table(pdf, b.get("header") or [], b.get("rows") or [])

    _finalize_pdf_pages(pdf)
    cmap = _pdf_tounicode(pdf.used)
    writer = _PdfWriter()
    widths = " ".join(str(w) for w in _ASCII_WIDTHS)
    desc_id = writer.add(
        b"<< /Type /FontDescriptor /FontName /STSong-Light /Flags 6 /FontBBox [-25 -254 1000 880] "
        b"/ItalicAngle 0 /Ascent 880 /Descent -254 /CapHeight 880 /StemV 80 >>"
    )
    cid_body = (
        "<< /Type /Font /Subtype /CIDFontType0 /BaseFont /STSong-Light "
        "/CIDSystemInfo << /Registry (Adobe) /Ordering (GB1) /Supplement 4 >> "
        f"/FontDescriptor {desc_id} 0 R /DW 1000 /W [ 1 [ {widths} ] ] >>"
    ).encode("ascii")
    cid_id = writer.add(cid_body)
    tu_id = writer.add_stream(cmap)
    font_id = writer.add((
        f"<< /Type /Font /Subtype /Type0 /BaseFont /STSong-Light /Encoding /UniGB-UCS2-H "
        f"/DescendantFonts [ {cid_id} 0 R ] /ToUnicode {tu_id} 0 R >>"
    ).encode("ascii"))
    title_hex = "FEFF" + "".join(f"{ord(c):04X}" for c in _pdf_safe(pdf.title)[:200])
    now = datetime.now(timezone.utc).strftime("D:%Y%m%d%H%M%SZ")
    info_id = writer.add(
        f"<< /Title <{title_hex}> /Producer (Sulan NDR) /Creator (Sulan NDR report exporter) /CreationDate ({now}) >>".encode("ascii")
    )
    pages_id = writer.add(b"")
    catalog_id = writer.add(f"<< /Type /Catalog /Pages {pages_id} 0 R /Lang (zh-CN) >>".encode("ascii"))
    page_ids: list[int] = []
    for ops in pdf.pages:
        stream = ("\n".join(ops) + "\n").encode("ascii")
        cid = writer.add_stream(stream)
        page = (
            f"<< /Type /Page /Parent {pages_id} 0 R /MediaBox [0 0 {_PAGE_W} {_PAGE_H}] "
            f"/Resources << /Font << /F1 {font_id} 0 R >> /ProcSet [/PDF /Text] >> /Contents {cid} 0 R >>"
        ).encode("ascii")
        page_ids.append(writer.add(page))
    kids = " ".join(f"{pid} 0 R" for pid in page_ids)
    writer.set(pages_id, f"<< /Type /Pages /Kids [ {kids} ] /Count {len(page_ids)} >>".encode("ascii"))
    return writer.finish(catalog_id, info_id)
