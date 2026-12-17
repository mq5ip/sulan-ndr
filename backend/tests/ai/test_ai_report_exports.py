"""Structural tests for Word/PDF report exports (stdlib parsing only)."""
from __future__ import annotations

import re
import zipfile
import xml.etree.ElementTree as ET
from io import BytesIO
from pathlib import Path

from app.core import settings
from app.domains.ai.report_exporters import build_docx, build_pdf

from .helpers import B, make_alert

R = B + "/reports"
W = "{http://schemas.openxmlformats.org/wordprocessingml/2006/main}"
DOCX_MEDIA = "application/vnd.openxmlformats-officedocument.wordprocessingml.document"

HEADINGS = [
    "一、概览 KPI",
    "二、概述",
    "三、告警统计与重点告警",
    "四、安全事件",
    "五、攻击链摘要",
    "六、IOC / 情报命中",
    "七、响应处置动作",
    "八、研判建议",
    "九、局限与声明",
]

SAMPLE = "\n".join([
    "# 2026-12-17 安全态势报告",
    "",
    "- 报告编号：RPT-TEST-001",
    "- 报告类型：custom",
    "",
    "## 一、概览 KPI",
    "",
    "| 指标 | 数值 |",
    "| --- | --- |",
    "| 告警总数 | 7 |",
    "| 高危及以上 | 3 |",
    "",
    "## 二、概述",
    "",
    "本周期共监测到 **7 条告警**，其中高危事件需要立即核验，疑似横向移动仍待确认。",
    "",
    "### 关键发现",
    "",
    "- 凌晨时段出现集中 SSH 暴力破解尝试。",
    "- 一台内网主机周期性访问可疑域名。",
    "",
    "## 三、告警统计与重点告警",
    "",
    "告警类型分布：暴力破解 4 条、异常外联 3 条。",
    "",
    "| 告警编号 | 标题 | 严重级别 | 状态 |",
    "| --- | --- | --- | --- |",
    "| ALT-001 | SSH 暴力破解 | critical | open |",
    "| ALT-002 | 可疑外联 | high | investigating |",
    "",
    "## 四、安全事件",
    "",
    "| 事件编号 | 标题 | 严重级别 | 状态 |",
    "| --- | --- | --- | --- |",
    "| INC-001 | 横向移动事件 | high | investigating |",
    "",
    "## 五、攻击链摘要",
    "",
    "- **横向移动攻击链**（事件 INC-001，算法 kill_chain，置信度 0.86）：攻击者从外网入侵后尝试横向移动。",
    "",
    "攻击链解读：应优先隔离受害主机并重置相关凭据。",
    "",
    "## 六、IOC / 情报命中",
    "",
    "| 类型 | 值 | 命中次数 | 置信度 |",
    "| --- | --- | --- | --- |",
    "| domain | c2.example.com | 4 | 80 |",
    "",
    "## 七、响应处置动作",
    "",
    "| 动作 | 类型 | 目标 | 状态 |",
    "| --- | --- | --- | --- |",
    "| 封禁源IP | block_ip | 203.0.113.9 | success |",
    "",
    "## 八、研判建议",
    "",
    "1. 优先处置严重级别告警：立即对 critical 告警启动应急响应，确认攻击是否成功并评估影响范围。",
    "2. 复核高危告警误报：由值班分析员在 2 小时内完成对 high 告警的研判，并记录处置结论。",
    "",
    "## 九、局限与声明",
    "",
    "- 本报告由 AI 辅助生成，结论仅供安全运营参考。",
    "- 系统不会自动执行任何处置动作，所有处置需由授权人员确认。",
    "",
])


def _reports_dir() -> Path:
    return Path(settings.data_dir) / "reports"


def _compact(text: str) -> str:
    return re.sub(r"\s+", "", text)


def _docx_parts(blob: bytes) -> tuple[ET.Element, ET.Element]:
    required = {
        "[Content_Types].xml",
        "_rels/.rels",
        "docProps/core.xml",
        "word/document.xml",
        "word/styles.xml",
        "word/_rels/document.xml.rels",
    }
    with zipfile.ZipFile(BytesIO(blob)) as zf:
        assert zf.testzip() is None
        assert required <= set(zf.namelist())
        for name in zf.namelist():
            if name.endswith(".xml") or name.endswith(".rels"):
                ET.fromstring(zf.read(name))
        types = zf.read("[Content_Types].xml").decode("utf-8")
        assert "wordprocessingml.document.main+xml" in types
        assert "wordprocessingml.styles+xml" in types
        return ET.fromstring(zf.read("word/document.xml")), ET.fromstring(zf.read("word/styles.xml"))


def _all_text(el: ET.Element) -> str:
    return "".join(t.text or "" for t in el.iter(W + "t"))


def _top_paragraphs(doc: ET.Element) -> list[ET.Element]:
    body = doc.find(W + "body")
    assert body is not None
    return [c for c in list(body) if c.tag == W + "p"]


def _paragraph_style(p: ET.Element) -> str | None:
    el = p.find(W + "pPr/" + W + "pStyle")
    return el.get(W + "val") if el is not None else None


def _pdf_page_count(blob: bytes) -> int:
    pages = len(re.findall(rb"/Type\s*/Page\s+/Parent\b", blob))
    m = re.search(rb"/Type\s*/Pages\b.*?/Count\s+(\d+)", blob, re.S)
    assert pages >= 1 and m is not None
    count = int(m.group(1))
    assert count == pages
    return count


def _pdf_text(blob: bytes) -> str:
    """Decode Tj hex strings through the embedded ToUnicode CMap, stdlib only."""
    cmap: dict[str, str] = {}
    for block in re.findall(rb"beginbfchar\s*(.*?)\s*endbfchar", blob, re.S):
        for src, dst in re.findall(rb"<([0-9A-Fa-f]+)>\s*<([0-9A-Fa-f]+)>", block):
            cmap[src.decode("ascii").upper()] = bytes.fromhex(dst.decode("ascii")).decode("utf-16-be")
    assert cmap, "ToUnicode CMap missing"
    lines: list[str] = []
    for m in re.finditer(rb"stream\n(.*?)\nendstream", blob, re.S):
        stream = m.group(1)
        for hexstr in re.findall(rb"<([0-9A-Fa-f]+)>\s*Tj", stream):
            code = hexstr.decode("ascii").upper()
            assert len(code) % 4 == 0
            chars = [cmap.get(code[i:i + 4], "\ufffd") for i in range(0, len(code), 4)]
            lines.append("".join(chars))
    return "\n".join(lines)


def test_docx_export_structure_tables_and_highlighted_advice():
    blob = build_docx(SAMPLE, title="2026-12-17 安全态势报告")
    assert blob[:2] == b"PK"
    doc, styles = _docx_parts(blob)
    text = _all_text(doc)
    assert "2026-12-17 安全态势报告" in text
    for heading in HEADINGS:
        assert heading in text, heading
    assert "**" not in text and "`" not in text
    assert "系统不会自动执行任何处置动作" in text

    body = doc.find(W + "body")
    paragraphs = _top_paragraphs(doc)
    styled = {_all_text(p): _paragraph_style(p) for p in paragraphs}
    assert styled.get("一、概览 KPI") == "Heading1"
    assert styled.get("关键发现") == "Heading2"
    assert styled.get("八、研判建议") == "AdviceHeading"

    # Markdown bold spans become real bold runs, not literal asterisks.
    bold_runs = [r for r in doc.iter(W + "r") if r.find(W + "rPr/" + W + "b") is not None]
    assert any(_all_text(r) == "7 条告警" for r in bold_runs)

    # Every recommendation is a shaded block with a red left border and a clear label.
    advice = [p for p in paragraphs if "优先处置严重级别告警" in _all_text(p) or "复核高危告警误报" in _all_text(p)]
    assert len(advice) == 2
    assert _all_text(advice[0]).startswith("建议 1： ")
    assert "立即对 critical 告警启动应急响应" in _all_text(advice[0])
    for p in advice:
        assert p.find(W + "pPr/" + W + "shd").get(W + "fill") == "FFF4E5"
        border = p.find(W + "pPr/" + W + "pBdr/" + W + "left")
        assert border is not None and border.get(W + "color") == "C0392B"

    tables = body.findall(W + "tbl")
    assert len(tables) == 5
    first_table = tables[0]
    header_row = first_table.find(W + "tr")
    assert header_row is not None and header_row.find(W + "trPr/" + W + "tblHeader") is not None
    assert "指标" in _all_text(header_row) and "数值" in _all_text(header_row)
    assert "告警总数" in _all_text(first_table)
    assert header_row.find(W + "tc/" + W + "tcPr/" + W + "shd").get(W + "fill") == "1F3864"
    assert len(tables[1].findall(W + "tr")) == 3  # header + two alerts
    assert "SSH 暴力破解" in _all_text(tables[1])

    # A4 portrait page size and repeatable table headers keep long exports readable.
    sect = body.find(W + "sectPr")
    assert sect is not None
    pg = sect.find(W + "pgSz")
    assert pg.get(W + "w") == "11906" and pg.get(W + "h") == "16838"
    advice_style = next(s for s in styles.findall(W + "style") if s.get(W + "styleId") == "AdviceHeading")
    assert advice_style.find(W + "rPr/" + W + "color").get(W + "val") == "A93226"


def test_pdf_export_structure_unicode_text_and_advice():
    blob = build_pdf(SAMPLE, title="2026-12-17 安全态势报告", report_uid="RPT-TEST-001")
    assert blob.startswith(b"%PDF-") and blob.rstrip().endswith(b"%%EOF")
    for marker in (
        b"/Type /Catalog",
        b"/Type /Pages",
        b"/MediaBox",
        b"/BaseFont /STSong-Light",
        b"/Encoding /UniGB-UCS2-H",
        b"/DescendantFonts",
        b"/ToUnicode",
        b"beginbfchar",
        b"xref",
        b"trailer",
    ):
        assert marker in blob, marker
    m = re.search(rb"startxref\s+(\d+)\s+%%EOF", blob)
    assert m is not None and blob[int(m.group(1)):int(m.group(1)) + 4] == b"xref"

    pages = _pdf_page_count(blob)
    assert pages >= 2
    text = _pdf_text(blob)
    assert "\ufffd" not in text
    flat = _compact(text)
    assert "2026-12-17安全态势报告" in flat
    for heading in HEADINGS:
        assert _compact(heading) in flat, heading
    assert "系统不会自动执行任何处置动作" in flat
    assert "建议1" in flat
    assert "优先处置严重级别告警" in flat
    assert "立即对critical告警启动应急响应" in flat
    assert "复核高危告警误报" in flat
    for n in range(1, pages + 1):
        assert f"第{n}页/共{pages}页" in flat


def test_pdf_wraps_long_lines_and_table_cells_across_pages():
    token = "INDICATOR_" + "A" * 180 + "_TAIL"
    long_para = "开始标记" + "持续观测可疑横向连接并核查主机进程与账号活动。" * 150 + "结束标记"
    long_cell = "表格单元格开头" + "跨列长文本必须完整保留。" * 20 + "表格收尾标记"
    markdown = "\n".join([
        "# 长文本分页测试",
        "",
        "## 一、概述",
        "",
        long_para,
        "",
        token,
        "",
        "| 字段 | 说明 |",
        "| --- | --- |",
        "| 证据 | " + long_cell + " |",
        "",
        "## 八、研判建议",
        "",
        "1. 优先隔离受害主机并重置相关凭据，随后复核边界设备封禁结果。",
        "",
    ])
    blob = build_pdf(markdown, title="长文本分页测试", report_uid="RPT-LONG-001")
    pages = _pdf_page_count(blob)
    assert pages >= 2
    flat = _compact(_pdf_text(blob))
    assert "开始标记" in flat and "结束标记" in flat
    assert "表格单元格开头" in flat and "表格收尾标记" in flat
    assert "建议1" in flat and "优先隔离受害主机并重置相关凭据" in flat
    for n in range(1, pages + 1):
        assert f"第{n}页/共{pages}页" in flat
    # A token wrapped across a page boundary is interleaved with that page's
    # header/footer in extraction order; the token itself is still complete.
    furniture = re.compile(r"溯澜NDR·安全报告(?:·?RPT-LONG-001)?|第\d+页/共\d+页")
    assert token in furniture.sub("", flat)


def test_report_api_exports_all_sections_and_advice(client, analyst_headers, db_session):
    make_alert(db_session, title="导出集成严重告警", severity="critical")
    r = client.post(R, json={"report_type": "daily", "title": "导出结构验证", "format": "docx"}, headers=analyst_headers)
    assert r.status_code == 201, r.text
    rep = r.json()
    uid = rep["report_uid"]
    assert rep["format"] == "docx" and rep["status"] == "ready"
    assert rep["available_formats"] == ["md", "json", "docx", "pdf"]
    md = rep["content_markdown"]
    headings = [line[3:].strip() for line in md.splitlines() if line.startswith("## ")]
    assert headings == HEADINGS
    recs = rep["content_json"]["recommendations"]
    assert recs and "优先处置严重级别告警" in recs[0]

    for suffix in (".md", ".json", ".docx", ".pdf"):
        path = _reports_dir() / (uid + suffix)
        assert path.is_file() and path.stat().st_size > 0, suffix

    dx = client.get(R + "/" + str(rep["id"]) + "/download?format=docx", headers=analyst_headers)
    assert dx.status_code == 200, dx.text
    assert dx.headers["content-type"].split(";")[0].strip() == DOCX_MEDIA
    assert "attachment" in dx.headers["content-disposition"] and uid + ".docx" in dx.headers["content-disposition"]
    assert dx.content == (_reports_dir() / (uid + ".docx")).read_bytes()

    doc, _styles = _docx_parts(dx.content)
    doc_text = _all_text(doc)
    for heading in headings:
        assert heading in doc_text, heading
    top_paragraphs = _top_paragraphs(doc)
    advice_heading = [p for p in top_paragraphs if _all_text(p) == "八、研判建议"]
    assert len(advice_heading) == 1 and _paragraph_style(advice_heading[0]) == "AdviceHeading"
    rec_paras = [p for p in top_paragraphs if recs[0] in _all_text(p)]
    assert len(rec_paras) == 1
    assert _all_text(rec_paras[0]).startswith("建议 1： ")
    assert rec_paras[0].find(W + "pPr/" + W + "shd").get(W + "fill") == "FFF4E5"

    pdfr = client.get(R + "/" + str(rep["id"]) + "/download?format=pdf", headers=analyst_headers)
    assert pdfr.status_code == 200, pdfr.text
    assert pdfr.headers["content-type"].split(";")[0].strip() == "application/pdf"
    assert "attachment" in pdfr.headers["content-disposition"] and uid + ".pdf" in pdfr.headers["content-disposition"]
    assert pdfr.content == (_reports_dir() / (uid + ".pdf")).read_bytes()
    pdf_pages = _pdf_page_count(pdfr.content)
    assert pdf_pages >= 1
    pdf_flat = _compact(_pdf_text(pdfr.content))
    assert "\ufffd" not in pdf_flat
    for heading in headings:
        assert _compact(heading) in pdf_flat, heading
    assert "建议1" in pdf_flat
    assert _compact(recs[0].replace("**", "").replace("`", "")) in pdf_flat
    for n in range(1, pdf_pages + 1):
        assert f"第{n}页/共{pdf_pages}页" in pdf_flat

    detail = client.get(R + "/" + str(rep["id"]), headers=analyst_headers).json()
    assert detail["available_formats"] == ["md", "json", "docx", "pdf"]
    listed = client.get(R, headers=analyst_headers).json()["items"][0]
    assert listed["available_formats"] == ["md", "json", "docx", "pdf"]

    # PDF is also a valid requested output format on creation.
    r2 = client.post(R, json={"report_type": "daily", "title": "PDF 格式报告", "format": "pdf"}, headers=analyst_headers)
    assert r2.status_code == 201, r2.text
    rep2 = r2.json()
    assert rep2["format"] == "pdf" and rep2["status"] == "ready"
    assert rep2["available_formats"] == ["md", "json", "docx", "pdf"]
    for suffix in (".docx", ".pdf"):
        assert (_reports_dir() / (rep2["report_uid"] + suffix)).is_file()
    pdfr2 = client.get(R + "/" + str(rep2["id"]) + "/download?format=pdf", headers=analyst_headers)
    assert pdfr2.status_code == 200 and pdfr2.content.startswith(b"%PDF-")


def test_missing_docx_pdf_are_regenerated_on_download_and_rewritten(client, analyst_headers):
    r = client.post(R, json={"report_type": "daily", "title": "按需重建导出件"}, headers=analyst_headers)
    assert r.status_code == 201, r.text
    rep = r.json()
    uid = rep["report_uid"]
    docx_path = _reports_dir() / (uid + ".docx")
    pdf_path = _reports_dir() / (uid + ".pdf")
    assert docx_path.is_file() and pdf_path.is_file()
    docx_path.unlink()
    pdf_path.write_bytes(b"")

    dx = client.get(R + "/" + str(rep["id"]) + "/download?format=docx", headers=analyst_headers)
    assert dx.status_code == 200 and dx.content[:2] == b"PK"
    assert docx_path.is_file() and docx_path.read_bytes() == dx.content
    assert "研判建议" in _all_text(_docx_parts(dx.content)[0])

    pdf = client.get(R + "/" + str(rep["id"]) + "/download?format=pdf", headers=analyst_headers)
    assert pdf.status_code == 200 and pdf.content.startswith(b"%PDF-")
    assert pdf_path.is_file() and pdf_path.read_bytes() == pdf.content
    assert "研判建议" in _compact(_pdf_text(pdf.content))

    # The regenerated file is served as-is on the next request.
    pdf_again = client.get(R + "/" + str(rep["id"]) + "/download?format=pdf", headers=analyst_headers)
    assert pdf_again.status_code == 200 and pdf_again.content == pdf.content
