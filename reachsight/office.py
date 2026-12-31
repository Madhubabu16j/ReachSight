"""Reports for people who live in Office: Word (.docx), Excel (.xlsx) and PDF.

Written with the standard library only (zipfile + XML, and a small PDF writer), so nothing is installed and nothing
leaves the machine. Every writer reads the same data as the JSON report, and returns bytes.
"""
import datetime
import io
import json
import zipfile
from xml.sax.saxutils import escape

from . import __version__
from . import findings as fnd
from . import report


# ---- one model for all three --------------------------------------------------------------------------------------
def model(topo, regions, warnings=()):
    d = json.loads(report.to_json(topo, regions, warnings))
    fs = d["findings"]
    reach = [f for f in fs if f["status"] != "blocked"]
    reached = {f["entry"] for f in reach}
    unknown = [f for f in fs if f["status"] == "blocked" and f.get("unknown") and f["entry"] not in reached]
    sm = d["summary"]
    return {
        "date": datetime.date.today().isoformat(),
        "summary": sm,
        "tiles": [("public addresses checked", sm["public_addresses"]), ("servers reachable", sm["reachable_targets"]),
                  ("AI assets reachable", sm["ai_reachable"]), ("managed AI open to all", sm["managed_ai_open"]),
                  ("unknown paths", len(unknown))],
        "reach": reach, "unknown": unknown, "managed": d["managed_ai"],
        "egress": [x for x in d["egress"] if x.get("ai")], "warnings": d["warnings"]}


def reaches(f):
    return f.get("asset_name") or f.get("target_name") or f.get("target")


def sentence(f):
    who = "Anyone on the internet" if f["status"] == "reachable" else f"Only {f['sources']}"
    return f"{who} can open port {f['ports']} ({'/'.join(f['protocols'])}) on {reaches(f)}."


def steps(f):
    return [fnd.describe(p) for p in f["path"]]


def clean(s):
    """Text safe for XML: drop the control characters XML forbids."""
    s = "" if s is None else str(s)
    return "".join(c for c in s if c in "\t\n" or ord(c) >= 32)


# ---- Word ---------------------------------------------------------------------------------------------------------
W_NS = 'xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main"'
RED, AMB, GRN, TEAL, GREY, INK = "C62828", "B26A00", "2E7D32", "00897B", "5F6B76", "1B2430"


def _run(text, b=False, color=None, sz=None, mono=False):
    pr = ("<w:b/>" if b else "") + (f'<w:color w:val="{color}"/>' if color else "") + (f'<w:sz w:val="{sz}"/>' if sz else "")
    if mono:
        pr += '<w:rFonts w:ascii="Consolas" w:hAnsi="Consolas"/>'
    return f'<w:r><w:rPr>{pr}</w:rPr><w:t xml:space="preserve">{escape(clean(text))}</w:t></w:r>'


def _p(*runs, style=None, after=80, align=None):
    pr = (f'<w:pStyle w:val="{style}"/>' if style else "") + f'<w:spacing w:after="{after}"/>' + (f'<w:jc w:val="{align}"/>' if align else "")
    body = "".join(r if r.startswith("<w:r>") else _run(r) for r in runs)
    return f"<w:p><w:pPr>{pr}</w:pPr>{body}</w:p>"


def _cell(content, width, fill=None, border=None):
    pr = f'<w:tcW w:w="{width}" w:type="dxa"/>'
    if border:
        pr += "<w:tcBorders>" + "".join(f'<w:{s} w:val="single" w:sz="12" w:color="{border}"/>' for s in ("top", "left", "bottom", "right")) + "</w:tcBorders>"
    if fill:
        pr += f'<w:shd w:val="clear" w:color="auto" w:fill="{fill}"/>'
    paras = content if isinstance(content, list) else [content]
    return f"<w:tc><w:tcPr>{pr}<w:vAlign w:val=\"center\"/></w:tcPr>{''.join(paras)}</w:tc>"


def _table(rows, widths, header=True, borders=True, fills=None):
    b = "".join(f'<w:{s} w:val="single" w:sz="4" w:color="D0D7DE"/>' for s in ("top", "left", "bottom", "right", "insideH", "insideV")) if borders else ""
    out = [f'<w:tbl><w:tblPr><w:tblW w:w="{sum(widths)}" w:type="dxa"/><w:tblBorders>{b}</w:tblBorders>'
           '<w:tblCellMar><w:left w:w="80" w:type="dxa"/><w:right w:w="80" w:type="dxa"/></w:tblCellMar></w:tblPr>',
           "<w:tblGrid>" + "".join(f'<w:gridCol w:w="{w}"/>' for w in widths) + "</w:tblGrid>"]
    for i, row in enumerate(rows):
        head = header and i == 0
        out.append("<w:tr>" + ('<w:trPr><w:tblHeader/></w:trPr>' if head else ""))
        for j, c in enumerate(row):
            fill = "1F2A36" if head else (fills[i][j] if fills else None)
            para = c if isinstance(c, (list,)) or (isinstance(c, str) and c.startswith("<w:p>")) else _p(_run(c, b=head, color="FFFFFF" if head else None, sz=18), after=0)
            out.append(_cell(para, widths[j], fill))
        out.append("</w:tr>")
    out.append("</w:tbl>")
    return "".join(out) + _p("", after=60)


def _path_table(boxes, width=9900, per=5):
    """The path as boxes in a row (the same boxes as in the app), wrapping after `per` boxes."""
    out = []
    edge = {"net": INK, "gate": GRN, "srv": RED}
    for k in range(0, len(boxes), per):
        part = boxes[k:k + per]
        bw, aw = (width - (per - 1) * 360) // per, 360
        widths, cells = [], []
        for i, (title, name, badge, style) in enumerate(part):
            if i:
                widths.append(aw)
                cells.append(_cell(_p(_run("→", color=GREY, sz=24), after=0, align="center"), aw))
            widths.append(bw)
            cells.append(_cell([_p(_run(title, color=GREY, sz=15), after=0, align="center"),
                                _p(_run(name, b=True, sz=18), after=0, align="center"),
                                _p(_run(badge, b=True, color=edge[style] if style != "net" else GREY, sz=16), after=0, align="center")],
                               bw, fill="FFFFFF", border=edge[style]))
        out.append(f'<w:tbl><w:tblPr><w:tblW w:w="{sum(widths)}" w:type="dxa"/><w:tblLayout w:type="fixed"/></w:tblPr><w:tblGrid>'
                   + "".join(f'<w:gridCol w:w="{w}"/>' for w in widths) + "</w:tblGrid><w:tr>" + "".join(cells) + "</w:tr></w:tbl>"
                   + _p("", after=40))
    return "".join(out)


STYLES = f"""<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<w:styles {W_NS}><w:docDefaults><w:rPrDefault><w:rPr><w:rFonts w:ascii="Segoe UI" w:hAnsi="Segoe UI" w:cs="Segoe UI"/><w:sz w:val="20"/><w:color w:val="{INK}"/></w:rPr></w:rPrDefault></w:docDefaults>
<w:style w:type="paragraph" w:default="1" w:styleId="Normal"><w:name w:val="Normal"/></w:style>
<w:style w:type="paragraph" w:styleId="Title"><w:name w:val="Title"/><w:basedOn w:val="Normal"/><w:pPr><w:spacing w:after="60"/><w:outlineLvl w:val="0"/></w:pPr><w:rPr><w:b/><w:sz w:val="48"/><w:color w:val="{INK}"/></w:rPr></w:style>
<w:style w:type="paragraph" w:styleId="Heading1"><w:name w:val="heading 1"/><w:basedOn w:val="Normal"/><w:pPr><w:keepNext/><w:spacing w:before="300" w:after="100"/><w:outlineLvl w:val="0"/></w:pPr><w:rPr><w:b/><w:sz w:val="30"/><w:color w:val="{TEAL}"/></w:rPr></w:style>
<w:style w:type="paragraph" w:styleId="Heading2"><w:name w:val="heading 2"/><w:basedOn w:val="Normal"/><w:pPr><w:keepNext/><w:spacing w:before="220" w:after="60"/><w:outlineLvl w:val="1"/></w:pPr><w:rPr><w:b/><w:sz w:val="24"/></w:rPr></w:style>
</w:styles>"""


def to_docx(topo, regions, warnings=()):
    m = model(topo, regions, warnings)
    b = [_p("ReachSight report", style="Title"),
         _p(_run(f"Which servers, and which AI, can the internet really reach?  ·  {m['date']}  ·  ReachSight {__version__}", color=GREY), after=200),
         _p("Summary", style="Heading1"), _p(m["summary"]["text"])]
    b.append(_table([[f"{n}" for _, n in m["tiles"]], [t for t, _ in m["tiles"]]], [1980] * 5, header=False,
                    fills=[["F2F4F7"] * 5, ["F2F4F7"] * 5]))
    b.append(_p("Reachable from the internet", style="Heading1"))
    if m["reach"]:
        rows = [["Status", "AI", "Public address", "Reaches", "Ports", "From"]]
        rows += [[f["status"].upper(), f.get("ai_label") or "", f["entry"], reaches(f), f["ports"], f["sources"]] for f in m["reach"]]
        b.append(_table(rows, [1250, 2000, 1450, 1800, 1100, 2300]))
        for f in m["reach"]:
            b.append(_p(f"{f['entry']} → {reaches(f)}", style="Heading2"))
            b.append(_p(_run(sentence(f), b=True, color=RED if f["status"] == "reachable" else AMB)))
            if f.get("ai"):
                b.append(_p(_run(f"Why AI ({f.get('ai_strength')} signal): " + "; ".join(f.get("ai_reasons") or []), color=GREY)))
            b.append(_p(_run("The whole path, gate by gate (green = this gate lets it through):", b=True, color=TEAL)))
            b.append(_path_table(fnd.path_boxes(f["path"])))
            if f.get("fix"):
                b.append(_p(_run("Fix: ", b=True, color=GRN), _run(f["fix"]["text"])))
            b.append(_p(_run("Step by step: ", b=True, color=GREY), _run("  ·  ".join(steps(f)), color=GREY, sz=16), after=160))
    else:
        b.append(_p("Nothing in this export can be reached from the internet."))
    b.append(_p("Managed AI services", style="Heading1"))
    b.append(_p(_run("AI services the cloud runs for you. They have no server or firewall of their own, so the only gate is the "
                     "service's own public-access setting. OPEN means anyone on the internet can call it.", color=GREY)))
    if m["managed"]:
        b.append(_table([["Status", "Name", "Service", "Reachable from", "Why"]] +
                        [[str(x.get("public", "")).upper(), x.get("name", ""), x.get("service", ""), x.get("from", ""), "; ".join(x.get("reasons") or [])]
                         for x in m["managed"]], [1300, 1900, 2000, 2000, 2700],
                        fills=[[None] * 5] + [[{"open": "FDECEA", "restricted": "FFF4E0"}.get(x.get("public"))] + [None] * 4 for x in m["managed"]]))
    else:
        b.append(_p("No managed AI services in this export."))
    b.append(_p("Outbound (AI): where AI can send data", style="Heading1"))
    b.append(_p(_run("If an AI workload is tricked (for example by prompt injection), this is where it could send your data.", color=GREY)))
    if m["egress"]:
        b.append(_table([["Reach", "AI workload", "Address", "Where it can send data"]] +
                        [[x["word"].upper(), x["name"], x["ip"], x["text"] + (f" via {', '.join(x['how'])}" if x.get("how") else "")] for x in m["egress"]],
                        [1300, 2200, 1500, 4900]))
    else:
        b.append(_p("No AI workloads with outbound paths in this export."))
    b.append(_p("Unknown and warnings", style="Heading1"))
    for f in m["unknown"]:
        b.append(_p(_run(f"UNKNOWN  {f['entry']}: ", b=True, color="1E5AA8"), _run("; ".join(f["unknown"]))))
    for w in m["warnings"]:
        b.append(_p("– " + w))
    if not m["unknown"] and not m["warnings"]:
        b.append(_p("None."))
    b.append(_p("What it can and cannot tell", style="Heading1"))
    for ln in fnd.LIMITS.splitlines():
        if ln.strip():
            b.append(_p(_run(ln.strip(), b=not ln.startswith(" ")), after=40))
    body = "".join(b) + ('<w:sectPr><w:pgSz w:w="11906" w:h="16838"/><w:pgMar w:top="1000" w:right="1000" w:bottom="1000" '
                         'w:left="1000" w:header="500" w:footer="500" w:gutter="0"/></w:sectPr>')
    doc = f'<?xml version="1.0" encoding="UTF-8" standalone="yes"?>\n<w:document {W_NS}><w:body>{body}</w:body></w:document>'
    return _zip({
        "[Content_Types].xml": '<?xml version="1.0" encoding="UTF-8" standalone="yes"?><Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types">'
        '<Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/><Default Extension="xml" ContentType="application/xml"/>'
        '<Override PartName="/word/document.xml" ContentType="application/vnd.openxmlformats-officedocument.wordprocessingml.document.main+xml"/>'
        '<Override PartName="/word/styles.xml" ContentType="application/vnd.openxmlformats-officedocument.wordprocessingml.styles+xml"/></Types>',
        "_rels/.rels": '<?xml version="1.0" encoding="UTF-8" standalone="yes"?><Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">'
        '<Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument" Target="word/document.xml"/></Relationships>',
        "word/_rels/document.xml.rels": '<?xml version="1.0" encoding="UTF-8" standalone="yes"?><Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">'
        '<Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/styles" Target="styles.xml"/></Relationships>',
        "word/document.xml": doc, "word/styles.xml": STYLES})


def _zip(files):
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as z:
        for name, text in files.items():
            z.writestr(zipfile.ZipInfo(name, (2026, 1, 1, 0, 0, 0)), text.encode("utf-8"), zipfile.ZIP_DEFLATED)
    return buf.getvalue()


# ---- Excel --------------------------------------------------------------------------------------------------------
# styles: 0 normal, 1 header, 2 bold, 3 red bold, 4 amber bold, 5 green bold, 6 title, 7 wrapped text, 8 grey
XL_STYLES = """<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<styleSheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main">
<fonts count="7"><font><sz val="11"/><name val="Calibri"/></font><font><b/><sz val="11"/><name val="Calibri"/></font>
<font><b/><sz val="11"/><color rgb="FFFFFFFF"/><name val="Calibri"/></font><font><b/><sz val="11"/><color rgb="FFC62828"/><name val="Calibri"/></font>
<font><b/><sz val="11"/><color rgb="FFB26A00"/><name val="Calibri"/></font><font><b/><sz val="11"/><color rgb="FF2E7D32"/><name val="Calibri"/></font>
<font><b/><sz val="16"/><color rgb="FF00897B"/><name val="Calibri"/></font></fonts>
<fills count="3"><fill><patternFill patternType="none"/></fill><fill><patternFill patternType="gray125"/></fill>
<fill><patternFill patternType="solid"><fgColor rgb="FF1F2A36"/><bgColor indexed="64"/></patternFill></fill></fills>
<borders count="1"><border><left/><right/><top/><bottom/><diagonal/></border></borders>
<cellStyleXfs count="1"><xf numFmtId="0" fontId="0" fillId="0" borderId="0"/></cellStyleXfs>
<cellXfs count="9"><xf numFmtId="0" fontId="0" fillId="0" borderId="0" xfId="0"/>
<xf numFmtId="0" fontId="2" fillId="2" borderId="0" xfId="0" applyFont="1" applyFill="1"/>
<xf numFmtId="0" fontId="1" fillId="0" borderId="0" xfId="0" applyFont="1"/>
<xf numFmtId="0" fontId="3" fillId="0" borderId="0" xfId="0" applyFont="1"/>
<xf numFmtId="0" fontId="4" fillId="0" borderId="0" xfId="0" applyFont="1"/>
<xf numFmtId="0" fontId="5" fillId="0" borderId="0" xfId="0" applyFont="1"/>
<xf numFmtId="0" fontId="6" fillId="0" borderId="0" xfId="0" applyFont="1"/>
<xf numFmtId="0" fontId="0" fillId="0" borderId="0" xfId="0" applyAlignment="1"><alignment wrapText="1" vertical="top"/></xf>
<xf numFmtId="0" fontId="0" fillId="0" borderId="0" xfId="0"/></cellXfs>
<cellStyles count="1"><cellStyle name="Normal" xfId="0" builtinId="0"/></cellStyles></styleSheet>"""
STATUS_STYLE = {"REACHABLE": 3, "OPEN": 3, "ANYWHERE": 3, "RESTRICTED": 4, "LIMITED": 4, "NAMED": 4, "UNKNOWN": 2}


def _col(i):
    s = ""
    i += 1
    while i:
        i, r = divmod(i - 1, 26)
        s = chr(65 + r) + s
    return s


def _sheet(rows, widths, header=True):
    """rows: lists of values; a value may be (value, style). Strings are inline strings, never formulas."""
    out = ['<?xml version="1.0" encoding="UTF-8" standalone="yes"?><worksheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main">']
    if header:
        out.append('<sheetViews><sheetView workbookViewId="0"><pane ySplit="1" topLeftCell="A2" activePane="bottomLeft" state="frozen"/></sheetView></sheetViews>')
    out.append("<cols>" + "".join(f'<col min="{i + 1}" max="{i + 1}" width="{w}" customWidth="1"/>' for i, w in enumerate(widths)) + "</cols><sheetData>")
    for r, row in enumerate(rows, 1):
        cells = []
        for c, v in enumerate(row):
            v, s = v if isinstance(v, tuple) else (v, 1 if header and r == 1 else STATUS_STYLE.get(str(v), 0))
            ref = f"{_col(c)}{r}"
            if isinstance(v, (int, float)) and not isinstance(v, bool):
                cells.append(f'<c r="{ref}" s="{s}"><v>{v}</v></c>')
            else:
                cells.append(f'<c r="{ref}" s="{s}" t="inlineStr"><is><t xml:space="preserve">{escape(clean(v))}</t></is></c>')
        out.append(f'<row r="{r}">{"".join(cells)}</row>')
    out.append("</sheetData></worksheet>")
    return "".join(out)


def to_xlsx(topo, regions, warnings=()):
    m = model(topo, regions, warnings)
    sheets = []
    summary = [[("ReachSight report", 6)], [(f"{m['date']}  ·  ReachSight {__version__}  ·  AWS · Azure · Google Cloud", 8)], [""],
               [(m["summary"]["text"], 7)], [""]] + [[(t, 2), n] for t, n in m["tiles"]]
    sheets.append(("Summary", _sheet(summary, [34, 14], header=False)))
    rows = [["Status", "AI", "Public address", "Reaches", "Ports", "From", "In one sentence", "Fix", "Path"]]
    rows += [[f["status"].upper(), f.get("ai_label") or "", f["entry"], reaches(f), f["ports"], f["sources"], sentence(f),
              (f.get("fix") or {}).get("text", ""), "  ->  ".join(f"{t} {n}" for t, n, _, _ in fnd.path_boxes(f["path"]))] for f in m["reach"]]
    sheets.append(("Reachable", _sheet(rows, [13, 28, 16, 20, 12, 24, 50, 70, 90])))
    steps_rows = [["Public address", "Reaches", "Step", "Gate"]]
    for f in m["reach"]:
        steps_rows += [[f["entry"], reaches(f), i + 1, s] for i, s in enumerate(steps(f))]
    sheets.append(("Path steps", _sheet(steps_rows, [16, 20, 7, 110])))
    sheets.append(("Managed AI", _sheet([["Status", "Name", "Service", "Reachable from", "Why"]] +
                                        [[str(x.get("public", "")).upper(), x.get("name", ""), x.get("service", ""), x.get("from", ""),
                                          "; ".join(x.get("reasons") or [])] for x in m["managed"]], [13, 24, 30, 40, 90])))
    sheets.append(("Outbound AI", _sheet([["Reach", "AI workload", "Address", "Where it can send data", "How"]] +
                                         [[x["word"].upper(), x["name"], x["ip"], x["text"], ", ".join(x.get("how") or [])] for x in m["egress"]],
                                         [13, 24, 16, 60, 40])))
    sheets.append(("Unknown and warnings", _sheet([["Kind", "Detail"]] + [["UNKNOWN", f"{f['entry']}: " + "; ".join(f["unknown"])] for f in m["unknown"]]
                                                  + [["warning", w] for w in m["warnings"]], [12, 120])))
    sheets.append(("Limits", _sheet([[(ln.strip(), 2 if not ln.startswith(" ") else 0)] for ln in fnd.LIMITS.splitlines()], [110], header=False)))
    files = {
        "[Content_Types].xml": '<?xml version="1.0" encoding="UTF-8" standalone="yes"?><Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types">'
        '<Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/><Default Extension="xml" ContentType="application/xml"/>'
        '<Override PartName="/xl/workbook.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet.main+xml"/>'
        '<Override PartName="/xl/styles.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.styles+xml"/>'
        + "".join(f'<Override PartName="/xl/worksheets/sheet{i + 1}.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.worksheet+xml"/>'
                  for i in range(len(sheets))) + "</Types>",
        "_rels/.rels": '<?xml version="1.0" encoding="UTF-8" standalone="yes"?><Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">'
        '<Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument" Target="xl/workbook.xml"/></Relationships>',
        "xl/workbook.xml": '<?xml version="1.0" encoding="UTF-8" standalone="yes"?><workbook xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main" '
        'xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships"><sheets>'
        + "".join(f'<sheet name="{escape(n)}" sheetId="{i + 1}" r:id="rId{i + 1}"/>' for i, (n, _) in enumerate(sheets)) + "</sheets></workbook>",
        "xl/_rels/workbook.xml.rels": '<?xml version="1.0" encoding="UTF-8" standalone="yes"?><Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">'
        + "".join(f'<Relationship Id="rId{i + 1}" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/worksheet" Target="worksheets/sheet{i + 1}.xml"/>'
                  for i in range(len(sheets)))
        + f'<Relationship Id="rId{len(sheets) + 1}" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/styles" Target="styles.xml"/></Relationships>',
        "xl/styles.xml": XL_STYLES}
    for i, (_, xml) in enumerate(sheets):
        files[f"xl/worksheets/sheet{i + 1}.xml"] = xml
    return _zip(files)


# ---- PDF ----------------------------------------------------------------------------------------------------------
# Helvetica widths (1/1000 em) for characters 32..126; other characters use 556.
HELV = [278, 278, 355, 556, 556, 889, 667, 191, 333, 333, 389, 584, 278, 333, 278, 278] + [556] * 10 + [
    278, 278, 584, 584, 584, 556, 1015, 667, 667, 722, 722, 667, 611, 778, 722, 278, 500, 667, 556, 833, 722, 778, 667, 778,
    722, 667, 611, 722, 667, 944, 667, 667, 611, 278, 278, 278, 469, 556, 333, 556, 556, 500, 556, 556, 278, 556, 556, 222,
    222, 500, 222, 833, 556, 556, 556, 556, 333, 500, 278, 556, 500, 722, 500, 500, 500, 334, 260, 334, 584]
SWAP = {"→": "->", "✓": "", "↩": "", "–": "-", "—": "-", "“": '"', "”": '"', "’": "'", "✗": "x"}


def _pdf_text(s):
    s = clean(s)
    for a, b in SWAP.items():
        s = s.replace(a, b)
    return s.encode("cp1252", "replace")


def _width(raw, size, bold=False):
    w = sum(HELV[c - 32] if 32 <= c <= 126 else 556 for c in raw)
    return w * size / 1000 * (1.06 if bold else 1)


def _rgb(hexs):
    return " ".join(f"{int(hexs[i:i + 2], 16) / 255:.3f}" for i in (0, 2, 4))


class _Pdf:
    W, H, L, R, TOP, BOT = 595, 842, 50, 545, 792, 60

    def __init__(self):
        self.pages = []
        self.page()

    def page(self):
        self.ops = []
        self.pages.append(self.ops)
        self.y = self.TOP

    def need(self, h):
        if self.y - h < self.BOT:
            self.page()

    def text(self, x, y, s, size=10, bold=False, color=INK):
        raw = _pdf_text(s) if isinstance(s, str) else s
        esc = raw.replace(b"\\", b"\\\\").replace(b"(", b"\\(").replace(b")", b"\\)")
        self.ops.append(b"BT /%s %.1f Tf %s rg %.1f %.1f Td (" % (b"F2" if bold else b"F1", size, _rgb(color).encode(), x, y) + esc + b") Tj ET")

    def rect(self, x, y, w, h, fill=None, stroke=None, lw=1):
        op = (f"{_rgb(fill)} rg " if fill else "") + (f"{_rgb(stroke)} RG {lw} w " if stroke else "") + f"{x:.1f} {y:.1f} {w:.1f} {h:.1f} re "
        self.ops.append((op + ("B" if fill and stroke else "f" if fill else "S")).encode())

    def para(self, s, size=10, bold=False, color=INK, x=None, gap=4):
        x = self.L if x is None else x
        words, line = _pdf_text(s).split(b" "), b""
        for w in words:
            trial = line + (b" " if line else b"") + w
            if line and _width(trial, size, bold) > self.R - x:
                self.need(size + 2)
                self.text(x, self.y - size, line, size, bold, color)
                self.y -= size + 3
                line = w
            else:
                line = trial
        self.need(size + 2)
        self.text(x, self.y - size, line, size, bold, color)
        self.y -= size + 3 + gap

    def head(self, s, size=15):
        self.need(size + 40)
        self.y -= 10
        self.para(s, size, True, TEAL, gap=6)

    def boxes(self, boxes):
        bw, bh, gap = 76, 40, 13
        per = int((self.R - self.L + gap) // (bw + gap))
        edge = {"net": INK, "gate": GRN, "srv": RED}
        for k in range(0, len(boxes), per):
            self.need(bh + 8)
            top = self.y
            for i, (title, name, badge, style) in enumerate(boxes[k:k + per]):
                x = self.L + i * (bw + gap)
                self.rect(x, top - bh, bw, bh, fill="FFFFFF", stroke=edge[style], lw=1.2)
                for s, sz, bold, col, dy in ((title, 6, False, GREY, 11), (name, 7.5, True, INK, 22), (badge, 6.5, True, edge[style] if style != "net" else GREY, 33)):
                    raw = _pdf_text(s)
                    while raw and _width(raw, sz, bold) > bw - 6:
                        raw = raw[:-1]
                    self.text(x + (bw - _width(raw, sz, bold)) / 2, top - dy, raw, sz, bold, col)
                if i < len(boxes[k:k + per]) - 1:
                    self.text(x + bw + 2.5, top - bh / 2 - 3, "->", 8, True, GREY)
            self.y = top - bh - 8

    def build(self):
        objs = [b"<< /Type /Catalog /Pages 2 0 R >>", None, b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica /Encoding /WinAnsiEncoding >>",
                b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica-Bold /Encoding /WinAnsiEncoding >>"]
        kids, n = [], len(self.pages)
        for i, ops in enumerate(self.pages):
            saved, self.ops = self.ops, []
            self.text(self.L, 30, f"ReachSight report  ·  page {i + 1} of {n}", 7.5, False, GREY)
            foot, self.ops = self.ops, saved
            stream = b"\n".join(ops + foot)
            objs.append(b"<< /Length %d >>\nstream\n" % len(stream) + stream + b"\nendstream")
            objs.append(b"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 595 842] /Resources << /Font << /F1 3 0 R /F2 4 0 R >> >> /Contents %d 0 R >>" % len(objs))
            kids.append(len(objs))
        objs[1] = b"<< /Type /Pages /Kids [" + b" ".join(b"%d 0 R" % k for k in kids) + b"] /Count %d >>" % n
        out, offs = bytearray(b"%PDF-1.4\n%\xe2\xe3\xcf\xd3\n"), []
        for i, o in enumerate(objs, 1):
            offs.append(len(out))
            out += b"%d 0 obj\n" % i + o + b"\nendobj\n"
        x = len(out)
        out += b"xref\n0 %d\n0000000000 65535 f \n" % (len(objs) + 1) + b"".join(b"%010d 00000 n \n" % o for o in offs)
        out += b"trailer\n<< /Size %d /Root 1 0 R >>\nstartxref\n%d\n%%%%EOF\n" % (len(objs) + 1, x)
        return bytes(out)


def to_pdf(topo, regions, warnings=()):
    m = model(topo, regions, warnings)
    p = _Pdf()
    p.para("ReachSight report", 24, True, INK, gap=2)
    p.para(f"Which servers, and which AI, can the internet really reach?   {m['date']}  ·  ReachSight {__version__}", 9, False, GREY, gap=12)
    p.head("Summary")
    p.para(m["summary"]["text"], 10)
    p.need(56)
    tw = (p.R - p.L - 4 * 8) / 5
    for i, (t, n) in enumerate(m["tiles"]):
        x = p.L + i * (tw + 8)
        p.rect(x, p.y - 50, tw, 50, fill="F2F4F7")
        p.text(x + 8, p.y - 24, str(n), 18, True, RED if i in (1, 3) else TEAL if i == 2 else INK)
        p.text(x + 8, p.y - 40, t, 7, False, GREY)
    p.y -= 62
    p.head("Reachable from the internet")
    if not m["reach"]:
        p.para("Nothing in this export can be reached from the internet.")
    for f in m["reach"]:
        p.need(120)
        p.para(f"{f['entry']} -> {reaches(f)}", 12, True, INK, gap=2)
        p.para(sentence(f) + (f"  ({f['ai_label']})" if f.get("ai_label") else ""), 9.5, True, RED if f["status"] == "reachable" else AMB, gap=4)
        p.boxes(fnd.path_boxes(f["path"]))
        if f.get("fix"):
            p.para("Fix: " + f["fix"]["text"], 9, False, GRN, gap=10)
    p.head("Managed AI services")
    p.para("AI services the cloud runs for you. The only gate is the service's own public-access setting. OPEN means anyone on the "
           "internet can call it.", 9, False, GREY)
    for x in m["managed"]:
        p.para(f"{str(x.get('public', '')).upper()}   {x.get('name')}   {x.get('service')}", 10, True,
               {"open": RED, "restricted": AMB}.get(x.get("public"), INK), gap=1)
        p.para(f"reachable from: {x.get('from')}.  " + "; ".join(x.get("reasons") or []), 8.5, False, GREY, x=p.L + 12)
    if not m["managed"]:
        p.para("No managed AI services in this export.", 9)
    p.head("Outbound (AI): where AI can send data")
    for x in m["egress"]:
        p.para(f"{x['word'].upper()}   {x['name']}  ({x['ip']})", 10, True, RED if x["word"] == "anywhere" else AMB, gap=1)
        p.para(x["text"] + (f" via {', '.join(x['how'])}" if x.get("how") else ""), 8.5, False, GREY, x=p.L + 12)
    if not m["egress"]:
        p.para("No AI workloads with outbound paths in this export.", 9)
    p.head("Unknown and warnings")
    for f in m["unknown"]:
        p.para(f"UNKNOWN  {f['entry']}: " + "; ".join(f["unknown"]), 9, False, "1E5AA8")
    for w in m["warnings"]:
        p.para("- " + w, 9)
    if not m["unknown"] and not m["warnings"]:
        p.para("None.", 9)
    p.head("What it can and cannot tell")
    for ln in fnd.LIMITS.splitlines():
        if ln.strip():
            p.para(ln.strip(), 9, not ln.startswith(" "), INK, gap=1)
    return p.build()


WRITERS = {"docx": to_docx, "xlsx": to_xlsx, "pdf": to_pdf}
