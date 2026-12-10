"""Professional exporters for NetMap Studio by Barkasov: Draw.io (.drawio), Visio (.vsdx), PDF Passport (.pdf), and password stripping."""

import copy
import io
import os
import subprocess
import tempfile
import zipfile
from html import escape as html_esc

from .exporter import CATEGORY_COLORS, PALETTES, export_svg
from .layout import compute_layout
from .merger import ensure_project_subnets, infer_node_subnet


def strip_passwords(project: dict) -> dict:
    """Return a deep copy of project with all credentials stripped (safe for sharing with clients)."""
    clean = copy.deepcopy(project)
    for n in clean.get("nodes", []):
        n["creds"] = []
    clean["extraCreds"] = []
    return clean


def export_drawio(project: dict, theme: str = "light") -> str:
    """Export topology to valid Diagrams.net / Draw.io XML (.drawio)."""
    pal = PALETTES.get(theme, PALETTES["light"])
    lay = compute_layout(project)
    vis = {n["id"]: n for n in project.get("nodes", []) if not n.get("hidden")}
    title = project.get("meta", {}).get("title") or "NetMap Studio"

    cells = [
        '<mxCell id="0"/>',
        '<mxCell id="1" parent="0"/>',
    ]
    cid = 2
    cell_id_map = {}  # node_id -> mxCell id

    # Zones as rounded dashed background rectangles
    for z in lay["zones"]:
        zid = str(cid)
        cid += 1
        style = (
            f"rounded=1;whiteSpace=wrap;html=1;dashed=1;dashPattern=6 4;"
            f"fillColor={pal['--card']};strokeColor={pal['--border']};"
            f"verticalAlign=top;align=left;spacingLeft=12;spacingTop=6;"
            f"fontColor={pal['--muted-foreground']};fontSize=11;fontStyle=1;"
        )
        cells.append(
            f'<mxCell id="{zid}" value="{html_esc(z["header"])}" style="{style}" vertex="1" parent="1">'
            f'<mxGeometry x="{z["x"]}" y="{z["y"]}" width="{z["w"]}" height="{z["h"]}" as="geometry"/>'
            f"</mxCell>"
        )

    # Nodes
    for nid, r in lay["placedNodes"].items():
        n = vis.get(nid)
        if not n:
            continue
        mx_id = str(cid)
        cid += 1
        cell_id_map[nid] = mx_id
        c = pal[CATEGORY_COLORS.get(n.get("category", "pc"), "--chart-4")]
        vm_tag = " [VM]" if n.get("isVm") else ""
        label = f"<b>{html_esc(n['ip'])}{vm_tag}</b><br/>{html_esc(n['title'])}"
        if r["h"] >= 54 and n.get("subtitle"):
            label += f"<br/><font color='{pal['--muted-foreground']}' style='font-size:10px'>{html_esc(n['subtitle'])}</font>"
        if n.get("category") == "switch" and n.get("mac"):
            label += f"<br/><font style='font-size:9px'>MAC {html_esc(n['mac'])}</font>"
        style = (
            f"rounded=1;whiteSpace=wrap;html=1;arcSize=12;"
            f"fillColor={pal['--card']};strokeColor={c};strokeWidth={2 if n.get('isVm') else 1.5};"
            f"fontColor={pal['--foreground']};fontSize=11;align=left;spacingLeft=10;"
        )
        cells.append(
            f'<mxCell id="{mx_id}" value="{html_esc(label)}" style="{style}" vertex="1" parent="1">'
            f'<mxGeometry x="{r["x"]}" y="{r["y"]}" width="{r["w"]}" height="{r["h"]}" as="geometry"/>'
            f"</mxCell>"
        )

    # Inter-switch uplinks
    for u in project.get("uplinks") or []:
        s_id = cell_id_map.get(u.get("fromSw"))
        t_id = cell_id_map.get(u.get("toSw"))
        if s_id and t_id:
            eid = str(cid)
            cid += 1
            spd = u.get("speedMbps", 1000) or 1000
            sc = pal["--chart-3"] if spd >= 10000 else pal["--chart-1"]
            lbl = f"{u.get('fromPort', '')} ↔ {u.get('toPort', '')}"
            style = f"edgeStyle=orthogonalEdgeStyle;rounded=1;endArrow=none;strokeColor={sc};strokeWidth=2.5;fontColor={pal['--foreground']};fontSize=10;"
            cells.append(
                f'<mxCell id="{eid}" value="{html_esc(lbl)}" style="{style}" edge="1" parent="1" source="{s_id}" target="{t_id}">'
                f'<mxGeometry relative="1" as="geometry"/></mxCell>'
            )

    # Switch -> Node edges & Parent -> Child (VM / iLO) edges
    for nid, n in vis.items():
        tgt = cell_id_map.get(nid)
        if not tgt:
            continue
        pid = n.get("parentId")
        if pid and pid in cell_id_map:
            eid = str(cid)
            cid += 1
            sc = pal["--chart-3"] if n.get("isVm") else pal["--chart-6"]
            style = f"edgeStyle=orthogonalEdgeStyle;rounded=1;dashed=1;endArrow=none;strokeColor={sc};strokeWidth=1.5;"
            cells.append(
                f'<mxCell id="{eid}" value="" style="{style}" edge="1" parent="1" source="{cell_id_map[pid]}" target="{tgt}">'
                f'<mxGeometry relative="1" as="geometry"/></mxCell>'
            )
        elif n.get("sw") and n["sw"] in cell_id_map and n.get("category") != "switch":
            eid = str(cid)
            cid += 1
            lt = n.get("linkType", "1g")
            sc = pal["--chart-3"] if lt == "10g" else (pal["--chart-1"] if lt == "1g" else pal["--muted-foreground"])
            sw = 3 if lt == "10g" else 1.4
            lbl = n.get("portLabel") or n.get("rawPort") or ""
            style = f"edgeStyle=orthogonalEdgeStyle;rounded=1;endArrow=none;strokeColor={sc};strokeWidth={sw};fontColor={pal['--foreground']};fontSize=10;"
            cells.append(
                f'<mxCell id="{eid}" value="{html_esc(lbl)}" style="{style}" edge="1" parent="1" source="{cell_id_map[n["sw"]]}" target="{tgt}">'
                f'<mxGeometry relative="1" as="geometry"/></mxCell>'
            )

    # Manual links
    for ml in project.get("manualLinks") or []:
        s_id = cell_id_map.get(ml.get("fromId"))
        t_id = cell_id_map.get(ml.get("toId"))
        if s_id and t_id:
            eid = str(cid)
            cid += 1
            dashed = "dashed=1;" if ml.get("style") in ("dashed", "ilo") else ""
            sc = pal["--chart-5"]
            style = f"edgeStyle=orthogonalEdgeStyle;rounded=1;{dashed}endArrow=none;strokeColor={sc};strokeWidth=2;fontColor={pal['--foreground']};fontSize=10;"
            cells.append(
                f'<mxCell id="{eid}" value="{html_esc(ml.get("label", ""))}" style="{style}" edge="1" parent="1" source="{s_id}" target="{t_id}">'
                f'<mxGeometry relative="1" as="geometry"/></mxCell>'
            )

    inner = "\n        ".join(cells)
    return (
        '<?xml version="1.0" encoding="UTF-8"?>\n'
        f'<mxfile host="NetMap Studio by Barkasov" agent="NetMapStudio/2.0" version="24.0.0">\n'
        f'  <diagram id="netmap-l2-l3" name="{html_esc(title)}">\n'
        f'    <mxGraphModel dx="1420" dy="880" grid="1" gridSize="10" guides="1" tooltips="1" connect="1" arrows="1" fold="1" page="1" pageScale="1" pageWidth="{lay["width"]}" pageHeight="{lay["height"]}" background="{pal["--background"]}">\n'
        "      <root>\n"
        f"        {inner}\n"
        "      </root>\n"
        "    </mxGraphModel>\n"
        "  </diagram>\n"
        "</mxfile>\n"
    )


def export_visio_vsdx(project: dict, theme: str = "light") -> bytes:
    """Export topology to a valid OpenXML Microsoft Visio (.vsdx) package."""
    pal = PALETTES.get(theme, PALETTES["light"])
    lay = compute_layout(project)
    vis = {n["id"]: n for n in project.get("nodes", []) if not n.get("hidden")}

    # Scale SVG px -> Visio inches (96 px = 1 inch, Visio origin is bottom-left!)
    dpi = 96.0
    page_w = round(lay["width"] / dpi, 3)
    page_h = round(lay["height"] / dpi, 3)

    def to_visio_xy(x, y, w, h):
        pin_x = (x + w / 2.0) / dpi
        pin_y = (lay["height"] - (y + h / 2.0)) / dpi
        return pin_x, pin_y, w / dpi, h / dpi

    shapes_xml = []
    connects_xml = []
    sid = 1
    shape_id_map = {}

    def rect_shape(shape_id, x, y, w, h, fill_hex, stroke_hex, text, font_hex, dashed=False, font_pt=8.5):
        px, py, iw, ih = to_visio_xy(x, y, w, h)
        pat = "2" if dashed else "1"
        return (
            f'<Shape ID="{shape_id}" Type="Shape" LineStyle="0" FillStyle="0" TextStyle="0">'
            f'<Cell N="PinX" V="{px:.4f}"/><Cell N="PinY" V="{py:.4f}"/>'
            f'<Cell N="Width" V="{iw:.4f}"/><Cell N="Height" V="{ih:.4f}"/>'
            f'<Cell N="LocPinX" V="{iw / 2:.4f}" F="Width*0.5"/><Cell N="LocPinY" V="{ih / 2:.4f}" F="Height*0.5"/>'
            f'<Cell N="FillForegnd" V="{fill_hex}"/><Cell N="FillPattern" V="1"/>'
            f'<Cell N="LineColor" V="{stroke_hex}"/><Cell N="LineWeight" V="0.015"/><Cell N="LinePattern" V="{pat}"/>'
            f'<Cell N="Rounding" V="0.08"/>'
            f'<Section N="Character"><Row IX="0"><Cell N="Color" V="{font_hex}"/><Cell N="Size" V="{font_pt / 72.0:.4f}"/></Row></Section>'
            f'<Section N="Geometry" IX="0">'
            f'<Row T="MoveTo" IX="1"><Cell N="X" V="0"/><Cell N="Y" V="0"/></Row>'
            f'<Row T="LineTo" IX="2"><Cell N="X" V="{iw:.4f}"/><Cell N="Y" V="0"/></Row>'
            f'<Row T="LineTo" IX="3"><Cell N="X" V="{iw:.4f}"/><Cell N="Y" V="{ih:.4f}"/></Row>'
            f'<Row T="LineTo" IX="4"><Cell N="X" V="0"/><Cell N="Y" V="{ih:.4f}"/></Row>'
            f'<Row T="LineTo" IX="5"><Cell N="X" V="0"/><Cell N="Y" V="0"/></Row>'
            f"</Section>"
            f"<Text>{html_esc(text)}</Text>"
            "</Shape>"
        )

    def line_shape(shape_id, x1, y1, x2, y2, stroke_hex, label="", dashed=False):
        bx, by = x1 / dpi, (lay["height"] - y1) / dpi
        ex, ey = x2 / dpi, (lay["height"] - y2) / dpi
        dx, dy = ex - bx, ey - by
        pat = "2" if dashed else "1"
        txt_el = f"<Text>{html_esc(label)}</Text>" if label else ""
        return (
            f'<Shape ID="{shape_id}" Type="Shape" LineStyle="0" FillStyle="0" TextStyle="0">'
            f'<Cell N="ObjType" V="2"/>'
            f'<Cell N="BeginX" V="{bx:.4f}"/><Cell N="BeginY" V="{by:.4f}"/>'
            f'<Cell N="EndX" V="{ex:.4f}"/><Cell N="EndY" V="{ey:.4f}"/>'
            f'<Cell N="LineColor" V="{stroke_hex}"/><Cell N="LineWeight" V="0.018"/><Cell N="LinePattern" V="{pat}"/>'
            f'<Section N="Geometry" IX="0">'
            f'<Row T="MoveTo" IX="1"><Cell N="X" V="0"/><Cell N="Y" V="0"/></Row>'
            f'<Row T="LineTo" IX="2"><Cell N="X" V="{dx:.4f}"/><Cell N="Y" V="{dy:.4f}"/></Row>'
            f"</Section>{txt_el}</Shape>"
        )

    # Zones
    for z in lay["zones"]:
        shapes_xml.append(rect_shape(sid, z["x"], z["y"], z["w"], z["h"], pal["--background"], pal["--border"], z["header"], pal["--muted-foreground"], dashed=True, font_pt=9))
        sid += 1

    # Nodes
    for nid, r in lay["placedNodes"].items():
        n = vis.get(nid)
        if not n:
            continue
        c = pal[CATEGORY_COLORS.get(n.get("category", "pc"), "--chart-4")]
        lines = [f"{n['ip']}{' [VM]' if n.get('isVm') else ''}", n["title"]]
        if r["h"] >= 54 and n.get("subtitle"):
            lines.append(n["subtitle"])
        shapes_xml.append(rect_shape(sid, r["x"], r["y"], r["w"], r["h"], pal["--card"], c, "\n".join(lines), pal["--foreground"], dashed=False, font_pt=8))
        shape_id_map[nid] = sid
        sid += 1

    # Connectors (uplinks, switch->host, parent->child, manual)
    def add_conn(id_a, id_b, color, label="", dashed=False):
        nonlocal sid
        ra = lay["placedNodes"].get(id_a)
        rb = lay["placedNodes"].get(id_b)
        sa = shape_id_map.get(id_a)
        sb = shape_id_map.get(id_b)
        if not ra or not rb or not sa or not sb:
            return
        shapes_xml.append(line_shape(sid, ra["x"] + ra["w"] / 2, ra["y"] + ra["h"] / 2, rb["x"] + rb["w"] / 2, rb["y"] + rb["h"] / 2, color, label, dashed))
        connects_xml.append(f'<Connect FromSheet="{sid}" FromCell="BeginX" FromPart="9" ToSheet="{sa}" ToCell="PinX" ToPart="3"/>')
        connects_xml.append(f'<Connect FromSheet="{sid}" FromCell="EndX" FromPart="12" ToSheet="{sb}" ToCell="PinX" ToPart="3"/>')
        sid += 1

    for u in project.get("uplinks") or []:
        spd = u.get("speedMbps", 1000) or 1000
        add_conn(u.get("fromSw"), u.get("toSw"), pal["--chart-3"] if spd >= 10000 else pal["--chart-1"], f"{u.get('fromPort', '')}-{u.get('toPort', '')}")

    for nid, n in vis.items():
        if n.get("parentId"):
            add_conn(n["parentId"], nid, pal["--chart-3"] if n.get("isVm") else pal["--chart-6"], "", dashed=True)
        elif n.get("sw") and n.get("category") != "switch":
            lt = n.get("linkType", "1g")
            c = pal["--chart-3"] if lt == "10g" else (pal["--chart-1"] if lt == "1g" else pal["--muted-foreground"])
            add_conn(n["sw"], nid, c, n.get("portLabel") or n.get("rawPort") or "")

    for ml in project.get("manualLinks") or []:
        add_conn(ml.get("fromId"), ml.get("toId"), pal["--chart-5"], ml.get("label", ""), dashed=ml.get("style") in ("dashed", "ilo"))

    ns_visio = "http://schemas.microsoft.com/office/visio/2012/main"
    ns_rel = "http://schemas.openxmlformats.org/officeDocument/2006/relationships"

    content_types = (
        '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
        '<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types">'
        '<Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/>'
        '<Default Extension="xml" ContentType="application/xml"/>'
        '<Override PartName="/visio/document.xml" ContentType="application/vnd.ms-visio.drawing.main+xml"/>'
        '<Override PartName="/visio/pages/pages.xml" ContentType="application/vnd.ms-visio.pages+xml"/>'
        '<Override PartName="/visio/pages/page1.xml" ContentType="application/vnd.ms-visio.page+xml"/>'
        "</Types>"
    )
    root_rels = (
        '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
        '<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">'
        '<Relationship Id="rId1" Type="http://schemas.microsoft.com/visio/2010/relationships/document" Target="visio/document.xml"/>'
        "</Relationships>"
    )
    doc_xml = (
        f'<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
        f'<VisioDocument xmlns="{ns_visio}" xmlns:r="{ns_rel}">'
        "<DocumentSettings/><Colors/><FaceNames/><StyleSheets/>"
        "</VisioDocument>"
    )
    doc_rels = (
        '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
        '<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">'
        '<Relationship Id="rId1" Type="http://schemas.microsoft.com/visio/2010/relationships/pages" Target="pages/pages.xml"/>'
        "</Relationships>"
    )
    pages_xml = (
        f'<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
        f'<Pages xmlns="{ns_visio}" xmlns:r="{ns_rel}">'
        f'<Page ID="0" NameU="Topology" Name="Топология L2/L3">'
        f'<PageSheet><Cell N="PageWidth" V="{page_w}"/><Cell N="PageHeight" V="{page_h}"/></PageSheet>'
        f'<Rel r:id="rId1"/>'
        "</Page></Pages>"
    )
    pages_rels = (
        '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
        '<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">'
        '<Relationship Id="rId1" Type="http://schemas.microsoft.com/visio/2010/relationships/page" Target="page1.xml"/>'
        "</Relationships>"
    )
    page1_xml = (
        f'<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
        f'<PageContents xmlns="{ns_visio}" xmlns:r="{ns_rel}">'
        f"<Shapes>{''.join(shapes_xml)}</Shapes>"
        f"<Connects>{''.join(connects_xml)}</Connects>"
        "</PageContents>"
    )

    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("[Content_Types].xml", content_types)
        zf.writestr("_rels/.rels", root_rels)
        zf.writestr("visio/document.xml", doc_xml)
        zf.writestr("visio/_rels/document.xml.rels", doc_rels)
        zf.writestr("visio/pages/pages.xml", pages_xml)
        zf.writestr("visio/pages/_rels/pages.xml.rels", pages_rels)
        zf.writestr("visio/pages/page1.xml", page1_xml)
    return buf.getvalue()


def _find_edge_exe():
    candidates = [
        r"C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe",
        r"C:\Program Files\Microsoft\Edge\Application\msedge.exe",
        r"C:\Program Files\Google\Chrome\Application\chrome.exe",
    ]
    for p in candidates:
        if os.path.isfile(p):
            return p
    return None


def build_passport_html(project: dict, include_passwords: bool = True) -> str:
    """Build print-ready HTML network passport for PDF rendering (grouped by subnet when multiple networks are merged)."""
    work = project if include_passwords else strip_passwords(project)
    ensure_project_subnets(work)
    meta = work.get("meta", {})
    vis = [n for n in work.get("nodes", []) if not n.get("hidden")]
    vis.sort(key=lambda n: tuple(int(p) for p in n["ip"].split(".")) if len(n["ip"].split(".")) == 4 and all(p.isdigit() for p in n["ip"].split(".")) else (999, 999, 999, 999))
    svg_light = export_svg(work, theme="light")

    sw_cnt = sum(1 for n in vis if n.get("category") == "switch")
    srv_cnt = sum(1 for n in vis if n.get("category") == "server")
    vm_cnt = sum(1 for n in vis if n.get("isVm") or n.get("category") == "vm")
    pc_cnt = sum(1 for n in vis if n.get("category") == "pc")

    all_subs = sorted({infer_node_subnet(n) for n in vis})
    multi_sub = len(all_subs) > 1
    colspan = 8 if include_passwords else 7

    rows_html = []
    last_sub = None
    for n in vis:
        sn = infer_node_subnet(n)
        if multi_sub and sn != last_sub:
            sub_cnt = sum(1 for x in vis if infer_node_subnet(x) == sn)
            rows_html.append(f"<tr class='sub-hdr'><td colspan='{colspan}'>Сеть <code>{html_esc(sn)}</code> ({sub_cnt} узлов)</td></tr>")
            last_sub = sn
        creds_txt = ""
        if include_passwords and n.get("creds"):
            creds_txt = "<br/>".join(f"<code>{html_esc(c['user'])} / {html_esc(c['pass'])}</code>" for c in n["creds"])
        rows_html.append(
            f"<tr><td><code>{html_esc(sn)}</code></td>"
            f"<td><code>{html_esc(n['ip'])}</code></td>"
            f"<td><b>{html_esc(n['title'])}</b><br/><span class='muted'>{html_esc(n['subtitle'])}</span></td>"
            f"<td>{html_esc(n.get('os', ''))}<br/><span class='muted'>{html_esc(n.get('vendor', ''))}</span></td>"
            f"<td>{html_esc(n.get('switchPort', ''))}</td>"
            f"<td><code>{html_esc(n.get('mac', ''))}</code></td>"
            f"<td>{html_esc(', '.join(n.get('ports') or []))}</td>"
            + (f"<td>{creds_txt or '—'}</td>" if include_passwords else "")
            + "</tr>"
        )

    creds_col_th = "<th>Доступы</th>" if include_passwords else ""
    mode_note = "Полная версия (с доступами)" if include_passwords else "Версия для заказчика (без паролей)"

    return f"""<!DOCTYPE html>
<html lang="ru">
<head>
<meta charset="UTF-8"/>
<title>Паспорт сети — {html_esc(meta.get('title', 'Локальная сеть'))}</title>
<style>
  @page {{ size: A4 landscape; margin: 12mm; }}
  body {{ font-family: "Segoe UI", Arial, sans-serif; color: #0f172a; margin: 0; font-size: 11px; }}
  .cover {{ border: 2px solid #2563eb; border-radius: 10px; padding: 12px 16px; margin-bottom: 10px; background: #f8fafc; }}
  .cover h1 {{ margin: 0 0 4px; font-size: 19px; color: #0f172a; }}
  .brand {{ font-size: 10px; font-weight: 700; color: #2563eb; text-transform: uppercase; letter-spacing: 0.06em; }}
  .meta-grid {{ display: grid; grid-template-columns: repeat(5, 1fr); gap: 8px; margin-top: 8px; }}
  .kpi {{ background: #ffffff; border: 1px solid #cbd5e1; border-radius: 8px; padding: 6px 8px; }}
  .kpi .l {{ color: #475569; font-size: 9.5px; }}
  .kpi .v {{ font-size: 14px; font-weight: 700; margin-top: 1px; }}
  .diagram-box {{ border: 1px solid #cbd5e1; border-radius: 8px; padding: 6px; background: #ffffff; page-break-after: always; }}
  .diagram-box svg {{ width: 100%; height: auto; max-height: 128mm; display: block; }}
  h2 {{ font-size: 14px; margin: 12px 0 8px; color: #1e293b; border-bottom: 1px solid #cbd5e1; padding-bottom: 4px; }}
  table {{ width: 100%; border-collapse: collapse; font-size: 10px; }}
  th {{ background: #f1f5f9; text-align: left; padding: 6px 8px; border: 1px solid #cbd5e1; }}
  td {{ padding: 5px 8px; border: 1px solid #cbd5e1; vertical-align: top; }}
  tr.sub-hdr td {{ background: #eff6ff; font-weight: 700; color: #1e40af; padding: 7px 10px; }}
  .muted {{ color: #64748b; font-size: 9px; }}
  code {{ font-family: Consolas, monospace; font-size: 9.5px; }}
</style>
</head>
<body>
  <div class="cover">
    <div class="brand">NetMap Studio by Barkasov · Сетевой паспорт объекта</div>
    <h1>{html_esc(meta.get('title') or 'Схема локальной сети')}</h1>
    <div>Подсеть: <b>{html_esc(meta.get('subnet', '—'))}</b> · Домен: <b>{html_esc(meta.get('domain') or '—')}</b> · Шлюз: <b>{html_esc(meta.get('gateway', '—'))}</b> · Дата: <b>{html_esc(meta.get('scannedAt') or '—')}</b> · <i>{mode_note}</i></div>
    <div class="meta-grid">
      <div class="kpi"><div class="l">Всего узлов IP</div><div class="v">{len(vis)}</div></div>
      <div class="kpi"><div class="l">Коммутаторов</div><div class="v">{sw_cnt}</div></div>
      <div class="kpi"><div class="l">Серверы / Гипервизоры</div><div class="v">{srv_cnt}</div></div>
      <div class="kpi"><div class="l">Виртуальные машины</div><div class="v">{vm_cnt}</div></div>
      <div class="kpi"><div class="l">ПК / Панели</div><div class="v">{pc_cnt}</div></div>
    </div>
  </div>
  <div class="diagram-box">{svg_light}</div>
  <h2>Инвентарная таблица сетевых узлов ({len(vis)})</h2>
  <table>
    <thead><tr><th>Сеть</th><th>IP</th><th>Имя / Роль</th><th>ОС / Вендор</th><th>Подключение</th><th>MAC</th><th>Порты</th>{creds_col_th}</tr></thead>
    <tbody>{''.join(rows_html)}</tbody>
  </table>
</body>
</html>"""


def export_pdf_passport(project: dict, out_pdf_path: str, include_passwords: bool = True):
    """Render print-ready PDF passport using built-in Windows 11 Microsoft Edge headless."""
    import time

    edge = _find_edge_exe()
    if not edge:
        raise RuntimeError("Не найден Microsoft Edge для генерации PDF")
    html_str = build_passport_html(project, include_passwords=include_passwords)
    out_abs = os.path.abspath(out_pdf_path)
    if os.path.exists(out_abs):
        try:
            os.remove(out_abs)
        except Exception:
            pass

    tmp = tempfile.mkdtemp(prefix="netmap_pdf_")
    try:
        html_path = os.path.join(tmp, "passport.html")
        prof_dir = os.path.join(tmp, "edge_prof")
        with open(html_path, "w", encoding="utf-8") as f:
            f.write(html_str)
        url = "file:///" + html_path.replace("\\", "/")
        cmd = [
            edge,
            "--headless=new",
            "--disable-gpu",
            "--no-first-run",
            "--no-default-browser-check",
            "--disable-extensions",
            f"--user-data-dir={prof_dir}",
            f"--print-to-pdf={out_abs}",
            "--print-to-pdf-no-header",
            url,
        ]
        proc = subprocess.Popen(
            cmd,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
        )
        deadline = time.time() + 25.0
        last_size = -1
        stable_ticks = 0
        while time.time() < deadline:
            if os.path.isfile(out_abs):
                sz = os.path.getsize(out_abs)
                if sz > 500:
                    if sz == last_size:
                        stable_ticks += 1
                        if stable_ticks >= 2:
                            break
                    else:
                        last_size = sz
                        stable_ticks = 0
            if proc.poll() is not None:
                break
            time.sleep(0.35)
        try:
            if proc.poll() is None:
                proc.terminate()
                proc.wait(timeout=3)
        except Exception:
            try:
                proc.kill()
            except Exception:
                pass
    finally:
        import shutil
        shutil.rmtree(tmp, ignore_errors=True)

    if not os.path.isfile(out_abs) or os.path.getsize(out_abs) == 0:
        raise RuntimeError("Edge не смог сформировать PDF-файл")
    return out_abs
