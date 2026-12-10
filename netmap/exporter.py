"""Exporters for NetMap Studio: standalone offline HTML, resolved SVG, CSV inventory, JSON project."""

import csv
import io
import json
from html import escape as html_esc

from .layout import compute_layout
from .merger import ensure_project_subnets, infer_node_subnet

PALETTES = {
    "dark": {
        "--background": "#0f172a", "--card": "#1e293b", "--border": "#334155",
        "--foreground": "#f1f5f9", "--muted-foreground": "#94a3b8",
        "--primary": "#38bdf8", "--primary-foreground": "#0f172a", "--secondary": "#334155",
        "--chart-1": "#38bdf8", "--chart-2": "#34d399", "--chart-3": "#a78bfa",
        "--chart-4": "#fbbf24", "--chart-5": "#f472b6", "--chart-6": "#fb923c",
    },
    "light": {
        "--background": "#f8fafc", "--card": "#ffffff", "--border": "#cbd5e1",
        "--foreground": "#0f172a", "--muted-foreground": "#475569",
        "--primary": "#2563eb", "--primary-foreground": "#ffffff", "--secondary": "#e2e8f0",
        "--chart-1": "#2563eb", "--chart-2": "#059669", "--chart-3": "#7c3aed",
        "--chart-4": "#d97706", "--chart-5": "#db2777", "--chart-6": "#ea580c",
    },
}

CATEGORY_COLORS = {
    "switch": "--chart-1",
    "server": "--chart-2",
    "vm": "--chart-3",
    "pc": "--chart-4",
    "comm": "--chart-5",
    "infra": "--chart-6",
}


def export_csv(project: dict) -> str:
    """Return UTF-8 CSV inventory table of all visible nodes (including Subnet column)."""
    buf = io.StringIO()
    writer = csv.writer(buf, delimiter=";")
    writer.writerow([
        "Подсеть", "IP-адрес", "Имя / DNS", "Роль", "Категория", "VM",
        "Логин / Пароль", "ОС / Прошивка", "Коммутатор и порт", "VLAN",
        "MAC-адрес", "Производитель", "Открытые порты", "Описание"
    ])
    vis = [n for n in project.get("nodes", []) if not n.get("hidden")]
    vis.sort(key=lambda n: tuple(int(p) for p in n["ip"].split(".")) if len(n["ip"].split(".")) == 4 and all(p.isdigit() for p in n["ip"].split(".")) else (999, 999, 999, 999))
    for n in vis:
        creds_str = " | ".join(f"{c.get('label', '')}: {c.get('user', '')}/{c.get('pass', '')}" for c in (n.get("creds") or []))
        writer.writerow([
            infer_node_subnet(n),
            n.get("ip", ""),
            n.get("title", ""),
            n.get("subtitle", ""),
            n.get("category", ""),
            "Да" if n.get("isVm") else "Нет",
            creds_str,
            n.get("os", ""),
            n.get("switchPort", ""),
            n.get("vlan", 1),
            n.get("mac", ""),
            n.get("vendor", ""),
            ", ".join(n.get("ports") or []),
            n.get("details", ""),
        ])
    return "\ufeff" + buf.getvalue()


def export_svg(project: dict, theme: str = "dark") -> str:
    """Render a completely self-contained SVG with resolved hex colors (opens cleanly in Inkscape, Draw.io, browsers)."""
    pal = PALETTES.get(theme, PALETTES["dark"])
    lay = compute_layout(project)
    vis = {n["id"]: n for n in project.get("nodes", []) if not n.get("hidden")}

    def col(var_expr: str) -> str:
        if var_expr.startswith("var(") and var_expr.endswith(")"):
            return pal.get(var_expr[4:-1], "#94a3b8")
        return pal.get(var_expr, var_expr)

    w, h = lay["width"], lay["height"]
    parts = [
        f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 {w} {h}" width="{w}" height="{h}" '
        f'style="font-family:Segoe UI,Inter,Arial,sans-serif;background:{pal["--background"]}">',
        "<defs>",
        f'  <pattern id="dot-grid" width="24" height="24" patternUnits="userSpaceOnUse">'
        f'<circle cx="1" cy="1" r="1" fill="{pal["--border"]}" opacity="0.55"/></pattern>',
        "</defs>",
        f'<rect x="0" y="0" width="{w}" height="{h}" fill="{pal["--background"]}"/>',
        f'<rect x="0" y="0" width="{w}" height="{h}" fill="url(#dot-grid)"/>',
    ]

    # Zones
    for z in lay["zones"]:
        parts.append(
            f'<rect x="{z["x"]}" y="{z["y"]}" width="{z["w"]}" height="{z["h"]}" rx="16" '
            f'fill="{pal["--card"]}" fill-opacity="0.45" stroke="{pal["--border"]}" stroke-width="1.2" stroke-dasharray="6 4"/>'
        )
        parts.append(
            f'<text x="{z["x"] + 16}" y="{z["y"] + 21}" fill="{pal["--muted-foreground"]}" '
            f'font-size="12" font-weight="600">{html_esc(z["header"])}</text>'
        )

    # Compact headers
    for ch in lay["compactHeaders"]:
        parts.append(
            f'<line x1="{ch["x"]}" y1="{ch["y"]}" x2="{ch["x"] + ch["w"]}" y2="{ch["y"]}" '
            f'stroke="{pal["--border"]}" stroke-width="1.2" stroke-dasharray="4 3"/>'
        )
        parts.append(
            f'<text x="{ch["x"] + 4}" y="{ch["y"] + 18}" fill="{pal["--muted-foreground"]}" '
            f'font-size="12" font-weight="600">{html_esc(ch["label"])}</text>'
        )

    # Spines
    for s in lay["spines"]:
        parts.append(
            f'<line x1="{s["x"]}" y1="{s["y1"]}" x2="{s["x"]}" y2="{s["y2"]}" '
            f'stroke="{pal["--border"]}" stroke-width="2.5"/>'
        )

    # Uplinks
    for u in lay["uplinks"]:
        sc = pal["--chart-3"] if u["is10g"] else pal["--chart-1"]
        parts.append(f'<path d="{u["path"]}" fill="none" stroke="{sc}" stroke-width="{3.5 if u["is10g"] else 2.5}"/>')
        pw = max(92, len(u["label"]) * 7 + 18)
        parts.append(
            f'<rect x="{u["labelX"] - pw / 2:.1f}" y="{u["labelY"] - 11:.1f}" width="{pw}" height="22" rx="6" '
            f'fill="{pal["--card"]}" stroke="{sc}" stroke-width="1.2"/>'
        )
        parts.append(
            f'<text x="{u["labelX"]:.1f}" y="{u["labelY"] + 4:.1f}" text-anchor="middle" '
            f'fill="{pal["--foreground"]}" font-size="11" font-weight="600">{html_esc(u["label"])}</text>'
        )

    # Taps
    for t in lay["taps"]:
        is10g = t["linkType"] == "10g"
        sc = pal["--chart-3"] if is10g else (pal["--chart-1"] if t["linkType"] == "1g" else pal["--muted-foreground"])
        sw = "3.5" if is10g else ("2" if t["linkType"] == "1g" else "1.6")
        if is10g:
            parts.append(f'<path d="M {t["busX"]} {t["spineStartY"]} L {t["busX"]} {t["cy"]:.1f} L {t["tx"]} {t["cy"]:.1f}" fill="none" stroke="{sc}" stroke-width="{sw}"/>')
        else:
            parts.append(f'<line x1="{t["busX"]}" y1="{t["cy"]:.1f}" x2="{t["tx"]}" y2="{t["cy"]:.1f}" stroke="{sc}" stroke-width="{sw}"/>')
        parts.append(f'<circle cx="{t["busX"]}" cy="{t["cy"]:.1f}" r="{4.2 if is10g else 3.2}" fill="{sc}"/>')
        if t["portLabel"]:
            lx = (t["tx"] + t["busX"]) / 2
            pw = max(56, min(76, len(t["portLabel"]) * 7 + 14))
            parts.append(
                f'<rect x="{lx - pw / 2:.1f}" y="{t["cy"] - 11:.1f}" width="{pw}" height="22" rx="6" '
                f'fill="{pal["--background"]}" stroke="{sc}" stroke-width="1.1"/>'
            )
            parts.append(
                f'<text x="{lx:.1f}" y="{t["cy"] + 4:.1f}" text-anchor="middle" '
                f'fill="{pal["--chart-3"] if is10g else pal["--foreground"]}" font-size="11" font-weight="{700 if is10g else 500}">{html_esc(t["portLabel"])}</text>'
            )

    # Child links
    for cl in lay["childLinks"]:
        sc = col(cl["color"])
        parts.append(
            f'<path d="M {cl["rx"]} {cl["py"]} L {cl["rx"]} {cl["cy"]:.1f} L {cl["cx"]} {cl["cy"]:.1f}" '
            f'fill="none" stroke="{sc}" stroke-width="1.7" stroke-dasharray="4 3"/>'
        )

    # Custom / dedicated iLO links
    for dl in lay["customLinks"]:
        sc = col(dl["color"])
        parts.append(f'<path d="{dl["path"]}" fill="none" stroke="{sc}" stroke-width="1.6" stroke-dasharray="6 4" opacity="0.88"/>')
        if dl.get("label") and dl.get("labelX") is not None and dl.get("labelY") is not None:
            pw = max(150, len(dl["label"]) * 6.8 + 20)
            parts.append(
                f'<rect x="{dl["labelX"] - pw / 2:.1f}" y="{dl["labelY"] - 12:.1f}" width="{pw:.1f}" height="24" rx="6" '
                f'fill="{pal["--card"]}" stroke="{sc}" stroke-width="1.1"/>'
            )
            parts.append(
                f'<text x="{dl["labelX"]:.1f}" y="{dl["labelY"] + 4:.1f}" text-anchor="middle" '
                f'fill="{pal["--foreground"]}" font-size="11">{html_esc(dl["label"])}</text>'
            )

    # Manual user-drawn links
    for ml in lay.get("manualLinks") or []:
        sc = col(ml["color"])
        dash = ' stroke-dasharray="5 4"' if ml["style"] in ("dashed", "ilo") else ""
        sw = "3.2" if ml["style"] == "10g" else "2"
        parts.append(f'<path d="{ml["path"]}" fill="none" stroke="{sc}" stroke-width="{sw}"{dash}/>')
        if ml.get("label"):
            pw = max(68, len(ml["label"]) * 7 + 16)
            parts.append(
                f'<rect x="{ml["labelX"] - pw / 2:.1f}" y="{ml["labelY"] - 11:.1f}" width="{pw:.1f}" height="22" rx="6" '
                f'fill="{pal["--card"]}" stroke="{sc}" stroke-width="1.1"/>'
            )
            parts.append(
                f'<text x="{ml["labelX"]:.1f}" y="{ml["labelY"] + 4:.1f}" text-anchor="middle" '
                f'fill="{pal["--foreground"]}" font-size="11">{html_esc(ml["label"])}</text>'
            )

    # Nodes
    for nid, rect in lay["placedNodes"].items():
        n = vis.get(nid)
        if not n:
            continue
        c = pal[CATEGORY_COLORS.get(n.get("category", "pc"), "--chart-4")]
        x, y, rw, rh = rect["x"], rect["y"], rect["w"], rect["h"]
        rx = 8 if rect.get("isCompact") else 10
        parts.append(f'<rect x="{x}" y="{y}" width="{rw}" height="{rh}" rx="{rx}" fill="{pal["--card"]}" stroke="{c}" stroke-width="{1.8 if n.get("isVm") else 1.4}"/>')
        parts.append(f'<rect x="{x}" y="{y}" width="5" height="{rh}" rx="2.5" fill="{c}"/>')
        parts.append(f'<text x="{x + 12}" y="{y + 18}" fill="{c}" font-size="12" font-weight="700" font-family="Consolas,monospace">{html_esc(n["ip"])}</text>')
        title_txt = n["title"][:26] + ("…" if len(n["title"]) > 26 else "")
        parts.append(f'<text x="{x + 12}" y="{y + 35}" fill="{pal["--foreground"]}" font-size="{12 if rect.get("isCompact") or rh <= 56 else 13}" font-weight="600">{html_esc(title_txt)}</text>')
        if rh >= 54:
            sub_txt = n["subtitle"][:28] + ("…" if len(n["subtitle"]) > 28 else "")
            parts.append(f'<text x="{x + 12}" y="{y + (50 if rh <= 56 else 53)}" fill="{pal["--muted-foreground"]}" font-size="11">{html_esc(sub_txt)}</text>')
        if n.get("category") == "switch":
            parts.append(f'<text x="{x + 12}" y="{y + 71}" fill="{pal["--muted-foreground"]}" font-size="11" font-family="Consolas,monospace">MAC {html_esc(n.get("mac", "—"))}</text>')
        if n.get("isVm"):
            parts.append(f'<rect x="{x + rw - 38}" y="{y + 5}" width="32" height="18" rx="5" fill="{pal["--chart-3"]}"/>')
            parts.append(f'<text x="{x + rw - 22}" y="{y + 18}" text-anchor="middle" fill="{pal["--background"]}" font-size="11" font-weight="700">VM</text>')
        if rect.get("isCompact") and rect.get("compactPort"):
            cp = rect["compactPort"][:8]
            pw = max(34, len(cp) * 7 + 12)
            parts.append(f'<rect x="{x + rw - pw - 6}" y="{y + 6}" width="{pw}" height="18" rx="5" fill="{pal["--background"]}" stroke="{pal["--border"]}" stroke-width="1"/>')
            parts.append(f'<text x="{x + rw - pw / 2 - 6:.1f}" y="{y + 19}" text-anchor="middle" fill="{pal["--foreground"]}" font-size="11" font-weight="600">{html_esc(cp)}</text>')

    parts.append("</svg>")
    return "\n".join(parts)


def export_standalone_html(project: dict, default_theme: str = "dark") -> str:
    """Generate a 100% self-contained offline interactive HTML file (supports multi-network unified table & filter)."""
    ensure_project_subnets(project)
    layout = compute_layout(project)
    meta = project.get("meta", {})
    title = meta.get("title") or "Схема сети"
    subnet = meta.get("subnet") or ""
    domain = meta.get("domain") or ""
    gateway = meta.get("gateway") or "—"
    vis_nodes = [n for n in project.get("nodes", []) if not n.get("hidden")]

    payload_json = json.dumps({
        "meta": meta,
        "networks": project.get("networks", {}),
        "nodes": vis_nodes,
        "switches": project.get("switches", []),
        "uplinks": project.get("uplinks", []),
        "vlans": project.get("vlans", {}),
        "switchPorts": project.get("switchPorts", {}),
        "manualLinks": project.get("manualLinks", []),
        "extraCreds": project.get("extraCreds", []),
        "layout": layout,
        "defaultTheme": default_theme,
    }, ensure_ascii=False).replace("</", "<\\/")

    sw_cnt = sum(1 for n in vis_nodes if n.get("category") == "switch")
    srv_cnt = sum(1 for n in vis_nodes if n.get("category") == "server")
    vm_cnt = sum(1 for n in vis_nodes if n.get("isVm") or n.get("category") == "vm")
    pc_cnt = sum(1 for n in vis_nodes if n.get("category") == "pc")

    domain_badge = f'<span class="badge-pill mono">{html_esc(domain)}</span>' if domain else ""

    return f"""<!DOCTYPE html>
<html lang="ru">
<head>
  <meta charset="UTF-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1.0" />
  <title>{html_esc(title)} · Топология L2/L3 ({len(vis_nodes)} узлов)</title>
  <style>
    *, *::before, *::after {{ box-sizing: border-box; }}
    body {{
      margin: 0; padding: 0;
      font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, Inter, Arial, sans-serif;
      background: var(--background); color: var(--foreground); font-size: 14px; line-height: 1.45;
    }}
    .page-shell {{ max-width: 1720px; margin: 0 auto; padding: 16px 20px; display: flex; flex-direction: column; gap: 14px; }}
    .header-bar {{ display: flex; flex-wrap: wrap; align-items: center; justify-content: space-between; gap: 12px; padding-bottom: 12px; border-bottom: 1px solid var(--border); }}
    .header-title-row {{ display: flex; flex-wrap: wrap; align-items: center; gap: 8px; }}
    .header-title {{ margin: 0; font-size: 20px; font-weight: 600; letter-spacing: -0.01em; }}
    .header-sub {{ margin: 4px 0 0; font-size: 12px; color: var(--muted-foreground); }}
    .kpi-row {{ display: flex; flex-wrap: wrap; align-items: center; gap: 8px; font-size: 12px; }}
    .kpi-chip {{ padding: 6px 12px; border-radius: 8px; background: var(--card); border: 1px solid var(--border); }}
    .kpi-chip .lbl {{ color: var(--muted-foreground); }}
    .kpi-chip .val {{ font-weight: 600; font-family: ui-monospace, Consolas, monospace; margin-left: 4px; }}
    .toolbar {{
      display: flex; flex-wrap: wrap; align-items: center; justify-content: space-between; gap: 10px;
      background: var(--card); border: 1px solid var(--border); border-radius: 12px; padding: 10px 12px;
    }}
    .toolbar-left {{ display: flex; align-items: center; gap: 6px; overflow-x: auto; white-space: nowrap; max-width: 100%; padding-bottom: 2px; }}
    .toolbar-right {{ display: flex; align-items: center; gap: 8px; flex-wrap: wrap; margin-left: auto; }}
    .divider-v {{ width: 1px; height: 18px; background: var(--border); margin: 0 4px; flex-shrink: 0; }}
    .tab-btn {{
      padding: 6px 12px; border-radius: 8px; font-size: 12px; font-weight: 500; cursor: pointer;
      border: 1px solid transparent; background: transparent; color: var(--muted-foreground);
    }}
    .tab-btn:hover {{ background: var(--secondary); color: var(--foreground); }}
    .tab-btn.active {{ background: var(--primary); color: var(--primary-foreground); }}
    .filter-btn {{
      padding: 4px 10px; border-radius: 9999px; font-size: 12px; cursor: pointer;
      background: transparent; color: var(--muted-foreground); border: 1px solid var(--border);
    }}
    .filter-btn:hover {{ color: var(--foreground); }}
    .filter-btn.active {{ background: var(--secondary); color: var(--foreground); font-weight: 600; }}
    .filter-btn.vm-pill {{ color: var(--chart-3); border-color: var(--chart-3); font-weight: 600; }}
    .search-box {{
      width: 230px; max-width: 100%; padding: 6px 12px; border-radius: 8px; font-size: 12px;
      background: var(--background); color: var(--foreground); border: 1px solid var(--border); outline: none;
    }}
    .search-box:focus {{ border-color: var(--primary); }}
    .ctrl-btn {{
      padding: 6px 10px; border-radius: 8px; font-size: 12px; cursor: pointer;
      background: var(--background); color: var(--foreground); border: 1px solid var(--border);
    }}
    .ctrl-btn:hover {{ background: var(--secondary); }}
    .main-grid {{ display: grid; grid-template-columns: minmax(0, 1fr) 360px; gap: 16px; align-items: start; }}
    @media (max-width: 1240px) {{ .main-grid {{ grid-template-columns: 1fr; }} }}
    .panel {{ background: var(--card); border: 1px solid var(--border); border-radius: 12px; overflow: hidden; }}
    .legend-bar {{
      display: flex; flex-wrap: wrap; align-items: center; justify-content: space-between; gap: 8px 16px;
      padding: 8px 14px; border-bottom: 1px solid var(--border); font-size: 12px; color: var(--muted-foreground);
    }}
    .legend-group {{ display: flex; flex-wrap: wrap; align-items: center; gap: 6px 14px; }}
    .legend-item {{ display: inline-flex; align-items: center; gap: 6px; }}
    .swatch {{ width: 12px; height: 12px; border-radius: 3px; display: inline-block; }}
    .svg-viewport {{ width: 100%; overflow: auto; padding: 10px; background: var(--background); }}
    .svg-canvas {{ display: block; margin: 0 auto; user-select: none; }}
    .inspector {{ padding: 16px; display: flex; flex-direction: column; gap: 12px; }}
    .inspector-head {{ display: flex; align-items: center; justify-content: space-between; padding-bottom: 8px; border-bottom: 1px solid var(--border); }}
    .inspector-head h2 {{ margin: 0; font-size: 14px; font-weight: 600; }}
    .info-box {{ padding: 12px; border-radius: 8px; background: var(--background); border: 1px solid var(--border); font-size: 12px; }}
    .cred-box {{ padding: 10px 12px; border-radius: 8px; background: var(--background); border: 1px solid var(--primary); display: flex; flex-direction: column; gap: 6px; }}
    .cred-row {{ display: flex; align-items: center; justify-content: space-between; gap: 8px; padding: 5px 8px; border-radius: 6px; background: var(--card); border: 1px solid var(--border); }}
    .cred-pair {{ display: flex; flex-direction: column; gap: 2px; min-width: 0; }}
    .cred-label {{ font-size: 11px; color: var(--muted-foreground); }}
    .cred-val {{ font-family: ui-monospace, Consolas, monospace; font-size: 12px; word-break: break-all; }}
    .copy-btn {{ padding: 3px 8px; border-radius: 6px; font-size: 11px; cursor: pointer; flex-shrink: 0; background: var(--background); color: var(--foreground); border: 1px solid var(--border); }}
    .copy-btn:hover {{ background: var(--secondary); border-color: var(--primary); }}
    .creds-grid {{ display: grid; grid-template-columns: repeat(auto-fill, minmax(360px, 1fr)); gap: 14px; padding: 16px; }}
    .cred-card {{ background: var(--background); border: 1px solid var(--border); border-radius: 10px; padding: 14px; display: flex; flex-direction: column; gap: 10px; }}
    .cred-card h3 {{ margin: 0; font-size: 14px; font-weight: 600; padding-bottom: 8px; border-bottom: 1px solid var(--border); }}
    .node-group {{ cursor: pointer; transition: opacity 0.16s ease; }}
    .node-group:hover .node-rect {{ filter: brightness(1.08); }}
    .node-dim {{ opacity: 0.16; }}
    .node-selected .node-rect {{ stroke-width: 2.8 !important; }}
    .badge-pill {{ display: inline-flex; align-items: center; gap: 4px; padding: 2px 8px; border-radius: 9999px; font-size: 12px; border: 1px solid var(--border); background: var(--card); color: var(--muted-foreground); }}
    .port-chip {{ display: inline-block; padding: 2px 7px; border-radius: 6px; font-size: 12px; background: var(--background); border: 1px solid var(--border); font-family: ui-monospace, Consolas, monospace; }}
    .table-wrap {{ overflow-x: auto; }}
    table.inv-table {{ width: 100%; border-collapse: collapse; font-size: 12px; text-align: left; }}
    table.inv-table th {{ padding: 10px 12px; font-weight: 600; color: var(--muted-foreground); background: var(--background); border-bottom: 1px solid var(--border); white-space: nowrap; }}
    table.inv-table td {{ padding: 8px 12px; border-bottom: 1px solid var(--border); vertical-align: top; }}
    table.inv-table tr:hover td {{ background: var(--background); }}
    .hidden {{ display: none !important; }}
    .mono {{ font-family: ui-monospace, Consolas, monospace; }}
  </style>
</head>
<body>
  <div class="page-shell">
    <header class="header-bar">
      <div>
        <div class="header-title-row">
          <h1 class="header-title">{html_esc(title)}</h1>
          <span class="badge-pill mono">{html_esc(subnet)}</span>
          {domain_badge}
          <span class="badge-pill">NetMap Studio by Barkasov</span>
        </div>
        <p class="header-sub">Физическая и логическая топология L2/L3. Нажмите на любой узел для просмотра доступов и сервисов.</p>
      </div>
      <div class="kpi-row">
        <div class="kpi-chip"><span class="lbl">Узлов IP:</span><span class="val">{len(vis_nodes)}</span></div>
        <div class="kpi-chip"><span class="lbl">Коммутаторов:</span><span class="val">{sw_cnt}</span></div>
        <div class="kpi-chip"><span class="lbl">Серверы / VM:</span><span class="val">{srv_cnt} / {vm_cnt}</span></div>
        <div class="kpi-chip"><span class="lbl">ПК / Панели:</span><span class="val">{pc_cnt}</span></div>
        <div class="kpi-chip"><span class="lbl">Шлюз:</span><span class="val">{html_esc(gateway)}</span></div>
      </div>
    </header>
    <div class="toolbar">
      <div class="toolbar-left">
        <button id="tab-diagram" class="tab-btn active" onclick="setTab('diagram')">Схема сети (L2/L3)</button>
        <button id="tab-table" class="tab-btn" onclick="setTab('table')">Инвентарная таблица ({len(vis_nodes)} IP)</button>
        <button id="tab-creds" class="tab-btn" onclick="setTab('creds')">Доступы и пароли</button>
        <span class="divider-v"></span>
        <div id="category-filters" style="display:flex;align-items:center;gap:6px;"></div>
        <select id="subnet-filter" class="ctrl-btn hidden" style="border-radius:9999px;padding:4px 10px;" onchange="applyFilters()"></select>
      </div>
      <div class="toolbar-right">
        <input id="search-input" type="text" class="search-box" placeholder="Поиск: IP, имя, логин, VM, порт..." oninput="applyFilters()" />
        <button id="pwd-toggle" class="ctrl-btn" onclick="togglePasswords()">Скрыть пароли</button>
        <div id="zoom-controls" style="display:flex;align-items:center;gap:4px;">
          <button class="ctrl-btn" onclick="zoomBy(-0.1)">−</button>
          <button class="ctrl-btn mono" id="zoom-label" onclick="resetZoom()">100%</button>
          <button class="ctrl-btn" onclick="zoomBy(0.1)">+</button>
        </div>
        <button id="theme-toggle" class="ctrl-btn" onclick="toggleTheme()">Светлая</button>
      </div>
    </div>
    <div id="view-diagram" class="main-grid">
      <div class="panel">
        <div class="legend-bar">
          <div class="legend-group">
            <span class="legend-item"><span class="swatch" style="background:var(--chart-1)"></span>Коммутатор</span>
            <span class="legend-item"><span class="swatch" style="background:var(--chart-2)"></span>Сервер / Гипервизор</span>
            <span class="legend-item"><span class="swatch" style="background:var(--chart-3)"></span>Виртуальная машина (VM)</span>
            <span class="legend-item"><span class="swatch" style="background:var(--chart-6)"></span>iLO / Стойка / МФУ</span>
            <span class="legend-item"><span class="swatch" style="background:var(--chart-4)"></span>ПК / Панели</span>
            <span class="legend-item"><span class="swatch" style="background:var(--chart-5)"></span>Связь / Камера / Wi-Fi</span>
          </div>
          <div class="legend-group">
            <span class="legend-item"><span style="display:inline-block;width:20px;height:4px;border-radius:2px;background:var(--chart-3)"></span>10G SFP+</span>
            <span class="legend-item"><span style="display:inline-block;width:20px;height:2px;background:var(--chart-1)"></span>1G</span>
            <span class="legend-item"><span style="display:inline-block;width:20px;height:2px;background:var(--muted-foreground)"></span>100M</span>
            <span class="legend-item"><span style="display:inline-block;width:20px;border-top:2px dashed var(--chart-3)"></span>VM / iLO</span>
          </div>
        </div>
        <div id="svg-viewport" class="svg-viewport">
          <svg id="topo-svg" class="svg-canvas" xmlns="http://www.w3.org/2000/svg"></svg>
        </div>
      </div>
      <aside class="panel inspector">
        <div class="inspector-head">
          <h2>Карточка узла</h2>
          <button id="clear-selection-btn" class="ctrl-btn hidden" style="padding:3px 8px;" onclick="selectNode(null)">Сбросить</button>
        </div>
        <div id="inspector-body" style="display:flex;flex-direction:column;gap:10px;font-size:12px;"></div>
      </aside>
    </div>
    <div id="view-table" class="panel hidden">
      <div class="table-wrap">
        <table class="inv-table">
          <thead>
            <tr><th>Сеть</th><th>IP-адрес</th><th>DNS / Роль</th><th>Доступы</th><th>ОС / Вендор</th><th>Порт / Гипервизор</th><th>MAC</th><th>Порты</th></tr>
          </thead>
          <tbody id="inventory-tbody"></tbody>
        </table>
      </div>
    </div>
    <div id="view-creds" class="panel hidden">
      <div id="creds-grid" class="creds-grid"></div>
    </div>
  </div>
  <script>
    const DATA = {payload_json};
    const NODES = DATA.nodes;
    const LAYOUT = DATA.layout;
    const CATS = {{
      switch: {{ label: 'Коммутаторы', color: 'var(--chart-1)' }},
      server: {{ label: 'Серверы', color: 'var(--chart-2)' }},
      vm:     {{ label: 'VM', color: 'var(--chart-3)' }},
      infra:  {{ label: 'iLO / Стойка', color: 'var(--chart-6)' }},
      pc:     {{ label: 'ПК / Панели', color: 'var(--chart-4)' }},
      comm:   {{ label: 'Связь / Wi-Fi', color: 'var(--chart-5)' }},
    }};
    const PALETTES = {json.dumps(PALETTES)};
    let activeCat = 'all', selectedId = null, hidePwd = false, zoom = 1;

    function esc(s) {{ return String(s ?? '').replace(/&/g,'&amp;').replace(/</g,'&lt;').replace(/>/g,'&gt;').replace(/"/g,'&quot;'); }}
    function fmtPass(p) {{ return hidePwd ? '<span style="letter-spacing:2px;color:var(--muted-foreground);">••••••••</span>' : `<span>${{esc(p)}}</span>`; }}
    function copyText(txt, btn) {{
      navigator.clipboard?.writeText(txt).catch(() => {{}});
      const prev = btn.textContent; btn.textContent = '✓'; setTimeout(() => btn.textContent = prev, 1000);
    }}
    function togglePasswords() {{
      hidePwd = !hidePwd;
      document.getElementById('pwd-toggle').textContent = hidePwd ? 'Показать пароли' : 'Скрыть пароли';
      selectNode(selectedId); applyFilters();
    }}
    function svgEl(tag, attrs, text) {{
      const el = document.createElementNS('http://www.w3.org/2000/svg', tag);
      for (const [k, v] of Object.entries(attrs || {{}})) el.setAttribute(k, v);
      if (text !== undefined) el.textContent = text;
      return el;
    }}
    function renderFilters() {{
      const c = document.getElementById('category-filters');
      const items = [['all', `Все (${{NODES.length}})`, false]];
      for (const [k, m] of Object.entries(CATS)) {{
        const cnt = k === 'vm' ? NODES.filter(n => n.isVm || n.category === 'vm').length : NODES.filter(n => n.category === k).length;
        if (cnt > 0 || k === 'vm') items.push([k, `${{m.label}} (${{cnt}})`, k === 'vm']);
      }}
      c.innerHTML = '';
      items.forEach(([id, lbl, isVm]) => {{
        const b = document.createElement('button');
        b.className = 'filter-btn' + (activeCat === id ? ' active' : '') + (isVm ? ' vm-pill' : '');
        b.textContent = lbl;
        b.onclick = () => {{ activeCat = id; renderFilters(); applyFilters(); }};
        c.appendChild(b);
      }});
    }}
    function buildSvg() {{
      const svg = document.getElementById('topo-svg');
      svg.setAttribute('viewBox', `0 0 ${{LAYOUT.width}} ${{LAYOUT.height}}`);
      svg.innerHTML = `<defs><pattern id="dot-grid" width="24" height="24" patternUnits="userSpaceOnUse"><circle cx="1" cy="1" r="1" fill="var(--border)" opacity="0.55"/></pattern></defs><rect x="0" y="0" width="${{LAYOUT.width}}" height="${{LAYOUT.height}}" fill="url(#dot-grid)"/>`;
      const gZ = svgEl('g'), gL = svgEl('g'), gN = svgEl('g');
      svg.append(gZ, gL, gN);

      LAYOUT.zones.forEach(z => {{
        gZ.appendChild(svgEl('rect', {{ x: z.x, y: z.y, width: z.w, height: z.h, rx: 16, fill: 'var(--card)', 'fill-opacity': '0.45', stroke: 'var(--border)', 'stroke-width': '1.2', 'stroke-dasharray': '6 4' }}));
        gZ.appendChild(svgEl('text', {{ x: z.x + 16, y: z.y + 21, fill: 'var(--muted-foreground)', 'font-size': '12', 'font-weight': '600' }}, z.header));
      }});
      LAYOUT.compactHeaders.forEach(ch => {{
        gZ.appendChild(svgEl('line', {{ x1: ch.x, y1: ch.y, x2: ch.x + ch.w, y2: ch.y, stroke: 'var(--border)', 'stroke-width': '1.2', 'stroke-dasharray': '4 3' }}));
        gZ.appendChild(svgEl('text', {{ x: ch.x + 4, y: ch.y + 18, fill: 'var(--muted-foreground)', 'font-size': '12', 'font-weight': '600' }}, ch.label));
      }});
      LAYOUT.spines.forEach(s => gL.appendChild(svgEl('line', {{ x1: s.x, y1: s.y1, x2: s.x, y2: s.y2, stroke: 'var(--border)', 'stroke-width': '2.5' }})));
      LAYOUT.uplinks.forEach(u => {{
        const sc = u.is10g ? 'var(--chart-3)' : 'var(--chart-1)';
        gL.appendChild(svgEl('path', {{ d: u.path, fill: 'none', stroke: sc, 'stroke-width': u.is10g ? '3.5' : '2.5' }}));
        const pw = Math.max(92, u.label.length * 7 + 18);
        gL.appendChild(svgEl('rect', {{ x: u.labelX - pw / 2, y: u.labelY - 11, width: pw, height: 22, rx: 6, fill: 'var(--card)', stroke: sc, 'stroke-width': '1.2' }}));
        gL.appendChild(svgEl('text', {{ x: u.labelX, y: u.labelY + 4, 'text-anchor': 'middle', fill: 'var(--foreground)', 'font-size': '11', 'font-weight': '600' }}, u.label));
      }});
      LAYOUT.taps.forEach(t => {{
        const is10g = t.linkType === '10g';
        const sc = is10g ? 'var(--chart-3)' : (t.linkType === '1g' ? 'var(--chart-1)' : 'var(--muted-foreground)');
        const sw = is10g ? '3.5' : (t.linkType === '1g' ? '2' : '1.6');
        if (is10g) gL.appendChild(svgEl('path', {{ d: `M ${{t.busX}} ${{t.spineStartY}} L ${{t.busX}} ${{t.cy}} L ${{t.tx}} ${{t.cy}}`, fill: 'none', stroke: sc, 'stroke-width': sw }}));
        else gL.appendChild(svgEl('line', {{ x1: t.busX, y1: t.cy, x2: t.tx, y2: t.cy, stroke: sc, 'stroke-width': sw }}));
        gL.appendChild(svgEl('circle', {{ cx: t.busX, cy: t.cy, r: is10g ? 4.2 : 3.2, fill: sc }}));
        if (t.portLabel) {{
          const lx = (t.tx + t.busX) / 2, pw = Math.max(56, Math.min(76, t.portLabel.length * 7 + 14));
          gL.appendChild(svgEl('rect', {{ x: lx - pw / 2, y: t.cy - 11, width: pw, height: 22, rx: 6, fill: 'var(--background)', stroke: sc, 'stroke-width': '1.1' }}));
          gL.appendChild(svgEl('text', {{ x: lx, y: t.cy + 4, 'text-anchor': 'middle', fill: is10g ? 'var(--chart-3)' : 'var(--foreground)', 'font-size': '11', 'font-weight': is10g ? '700' : '500' }}, t.portLabel));
        }}
      }});
      LAYOUT.childLinks.forEach(cl => gL.appendChild(svgEl('path', {{ d: `M ${{cl.rx}} ${{cl.py}} L ${{cl.rx}} ${{cl.cy}} L ${{cl.cx}} ${{cl.cy}}`, fill: 'none', stroke: cl.color, 'stroke-width': '1.7', 'stroke-dasharray': '4 3' }})));
      LAYOUT.customLinks.forEach(dl => {{
        gL.appendChild(svgEl('path', {{ d: dl.path, fill: 'none', stroke: dl.color, 'stroke-width': '1.6', 'stroke-dasharray': '6 4', opacity: '0.88' }}));
        if (dl.label && dl.labelX != null && dl.labelY != null) {{
          const pw = Math.max(150, dl.label.length * 6.8 + 20);
          gL.appendChild(svgEl('rect', {{ x: dl.labelX - pw / 2, y: dl.labelY - 12, width: pw, height: 24, rx: 6, fill: 'var(--card)', stroke: dl.color, 'stroke-width': '1.1' }}));
          gL.appendChild(svgEl('text', {{ x: dl.labelX, y: dl.labelY + 4, 'text-anchor': 'middle', fill: 'var(--foreground)', 'font-size': '11' }}, dl.label));
        }}
      }});
      (LAYOUT.manualLinks || []).forEach(ml => {{
        const attrs = {{ d: ml.path, fill: 'none', stroke: ml.color, 'stroke-width': ml.style === '10g' ? '3.2' : '2' }};
        if (ml.style === 'dashed' || ml.style === 'ilo') attrs['stroke-dasharray'] = '5 4';
        gL.appendChild(svgEl('path', attrs));
        if (ml.label) {{
          const pw = Math.max(68, ml.label.length * 7 + 16);
          gL.appendChild(svgEl('rect', {{ x: ml.labelX - pw / 2, y: ml.labelY - 11, width: pw, height: 22, rx: 6, fill: 'var(--card)', stroke: ml.color, 'stroke-width': '1.1' }}));
          gL.appendChild(svgEl('text', {{ x: ml.labelX, y: ml.labelY + 4, 'text-anchor': 'middle', fill: 'var(--foreground)', 'font-size': '11' }}, ml.label));
        }}
      }});
      NODES.forEach(n => {{
        const r = LAYOUT.placedNodes[n.id]; if (!r) return;
        const c = (CATS[n.category] || CATS.pc).color;
        const g = svgEl('g', {{ class: 'node-group', 'data-id': n.id }});
        g.onclick = () => selectNode(n.id);
        g.appendChild(svgEl('rect', {{ class: 'node-rect', x: r.x, y: r.y, width: r.w, height: r.h, rx: r.isCompact ? 8 : 10, fill: 'var(--card)', stroke: c, 'stroke-width': n.isVm ? '1.8' : '1.4' }}));
        g.appendChild(svgEl('rect', {{ x: r.x, y: r.y, width: 5, height: r.h, rx: 2.5, fill: c }}));
        g.appendChild(svgEl('text', {{ x: r.x + 12, y: r.y + 18, fill: c, 'font-size': '12', 'font-weight': '700', 'font-family': 'ui-monospace,Consolas,monospace' }}, n.ip));
        const tt = n.title.length > 26 ? n.title.slice(0, 25) + '…' : n.title;
        g.appendChild(svgEl('text', {{ x: r.x + 12, y: r.y + 35, fill: 'var(--foreground)', 'font-size': (r.isCompact || r.h <= 56) ? '12' : '13', 'font-weight': '600' }}, tt));
        if (r.h >= 54) {{
          const st = n.subtitle.length > 28 ? n.subtitle.slice(0, 27) + '…' : n.subtitle;
          g.appendChild(svgEl('text', {{ x: r.x + 12, y: r.y + (r.h <= 56 ? 50 : 53), fill: 'var(--muted-foreground)', 'font-size': '11' }}, st));
        }}
        if (n.category === 'switch') g.appendChild(svgEl('text', {{ x: r.x + 12, y: r.y + 71, fill: 'var(--muted-foreground)', 'font-size': '11', 'font-family': 'ui-monospace,Consolas,monospace' }}, `MAC ${{n.mac}}`));
        if (n.isVm) {{
          g.appendChild(svgEl('rect', {{ x: r.x + r.w - 38, y: r.y + 5, width: 32, height: 18, rx: 5, fill: 'var(--chart-3)' }}));
          g.appendChild(svgEl('text', {{ x: r.x + r.w - 22, y: r.y + 18, 'text-anchor': 'middle', fill: 'var(--background)', 'font-size': '11', 'font-weight': '700' }}, 'VM'));
        }}
        if (r.isCompact && r.compactPort) {{
          const cp = r.compactPort.slice(0, 8), pw = Math.max(34, cp.length * 7 + 12);
          g.appendChild(svgEl('rect', {{ x: r.x + r.w - pw - 6, y: r.y + 6, width: pw, height: 18, rx: 5, fill: 'var(--background)', stroke: 'var(--border)', 'stroke-width': '1' }}));
          g.appendChild(svgEl('text', {{ x: r.x + r.w - pw / 2 - 6, y: r.y + 19, 'text-anchor': 'middle', fill: 'var(--foreground)', 'font-size': '11', 'font-weight': '600' }}, cp));
        }}
        gN.appendChild(g);
      }});
    }}
    function selectNode(id) {{
      selectedId = id;
      document.querySelectorAll('.node-group').forEach(g => g.classList.toggle('node-selected', g.dataset.id === id));
      const btn = document.getElementById('clear-selection-btn');
      const body = document.getElementById('inspector-body');
      const n = NODES.find(x => x.id === id);
      if (!n) {{ btn.classList.add('hidden'); body.innerHTML = '<p style="color:var(--muted-foreground);margin:0;">Выберите любой узел на схеме или в таблице.</p>'; return; }}
      btn.classList.remove('hidden');
      const c = (CATS[n.category] || CATS.pc).color;
      const credsHtml = (n.creds && n.creds.length) ? `<div class="cred-box"><div style="font-weight:600;color:var(--primary);font-size:12px;">Доступы</div>${{n.creds.map(cr => `<div class="cred-row"><div class="cred-pair"><span class="cred-label">${{esc(cr.label)}}</span><span class="cred-val"><b>${{esc(cr.user)}}</b> / ${{fmtPass(cr.pass)}}</span></div><button class="copy-btn" onclick="copyText(${{JSON.stringify(cr.pass).replace(/"/g,'&quot;')}}, this)">Копир.</button></div>`).join('')}}</div>` : '<div class="info-box" style="color:var(--muted-foreground);">Доступы не указаны.</div>';
      body.innerHTML = `
        <div><div style="display:flex;align-items:center;gap:8px;"><span style="width:10px;height:10px;border-radius:9999px;background:${{c}};"></span><span class="mono" style="font-weight:600;font-size:14px;">${{esc(n.ip)}}</span>${{n.isVm ? '<span style="padding:2px 8px;border-radius:9999px;font-size:11px;font-weight:700;background:var(--chart-3);color:var(--background);margin-left:auto;">VM</span>' : ''}}</div>
        <div style="font-size:15px;font-weight:600;margin-top:4px;">${{esc(n.title)}}</div><div style="color:var(--muted-foreground);">${{esc(n.subtitle)}}</div></div>
        ${{credsHtml}}
        <div style="display:flex;flex-direction:column;gap:8px;padding-top:8px;border-top:1px solid var(--border);">
          <div><div style="color:var(--muted-foreground);">Подключение</div><div>${{esc(n.switchPort)}}</div></div>
          <div><div style="color:var(--muted-foreground);">MAC / Производитель</div><div class="mono">${{esc(n.mac)}}</div><div style="color:var(--muted-foreground);">${{esc(n.vendor)}}</div></div>
          <div><div style="color:var(--muted-foreground);">ОС / Прошивка</div><div>${{esc(n.os)}}</div></div>
          <div><div style="color:var(--muted-foreground);margin-bottom:4px;">Порты</div><div style="display:flex;flex-wrap:wrap;gap:5px;">${{(n.ports||[]).map(p => `<span class="port-chip">${{esc(p)}}</span>`).join('')}}</div></div>
          <div style="padding-top:6px;border-top:1px solid var(--border);"><div style="color:var(--muted-foreground);">Описание</div><p style="margin:2px 0 0;">${{esc(n.details)}}</p></div>
        </div>`;
    }}
    const SUBNET_COLORS = ['var(--chart-1)','var(--chart-2)','var(--chart-3)','var(--chart-4)','var(--chart-5)','var(--chart-6)'];
    const ALL_SUBNETS = Array.from(new Set(NODES.map(n => n.subnet || 'LAN'))).sort();
    function subnetColor(sn) {{ return SUBNET_COLORS[Math.max(0, ALL_SUBNETS.indexOf(sn)) % SUBNET_COLORS.length]; }}
    function initSubnetFilter() {{
      const sel = document.getElementById('subnet-filter');
      if (ALL_SUBNETS.length > 1) {{
        sel.innerHTML = '<option value="all">Все сети (' + ALL_SUBNETS.length + ')</option>' + ALL_SUBNETS.map(s => `<option value="${{esc(s)}}">${{esc(s)}}</option>`).join('');
        sel.classList.remove('hidden');
      }}
    }}
    function matches(n, q) {{
      if (activeCat !== 'all') {{
        if (activeCat === 'vm') {{ if (!n.isVm && n.category !== 'vm') return false; }}
        else if (n.category !== activeCat) return false;
      }}
      const sf = document.getElementById('subnet-filter')?.value || 'all';
      if (sf !== 'all' && (n.subnet || 'LAN') !== sf) return false;
      if (!q) return true;
      const cs = (n.creds || []).map(c => `${{c.label}} ${{c.user}} ${{c.pass}}`).join(' ');
      return [n.subnet || '', n.ip, n.title, n.subtitle, n.mac, n.vendor, n.os, n.switchPort, (n.ports||[]).join(' '), cs, n.details].join(' ').toLowerCase().includes(q);
    }}
    function applyFilters() {{
      const q = document.getElementById('search-input').value.trim().toLowerCase();
      document.querySelectorAll('.node-group').forEach(g => {{
        const n = NODES.find(x => x.id === g.dataset.id);
        g.classList.toggle('node-dim', !matches(n, q));
      }});
      renderTable(q); renderCreds(q);
    }}
    function ipSort(a, b) {{
      const pa = a.ip.split('.').map(Number), pb = b.ip.split('.').map(Number);
      for (let i = 0; i < 4; i++) if ((pa[i]||0) !== (pb[i]||0)) return (pa[i]||0) - (pb[i]||0);
      return 0;
    }}
    function renderTable(q = '') {{
      const tb = document.getElementById('inventory-tbody');
      const rows = NODES.filter(n => matches(n, q)).sort(ipSort);
      const multi = ALL_SUBNETS.length > 1;
      let html = '', lastSub = null;
      rows.forEach(n => {{
        const sn = n.subnet || 'LAN';
        const sc = subnetColor(sn);
        if (multi && sn !== lastSub) {{
          const cnt = rows.filter(r => (r.subnet || 'LAN') === sn).length;
          html += `<tr><td colspan="8" style="background:var(--background);font-weight:700;padding:8px 12px;border-left:4px solid ${{sc}};">Сеть <span class="mono">${{esc(sn)}}</span> <span style="color:var(--muted-foreground);font-weight:500;">(${{cnt}} узлов)</span></td></tr>`;
          lastSub = sn;
        }}
        const c = (CATS[n.category] || CATS.pc).color;
        const cr = (n.creds && n.creds.length) ? n.creds.map(x => `<div class="mono"><b>${{esc(x.user)}}</b> / ${{fmtPass(x.pass)}}</div>`).join('') : '—';
        html += `<tr style="cursor:pointer;" onclick="setTab('diagram');selectNode('${{n.id}}')"><td><span class="badge-pill mono" style="border-color:${{sc}};color:${{sc}};">${{esc(sn)}}</span></td><td class="mono" style="font-weight:600;white-space:nowrap;"><span style="display:inline-block;width:8px;height:8px;border-radius:9999px;margin-right:6px;background:${{c}};"></span>${{esc(n.ip)}}</td><td><div style="font-weight:500;">${{esc(n.title)}}</div><div style="color:var(--muted-foreground);">${{esc(n.subtitle)}}</div></td><td>${{cr}}</td><td><div>${{esc(n.os)}}</div><div style="color:var(--muted-foreground);">${{esc(n.vendor)}}</div></td><td>${{esc(n.switchPort)}}</td><td class="mono">${{esc(n.mac)}}</td><td><div style="display:flex;flex-wrap:wrap;gap:4px;">${{(n.ports||[]).map(p => `<span class="port-chip">${{esc(p)}}</span>`).join('')}}</div></td></tr>`;
      }});
      tb.innerHTML = html;
    }}
    function renderCreds(q = '') {{
      const grid = document.getElementById('creds-grid');
      const groups = {{}};
      NODES.forEach(n => {{
        if (!n.creds || !n.creds.length) return;
        const gTitle = (CATS[n.category] || CATS.pc).label;
        n.creds.forEach(c => {{
          if (q && !`${{gTitle}} ${{n.title}} ${{n.ip}} ${{c.label}} ${{c.user}} ${{c.pass}}`.toLowerCase().includes(q)) return;
          (groups[gTitle] ||= []).push({{ name: n.title, ip: n.ip, label: c.label, user: c.user, pass: c.pass }});
        }});
      }});
      const html = Object.entries(groups).map(([title, items]) => `<div class="cred-card"><h3>${{esc(title)}}</h3><div style="display:flex;flex-direction:column;gap:8px;">${{items.map(it => `<div class="cred-row"><div class="cred-pair"><span style="font-weight:600;font-size:12px;">${{esc(it.name)}} <span class="mono" style="color:var(--primary);margin-left:4px;">${{esc(it.ip)}}</span></span><span class="cred-val"><b>${{esc(it.user)}}</b> / ${{fmtPass(it.pass)}}</span><span class="cred-label">${{esc(it.label)}}</span></div><button class="copy-btn" onclick="copyText(${{JSON.stringify(it.pass).replace(/"/g,'&quot;')}}, this)">Копир.</button></div>`).join('')}}</div></div>`).join('');
      grid.innerHTML = html || '<div style="padding:16px;color:var(--muted-foreground);">Доступы не заданы.</div>';
    }}
    function setTab(t) {{
      ['diagram','table','creds'].forEach(k => {{
        document.getElementById('view-'+k).classList.toggle('hidden', k !== t);
        document.getElementById('tab-'+k).classList.toggle('active', k === t);
      }});
      document.getElementById('zoom-controls').classList.toggle('hidden', t !== 'diagram');
    }}
    function updateZoom() {{
      const svg = document.getElementById('topo-svg');
      svg.setAttribute('width', String(Math.round(LAYOUT.width * zoom)));
      svg.setAttribute('height', String(Math.round(LAYOUT.height * zoom)));
      document.getElementById('zoom-label').textContent = `${{Math.round(zoom * 100)}}%`;
    }}
    function zoomBy(d) {{ zoom = Math.max(0.4, Math.min(1.6, +(zoom + d).toFixed(2))); updateZoom(); }}
    function resetZoom() {{
      const vp = document.getElementById('svg-viewport');
      const avail = vp ? Math.max(580, vp.clientWidth - 24) : 1200;
      zoom = +Math.min(1, Math.max(0.45, avail / LAYOUT.width)).toFixed(2);
      updateZoom();
    }}
    function applyTheme(mode) {{
      document.documentElement.dataset.theme = mode;
      for (const [k, v] of Object.entries(PALETTES[mode])) document.documentElement.style.setProperty(k, v);
      document.getElementById('theme-toggle').textContent = mode === 'dark' ? 'Светлая' : 'Тёмная';
    }}
    function toggleTheme() {{ applyTheme(document.documentElement.dataset.theme === 'dark' ? 'light' : 'dark'); }}
    window.addEventListener('resize', resetZoom);
    applyTheme(DATA.defaultTheme || 'dark');
    initSubnetFilter(); renderFilters(); buildSvg(); selectNode(NODES[0]?.id || null); applyFilters(); requestAnimationFrame(resetZoom);
  </script>
</body>
</html>"""
