"""HTML Importer for NetMap Studio by Barkasov.

Supports:
  1. NetMap Studio exported standalone HTML (`const DATA = {...};`) — 100% lossless round-trip!
  2. Legacy JS-driven topology HTML diagrams (`network_10_222.html`, `tar_nvup_network.html`, etc. with `const NODES = [...]`)
  3. Generic HTML files containing IP inventory `<table>` rows.
"""

import json
import os
import re

from .merger import ensure_project_subnets, infer_node_subnet

CATEGORY_MAP = {
    "switch": "switch",
    "server": "server",
    "vm": "vm",
    "infra": "infra",
    "ilo": "infra",
    "rack": "infra",
    "comm": "comm",
    "comms": "comm",
    "svan": "comm",
    "wifi": "comm",
    "pc": "pc",
    "pc_vp": "pc",
    "pc_ws_win": "pc",
    "pc_ws_ast": "pc",
    "vp": "pc",
    "arm": "pc",
}

# JS snippet executed inside hidden WebView2 to extract live evaluated data from any legacy HTML diagram or table
WEBVIEW2_EXTRACT_JS = r"""
(() => {
  const out = { kind: 'none', title: '', h1: '', badges: [], data: null, nodes: null, tableRows: [] };
  out.title = document.title || '';
  out.h1 = (document.querySelector('h1')?.textContent || '').trim();
  out.badges = Array.from(document.querySelectorAll('.badge-pill')).map(e => e.textContent.trim()).filter(Boolean);

  try {
    if (typeof DATA !== 'undefined' && DATA && Array.isArray(DATA.nodes)) {
      out.kind = 'netmap_data';
      out.data = DATA;
      return JSON.stringify(out);
    }
  } catch (_) {}

  try {
    if (typeof NODES !== 'undefined' && Array.isArray(NODES) && NODES.length > 0) {
      out.kind = 'legacy_nodes';
      out.nodes = NODES;
      return JSON.stringify(out);
    }
  } catch (_) {}

  // Fallback: scrape HTML tables containing IPv4 addresses
  const rows = [];
  document.querySelectorAll('table tr').forEach(tr => {
    const cells = Array.from(tr.querySelectorAll('td')).map(td => td.innerText.trim());
    if (cells.length >= 2 && cells.some(c => /\b\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}\b/.test(c))) {
      rows.push(cells);
    }
  });
  if (rows.length > 0) {
    out.kind = 'html_table';
    out.tableRows = rows;
  }
  return JSON.stringify(out);
})()
"""


def try_fast_parse_netmap_html(html_text: str):
    """Fast pure-Python lossless parse for NetMap Studio exported HTML (`const DATA = {...};`)."""
    m = re.search(r"const\s+DATA\s*=\s*(\{.*?\});\s*\n\s*const\s+NODES\s*=", html_text, re.DOTALL)
    if not m:
        return None
    raw_json = m.group(1).replace("<\\/", "</")
    try:
        data = json.loads(raw_json)
        if isinstance(data, dict) and isinstance(data.get("nodes"), list):
            return normalize_extracted_payload({"kind": "netmap_data", "data": data})
    except Exception:
        return None
    return None


def _normalize_category(raw_cat: str, is_vm: bool = False) -> str:
    if is_vm:
        return "vm"
    c = str(raw_cat or "pc").strip().lower()
    return CATEGORY_MAP.get(c, "pc")


def _extract_primary_ip(raw_ip: str, fallback_idx: int) -> str:
    s = str(raw_ip or "").strip()
    m = re.search(r"\b(\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})\b", s)
    if m:
        return m.group(1)
    return s or f"node-{fallback_idx}"


def _infer_uplinks_and_parents(nodes: list, switches: list):
    """Reconstruct inter-switch uplinks, switch attachment, and VM/iLO parent links from legacy node text."""
    sw_by_id = {s["id"]: s for s in switches}
    sw_by_ip = {s["ip"]: s for s in switches}
    sw_by_last_octet = {}
    for s in switches:
        parts = s["ip"].split(".")
        if len(parts) == 4 and parts[3].isdigit():
            sw_by_last_octet[f".{parts[3]}"] = s

    # Map switch aliases (title tokens like 'aruba1', 'aruba2', 'svan1820', 's1', 's2', 's3')
    sw_aliases = {}
    for s in switches:
        first_tok = re.split(r"[\s·/]+", s["title"].strip())[0].lower()
        if len(first_tok) >= 2:
            sw_aliases[first_tok] = s
        m_s = re.search(r"\b(s\d+|sw-?\d+|aruba\d+|svan\d*)\b", s["title"], re.I)
        if m_s:
            sw_aliases[m_s.group(1).lower()] = s

    # 1. Attach nodes missing `sw` based on switchPort text (e.g. 'Коммутатор S1 (.221)' or 'aruba1 (.107)')
    for n in nodes:
        if n["category"] == "switch":
            continue
        if n.get("sw") and n["sw"] in sw_by_id:
            continue
        conn = (n.get("switchPort") or "").lower()
        matched_sw = None
        for ip, sw in sw_by_ip.items():
            if ip in conn:
                matched_sw = sw
                break
        if not matched_sw:
            for oct_s, sw in sw_by_last_octet.items():
                if f"({oct_s})" in conn or f" {oct_s}" in conn:
                    matched_sw = sw
                    break
        if not matched_sw:
            for alias, sw in sw_aliases.items():
                if re.search(rf"\b{re.escape(alias)}\b", conn):
                    matched_sw = sw
                    break
        if matched_sw:
            n["sw"] = matched_sw["id"]

        # Extract portLabel if empty (e.g. 'p25', 'порт 14')
        if not n.get("rawPort"):
            m_p = re.search(r"\b(?:p(\d+)|порт\s*(\d+))\b", conn, re.I)
            if m_p:
                pnum = m_p.group(1) or m_p.group(2)
                n["rawPort"] = f"p{pnum}"
                if not n.get("portLabel"):
                    n["portLabel"] = f"p{pnum}"
        if "10g" in conn:
            n["linkType"] = "10g"
        elif "100m" in conn or "100 м" in conn:
            n["linkType"] = "100m"

    # 2. Infer VM -> Hypervisor & Shared-LOM iLO -> Server parents
    servers = [n for n in nodes if n["category"] == "server"]
    for n in nodes:
        if n.get("parentId"):
            continue
        conn = (n.get("switchPort") or "") + " " + (n.get("details") or "")
        conn_l = conn.lower()

        if n.get("isVm") or n["category"] == "vm":
            for srv in servers:
                s_oct = f".{srv['ip'].split('.')[-1]}" if "." in srv["ip"] else ""
                s_tok = re.split(r"[\s·/]+", srv["title"].strip())[0].lower()
                if srv["ip"] in conn or (s_oct and f"({s_oct})" in conn) or (len(s_tok) >= 3 and s_tok in conn_l):
                    n["parentId"] = srv["id"]
                    n["parentLinkType"] = "vm"
                    if srv.get("sw"):
                        n["sw"] = srv["sw"]
                    break
        elif n["category"] == "infra" and ("ilo" in (n["title"] + " " + n["subtitle"]).lower()):
            is_shared = "shared" in conn_l or "совмест" in conn_l
            for srv in servers:
                s_oct = f".{srv['ip'].split('.')[-1]}" if "." in srv["ip"] else ""
                s_tok = re.split(r"[\s·/]+", srv["title"].strip())[0].lower()
                if srv["ip"] in conn or (s_oct and f"({s_oct})" in conn) or (len(s_tok) >= 4 and s_tok in conn_l):
                    n["parentId"] = srv["id"]
                    n["parentLinkType"] = "ilo_shared" if is_shared else "ilo_dedicated"
                    if is_shared and srv.get("sw"):
                        n["sw"] = srv["sw"]
                    break

    # 3. Infer inter-switch uplinks from switch descriptions / switchPort text (anchored to specific neighbor!)
    uplinks = []
    seen_pairs = set()
    for sw in switches:
        blob = (sw.get("switchPort") or "") + " ; " + (sw.get("details") or "")
        for other in switches:
            if other["id"] == sw["id"]:
                continue
            pair = tuple(sorted([sw["id"], other["id"]]))
            if pair in seen_pairs:
                continue
            o_tok = re.split(r"[\s·/]+", other["title"].strip())[0]
            o_oct = f".{other['ip'].split('.')[-1]}" if "." in other["ip"] else ""
            o_other_blob = (other.get("switchPort") or "") + " ; " + (other.get("details") or "")
            s_tok = re.split(r"[\s·/]+", sw["title"].strip())[0]
            s_oct = f".{sw['ip'].split('.')[-1]}" if "." in sw["ip"] else ""

            def find_anchored_ports(text, nb_tok, nb_ip, nb_oct):
                # Match specifically the clause mentioning neighbor: e.g. "p19 ↔ svan1820 (.158) p22" or "p22 ↔ aruba2 p19"
                pats = [re.escape(x) for x in (nb_tok, nb_ip, nb_oct) if x]
                if not pats:
                    return None
                nb_re = "(?:" + "|".join(pats) + ")"
                m = re.search(rf"\b(p\d+)\s*[↔\-–]+\s*[^.;,и]*?{nb_re}[^.;,и]*?\b(p\d+)\b([^.;]*)", text, re.I)
                if m:
                    tail = m.group(3) or ""
                    spd = 10000 if re.search(r"\b10g\b", tail, re.I) else 1000
                    return m.group(1), m.group(2), spd
                return None

            ports_pair = find_anchored_ports(blob, o_tok, other["ip"], o_oct)
            if not ports_pair:
                rev = find_anchored_ports(o_other_blob, s_tok, sw["ip"], s_oct)
                if rev:
                    ports_pair = (rev[1], rev[0], rev[2])

            mentioned = (
                other["ip"] in blob
                or (o_tok and len(o_tok) >= 2 and o_tok.lower() in blob.lower())
                or (o_oct and f"({o_oct})" in blob)
            )
            if ports_pair or mentioned:
                p_from, p_to, spd = ports_pair if ports_pair else ("uplink", "uplink", 1000)
                seen_pairs.add(pair)
                uplinks.append({
                    "fromSw": sw["id"],
                    "toSw": other["id"],
                    "fromIp": sw["ip"],
                    "toIp": other["ip"],
                    "fromPort": p_from,
                    "toPort": p_to,
                    "speedMbps": spd,
                })

    # If 2+ switches exist and no uplinks parsed from text, chain adjacent switches in same subnet lightly
    return uplinks


def normalize_extracted_payload(payload: dict, source_filename: str = "") -> dict:
    """Convert extracted JS/HTML payload into a canonical NetMap Studio v2.0 project."""
    kind = payload.get("kind")

    # 1. Native NetMap Studio HTML (100% lossless!)
    if kind == "netmap_data" and isinstance(payload.get("data"), dict):
        d = payload["data"]
        meta = dict(d.get("meta") or {})
        nodes = d.get("nodes") or []
        for n in nodes:
            n.setdefault("hidden", False)
            n.setdefault("creds", [])
            n.setdefault("ports", [])
            n.setdefault("vlan", 1)
        switches = d.get("switches") or [
            {"id": n["id"], "ip": n["ip"], "title": n["title"], "subtitle": n.get("subtitle", ""), "mac": n.get("mac", "—")}
            for n in nodes if n.get("category") == "switch"
        ]
        uplinks = d.get("uplinks")
        if uplinks is None:
            uplinks = _infer_uplinks_and_parents(nodes, switches)
        proj = {
            "version": 2,
            "meta": meta,
            "networks": d.get("networks") or {},
            "switches": switches,
            "uplinks": uplinks,
            "vlans": d.get("vlans") or {"1": "Default VLAN 1"},
            "switchPorts": d.get("switchPorts") or {},
            "manualLinks": d.get("manualLinks") or [],
            "nodes": nodes,
            "extraCreds": d.get("extraCreds") or [],
        }
        return ensure_project_subnets(proj)

    # 2. Legacy JS HTML diagrams (network_10_222.html, tar_nvup_network.html, etc.)
    if kind == "legacy_nodes" and isinstance(payload.get("nodes"), list):
        raw_nodes = payload["nodes"]
        nodes = []
        used_ids = set()

        for idx, rn in enumerate(raw_nodes):
            if not isinstance(rn, dict):
                continue
            ip = _extract_primary_ip(rn.get("ip"), idx + 1)
            raw_cat = rn.get("category") or rn.get("cat") or "pc"
            is_vm = bool(rn.get("isVm")) or str(raw_cat).lower() == "vm"
            cat = _normalize_category(raw_cat, is_vm=is_vm)

            nid = str(rn.get("id") or f"h_{idx}")
            if nid in used_ids:
                nid = f"{nid}_{idx}"
            used_ids.add(nid)

            title = str(rn.get("title") or rn.get("name") or ip).strip()
            subtitle = str(rn.get("subtitle") or rn.get("sub") or rn.get("room") or "").strip()
            switch_port = str(rn.get("switchPort") or rn.get("conn") or "").strip()
            os_val = str(rn.get("os") or rn.get("hw") or "—").strip()
            vendor = str(rn.get("vendor") or rn.get("room") or "—").strip()
            mac = str(rn.get("mac") or "—").strip()
            ports = rn.get("ports") or rn.get("tags") or []
            if isinstance(ports, str):
                ports = [p.strip() for p in ports.split(",") if p.strip()]

            creds = []
            for c in rn.get("creds") or []:
                if isinstance(c, dict) and (c.get("user") or c.get("pass")):
                    creds.append({
                        "label": str(c.get("label") or "Доступ"),
                        "user": str(c.get("user") or ""),
                        "pass": str(c.get("pass") or ""),
                    })

            port_lbl = str(rn.get("portLabel") or rn.get("compactPort") or "").strip()
            raw_port = port_lbl.split(" ")[0] if port_lbl else ""
            if raw_port.isdigit():
                raw_port = f"p{raw_port}"

            parent_id = str(rn.get("parentId") or "")
            parent_lt = str(rn.get("parentLinkType") or "")
            if parent_id and not parent_lt:
                if is_vm or cat == "vm":
                    parent_lt = "vm"
                elif not rn.get("sw") or rn.get("tapSide") == "none":
                    parent_lt = "ilo_shared"
                else:
                    parent_lt = "ilo_dedicated"

            nodes.append({
                "id": nid,
                "ip": ip,
                "title": title,
                "subtitle": subtitle[:48],
                "category": cat,
                "isVm": is_vm,
                "mac": mac,
                "vendor": vendor,
                "os": os_val,
                "ports": [str(p) for p in ports],
                "details": str(rn.get("details") or "").strip(),
                "sw": str(rn.get("sw") or ""),
                "portLabel": port_lbl,
                "rawPort": raw_port,
                "linkType": str(rn.get("linkType") or "1g"),
                "switchPort": switch_port or "Импорт из HTML",
                "parentId": parent_id,
                "parentLinkType": parent_lt,
                "vlan": int(rn.get("vlan") or 1),
                "subnet": infer_node_subnet({"ip": ip}),
                "creds": creds,
                "hidden": False,
            })

        switch_nodes = [n for n in nodes if n["category"] == "switch"]
        switches = [
            {"id": n["id"], "ip": n["ip"], "title": n["title"], "subtitle": n["subtitle"], "mac": n["mac"]}
            for n in switch_nodes
        ]
        uplinks = _infer_uplinks_and_parents(nodes, switch_nodes)

        h1 = payload.get("h1") or payload.get("title") or os.path.splitext(os.path.basename(source_filename))[0] or "Импортированная схема"
        badges = payload.get("badges") or []
        domain = next((b for b in badges if "." in b and not re.match(r"^(VLAN|\d+\.)", b, re.I) and " " not in b), "")
        gw_node = next((n for n in nodes if "шлюз" in (n["title"] + " " + n["subtitle"]).lower() or "gate" in n["title"].lower()), None)
        gw = f"{gw_node['title'].split(' ')[0]} (.{gw_node['ip'].split('.')[-1]})" if gw_node else "—"

        proj = {
            "version": 2,
            "meta": {
                "title": h1,
                "subnet": "",
                "domain": domain,
                "gateway": gw,
                "scannedAt": f"Импорт HTML ({os.path.basename(source_filename)})" if source_filename else "Импорт HTML",
                "notes": [],
            },
            "switches": switches,
            "uplinks": uplinks,
            "vlans": {"1": "Default VLAN 1"},
            "switchPorts": {},
            "manualLinks": [],
            "nodes": nodes,
            "extraCreds": [],
        }
        return ensure_project_subnets(proj)

    # 3. Generic HTML table fallback
    if kind == "html_table" and payload.get("tableRows"):
        nodes = []
        seen_ips = set()
        for idx, row in enumerate(payload["tableRows"]):
            joined = " | ".join(row)
            m_ip = re.search(r"\b(\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})\b", joined)
            if not m_ip:
                continue
            ip = m_ip.group(1)
            if ip in seen_ips:
                continue
            seen_ips.add(ip)
            m_mac = re.search(r"\b([0-9A-Fa-f]{2}(?:[:-][0-9A-Fa-f]{2}){5})\b", joined)
            mac = m_mac.group(1).upper().replace("-", ":") if m_mac else "—"
            non_ip = [c for c in row if ip not in c and (not m_mac or m_mac.group(1) not in c) and c]
            title = (non_ip[0].splitlines()[0][:32] if non_ip else f"host-{ip.split('.')[-1]}")
            sub = (non_ip[1].splitlines()[0][:44] if len(non_ip) > 1 else "Импорт из HTML-таблицы")
            nodes.append({
                "id": f"h_{ip.replace('.', '_')}_{idx}",
                "ip": ip,
                "title": title,
                "subtitle": sub,
                "category": "pc",
                "isVm": "vm" in joined.lower(),
                "mac": mac,
                "vendor": "—",
                "os": "—",
                "ports": ["HTML"],
                "details": joined[:240],
                "sw": "",
                "portLabel": "",
                "rawPort": "",
                "linkType": "1g",
                "switchPort": "Импорт из HTML-таблицы",
                "parentId": "",
                "parentLinkType": "",
                "vlan": 1,
                "subnet": infer_node_subnet({"ip": ip}),
                "creds": [],
                "hidden": False,
            })
        if nodes:
            title = payload.get("h1") or payload.get("title") or "Импорт из HTML"
            proj = {
                "version": 2,
                "meta": {"title": title, "subnet": "", "domain": "", "gateway": "—", "scannedAt": "Импорт HTML"},
                "switches": [], "uplinks": [], "vlans": {"1": "Default VLAN 1"},
                "switchPorts": {}, "manualLinks": [], "nodes": nodes, "extraCreds": [],
            }
            return ensure_project_subnets(proj)

    raise ValueError("В HTML-файле не найдены данные схемы сети (DATA, NODES или таблица IP-адресов).")
