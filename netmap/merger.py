"""Multi-network project merger: combine two or more scanned subnets (e.g. 10.222.* + 192.168.*) into one unified project."""

import copy
import ipaddress
import re


def infer_node_subnet(node: dict, fallback_subnet: str = "") -> str:
    """Return canonical /24 subnet string for a node (e.g. '10.222.100.0/24' or '192.168.1.0/24')."""
    if node.get("subnet"):
        return str(node["subnet"])
    ip = str(node.get("ip") or "").strip()
    if re.fullmatch(r"\d+\.\d+\.\d+\.\d+", ip):
        try:
            net = ipaddress.IPv4Network(f"{ip}/24", strict=False)
            return str(net)
        except Exception:
            pass
    if fallback_subnet:
        first = re.split(r"[,+;\s]+", str(fallback_subnet).strip())[0]
        if first:
            return first
    return "Прочие"


def ensure_project_subnets(project: dict) -> dict:
    """Tag every node with its subnet and populate meta.subnets list."""
    meta = project.setdefault("meta", {})
    fb = meta.get("subnet", "")
    subnets_seen = []
    for n in project.get("nodes", []):
        sn = infer_node_subnet(n, fb)
        n["subnet"] = sn
        if sn and sn not in subnets_seen:
            subnets_seen.append(sn)
    # Sort subnets numerically by network address
    def _net_key(s):
        try:
            return (0, int(ipaddress.IPv4Network(s, strict=False).network_address))
        except Exception:
            return (1, 0)
    subnets_seen.sort(key=_net_key)
    meta["subnets"] = subnets_seen
    if subnets_seen:
        meta["subnet"] = " + ".join(subnets_seen)
    return project


def merge_projects(base_project: dict, incoming_project: dict) -> dict:
    """
    Merge incoming_project into base_project (non-destructive: returns merged copy + stats).
    Handles:
      - Nodes (deduplicates by IP, merges credentials/notes if same IP, avoids ID collisions)
      - Switches, uplinks, switchPorts, vlans, manualLinks, extraCreds
      - Combined metadata (title, subnet list, domains, gateways)
    """
    merged = copy.deepcopy(base_project)
    inc = copy.deepcopy(incoming_project)

    ensure_project_subnets(merged)
    ensure_project_subnets(inc)

    merged.setdefault("networks", {})
    merged.setdefault("switches", [])
    merged.setdefault("uplinks", [])
    merged.setdefault("vlans", {})
    merged.setdefault("switchPorts", {})
    merged.setdefault("manualLinks", [])
    merged.setdefault("nodes", [])
    merged.setdefault("extraCreds", [])

    existing_by_ip = {n["ip"]: n for n in merged["nodes"] if n.get("ip")}
    existing_ids = {n["id"] for n in merged["nodes"] if n.get("id")}
    id_remap = {}  # old incoming node id -> final node id in merged

    added_count = 0
    updated_count = 0

    for n in inc.get("nodes", []):
        old_id = n["id"]
        ip = n.get("ip", "")
        if ip and ip in existing_by_ip:
            target = existing_by_ip[ip]
            id_remap[old_id] = target["id"]
            # Merge credentials without duplicates
            target.setdefault("creds", [])
            for c in n.get("creds") or []:
                if not any(e["user"] == c["user"] and e["pass"] == c["pass"] and e["label"] == c["label"] for e in target["creds"]):
                    target["creds"].append(c)
            # Enrich missing fields
            if (not target.get("mac") or target["mac"] == "—") and n.get("mac") and n["mac"] != "—":
                target["mac"] = n["mac"]
            if target.get("title", "").startswith("host-") and n.get("title") and not n["title"].startswith("host-"):
                target["title"] = n["title"]
            updated_count += 1
        else:
            new_id = old_id
            if new_id in existing_ids:
                suffix = re.sub(r"[^a-zA-Z0-9]", "_", n.get("subnet", "m"))
                new_id = f"{old_id}_{suffix}"
                idx = 1
                while new_id in existing_ids:
                    new_id = f"{old_id}_{idx}"
                    idx += 1
            id_remap[old_id] = new_id
            existing_ids.add(new_id)
            n["id"] = new_id
            # Clear customPos on incoming nodes if colliding so auto-layout places new segment neatly
            n.pop("customPos", None)
            merged["nodes"].append(n)
            if ip:
                existing_by_ip[ip] = n
            added_count += 1

    # Remap sw / parentId references for newly added nodes
    for n in merged["nodes"]:
        if n.get("sw") in id_remap:
            n["sw"] = id_remap[n["sw"]]
        if n.get("parentId") in id_remap:
            n["parentId"] = id_remap[n["parentId"]]

    # Merge switches
    sw_ids = {s["id"] for s in merged["switches"]}
    for s in inc.get("switches", []):
        sid = id_remap.get(s["id"], s["id"])
        if sid not in sw_ids:
            s_copy = dict(s)
            s_copy["id"] = sid
            merged["switches"].append(s_copy)
            sw_ids.add(sid)

    # Merge uplinks
    existing_up = {tuple(sorted([u.get("fromSw", ""), u.get("toSw", "")])) for u in merged["uplinks"]}
    for u in inc.get("uplinks", []):
        a = id_remap.get(u.get("fromSw", ""), u.get("fromSw", ""))
        b = id_remap.get(u.get("toSw", ""), u.get("toSw", ""))
        pair = tuple(sorted([a, b]))
        if a and b and a != b and pair not in existing_up:
            u_copy = dict(u)
            u_copy["fromSw"] = a
            u_copy["toSw"] = b
            merged["uplinks"].append(u_copy)
            existing_up.add(pair)

    # Merge switchPorts
    for sid_old, plist in (inc.get("switchPorts") or {}).items():
        sid_new = id_remap.get(sid_old, sid_old)
        if sid_new not in merged["switchPorts"]:
            remapped_list = []
            for p in plist:
                p_copy = dict(p)
                p_copy["attached"] = [
                    dict(a, id=id_remap.get(a.get("id", ""), a.get("id", "")))
                    for a in (p.get("attached") or [])
                ]
                remapped_list.append(p_copy)
            merged["switchPorts"][sid_new] = remapped_list

    # Merge network metadata (custom names, gateways, descriptions)
    for net_cidr, net_meta in (inc.get("networks") or {}).items():
        if isinstance(net_meta, dict):
            cur_meta = merged["networks"].setdefault(net_cidr, dict(net_meta))
            if not cur_meta.get("name") and net_meta.get("name"):
                cur_meta["name"] = net_meta["name"]
            if not cur_meta.get("gateway") and net_meta.get("gateway"):
                cur_meta["gateway"] = net_meta["gateway"]
            if not cur_meta.get("domain") and net_meta.get("domain"):
                cur_meta["domain"] = net_meta["domain"]

    # Merge VLANs
    for vid, vname in (inc.get("vlans") or {}).items():
        merged["vlans"].setdefault(str(vid), vname)

    # Merge manualLinks
    ml_ids = {ml.get("id") for ml in merged["manualLinks"]}
    for ml in inc.get("manualLinks") or []:
        ml_copy = dict(ml)
        ml_copy["fromId"] = id_remap.get(ml.get("fromId", ""), ml.get("fromId", ""))
        ml_copy["toId"] = id_remap.get(ml.get("toId", ""), ml.get("toId", ""))
        if ml_copy.get("id") in ml_ids:
            ml_copy["id"] = f"{ml_copy['id']}_m"
        merged["manualLinks"].append(ml_copy)

    # Refresh subnets & metadata
    ensure_project_subnets(merged)
    m_meta = merged["meta"]
    i_meta = inc.get("meta") or {}

    if len(m_meta.get("subnets", [])) >= 2:
        short_nets = [re.sub(r"\.0/24$", ".*", s) for s in m_meta["subnets"]]
        m_meta["title"] = f"Объединённая сеть ({' + '.join(short_nets)})"

    # Merge domains & gateways cleanly
    doms = [d.strip() for d in (m_meta.get("domain", ""), i_meta.get("domain", "")) if d and d.strip()]
    uniq_doms = []
    for d in doms:
        for part in d.split(","):
            p = part.strip()
            if p and p not in uniq_doms:
                uniq_doms.append(p)
    m_meta["domain"] = ", ".join(uniq_doms)

    gws = [g.strip() for g in (m_meta.get("gateway", ""), i_meta.get("gateway", "")) if g and g.strip() and g.strip() != "—"]
    uniq_gws = []
    for g in gws:
        for part in g.split(" / "):
            p = part.strip()
            if p and p not in uniq_gws:
                uniq_gws.append(p)
    m_meta["gateway"] = " / ".join(uniq_gws) if uniq_gws else "—"

    return {
        "project": merged,
        "added": added_count,
        "updated": updated_count,
        "subnets": m_meta.get("subnets", []),
    }
