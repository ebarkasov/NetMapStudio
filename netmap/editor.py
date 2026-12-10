"""Full node & network editing engine for NetMap Studio by Barkasov.

Provides safe, normalized mutations for:
- Networks / Subnets (create, rename, CIDR rebase with automatic IP migration, merge/delete)
- Nodes (permanent delete with referential cleanup, duplicate with next free IP, bulk edit)
- Switches, Uplinks, VLANs, switchPorts synchronization
"""

import copy
import ipaddress
import re
import time

from .merger import ensure_project_subnets, infer_node_subnet


def create_empty_project(title: str = "Новая схема сети", subnet: str = "192.168.1.0/24", domain: str = "", gateway: str = "—") -> dict:
    """Create a fresh, valid empty project structure ready for manual topology design."""
    cidr = (subnet or "192.168.1.0/24").strip()
    proj = {
        "version": 2,
        "meta": {
            "title": (title or "Новая схема сети").strip(),
            "subnet": cidr,
            "subnets": [cidr] if cidr else [],
            "domain": (domain or "").strip(),
            "gateway": (gateway or "—").strip(),
            "scannedAt": "Создано вручную",
            "scanSeconds": 0,
        },
        "networks": {
            cidr: {
                "cidr": cidr,
                "name": "",
                "gateway": (gateway or "").strip() if gateway and gateway != "—" else "",
                "domain": (domain or "").strip(),
                "vlan": 1,
                "description": "",
            }
        } if cidr else {},
        "switches": [],
        "uplinks": [],
        "vlans": {"1": "VLAN 1"},
        "switchPorts": {},
        "manualLinks": [],
        "nodes": [],
        "extraCreds": [],
    }
    return normalize_project_state(proj)


def _norm_cidr(raw: str) -> str:
    s = (raw or "").strip()
    if not s:
        return ""
    if "/" not in s and re.fullmatch(r"\d+\.\d+\.\d+\.\d+", s):
        s = f"{s}/24"
    try:
        return str(ipaddress.IPv4Network(s, strict=False))
    except Exception:
        return s


def normalize_project_state(project: dict) -> dict:
    """Keep nodes, networks, switches, uplinks, manualLinks, vlans, and switchPorts mutually consistent."""
    if not isinstance(project, dict):
        return create_empty_project()

    project.setdefault("version", 2)
    project.setdefault("meta", {})
    project.setdefault("networks", {})
    project.setdefault("switches", [])
    project.setdefault("uplinks", [])
    project.setdefault("vlans", {"1": "VLAN 1"})
    project.setdefault("switchPorts", {})
    project.setdefault("manualLinks", [])
    project.setdefault("nodes", [])
    project.setdefault("extraCreds", [])

    nodes = project["nodes"]
    by_id = {n["id"]: n for n in nodes if n.get("id")}
    sw_ids = {n["id"] for n in nodes if n.get("category") == "switch"}

    # Clean up node references & ensure required fields
    for n in nodes:
        n.setdefault("title", n.get("ip", "node"))
        n.setdefault("subtitle", "")
        n.setdefault("category", "pc")
        n.setdefault("mac", "—")
        n.setdefault("vendor", "")
        n.setdefault("os", "—")
        n.setdefault("ports", [])
        n.setdefault("details", "")
        n.setdefault("creds", [])
        n.setdefault("hidden", False)
        n["isVm"] = bool(n.get("isVm")) or n.get("category") == "vm"
        try:
            n["vlan"] = int(n.get("vlan") or 1)
        except Exception:
            n["vlan"] = 1

        # Clear broken sw / parent references
        if n.get("sw") and n["sw"] not in sw_ids:
            n["sw"] = ""
        if n.get("parentId") and (n["parentId"] not in by_id or n["parentId"] == n["id"]):
            n["parentId"] = ""
            n["parentLinkType"] = ""
        if n.get("category") == "switch":
            n["sw"] = ""

        # Keep VLAN registry populated
        vkey = str(n["vlan"])
        if vkey not in project["vlans"]:
            project["vlans"][vkey] = f"VLAN {vkey}"

        # Ensure subnet tag
        n["subnet"] = infer_node_subnet(n, project["meta"].get("subnet", ""))

    # Sync switches summary list from switch nodes
    project["switches"] = [
        {
            "id": n["id"],
            "ip": n.get("ip", ""),
            "title": n.get("title", ""),
            "subtitle": n.get("subtitle", ""),
            "mac": n.get("mac", "—"),
        }
        for n in nodes
        if n.get("category") == "switch"
    ]

    # Clean dangling uplinks (both endpoints must exist and be switches)
    valid_uplinks = []
    seen_up = set()
    for u in project.get("uplinks") or []:
        a = u.get("fromSw", "")
        b = u.get("toSw", "")
        if a in sw_ids and b in sw_ids and a != b:
            key = (min(a, b), max(a, b), u.get("fromPort", ""), u.get("toPort", ""))
            if key not in seen_up:
                seen_up.add(key)
                valid_uplinks.append({
                    "fromSw": a,
                    "toSw": b,
                    "fromPort": str(u.get("fromPort") or "p1").strip(),
                    "toPort": str(u.get("toPort") or "p1").strip(),
                    "speedMbps": int(u.get("speedMbps") or 1000),
                    "via": str(u.get("via") or "manual").strip(),
                })
    project["uplinks"] = valid_uplinks

    # Clean dangling manualLinks
    project["manualLinks"] = [
        ml for ml in (project.get("manualLinks") or [])
        if ml.get("fromId") in by_id and ml.get("toId") in by_id and ml.get("fromId") != ml.get("toId")
    ]

    # Sync switchPorts attached hosts for existing SNMP switch port tables
    clean_sp = {}
    for sid, plist in (project.get("switchPorts") or {}).items():
        if sid not in sw_ids:
            continue
        updated_ports = []
        for p in plist:
            p_copy = dict(p)
            pname = p_copy.get("portName", "")
            attached_nodes = [
                {"id": n["id"], "ip": n.get("ip", ""), "title": n.get("title", "")}
                for n in nodes
                if not n.get("hidden") and n.get("sw") == sid and (n.get("rawPort") or "").lower() == pname.lower()
            ]
            is_up = any(
                (u["fromSw"] == sid and u["fromPort"].lower() == pname.lower())
                or (u["toSw"] == sid and u["toPort"].lower() == pname.lower())
                for u in valid_uplinks
            )
            p_copy["attached"] = attached_nodes
            p_copy["isUplink"] = is_up
            if attached_nodes or is_up:
                p_copy["operUp"] = True
            updated_ports.append(p_copy)
        clean_sp[sid] = updated_ports
    project["switchPorts"] = clean_sp

    # Ensure networks dict includes all subnets from nodes AND preserves manually added networks
    nets = project.get("networks")
    if not isinstance(nets, dict):
        nets = {}
        project["networks"] = nets

    ensure_project_subnets(project)
    all_subnets = list(project["meta"].get("subnets") or [])
    for k in list(nets.keys()):
        if k and k not in all_subnets:
            all_subnets.append(k)

    def _net_key(s):
        try:
            return (0, int(ipaddress.IPv4Network(s, strict=False).network_address))
        except Exception:
            return (1, 0)

    all_subnets.sort(key=_net_key)
    for sn in all_subnets:
        nets.setdefault(sn, {
            "cidr": sn,
            "name": "",
            "gateway": "",
            "domain": "",
            "vlan": 1,
            "description": "",
        })
        nets[sn]["cidr"] = sn

    project["meta"]["subnets"] = all_subnets
    if all_subnets:
        project["meta"]["subnet"] = " + ".join(all_subnets)

    return project


def _rebase_ip_to_network(ip_str: str, old_cidr: str, new_cidr: str, used_ips: set) -> str:
    """Translate an IP address from old_cidr into new_cidr keeping the host offset (e.g. 192.168.1.25 -> 192.168.50.25)."""
    try:
        ip_obj = ipaddress.IPv4Address(ip_str)
        old_net = ipaddress.IPv4Network(old_cidr, strict=False)
        new_net = ipaddress.IPv4Network(new_cidr, strict=False)
        if ip_obj in old_net:
            host_offset = int(ip_obj) - int(old_net.network_address)
        else:
            host_offset = int(ip_str.split(".")[-1])
        max_host = max(1, new_net.num_addresses - 2)
        if 1 <= host_offset <= max_host:
            cand = str(ipaddress.IPv4Address(int(new_net.network_address) + host_offset))
            if cand not in used_ips:
                return cand
        # Fallback: first free host in new_net
        for h in new_net.hosts():
            hs = str(h)
            if hs not in used_ips:
                return hs
    except Exception:
        pass
    return ip_str


def upsert_network(
    project: dict,
    old_cidr: str = "",
    new_cidr: str = "",
    name: str = "",
    gateway: str = "",
    domain: str = "",
    vlan: int = 1,
    description: str = "",
    rebase_ips: bool = True,
    create_switch: bool = False,
) -> dict:
    """Create a new network or edit/rename/rebase an existing network in-place (returns updated project + stats)."""
    proj = copy.deepcopy(project)
    normalize_project_state(proj)

    target_cidr = _norm_cidr(new_cidr or old_cidr)
    if not target_cidr:
        raise ValueError("Укажите подсеть (например 192.168.1.0/24)")

    old_clean = (old_cidr or "").strip()
    nets = proj.setdefault("networks", {})
    moved_nodes = 0
    rebased_ips = 0

    if old_clean and old_clean != target_cidr:
        # Collect IPs outside old_clean to prevent collisions
        used_ips = {n.get("ip", "") for n in proj["nodes"] if infer_node_subnet(n) != old_clean}
        for n in proj["nodes"]:
            if infer_node_subnet(n) == old_clean:
                n["subnet"] = target_cidr
                moved_nodes += 1
                if rebase_ips and re.fullmatch(r"\d+\.\d+\.\d+\.\d+", str(n.get("ip", ""))):
                    new_ip = _rebase_ip_to_network(n["ip"], old_clean, target_cidr, used_ips)
                    if new_ip != n["ip"]:
                        n["ip"] = new_ip
                        rebased_ips += 1
                    used_ips.add(n["ip"])
        nets.pop(old_clean, None)

    nets[target_cidr] = {
        "cidr": target_cidr,
        "name": (name or "").strip(),
        "gateway": (gateway or "").strip(),
        "domain": (domain or "").strip(),
        "vlan": int(vlan or 1),
        "description": (description or "").strip(),
    }

    # Optionally create a starter switch for a brand-new network
    created_sw = None
    if create_switch and not any(n.get("category") == "switch" and infer_node_subnet(n) == target_cidr for n in proj["nodes"]):
        used_ips = {n.get("ip", "") for n in proj["nodes"]}
        sw_ip = ""
        try:
            net_obj = ipaddress.IPv4Network(target_cidr, strict=False)
            for cand_host in (1, 2, 254, 10, 100):
                if cand_host < net_obj.num_addresses - 1:
                    c = str(ipaddress.IPv4Address(int(net_obj.network_address) + cand_host))
                    if c not in used_ips:
                        sw_ip = c
                        break
            if not sw_ip:
                for h in net_obj.hosts():
                    if str(h) not in used_ips:
                        sw_ip = str(h)
                        break
        except Exception:
            sw_ip = f"{target_cidr.split('/')[0]}"

        slug = re.sub(r"[^a-zA-Z0-9]", "_", sw_ip)
        sw_id = f"sw_{slug}_{int(time.time() * 1000) % 10000}"
        sw_title = (name or "").strip() or f"sw-{sw_ip.split('.')[-1]}"
        created_sw = {
            "id": sw_id,
            "ip": sw_ip,
            "subnet": target_cidr,
            "title": sw_title,
            "subtitle": "Коммутатор (вручную)",
            "category": "switch",
            "isVm": False,
            "mac": "—",
            "vendor": "Вручную",
            "os": "—",
            "ports": ["Вручную"],
            "details": f"Коммутатор сегмента {target_cidr}.",
            "sw": "",
            "portLabel": "",
            "rawPort": "",
            "linkType": "1g",
            "switchPort": "Ядро сегмента",
            "parentId": "",
            "parentLinkType": "",
            "vlan": int(vlan or 1),
            "creds": [],
            "hidden": False,
        }
        proj["nodes"].append(created_sw)

    normalize_project_state(proj)
    return {
        "project": proj,
        "cidr": target_cidr,
        "movedNodes": moved_nodes,
        "rebasedIps": rebased_ips,
        "createdSwitchId": created_sw["id"] if created_sw else None,
    }


def delete_network(project: dict, cidr: str, mode: str = "delete_nodes", target_cidr: str = "") -> dict:
    """Delete a network from the project: either delete all its nodes or move them to target_cidr."""
    proj = copy.deepcopy(project)
    normalize_project_state(proj)

    clean_cidr = (cidr or "").strip()
    if not clean_cidr:
        raise ValueError("Не указана сеть для удаления")

    affected_ids = [n["id"] for n in proj["nodes"] if infer_node_subnet(n) == clean_cidr]

    if mode == "move_nodes":
        dst = _norm_cidr(target_cidr)
        if not dst or dst == clean_cidr:
            raise ValueError("Выберите другую целевую сеть для переноса узлов")
        for n in proj["nodes"]:
            if n["id"] in affected_ids:
                n["subnet"] = dst
        proj["networks"].pop(clean_cidr, None)
        normalize_project_state(proj)
        return {"project": proj, "affected": len(affected_ids), "mode": "move_nodes", "targetCidr": dst}

    # mode == "delete_nodes"
    proj["nodes"] = [n for n in proj["nodes"] if n["id"] not in set(affected_ids)]
    proj["networks"].pop(clean_cidr, None)
    normalize_project_state(proj)
    return {"project": proj, "affected": len(affected_ids), "mode": "delete_nodes"}


def delete_nodes(project: dict, node_ids: list) -> dict:
    """Permanently delete one or more nodes and clean up all dependent references."""
    proj = copy.deepcopy(project)
    drop = set(node_ids or [])
    before = len(proj.get("nodes", []))
    proj["nodes"] = [n for n in proj.get("nodes", []) if n.get("id") not in drop]
    removed = before - len(proj["nodes"])
    normalize_project_state(proj)
    return {"project": proj, "removed": removed}


def _next_free_ip(base_ip: str, used_ips: set) -> str:
    try:
        ip_obj = ipaddress.IPv4Address(base_ip)
        net = ipaddress.IPv4Network(f"{base_ip}/24", strict=False)
        start = int(ip_obj) + 1
        end = int(net.broadcast_address)
        for cur in range(start, end):
            cand = str(ipaddress.IPv4Address(cur))
            if cand not in used_ips:
                return cand
        for h in net.hosts():
            hs = str(h)
            if hs not in used_ips:
                return hs
    except Exception:
        pass
    return base_ip


def duplicate_node(project: dict, node_id: str) -> dict:
    """Clone a node with the next free IP in its subnet and a unique ID."""
    proj = copy.deepcopy(project)
    src = next((n for n in proj.get("nodes", []) if n.get("id") == node_id), None)
    if not src:
        raise ValueError("Узел не найден")

    used_ips = {n.get("ip", "") for n in proj["nodes"]}
    used_ids = {n.get("id", "") for n in proj["nodes"]}

    clone = copy.deepcopy(src)
    new_ip = _next_free_ip(src.get("ip", ""), used_ips)
    clone["ip"] = new_ip
    clone["subnet"] = infer_node_subnet(clone, src.get("subnet", ""))

    # Clean unique ID
    prefix = "sw_" if clone.get("category") == "switch" else "h_"
    base_id = f"{prefix}{re.sub(r'[^a-zA-Z0-9]', '_', new_ip)}"
    new_id = base_id
    idx = 2
    while new_id in used_ids:
        new_id = f"{base_id}_{idx}"
        idx += 1
    clone["id"] = new_id

    # Increment trailing number in title if present (e.g. ws01 -> ws02), else append " (копия)"
    m = re.match(r"^(.*?)(\d+)$", clone.get("title", "").strip())
    if m:
        num_str = m.group(2)
        next_num = str(int(num_str) + 1).zfill(len(num_str))
        clone["title"] = f"{m.group(1)}{next_num}"
    else:
        clone["title"] = f"{clone.get('title', 'node')} (копия)"

    # Avoid exact port/MAC collision on clone
    if clone.get("mac") and clone["mac"] != "—":
        clone["mac"] = "—"
    if isinstance(clone.get("customPos"), dict):
        clone["customPos"] = {
            "x": clone["customPos"].get("x", 40) + 28,
            "y": clone["customPos"].get("y", 40) + 28,
        }

    proj["nodes"].append(clone)
    normalize_project_state(proj)
    return {"project": proj, "node": clone}


def bulk_update_nodes(project: dict, node_ids: list, patch: dict) -> dict:
    """Apply batch updates to a set of nodes (subnet + optional IP rebase, category, switch, vlan, linkType, cred)."""
    proj = copy.deepcopy(project)
    targets = set(node_ids or [])
    if not targets:
        return {"project": proj, "updated": 0}

    used_ips = {n.get("ip", "") for n in proj.get("nodes", []) if n.get("id") not in targets}
    sw_by_id = {n["id"]: n for n in proj.get("nodes", []) if n.get("category") == "switch"}

    new_subnet = _norm_cidr(patch.get("subnet", "")) if patch.get("subnet") else ""
    rebase_ips = bool(patch.get("rebaseIps", False))
    new_cat = patch.get("category") or ""
    new_sw = patch.get("sw")  # None means unchanged; "" means clear switch
    new_vlan = patch.get("vlan")
    new_link = patch.get("linkType") or ""
    add_cred = patch.get("addCred")  # optional {label, user, pass}

    updated = 0
    for n in proj.get("nodes", []):
        if n.get("id") not in targets:
            continue
        old_sub = infer_node_subnet(n)
        if new_subnet:
            n["subnet"] = new_subnet
            if rebase_ips and old_sub != new_subnet and re.fullmatch(r"\d+\.\d+\.\d+\.\d+", str(n.get("ip", ""))):
                n["ip"] = _rebase_ip_to_network(n["ip"], old_sub, new_subnet, used_ips)
            used_ips.add(n.get("ip", ""))
        if new_cat:
            n["category"] = new_cat
            n["isVm"] = (new_cat == "vm") or (bool(n.get("isVm")) and new_cat not in ("switch", "pc"))
        if new_sw is not None and n.get("category") != "switch":
            n["sw"] = new_sw
            if new_sw and new_sw in sw_by_id:
                n["switchPort"] = f"{sw_by_id[new_sw]['title']} · {n.get('portLabel') or n.get('rawPort') or 'порт'}"
            elif not new_sw:
                n["switchPort"] = "L3 / Без коммутатора"
        if new_vlan is not None and str(new_vlan).strip() != "":
            try:
                n["vlan"] = int(new_vlan)
            except Exception:
                pass
        if new_link:
            n["linkType"] = new_link
        if isinstance(add_cred, dict) and (add_cred.get("user") or add_cred.get("pass")):
            n.setdefault("creds", [])
            entry = {
                "label": (add_cred.get("label") or "Доступ").strip(),
                "user": (add_cred.get("user") or "").strip(),
                "pass": str(add_cred.get("pass") or ""),
            }
            if not any(e.get("user") == entry["user"] and e.get("pass") == entry["pass"] and e.get("label") == entry["label"] for e in n["creds"]):
                n["creds"].append(entry)
        updated += 1

    normalize_project_state(proj)
    return {"project": proj, "updated": updated}
