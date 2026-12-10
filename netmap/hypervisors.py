"""Pure-Python Proxmox VE REST API & VMware ESXi SOAP API hypervisor enrichment."""

import json
import re
import ssl
import urllib.parse
import urllib.request
import xml.etree.ElementTree as ET


def _tls_ctx():
    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    return ctx


def fetch_proxmox_vms(host_ip: str, username: str, password: str, port: int = 8006, timeout: float = 6.0):
    """Query Proxmox VE API for all QEMU VMs and LXC containers (including stopped ones)."""
    user_full = username if "@" in username else f"{username}@pam"
    base = f"https://{host_ip}:{port}/api2/json"
    ctx = _tls_ctx()

    # 1. Authenticate ticket
    form = urllib.parse.urlencode({"username": user_full, "password": password}).encode("utf-8")
    req = urllib.request.Request(f"{base}/access/ticket", data=form, method="POST")
    with urllib.request.urlopen(req, context=ctx, timeout=timeout) as resp:
        auth_data = json.loads(resp.read().decode("utf-8"))["data"]
    ticket = auth_data["ticket"]
    headers = {"Cookie": f"PVEAuthCookie={ticket}"}

    def api_get(path):
        r = urllib.request.Request(f"{base}{path}", headers=headers)
        with urllib.request.urlopen(r, context=ctx, timeout=timeout) as rp:
            return json.loads(rp.read().decode("utf-8")).get("data")

    resources = api_get("/cluster/resources?type=vm") or []
    vms = []
    for item in resources:
        vmid = item.get("vmid")
        node = item.get("node", "")
        vtype = item.get("type", "qemu")  # qemu | lxc
        name = item.get("name") or f"vm-{vmid}"
        status = item.get("status", "unknown")
        cpus = item.get("maxcpu", 0)
        ram_gb = round((item.get("maxmem", 0) or 0) / (1024 ** 3), 1)
        disk_gb = round((item.get("maxdisk", 0) or 0) / (1024 ** 3), 1)

        macs = []
        ips = []
        try:
            cfg = api_get(f"/nodes/{node}/{vtype}/{vmid}/config") or {}
            for k, v in cfg.items():
                if k.startswith("net") and isinstance(v, str):
                    m_mac = re.search(r"([0-9A-Fa-f]{2}(?::[0-9A-Fa-f]{2}){5})", v)
                    if m_mac:
                        macs.append(m_mac.group(1).upper())
                    m_ip = re.search(r"ip=(\d+\.\d+\.\d+\.\d+)", v)
                    if m_ip:
                        ips.append(m_ip.group(1))
        except Exception:
            pass

        # Optional QEMU guest agent IP lookup
        if vtype == "qemu" and status == "running" and not ips:
            try:
                ga = api_get(f"/nodes/{node}/qemu/{vmid}/agent/network-get-interfaces") or {}
                for iface in ga.get("result", []):
                    for addr in iface.get("ip-addresses", []):
                        ip_val = addr.get("ip-address", "")
                        if addr.get("ip-address-type") == "ipv4" and not ip_val.startswith("127."):
                            ips.append(ip_val)
            except Exception:
                pass

        vms.append({
            "vmid": vmid,
            "type": vtype.upper(),
            "name": name,
            "status": status,
            "cpus": cpus,
            "ramGb": ram_gb,
            "diskGb": disk_gb,
            "macs": macs,
            "ips": ips,
            "hypervisor": "Proxmox VE",
        })

    return vms


def fetch_esxi_vms(host_ip: str, username: str, password: str, timeout: float = 8.0):
    """Query VMware ESXi SOAP /sdk API (pure stdlib) for all registered VMs."""
    url = f"https://{host_ip}/sdk"
    ctx = _tls_ctx()
    cookie_jar = {}

    def soap_call(body_xml: str):
        envelope = (
            '<?xml version="1.0" encoding="UTF-8"?>'
            '<soapenv:Envelope xmlns:soapenv="http://schemas.xmlsoap.org/soap/envelope/" xmlns:vim="urn:vim25">'
            f"<soapenv:Body>{body_xml}</soapenv:Body></soapenv:Envelope>"
        ).encode("utf-8")
        headers = {"Content-Type": "text/xml; charset=utf-8", "SOAPAction": '"urn:vim25/6.7"'}
        if cookie_jar.get("cookie"):
            headers["Cookie"] = cookie_jar["cookie"]
        req = urllib.request.Request(url, data=envelope, headers=headers, method="POST")
        with urllib.request.urlopen(req, context=ctx, timeout=timeout) as resp:
            sc = resp.headers.get("Set-Cookie")
            if sc:
                cookie_jar["cookie"] = sc.split(";")[0]
            return ET.fromstring(resp.read())

    def find_text(root, suffix):
        for el in root.iter():
            if el.tag.endswith(suffix) and el.text:
                return el.text.strip()
        return ""

    # 1. RetrieveServiceContent
    sc_xml = soap_call('<vim:RetrieveServiceContent><vim:_this type="ServiceInstance">ServiceInstance</vim:_this></vim:RetrieveServiceContent>')
    sess_mgr = find_text(sc_xml, "sessionManager") or "ha-sessionmgr"
    prop_coll = find_text(sc_xml, "propertyCollector") or "ha-property-collector"
    view_mgr = find_text(sc_xml, "viewManager") or "ViewManager"
    root_folder = find_text(sc_xml, "rootFolder") or "ha-folder-root"

    # 2. Login
    u_esc = username.replace("&", "&amp;").replace("<", "&lt;")
    p_esc = password.replace("&", "&amp;").replace("<", "&lt;")
    soap_call(
        f'<vim:Login><vim:_this type="SessionManager">{sess_mgr}</vim:_this>'
        f"<vim:userName>{u_esc}</vim:userName><vim:password>{p_esc}</vim:password></vim:Login>"
    )

    # 3. CreateContainerView for VirtualMachine
    cv_xml = soap_call(
        f'<vim:CreateContainerView><vim:_this type="ViewManager">{view_mgr}</vim:_this>'
        f'<vim:container type="Folder">{root_folder}</vim:container>'
        "<vim:type>VirtualMachine</vim:type><vim:recursive>true</vim:recursive></vim:CreateContainerView>"
    )
    view_ref = find_text(cv_xml, "returnval")

    # 4. RetrieveProperties for summary & guest
    props_xml = soap_call(
        f'<vim:RetrieveProperties><vim:_this type="PropertyCollector">{prop_coll}</vim:_this>'
        "<vim:specSet>"
        "<vim:propSet><vim:type>VirtualMachine</vim:type>"
        "<vim:pathSet>name</vim:pathSet>"
        "<vim:pathSet>summary.runtime.powerState</vim:pathSet>"
        "<vim:pathSet>summary.config.numCpu</vim:pathSet>"
        "<vim:pathSet>summary.config.memorySizeMB</vim:pathSet>"
        "<vim:pathSet>summary.config.guestFullName</vim:pathSet>"
        "<vim:pathSet>guest.ipAddress</vim:pathSet>"
        "<vim:pathSet>guest.net</vim:pathSet>"
        "</vim:propSet>"
        f'<vim:objectSet><vim:obj type="ContainerView">{view_ref}</vim:obj><vim:skip>true</vim:skip>'
        "<vim:selectSet xsi:type=\"vim:TraversalSpec\" xmlns:xsi=\"http://www.w3.org/2001/XMLSchema-instance\">"
        "<vim:name>visitVMs</vim:name><vim:type>ContainerView</vim:type><vim:path>view</vim:path><vim:skip>false</vim:skip>"
        "</vim:selectSet></vim:objectSet>"
        "</vim:specSet></vim:RetrieveProperties>"
    )

    vms = []
    for ret in props_xml.iter():
        if not ret.tag.endswith("returnval"):
            continue
        p = {}
        macs = []
        ips = []
        for ps in ret:
            if not ps.tag.endswith("propSet"):
                continue
            pname = find_text(ps, "name")
            pval_el = next((c for c in ps if c.tag.endswith("val")), None)
            if pval_el is None:
                continue
            if pname == "guest.net":
                for sub in pval_el.iter():
                    if sub.tag.endswith("macAddress") and sub.text:
                        macs.append(sub.text.strip().upper())
                    elif sub.tag.endswith("ipAddress") and sub.text and "." in sub.text:
                        if not sub.text.startswith("127."):
                            ips.append(sub.text.strip())
            else:
                p[pname] = (pval_el.text or "").strip()

        if p.get("name"):
            if p.get("guest.ipAddress") and p["guest.ipAddress"] not in ips:
                ips.insert(0, p["guest.ipAddress"])
            ram_mb = int(p.get("summary.config.memorySizeMB") or 0)
            pstate = p.get("summary.runtime.powerState", "unknown")
            vms.append({
                "vmid": "",
                "type": "ESXi",
                "name": p["name"],
                "status": "running" if pstate == "poweredOn" else "stopped",
                "cpus": int(p.get("summary.config.numCpu") or 0),
                "ramGb": round(ram_mb / 1024.0, 1),
                "diskGb": 0,
                "guestOs": p.get("summary.config.guestFullName", ""),
                "macs": macs,
                "ips": ips,
                "hypervisor": "VMware ESXi",
            })

    try:
        soap_call(f'<vim:Logout><vim:_this type="SessionManager">{sess_mgr}</vim:_this></vim:Logout>')
    except Exception:
        pass
    return vms


def enrich_project_with_hypervisor(project: dict, hv_ip: str, hv_type: str, username: str, password: str, port: int = 8006):
    """Fetch VMs from Proxmox or ESXi and merge them into project (enriching existing VMs + adding stopped ones)."""
    if hv_type == "proxmox":
        vms = fetch_proxmox_vms(hv_ip, username, password, port=port)
    else:
        vms = fetch_esxi_vms(hv_ip, username, password)

    nodes = project.get("nodes", [])
    hv_node = next((n for n in nodes if n["ip"] == hv_ip), None)
    hv_id = hv_node["id"] if hv_node else ""
    hv_sw = hv_node.get("sw", "") if hv_node else ""

    by_mac = {n.get("mac", "").upper(): n for n in nodes if n.get("mac") and n["mac"] != "—"}
    by_ip = {n["ip"]: n for n in nodes}

    matched = 0
    added = 0

    for vm in vms:
        target = None
        for m in vm["macs"]:
            if m in by_mac:
                target = by_mac[m]
                break
        if not target:
            for ip in vm["ips"]:
                if ip in by_ip:
                    target = by_ip[ip]
                    break

        spec_str = f"{vm['cpus']} vCPU · {vm['ramGb']} ГБ RAM" + (f" · {vm['diskGb']} ГБ" if vm.get("diskGb") else "")
        state_tag = "ON" if vm["status"] == "running" else "OFF"
        vmid_tag = f"VMID {vm['vmid']} · " if vm.get("vmid") else ""

        if target:
            target["isVm"] = True
            target["category"] = "vm"
            if target["title"].startswith("host-") or target["title"].lower() in ("vmasmm", "atsim"):
                target["title"] = vm["name"]
            target["subtitle"] = f"{vmid_tag}{spec_str} [{state_tag}]"[:48]
            if vm.get("guestOs"):
                target["os"] = vm["guestOs"]
            if hv_id:
                target["parentId"] = hv_id
                target["parentLinkType"] = "vm"
                target["sw"] = hv_sw
            info_line = f"[{vm['hypervisor']} API] {vm['name']} ({vmid_tag}{spec_str}, статус: {vm['status']})."
            if info_line not in (target.get("details") or ""):
                target["details"] = f"{target.get('details', '')} {info_line}".strip()
            matched += 1
        else:
            # Add offline / un-scanned VM onto the hypervisor stack!
            vm_ip = vm["ips"][0] if vm["ips"] else f"VM-{vm.get('vmid') or (added + 1)}"
            vm_mac = vm["macs"][0] if vm["macs"] else "—"
            new_id = f"vm_{hv_ip.replace('.', '_')}_{vm.get('vmid') or added}_{len(nodes)}"
            nodes.append({
                "id": new_id,
                "ip": vm_ip,
                "title": vm["name"],
                "subtitle": f"{vmid_tag}{spec_str} [{state_tag}]"[:48],
                "category": "vm",
                "isVm": True,
                "mac": vm_mac,
                "vendor": vm["hypervisor"],
                "os": vm.get("guestOs") or f"{vm['type']} ({vm['status']})",
                "ports": [f"API: {vm['status']}"],
                "details": f"Получено через {vm['hypervisor']} API ({hv_ip}). {vmid_tag}{spec_str}, статус: {vm['status']}.",
                "sw": hv_sw,
                "portLabel": "",
                "rawPort": "",
                "linkType": "1g",
                "switchPort": f"ВМ на {hv_node['title'] if hv_node else hv_ip} ({hv_ip})",
                "parentId": hv_id,
                "parentLinkType": "vm",
                "vlan": hv_node.get("vlan", 1) if hv_node else 1,
                "creds": [],
                "hidden": False,
                "vmSpecs": {"cpus": vm["cpus"], "ramGb": vm["ramGb"], "diskGb": vm.get("diskGb", 0), "status": vm["status"], "vmid": vm.get("vmid")},
            })
            added += 1

    return {"total": len(vms), "matched": matched, "added": added}
