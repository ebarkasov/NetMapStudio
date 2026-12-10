"""Windows network interface detection (IPv4, subnet mask, gateway, MAC, VPN/TUN hints)."""

import ipaddress
import re
import subprocess


def _run_cmd(args, timeout=8):
    try:
        res = subprocess.run(
            args,
            capture_output=True,
            timeout=timeout,
            creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
        )
        for enc in ("cp866", "utf-8", "cp1251", "latin-1"):
            try:
                return res.stdout.decode(enc)
            except Exception:
                continue
        return res.stdout.decode("latin-1", errors="replace")
    except Exception:
        return ""


def list_local_interfaces():
    """Parse `ipconfig /all` into a structured list of active IPv4 interfaces."""
    out = _run_cmd(["ipconfig", "/all"])
    adapters = []
    cur = None

    for raw in out.splitlines():
        line = raw.rstrip()
        if not line:
            continue
        if not line.startswith(" ") and line.endswith(":"):
            if cur and cur.get("ip"):
                adapters.append(cur)
            cur = {
                "name": line[:-1].strip(),
                "description": "",
                "mac": "",
                "ip": "",
                "mask": "",
                "cidr": "",
                "gateway": "",
                "dns": [],
                "is_vpn": False,
                "is_virtual": False,
            }
            continue
        if cur is None:
            continue

        # Key : Value
        m = re.match(r"^\s+([^:]+?)\s*(?:\.\s*)+:\s*(.*)$", line)
        if not m:
            # Continuation line (e.g. secondary DNS)
            m_ip = re.match(r"^\s+(\d+\.\d+\.\d+\.\d+)\s*$", line)
            if m_ip and cur.get("_last_key") == "dns":
                cur["dns"].append(m_ip.group(1))
            continue

        key = m.group(1).strip().lower()
        val = m.group(2).strip()
        cur["_last_key"] = ""

        if any(k in key for k in ("описание", "description")):
            cur["description"] = val
            low = (cur["name"] + " " + val).lower()
            if any(x in low for x in ("tun", "tap", "vpn", "wireguard", "xray", "sing-box", "wintun", "openvpn", "tailscale", "zerotier")):
                cur["is_vpn"] = True
            if any(x in low for x in ("hyper-v", "vethernet", "vmware", "virtualbox", "wsl", "loopback", "bluetooth")):
                cur["is_virtual"] = True
        elif any(k in key for k in ("физический адрес", "physical address")):
            if re.match(r"^[0-9A-Fa-f]{2}(?:-[0-9A-Fa-f]{2}){5}$", val):
                cur["mac"] = val.upper().replace("-", ":")
        elif any(k in key for k in ("ipv4", "ip-адрес", "ip address")):
            m_ip = re.search(r"(\d+\.\d+\.\d+\.\d+)", val)
            if m_ip and not cur["ip"]:
                cur["ip"] = m_ip.group(1)
        elif any(k in key for k in ("маска подсети", "subnet mask")):
            m_mask = re.search(r"(\d+\.\d+\.\d+\.\d+)", val)
            if m_mask and not cur["mask"]:
                cur["mask"] = m_mask.group(1)
        elif any(k in key for k in ("основной шлюз", "default gateway")):
            m_gw = re.search(r"(\d+\.\d+\.\d+\.\d+)", val)
            if m_gw and not cur["gateway"]:
                cur["gateway"] = m_gw.group(1)
        elif any(k in key for k in ("dns-сервер", "dns servers")):
            cur["_last_key"] = "dns"
            m_dns = re.search(r"(\d+\.\d+\.\d+\.\d+)", val)
            if m_dns:
                cur["dns"].append(m_dns.group(1))

    if cur and cur.get("ip"):
        adapters.append(cur)

    result = []
    for a in adapters:
        a.pop("_last_key", None)
        if a["ip"].startswith("169.254.") or a["ip"].startswith("127."):
            continue
        if a["ip"] and a["mask"]:
            try:
                net = ipaddress.IPv4Network(f"{a['ip']}/{a['mask']}", strict=False)
                # Cap scan suggestion to /24 if interface has /16 or larger
                if net.prefixlen < 24:
                    scan_net = ipaddress.IPv4Network(f"{a['ip']}/24", strict=False)
                    a["cidr"] = str(scan_net)
                    a["actual_cidr"] = str(net)
                else:
                    a["cidr"] = str(net)
                    a["actual_cidr"] = str(net)
            except Exception:
                a["cidr"] = f"{'.'.join(a['ip'].split('.')[:3])}.0/24"
                a["actual_cidr"] = a["cidr"]
        result.append(a)

    # Sort: physical Ethernet/Wi-Fi first, virtual/VPN last
    def sort_key(a):
        is_eth = "ethernet" in (a["name"] + " " + a["description"]).lower()
        return (1 if a["is_vpn"] else 0, 1 if a["is_virtual"] else 0, 0 if is_eth else 1, a["ip"])

    result.sort(key=sort_key)
    return result
