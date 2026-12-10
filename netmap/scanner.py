"""L2/L3 Network Scanner: ARP-verified host discovery, TCP/HTTP/TLS/SSH/NetBIOS/DNS fingerprinting, SNMP L2 topology."""

import concurrent.futures
import ipaddress
import re
import socket
import ssl
import struct
import subprocess
import threading
import time

from .interfaces import list_local_interfaces
from .merger import ensure_project_subnets, infer_node_subnet
from .oui import detect_vm_hypervisor_by_mac, lookup_vendor
from .snmp import collect_switch_topology, snmp_probe_sys

QUICK_PORTS = [
    21, 22, 23, 53, 80, 135, 139, 443, 445,
    554, 631, 3128, 3306, 3389, 5432, 5900,
    8006, 8080, 8291, 8443, 8888, 9100, 10050
]

DEEP_PORTS = sorted(set(QUICK_PORTS + [
    88, 389, 515, 623, 1433, 1883, 2222, 3000,
    5000, 5001, 5357, 5985, 6379, 6443, 8000,
    8081, 9000, 9090, 9443, 17988
]))

PORT_LABELS = {
    21: "21 FTP", 22: "22 SSH", 23: "23 Telnet", 53: "53 DNS",
    80: "80 HTTP", 88: "88 Kerberos", 135: "135 RPC", 139: "139 NetBIOS",
    389: "389 LDAP", 443: "443 HTTPS", 445: "445 SMB", 515: "515 LPD",
    554: "554 RTSP", 623: "623 IPMI", 631: "631 IPP", 1433: "1433 MSSQL",
    1883: "1883 MQTT", 2222: "2222 SSH", 3000: "3000 Web", 3128: "3128 Proxy",
    3306: "3306 MySQL", 3389: "3389 RDP", 5000: "5000 Web", 5001: "5001 HTTPS",
    5357: "5357 WSD", 5432: "5432 PostgreSQL", 5900: "5900 VNC", 5985: "5985 WinRM",
    6379: "6379 Redis", 6443: "6443 K8s", 8000: "8000 HTTP", 8006: "8006 Proxmox",
    8080: "8080 HTTP", 8081: "8081 HTTP", 8291: "8291 WinBox", 8443: "8443 HTTPS",
    8888: "8888 HTTP", 9000: "9000 HTTP", 9090: "9090 Web", 9100: "9100 Print",
    9443: "9443 HTTPS", 10050: "10050 Zabbix", 17988: "17988 iLO"
}

HTTP_PORTS = {80, 3000, 5000, 8000, 8080, 8081, 8888, 9000, 9090}
HTTPS_PORTS = {443, 5001, 6443, 8006, 8443, 9443}
SSH_PORTS = {22, 2222}


def _run_cmd(args, timeout=10):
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


def _send_udp_poke(ip: str):
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.settimeout(0.08)
    try:
        s.sendto(b"\x00", (ip, 137))
    except Exception:
        pass
    finally:
        s.close()


def _ping_ip(ip: str, timeout_ms: int = 350):
    out = _run_cmd(["ping", "-n", "1", "-w", str(timeout_ms), ip], timeout=3)
    m_ttl = re.search(r"TTL[=:]\s*(\d+)", out, re.IGNORECASE)
    if m_ttl:
        ttl = int(m_ttl.group(1))
        m_rtt = re.search(r"(?:time|время)\s*([<=])\s*(\d+)\s*(?:ms|мс)", out, re.IGNORECASE)
        rtt = f"{m_rtt.group(1)}{m_rtt.group(2)}ms" if m_rtt else None
        return {"ip": ip, "alive": True, "ttl": ttl, "rtt": rtt}
    return {"ip": ip, "alive": False, "ttl": None, "rtt": None}


def get_arp_table():
    out = _run_cmd(["arp", "-a"], timeout=10)
    entries = {}
    current_iface = None
    for line in out.splitlines():
        m_if = re.search(r"(\d+\.\d+\.\d+\.\d+)\s+---\s+0x[0-9a-fA-F]+", line)
        if m_if:
            current_iface = m_if.group(1)
            continue
        m = re.match(r"\s*(\d+\.\d+\.\d+\.\d+)\s+([0-9a-fA-F]{2}(?:-[0-9a-fA-F]{2}){5})\s+(\S+)", line)
        if m:
            ip, mac, typ = m.group(1), m.group(2).upper().replace("-", ":"), m.group(3)
            if mac in ("FF:FF:FF:FF:FF:FF", "00:00:00:00:00:00"):
                continue
            if mac.startswith("01:00:5E") or mac.startswith("33:33"):
                continue
            entries[ip] = {"mac": mac, "type": typ, "iface": current_iface}
    return entries


def _query_netbios(ip: str, timeout: float = 0.55):
    pkt = (
        b"\x80\xf0\x00\x00\x00\x01\x00\x00\x00\x00\x00\x00"
        b"\x20CKAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA\x00"
        b"\x00\x21\x00\x01"
    )
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.settimeout(timeout)
    try:
        sock.sendto(pkt, (ip, 137))
        data, _ = sock.recvfrom(1024)
        if len(data) < 57:
            return None
        num_names = data[56]
        names = []
        offset = 57
        for _ in range(num_names):
            if offset + 18 > len(data):
                break
            raw_name = data[offset:offset + 15].decode("latin-1", errors="ignore").strip()
            suffix = data[offset + 15]
            flags = struct.unpack("!H", data[offset + 16:offset + 18])[0]
            names.append({"name": raw_name, "suffix": f"0x{suffix:02x}", "group": bool(flags & 0x8000)})
            offset += 18
        return names
    except Exception:
        return None
    finally:
        sock.close()


def _check_port(ip: str, port: int, timeout: float = 0.42):
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.settimeout(timeout)
    try:
        if s.connect_ex((ip, port)) == 0:
            return port
    except Exception:
        pass
    finally:
        s.close()
    return None


def _grab_ssh(ip: str, port: int, timeout: float = 0.8):
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.settimeout(timeout)
    try:
        s.connect((ip, port))
        return s.recv(256).decode("utf-8", errors="ignore").strip()[:120]
    except Exception:
        return None
    finally:
        s.close()


def _grab_http(ip: str, port: int, use_tls: bool = False, timeout: float = 1.2):
    info = {}
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.settimeout(timeout)
    try:
        s.connect((ip, port))
        if use_tls:
            ctx = ssl.create_default_context()
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE
            conn = ctx.wrap_socket(s, server_hostname=ip)
            try:
                der = conn.getpeercert(binary_form=True)
                if der:
                    hints = re.findall(
                        rb"[A-Za-z0-9._-]{3,45}(?:\.[A-Za-z0-9_-]{2,16})+|[Pp]roxmox|[Pp][Vv][Ee][A-Za-z0-9_-]*|VMware|iLO|iDRAC|Aruba|MikroTik",
                        der,
                    )
                    uniq = []
                    for h in hints:
                        d = h.decode("ascii", errors="ignore")
                        if d not in uniq:
                            uniq.append(d)
                    if uniq:
                        info["cert_hints"] = uniq[:6]
            except Exception:
                pass
        else:
            conn = s
        conn.sendall(f"GET / HTTP/1.0\r\nHost: {ip}\r\nConnection: close\r\n\r\n".encode())
        chunks = []
        total = 0
        while total < 6144:
            try:
                data = conn.recv(1536)
                if not data:
                    break
                chunks.append(data)
                total += len(data)
            except Exception:
                break
        raw = b"".join(chunks).decode("utf-8", errors="ignore")
        hp, _, bp = raw.partition("\r\n\r\n")
        if hp:
            info["status"] = hp.splitlines()[0][:60]
        for h in ("Server", "Location"):
            m = re.search(rf"^{h}:\s*(.+)$", hp, re.IGNORECASE | re.MULTILINE)
            if m:
                info[h.lower()] = m.group(1).strip()[:100]
        m_title = re.search(r"<title[^>]*>(.*?)</title>", bp, re.IGNORECASE | re.DOTALL)
        if m_title:
            t = re.sub(r"\s+", " ", m_title.group(1)).strip()
            if t:
                info["title"] = t[:100]
        return info if info else None
    except Exception:
        return None
    finally:
        s.close()


def _reverse_dns(ip: str):
    try:
        host, _, _ = socket.gethostbyaddr(ip)
        return host
    except Exception:
        return None


def _is_switch(host: dict) -> bool:
    snmp = host.get("snmp") or {}
    text = " ".join([
        snmp.get("sysDescr", ""),
        snmp.get("sysName", ""),
        host.get("hostname", ""),
        host.get("vendor", ""),
        json_http_str(host),
    ]).lower()
    if any(k in text for k in ("aruba", "2930f", "2530", "1820", "1920", "officeconnect", "procurve", "catalyst", "cisco ios", "nexus", "crs", "eltex", "mes", "dgs-", "des-", "switch", "j9983a", "jl253a", "jl254a", "sw-", "svan")):
        # Make sure it's not a printer or iLO
        if not any(x in text for x in ("ilo", "printer", "kyocera", "esxi", "proxmox")):
            return True
    # Also check SNMP sysServices bit 2 (L2 bridge = bit value 2)
    svc = snmp.get("sysServices")
    if isinstance(svc, int) and (svc & 2) and not (svc & 64):
        return True
    return False


def json_http_str(host: dict) -> str:
    parts = []
    for v in (host.get("http") or {}).values():
        if isinstance(v, dict):
            parts.append(str(v.get("title", "")))
            parts.append(str(v.get("server", "")))
            parts.extend(v.get("cert_hints") or [])
    return " ".join(parts)


def _classify_host(host: dict, gateway_ip: str = ""):
    """Assign category, title, subtitle, os, isVm, details from discovered signals."""
    ip = host["ip"]
    mac = host.get("mac", "")
    vendor = host.get("vendor", "")
    ports = host.get("ports", [])
    http_str = json_http_str(host)
    snmp = host.get("snmp") or {}
    snmp_desc = snmp.get("sysDescr", "")
    snmp_name = snmp.get("sysName", "")
    ssh = " ".join((host.get("ssh") or {}).values())
    dns = host.get("dns") or ""
    short_dns = dns.split(".")[0] if dns else ""
    nb_names = host.get("netbios") or []
    nb_host = ""
    nb_group = ""
    for item in nb_names:
        if not item.get("group") and not nb_host and item.get("name"):
            nb_host = item["name"]
        elif item.get("group") and not nb_group and item.get("name"):
            nb_group = item["name"]

    blob = " ".join([dns, snmp_desc, snmp_name, http_str, ssh, vendor, nb_host]).lower()

    vm_hv = detect_vm_hypervisor_by_mac(mac)
    is_vm = vm_hv is not None

    # Clean snmp_name: ignore sysDescr-like strings with spaces or leading symbols
    clean_snmp_name = snmp_name.strip()
    if not clean_snmp_name or " " in clean_snmp_name or clean_snmp_name[0] in ("*", "$", "#") or len(clean_snmp_name) > 28:
        clean_snmp_name = ""

    # Default title
    title = short_dns or clean_snmp_name or nb_host or f"host-{ip.split('.')[-1]}"
    subtitle = vendor
    os_name = "Не определено"
    category = "pc"

    # OS guess from SSH / HTTP / TTL / Ports
    ttl = host.get("ttl")
    if "proxmox" in blob or 8006 in ports:
        os_name = "Proxmox VE (Debian Linux)"
    elif "esxi" in blob or "vmware" in http_str.lower() or "vsphere" in blob:
        os_name = "VMware ESXi"
    elif "ubuntu" in ssh.lower():
        m_u = re.search(r"Ubuntu[-_ ]?([^\s]+)", ssh, re.I)
        os_name = f"Ubuntu Linux ({m_u.group(1)})" if m_u else "Ubuntu Linux"
    elif "debian" in ssh.lower():
        if "deb10" in ssh.lower() or "7.9p1" in ssh.lower():
            os_name = "Astra Linux / Debian"
        else:
            os_name = "Debian Linux"
    elif "openssh_for_windows" in ssh.lower() or 3389 in ports or (135 in ports and 445 in ports):
        os_name = f"Windows ({nb_group})" if nb_group else "Windows"
    elif ttl is not None:
        if 115 <= ttl <= 130:
            os_name = "Windows"
        elif 50 <= ttl <= 66:
            os_name = "Linux / Unix / Embedded"
        elif ttl >= 240:
            os_name = "Сетевое устройство (Embedded)"

    # Category classification
    if host.get("is_switch"):
        category = "switch"
        subtitle = (snmp_desc[:46] + "…") if len(snmp_desc) > 48 else (snmp_desc or vendor or "Коммутатор L2")
        os_name = snmp_desc[:80] if snmp_desc else "Switch Firmware"
    elif (
        "ilo" in blob or "idrac" in blob or "ipmi" in blob
        or 17988 in ports or 623 in ports
        or short_dns.lower().startswith("ilo")
        or ("hpe" in vendor.lower() and set(ports) == {22, 80, 443} and "esxi" not in blob and "proxmox" not in blob)
    ):
        category = "infra"
        subtitle = "HPE iLO (управление)" if "ilo" in blob or "hpe" in vendor.lower() else "BMC / IPMI управление"
        os_name = "HPE iLO" if "ilo" in blob or "hpe" in vendor.lower() else "IPMI / BMC"
    elif is_vm:
        category = "vm"
        subtitle = f"ВМ ({vm_hv})"
        if 10050 in ports and 5432 in ports:
            subtitle = f"ВМ · {vm_hv} · App/DB"
    elif "proxmox" in blob or 8006 in ports:
        category = "server"
        subtitle = "Гипервизор Proxmox VE"
    elif "esxi" in blob or ("vmware" in http_str.lower() and not is_vm):
        category = "server"
        subtitle = "Гипервизор VMware ESXi"
    elif ip == gateway_ip or 53 in ports or "gate" in short_dns.lower():
        category = "server"
        subtitle = "Шлюз / DNS / DHCP"
    elif any(k in blob for k in ("ups", "cs141", "generex", "apc", "eaton")):
        category = "infra"
        subtitle = "ИБП (SNMP/Web)"
        os_name = snmp_desc[:70] if snmp_desc else "UPS Firmware"
    elif any(k in blob for k in ("kvm", "avocent", "vertiv")):
        category = "infra"
        subtitle = "IP-KVM консоль"
        os_name = "Avocent / IP-KVM"
    elif any(k in blob for k in ("kyocera", "printer", "mfp", "mfu", "canon", "xerox", "brother", "epson")) or 9100 in ports or 515 in ports or 631 in ports:
        category = "infra"
        subtitle = f"МФУ / Принтер ({vendor})"
        os_name = "Print Firmware"
    elif any(k in blob for k in ("camera", "hikvision", "dahua", "tvt", "axis", "cam")) or 554 in ports:
        category = "comm"
        subtitle = f"IP-камера ({vendor})"
        os_name = "IP Camera Firmware"
    elif any(k in blob for k in ("mercusys", "tp-link", "ubiquiti", "mikrotik", "router", "ap", "wifi", "wi-fi")) or 8291 in ports:
        category = "comm"
        subtitle = f"Wi-Fi / Роутер ({vendor})"
        os_name = "Router / AP Firmware"
    elif any(k in blob for k in ("siemens", "hipath", "unify", "neumann", "intercom", "voip", "yealink", "snom", "pbx")):
        category = "comm"
        subtitle = "АТС / Интерком / Связь"
        os_name = snmp_desc[:70] if snmp_desc else "VoIP / Intercom"
    elif any(k in blob for k in ("nas", "synology", "qnap", "proliant", "supermicro", "poweredge", "server", "serv")) or (22 in ports and any(p in ports for p in (3306, 5432, 3128, 8888, 6379, 21))):
        category = "server"
        subtitle = f"Сервер ({vendor})"
    else:
        category = "pc"
        if re.match(r"^vp\d+", title, re.I):
            subtitle = "Сенсорная панель"
        elif re.match(r"^ws\d+", title, re.I):
            subtitle = f"АРМ ({os_name})"
        else:
            subtitle = f"Рабочая станция ({vendor})"

    # Detailed description
    details_parts = []
    if dns:
        details_parts.append(f"DNS: {dns}.")
    if snmp_desc:
        details_parts.append(f"SNMP: {snmp_desc[:140]}.")
    if ssh:
        details_parts.append(f"SSH: {ssh[:100]}.")
    if http_str.strip():
        details_parts.append(f"Web: {http_str.strip()[:140]}.")
    if host.get("rtt"):
        details_parts.append(f"RTT: {host['rtt']}, TTL={ttl}.")
    if not details_parts:
        details_parts.append(f"Обнаружен по ARP ({vendor}).")

    return {
        "category": category,
        "title": title,
        "subtitle": subtitle[:48],
        "os": os_name,
        "isVm": is_vm,
        "vmHypervisorType": vm_hv,
        "details": " ".join(details_parts),
    }


def _parse_cidrs(cidr_input: str):
    raw_items = [x.strip() for x in re.split(r"[\s,;]+", str(cidr_input or "")) if x.strip()]
    if not raw_items:
        raise ValueError("Укажите хотя бы одну подсеть (например 10.222.100.0/24)")
    nets = []
    total_hosts = 0
    for item in raw_items:
        net = ipaddress.IPv4Network(item, strict=False)
        if net.num_addresses > 1026:
            raise ValueError(f"Подсеть {item} слишком большая ({net.num_addresses} адресов). Максимум /22 на одну подсеть.")
        nets.append(net)
        total_hosts += max(0, net.num_addresses - 2)
    if total_hosts > 2048:
        raise ValueError(f"Суммарно слишком много адресов ({total_hosts}). Ограничьте список до 2048 хостов.")
    return nets


def scan_network(
    cidr: str,
    snmp_communities=None,
    exclude_self: bool = True,
    deep_ports: bool = False,
    enable_snmp: bool = True,
    progress_cb=None,
    cancel_event: threading.Event = None,
):
    """Run full L2/L3 network discovery across one or multiple subnets and return a canonical project dict."""
    t0 = time.time()
    if snmp_communities is None:
        snmp_communities = ["public"]
    elif isinstance(snmp_communities, str):
        snmp_communities = [c.strip() for c in snmp_communities.split(",") if c.strip()] or ["public"]

    def emit(pct, msg):
        if progress_cb:
            try:
                progress_cb(int(pct), str(msg))
            except Exception:
                pass

    def cancelled():
        return cancel_event is not None and cancel_event.is_set()

    nets = _parse_cidrs(cidr)
    host_ips = []
    for net in nets:
        host_ips.extend(str(ip) for ip in net.hosts())
    subnet_label = ", ".join(str(n) for n in nets)

    # Detect local interfaces matching any requested subnet
    ifaces = list_local_interfaces()
    self_ips = set()
    self_ip = ""
    self_mac = ""
    gateway_ip = ""
    dns_servers = []
    local_iface_ips = set()
    for iface in ifaces:
        try:
            addr = ipaddress.IPv4Address(iface["ip"])
            for net in nets:
                if addr in net:
                    self_ips.add(iface["ip"])
                    local_iface_ips.add(iface["ip"])
                    if not self_ip:
                        self_ip = iface["ip"]
                        self_mac = iface["mac"]
                        gateway_ip = iface.get("gateway", "")
                        dns_servers = iface.get("dns", [])
        except Exception:
            continue

    emit(5, f"Подготовка сканирования {subnet_label} ({len(host_ips)} адресов)...")

    # Phase 1: UDP poke + ICMP ping to populate real OS ARP cache
    emit(12, "Фаза 1/5: ARP/ICMP обнаружение активных узлов...")
    with concurrent.futures.ThreadPoolExecutor(max_workers=64) as ex:
        list(ex.map(_send_udp_poke, host_ips))
    if cancelled():
        return None

    ping_results = {}
    with concurrent.futures.ThreadPoolExecutor(max_workers=48) as ex:
        futs = {ex.submit(_ping_ip, ip, 320): ip for ip in host_ips}
        done = 0
        for f in concurrent.futures.as_completed(futs):
            if cancelled():
                return None
            r = f.result()
            ping_results[r["ip"]] = r
            done += 1
            if done % 32 == 0 or done == len(host_ips):
                emit(12 + int(22 * done / max(1, len(host_ips))), f"ICMP/ARP опрос: {done}/{len(host_ips)}...")

    with concurrent.futures.ThreadPoolExecutor(max_workers=64) as ex:
        list(ex.map(_send_udp_poke, host_ips))
    time.sleep(0.2)

    # Read real OS ARP table per subnet; for routed remote subnets without L2 ARP, fall back to ICMP alive
    arp = get_arp_table()
    active_ips = set()
    routed_any = False
    for net in nets:
        net_arp = set()
        for ip, info in arp.items():
            try:
                if ipaddress.IPv4Address(ip) in net:
                    if local_iface_ips and info.get("iface") and info["iface"] not in local_iface_ips:
                        continue
                    net_arp.add(ip)
            except Exception:
                continue
        if net_arp:
            active_ips |= net_arp
        else:
            routed_any = True
            for ip, r in ping_results.items():
                try:
                    if r.get("alive") and ipaddress.IPv4Address(ip) in net:
                        active_ips.add(ip)
                except Exception:
                    continue

    if self_ips and not exclude_self:
        active_ips |= self_ips
    elif self_ips and exclude_self:
        active_ips -= self_ips

    sorted_ips = sorted(active_ips, key=lambda x: tuple(int(p) for p in x.split(".")))
    emit(38, f"Найдено активных узлов: {len(sorted_ips)}. Фаза 2/5: сканирование портов и баннеров...")

    ports_to_scan = DEEP_PORTS if deep_ports else QUICK_PORTS

    def probe_host(ip):
        if cancelled():
            return None
        mac = arp.get(ip, {}).get("mac", "")
        if ip == self_ip and not mac:
            mac = self_mac
        p_info = ping_results.get(ip, {})
        open_ports = []
        with concurrent.futures.ThreadPoolExecutor(max_workers=16) as pex:
            for p in pex.map(lambda port: _check_port(ip, port, 0.38), ports_to_scan):
                if p is not None:
                    open_ports.append(p)
        open_ports.sort()

        ssh_banners = {}
        for sp in open_ports:
            if sp in SSH_PORTS:
                b = _grab_ssh(ip, sp)
                if b:
                    ssh_banners[str(sp)] = b

        http_info = {}
        for hp in open_ports:
            if hp in HTTP_PORTS:
                hi = _grab_http(ip, hp, use_tls=False)
                if hi:
                    http_info[str(hp)] = hi
            elif hp in HTTPS_PORTS:
                hi = _grab_http(ip, hp, use_tls=True)
                if hi:
                    http_info[str(hp)] = hi

        dns = _reverse_dns(ip)
        nb = _query_netbios(ip) if (139 in open_ports or 445 in open_ports or 135 in open_ports or not open_ports) else None
        snmp_sys = snmp_probe_sys(ip, snmp_communities, timeout=0.55) if enable_snmp else None

        host = {
            "ip": ip,
            "mac": mac or "—",
            "vendor": lookup_vendor(mac) if mac else "Неизвестно",
            "ttl": p_info.get("ttl"),
            "rtt": p_info.get("rtt"),
            "ports": open_ports,
            "ssh": ssh_banners,
            "http": http_info,
            "dns": dns,
            "netbios": nb,
            "snmp": snmp_sys,
            "is_self": (ip == self_ip),
        }
        host["is_switch"] = _is_switch(host)
        return host

    hosts_by_ip = {}
    with concurrent.futures.ThreadPoolExecutor(max_workers=20) as ex:
        futs = {ex.submit(probe_host, ip): ip for ip in sorted_ips}
        done = 0
        for f in concurrent.futures.as_completed(futs):
            if cancelled():
                return None
            h = f.result()
            if h:
                hosts_by_ip[h["ip"]] = h
            done += 1
            emit(38 + int(34 * done / max(1, len(sorted_ips))), f"Опрос сервисов: {done}/{len(sorted_ips)} ({futs[f]})")

    # Phase 3: SNMP L2 switch topology (LLDP + FDB + ifTable)
    switches_topo = {}
    if enable_snmp:
        sw_candidates = [h for h in hosts_by_ip.values() if h.get("is_switch") and h.get("snmp")]
        emit(74, f"Фаза 3/5: сбор L2 топологии (SNMP LLDP/FDB) с {len(sw_candidates)} коммутаторов...")
        for idx, sw in enumerate(sw_candidates):
            if cancelled():
                return None
            comm = sw["snmp"].get("community", snmp_communities[0])
            topo = collect_switch_topology(sw["ip"], community=comm)
            if topo.get("fdb_count", 0) > 0 or topo.get("lldp"):
                switches_topo[sw["ip"]] = topo
            emit(74 + int(14 * (idx + 1) / max(1, len(sw_candidates))), f"SNMP LLDP/FDB: {sw['ip']} ({topo.get('fdb_count', 0)} MAC)")

    # Phase 4: Correlate L2 links, inter-switch uplinks, hypervisors, VMs, iLOs
    emit(90, "Фаза 4/5: корреляция L2-портов, гипервизоров, VM и iLO...")
    project = _build_topology_project(
        net=subnet_label,
        hosts_by_ip=hosts_by_ip,
        switches_topo=switches_topo,
        self_ip=self_ip,
        gateway_ip=gateway_ip,
        dns_servers=dns_servers,
        routed_mode=routed_any,
        elapsed_sec=round(time.time() - t0, 1),
    )

    emit(100, f"Готово! Узлов: {len(project['nodes'])}, коммутаторов: {len(project['switches'])}, за {project['meta']['scanSeconds']} с.")
    return project


def _build_topology_project(net, hosts_by_ip, switches_topo, self_ip, gateway_ip, dns_servers, routed_mode, elapsed_sec):
    """Build normalized NetMap Studio project structure from raw scan & SNMP data."""
    # Map MAC -> switch IP for inter-switch uplink identification
    sw_ips = list(switches_topo.keys())
    sw_mac_to_ip = {}
    sw_name_to_ip = {}
    for sw_ip in sw_ips:
        h = hosts_by_ip.get(sw_ip, {})
        mac = h.get("mac", "")
        if mac and mac != "—":
            sw_mac_to_ip[mac] = sw_ip
        sname = (switches_topo[sw_ip].get("sysName") or "").lower()
        if sname:
            sw_name_to_ip[sname] = sw_ip
        dns = (h.get("dns") or "").split(".")[0].lower()
        if dns:
            sw_name_to_ip[dns] = sw_ip

    # Detect inter-switch uplink ports (via LLDP first, then FDB seeing another switch's MAC)
    uplinks = []  # list of {from_sw, to_sw, from_port, to_port, speed_mbps}
    uplink_ports = {sw_ip: set() for sw_ip in sw_ips}  # sw_ip -> set of local port_names that are uplinks
    seen_pairs = set()

    for sw_ip, topo in switches_topo.items():
        for nb in topo.get("lldp", []):
            nb_mac = str(nb.get("chassis", "")).upper().replace("-", ":")
            nb_name = str(nb.get("sys_name", "")).lower().strip()
            target_sw = sw_mac_to_ip.get(nb_mac) or sw_name_to_ip.get(nb_name)
            if target_sw and target_sw != sw_ip:
                uplink_ports[sw_ip].add(nb.get("local_port_name", ""))
                pair = tuple(sorted([sw_ip, target_sw]))
                if pair not in seen_pairs:
                    seen_pairs.add(pair)
                    # Try to find reverse LLDP port name
                    rev_port = nb.get("remote_port", "")
                    if re.fullmatch(r"\d+", str(rev_port)):
                        rev_port = f"p{rev_port}"
                    uplinks.append({
                        "fromSw": f"sw_{sw_ip.replace('.', '_')}",
                        "toSw": f"sw_{target_sw.replace('.', '_')}",
                        "fromIp": sw_ip,
                        "toIp": target_sw,
                        "fromPort": nb.get("local_port_name", ""),
                        "toPort": rev_port or "uplink",
                        "speedMbps": nb.get("speed_mbps", 1000) or 1000,
                    })

    # Fallback uplink detection from FDB using exact L2 tree directness check:
    # Pair (X, Y) via ports (px, py) is a DIRECT link iff no third switch Z is seen
    # by X on px AND by Y on py (which proves Z sits physically between X and Y!).
    lldp_confirmed_ports = {sw_ip: set(uplink_ports[sw_ip]) for sw_ip in sw_ips}
    for sw_ip, topo in switches_topo.items():
        for other_mac, other_ip in sw_mac_to_ip.items():
            if other_ip == sw_ip:
                continue
            entry = topo["mac_table"].get(other_mac)
            if entry:
                p_here = entry["port_name"]
                uplink_ports[sw_ip].add(p_here)
                pair = tuple(sorted([sw_ip, other_ip]))
                if pair not in seen_pairs:
                    other_entry = switches_topo[other_ip]["mac_table"].get(hosts_by_ip[sw_ip].get("mac", ""), {})
                    p_there = other_entry.get("port_name", "")
                    if p_here in lldp_confirmed_ports[sw_ip] or (p_there and p_there in lldp_confirmed_ports[other_ip]):
                        continue
                    # Check if any third switch Z sits strictly between sw_ip and other_ip
                    is_transitive = False
                    if p_there:
                        for z_mac, z_ip in sw_mac_to_ip.items():
                            if z_ip in (sw_ip, other_ip):
                                continue
                            z_from_a = topo["mac_table"].get(z_mac, {}).get("port_name")
                            z_from_b = switches_topo[other_ip]["mac_table"].get(z_mac, {}).get("port_name")
                            if z_from_a == p_here and z_from_b == p_there:
                                is_transitive = True
                                break
                    if is_transitive:
                        continue
                    seen_pairs.add(pair)
                    uplinks.append({
                        "fromSw": f"sw_{sw_ip.replace('.', '_')}",
                        "toSw": f"sw_{other_ip.replace('.', '_')}",
                        "fromIp": sw_ip,
                        "toIp": other_ip,
                        "fromPort": p_here,
                        "toPort": p_there or "uplink",
                        "speedMbps": entry.get("speed_mbps", 1000) or 1000,
                    })

    # Also mark any switch port that sees > 12 MACs as probable uplink if not already marked (unless it's a hypervisor port)
    # Better: assign each host MAC to the switch where it is seen on a NON-uplink port!
    host_l2 = {}  # ip -> {sw_ip, sw_id, port_name, speed_mbps, via_lldp}
    for ip, h in hosts_by_ip.items():
        if ip in switches_topo:
            continue
        mac = h.get("mac", "")
        if not mac or mac == "—":
            continue
        candidates = []
        for sw_ip, topo in switches_topo.items():
            # Check LLDP match first
            for nb in topo.get("lldp", []):
                if str(nb.get("chassis", "")).upper().replace("-", ":") == mac:
                    pname = nb.get("local_port_name", "")
                    if pname not in uplink_ports[sw_ip]:
                        candidates.append((0, sw_ip, pname, nb.get("speed_mbps", 0), True, nb.get("vlan", 1)))
            # Check FDB match
            fdb_e = topo["mac_table"].get(mac)
            if fdb_e:
                pname = fdb_e["port_name"]
                is_up = 1 if pname in uplink_ports[sw_ip] else 0
                port_mac_count = sum(1 for m, info in topo["mac_table"].items() if info["port_name"] == pname)
                candidates.append((1 + is_up * 100 + port_mac_count, sw_ip, pname, fdb_e.get("speed_mbps", 0), False, fdb_e.get("vlan", 1)))
        if candidates:
            candidates.sort(key=lambda x: x[0])
            _, best_sw, pname, spd, is_lldp, vlan_id = candidates[0]
            host_l2[ip] = {
                "swIp": best_sw,
                "swId": f"sw_{best_sw.replace('.', '_')}",
                "portName": pname,
                "speedMbps": spd,
                "viaLldp": is_lldp,
                "vlan": vlan_id or 1,
            }

    # Build node objects
    nodes = []
    id_by_ip = {}
    domain_guess = ""

    for ip, h in sorted(hosts_by_ip.items(), key=lambda kv: tuple(int(p) for p in kv[0].split("."))):
        cls = _classify_host(h, gateway_ip=gateway_ip)
        is_sw = ip in switches_topo or cls["category"] == "switch"
        node_id = f"sw_{ip.replace('.', '_')}" if is_sw else f"h_{ip.replace('.', '_')}"
        id_by_ip[ip] = node_id

        dns = h.get("dns") or ""
        if dns and "." in dns and not domain_guess:
            domain_guess = dns.split(".", 1)[1]

        l2 = host_l2.get(ip)
        sw_id = ""
        port_label = ""
        link_type = "1g"
        switch_port_str = "L3 / Неуправляемый сегмент"

        if is_sw:
            sw_links = []
            for u in uplinks:
                if u["fromIp"] == ip:
                    sw_links.append(f"{u['fromPort']} ↔ {u['toIp']}:{u['toPort']}")
                elif u["toIp"] == ip:
                    sw_links.append(f"{u['toPort']} ↔ {u['fromIp']}:{u['fromPort']}")
            switch_port_str = " ; ".join(sw_links) if sw_links else "Корневой коммутатор L2"
        elif l2:
            sw_id = l2["swId"]
            spd = l2["speedMbps"] or 1000
            if spd >= 10000:
                link_type = "10g"
                spd_lbl = "10G"
            elif spd >= 1000:
                link_type = "1g"
                spd_lbl = "1G"
            else:
                link_type = "100m"
                spd_lbl = "100M"
            port_label = f"{l2['portName']} · {spd_lbl}" if spd != 1000 else l2["portName"]
            sw_host = hosts_by_ip.get(l2["swIp"], {})
            sw_title = (switches_topo.get(l2["swIp"], {}).get("sysName") or (sw_host.get("dns") or "").split(".")[0] or l2["swIp"])
            lldp_tag = ", LLDP" if l2["viaLldp"] else ""
            switch_port_str = f"{sw_title} ({l2['swIp']}) · порт {l2['portName']} ({spd_lbl}{lldp_tag})"

        port_chips = [PORT_LABELS.get(p, str(p)) for p in h.get("ports", [])]
        if not port_chips:
            port_chips = ["ARP / ICMP"]

        nodes.append({
            "id": node_id,
            "ip": ip,
            "title": cls["title"],
            "subtitle": cls["subtitle"],
            "category": "switch" if is_sw else cls["category"],
            "isVm": cls["isVm"],
            "vmHypervisorType": cls.get("vmHypervisorType"),
            "mac": h.get("mac", "—"),
            "vendor": h.get("vendor", "Неизвестно"),
            "os": cls["os"],
            "ports": port_chips,
            "details": cls["details"],
            "sw": sw_id,
            "portLabel": port_label,
            "rawPort": l2["portName"] if l2 else "",
            "linkType": link_type,
            "switchPort": switch_port_str,
            "parentId": "",
            "parentLinkType": "",  # "vm" | "ilo_shared" | "ilo_dedicated" | ""
            "vlan": l2.get("vlan", 1) if l2 else 1,
            "subnet": infer_node_subnet({"ip": ip}),
            "creds": [],
            "hidden": False,
        })

    # Infer parent hypervisors for VMs & shared-LOM / dedicated iLOs!
    # Group non-switch nodes by (sw, rawPort)
    port_groups = {}
    for n in nodes:
        if n["sw"] and n["rawPort"]:
            port_groups.setdefault((n["sw"], n["rawPort"]), []).append(n)

    # 1. Shared-port grouping: VM on same switch port as hypervisor; iLO on same switch port as physical server
    for (sw_id, raw_port), grp in port_groups.items():
        if len(grp) < 2:
            continue
        # Hypervisor -> VMs on same port
        hvs = [n for n in grp if not n["isVm"] and n["category"] == "server"]
        vms = [n for n in grp if n["isVm"]]
        if hvs and vms:
            parent_hv = hvs[0]
            for vm in vms:
                vm["parentId"] = parent_hv["id"]
                vm["parentLinkType"] = "vm"
                vm["switchPort"] = f"ВМ на {parent_hv['title']} ({parent_hv['ip']}) · {sw_id} {raw_port}"
                vm["sw"] = parent_hv["sw"]

        # Physical server -> Shared LOM iLO on same port
        ilos = [n for n in grp if n["category"] == "infra" and ("ilo" in (n["title"] + " " + n["subtitle"]).lower() or "ipmi" in n["subtitle"].lower())]
        servers = [n for n in grp if n["category"] == "server" and not n["isVm"]]
        if servers and ilos:
            parent_srv = servers[0]
            for ilo in ilos:
                ilo["parentId"] = parent_srv["id"]
                ilo["parentLinkType"] = "ilo_shared"
                ilo["switchPort"] = f"Shared LOM с {parent_srv['title']} ({parent_srv['ip']}) · {raw_port}"

    # 2. Fallback VM -> Hypervisor matching (when switchless or L3-only, match by MAC vendor Proxmox/ESXi)
    proxmox_hvs = [n for n in nodes if n["category"] == "server" and "proxmox" in (n["os"] + " " + n["subtitle"]).lower()]
    esxi_hvs = [n for n in nodes if n["category"] == "server" and "esxi" in (n["os"] + " " + n["subtitle"]).lower()]
    for n in nodes:
        if n["isVm"] and not n["parentId"]:
            hv_type = (n.get("vmHypervisorType") or "").lower()
            if "proxmox" in hv_type and len(proxmox_hvs) == 1:
                n["parentId"] = proxmox_hvs[0]["id"]
                n["parentLinkType"] = "vm"
                n["sw"] = proxmox_hvs[0]["sw"]
            elif "vmware" in hv_type and len(esxi_hvs) == 1:
                n["parentId"] = esxi_hvs[0]["id"]
                n["parentLinkType"] = "vm"
                n["sw"] = esxi_hvs[0]["sw"]

    # 3. Dedicated iLO name matching (e.g. ilosvbuserv -> esxi, ilosimserv -> pve, ilonas -> atnas)
    for n in nodes:
        if n["category"] == "infra" and not n["parentId"] and "ilo" in n["title"].lower():
            stem = re.sub(r"^ilo", "", n["title"].lower())
            if len(stem) >= 3:
                for srv in nodes:
                    if srv["category"] == "server" and srv["id"] != n["id"]:
                        if stem in (srv["title"] + " " + srv["details"]).lower():
                            n["parentId"] = srv["id"]
                            n["parentLinkType"] = "ilo_dedicated"
                            break

    # Build switches list ordered by topology (most connected / lowest IP first)
    switch_nodes = [n for n in nodes if n["category"] == "switch"]
    switch_nodes.sort(key=lambda s: tuple(int(p) for p in s["ip"].split(".")))
    switches = [
        {
            "id": s["id"],
            "ip": s["ip"],
            "title": s["title"],
            "subtitle": s["subtitle"],
            "mac": s["mac"],
        }
        for s in switch_nodes
    ]

    # Auto-detect gateway display label
    gw_label = gateway_ip or "—"
    if gateway_ip and gateway_ip in id_by_ip:
        gw_node = next((n for n in nodes if n["ip"] == gateway_ip), None)
        if gw_node:
            gw_label = f"{gw_node['title']} (.{gateway_ip.split('.')[-1]})"
    else:
        # Check if any node looks like gateway/DNS
        gw_cand = next((n for n in nodes if "шлюз" in n["subtitle"].lower() or "gate" in n["title"].lower()), None)
        if gw_cand:
            gw_label = f"{gw_cand['title']} (.{gw_cand['ip'].split('.')[-1]})"

    # Aggregate VLANs & switch physical port maps
    all_vlans = {}
    switch_ports = {}
    for sw_ip, topo in switches_topo.items():
        for vid, vname in (topo.get("vlans") or {}).items():
            all_vlans[str(vid)] = vname
        sw_id = f"sw_{sw_ip.replace('.', '_')}"
        p_list = []
        up_set = uplink_ports.get(sw_ip, set())
        for pp in topo.get("physical_ports") or []:
            pname = pp["portName"]
            attached = [
                {"id": n["id"], "ip": n["ip"], "title": n["title"], "category": n["category"]}
                for n in nodes if n.get("sw") == sw_id and n.get("rawPort") == pname
            ]
            item = dict(pp)
            item["isUplink"] = pname in up_set
            item["attached"] = attached
            p_list.append(item)
        if p_list:
            switch_ports[sw_id] = p_list
    if not all_vlans:
        all_vlans = {"1": "Default VLAN 1"}

    proj_out = {
        "version": 2,
        "meta": {
            "title": f"Схема сети {net}",
            "subnet": str(net),
            "domain": domain_guess or "",
            "gateway": gw_label,
            "selfIp": self_ip,
            "routedMode": routed_mode,
            "scannedAt": time.strftime("%Y-%m-%d %H:%M:%S"),
            "scanSeconds": elapsed_sec,
            "notes": [],
        },
        "switches": switches,
        "uplinks": uplinks,
        "vlans": all_vlans,
        "switchPorts": switch_ports,
        "manualLinks": [],
        "nodes": nodes,
        "extraCreds": [],
    }
    return ensure_project_subnets(proj_out)
