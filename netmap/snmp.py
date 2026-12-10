"""Pure-Python SNMPv2c BER engine for switch/device discovery (LLDP, CDP, Bridge/Q-BRIDGE FDB, VLANs, PoE, ifTable)."""

import re
import socket


def _enc_len(n: int) -> bytes:
    if n < 0x80:
        return bytes([n])
    b = n.to_bytes((n.bit_length() + 7) // 8, "big")
    return bytes([0x80 | len(b)]) + b


def _tlv(tag: int, val: bytes) -> bytes:
    return bytes([tag]) + _enc_len(len(val)) + val


def _enc_int(n: int) -> bytes:
    if n == 0:
        return _tlv(0x02, b"\x00")
    b = n.to_bytes((n.bit_length() + 8) // 8, "big", signed=True)
    return _tlv(0x02, b)


def _enc_oid(oid_str: str) -> bytes:
    parts = [int(x) for x in oid_str.split(".")]
    out = bytearray([parts[0] * 40 + parts[1]])
    for p in parts[2:]:
        if p == 0:
            out.append(0)
        else:
            chunks = []
            while p:
                chunks.append(p & 0x7F)
                p >>= 7
            chunks.reverse()
            for i, c in enumerate(chunks):
                out.append(c | (0x80 if i < len(chunks) - 1 else 0))
    return _tlv(0x06, bytes(out))


def _dec_tlv(buf: bytes, pos: int):
    tag = buf[pos]
    pos += 1
    lbyte = buf[pos]
    pos += 1
    if lbyte < 0x80:
        length = lbyte
    else:
        nlen = lbyte & 0x7F
        length = int.from_bytes(buf[pos:pos + nlen], "big")
        pos += nlen
    return tag, buf[pos:pos + length], pos + length


def _dec_oid(val: bytes) -> str:
    out = [val[0] // 40, val[0] % 40]
    i = 1
    while i < len(val):
        num = 0
        while True:
            b = val[i]
            i += 1
            num = (num << 7) | (b & 0x7F)
            if not (b & 0x80):
                break
        out.append(num)
    return ".".join(str(x) for x in out)


def _dec_val(tag: int, val: bytes):
    if tag == 0x02:
        return int.from_bytes(val, "big", signed=True)
    if tag in (0x41, 0x42, 0x43, 0x46):
        return int.from_bytes(val, "big", signed=False)
    if tag == 0x40:
        return ".".join(str(b) for b in val)
    if tag == 0x06:
        return _dec_oid(val)
    if tag == 0x04:
        if len(val) == 6 and any(b < 0x20 or b > 0x7E for b in val):
            return ":".join(f"{b:02X}" for b in val)
        try:
            s = val.decode("utf-8")
            if all(32 <= ord(c) < 127 or c in "\r\n\t" for c in s):
                return s.strip()
        except Exception:
            pass
        return ":".join(f"{b:02X}" for b in val)
    if tag in (0x05, 0x80, 0x81, 0x82):
        return None
    return val.hex()


def snmp_get(ip: str, oids, community: str = "public", timeout: float = 0.7):
    vbs = b"".join(_tlv(0x30, _enc_oid(o) + b"\x05\x00") for o in oids)
    pdu = _tlv(0xA0, _enc_int(42) + _enc_int(0) + _enc_int(0) + _tlv(0x30, vbs))
    msg = _tlv(0x30, _enc_int(1) + _tlv(0x04, community.encode("utf-8")) + pdu)
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.settimeout(timeout)
    try:
        sock.sendto(msg, (ip, 161))
        data, _ = sock.recvfrom(8192)
        _, seq_val, _ = _dec_tlv(data, 0)
        p = 0
        _, _, p = _dec_tlv(seq_val, p)
        _, _, p = _dec_tlv(seq_val, p)
        _, pdu_val, _ = _dec_tlv(seq_val, p)
        q = 0
        _, _, q = _dec_tlv(pdu_val, q)
        _, _, q = _dec_tlv(pdu_val, q)
        _, _, q = _dec_tlv(pdu_val, q)
        _, vblist, _ = _dec_tlv(pdu_val, q)
        res = {}
        r = 0
        while r < len(vblist):
            _, vb_val, r = _dec_tlv(vblist, r)
            vp = 0
            _, oid_raw, vp = _dec_tlv(vb_val, vp)
            vtag, vval, vp = _dec_tlv(vb_val, vp)
            val = _dec_val(vtag, vval)
            if val is not None:
                res[_dec_oid(oid_raw)] = val
        return res if res else None
    except Exception:
        return None
    finally:
        sock.close()


def snmp_probe_sys(ip: str, communities=None, timeout: float = 0.6):
    if not communities:
        communities = ["public"]
    oids = [
        "1.3.6.1.2.1.1.1.0",  # sysDescr
        "1.3.6.1.2.1.1.5.0",  # sysName
        "1.3.6.1.2.1.1.7.0",  # sysServices
    ]
    for comm in communities:
        res = snmp_get(ip, oids, community=comm, timeout=timeout)
        if res:
            return {
                "community": comm,
                "sysDescr": str(res.get("1.3.6.1.2.1.1.1.0", "")).strip(),
                "sysName": str(res.get("1.3.6.1.2.1.1.5.0", "")).strip(),
                "sysServices": res.get("1.3.6.1.2.1.1.7.0"),
            }
    return None


def snmp_bulk_walk(ip: str, root_oid: str, community: str = "public", timeout: float = 1.3, max_items: int = 1200):
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.settimeout(timeout)
    cur_oid = root_oid
    req_id = 100
    items = []
    prefix = root_oid + "."
    try:
        while len(items) < max_items:
            req_id += 1
            vb = _tlv(0x30, _enc_oid(cur_oid) + b"\x05\x00")
            pdu = _tlv(0xA5, _enc_int(req_id) + _enc_int(0) + _enc_int(20) + _tlv(0x30, vb))
            msg = _tlv(0x30, _enc_int(1) + _tlv(0x04, community.encode("utf-8")) + pdu)
            sock.sendto(msg, (ip, 161))
            data, _ = sock.recvfrom(65535)
            _, seq_val, _ = _dec_tlv(data, 0)
            p = 0
            _, _, p = _dec_tlv(seq_val, p)
            _, _, p = _dec_tlv(seq_val, p)
            _, pdu_val, _ = _dec_tlv(seq_val, p)
            q = 0
            _, _, q = _dec_tlv(pdu_val, q)
            _, err_status, q = _dec_tlv(pdu_val, q)
            _, _, q = _dec_tlv(pdu_val, q)
            _, vblist, _ = _dec_tlv(pdu_val, q)
            if int.from_bytes(err_status, "big") != 0:
                break
            r = 0
            progressed = False
            stop = False
            while r < len(vblist):
                _, vb_val, r = _dec_tlv(vblist, r)
                vp = 0
                _, oid_raw, vp = _dec_tlv(vb_val, vp)
                vtag, vval, vp = _dec_tlv(vb_val, vp)
                oid = _dec_oid(oid_raw)
                if vtag == 0x82 or not oid.startswith(prefix) or oid == cur_oid:
                    stop = True
                    break
                items.append((oid, _dec_val(vtag, vval)))
                cur_oid = oid
                progressed = True
            if stop or not progressed:
                break
    except Exception:
        pass
    finally:
        sock.close()
    return items


def collect_switch_topology(ip: str, community: str = "public"):
    """Collect full L2 switch info: ifTable, Bridge/Q-BRIDGE FDB, LLDP, CDP, VLANs, PVIDs, PoE."""
    sys_info = snmp_probe_sys(ip, [community], timeout=1.0) or {}
    if_descr = {int(o.split(".")[-1]): str(v) for o, v in snmp_bulk_walk(ip, "1.3.6.1.2.1.2.2.1.2", community)}
    if_type = {int(o.split(".")[-1]): v for o, v in snmp_bulk_walk(ip, "1.3.6.1.2.1.2.2.1.3", community)}
    if_name = {int(o.split(".")[-1]): str(v) for o, v in snmp_bulk_walk(ip, "1.3.6.1.2.1.31.1.1.1.1", community)}
    if_alias = {int(o.split(".")[-1]): str(v) for o, v in snmp_bulk_walk(ip, "1.3.6.1.2.1.31.1.1.1.18", community)}
    if_speed = {int(o.split(".")[-1]): v for o, v in snmp_bulk_walk(ip, "1.3.6.1.2.1.2.2.1.5", community)}
    if_high_speed = {int(o.split(".")[-1]): v for o, v in snmp_bulk_walk(ip, "1.3.6.1.2.1.31.1.1.1.15", community)}
    if_admin = {int(o.split(".")[-1]): v for o, v in snmp_bulk_walk(ip, "1.3.6.1.2.1.2.2.1.7", community)}
    if_oper = {int(o.split(".")[-1]): v for o, v in snmp_bulk_walk(ip, "1.3.6.1.2.1.2.2.1.8", community)}
    bp_to_if = {int(o.split(".")[-1]): int(v) for o, v in snmp_bulk_walk(ip, "1.3.6.1.2.1.17.1.4.1.2", community) if isinstance(v, int)}
    if_to_bp = {v: k for k, v in bp_to_if.items()}

    # Q-BRIDGE-MIB VLAN names (dot1qVlanStaticName) & per-port PVID (dot1qPvid)
    vlans = {}  # vlan_id (int) -> name (str)
    for oid, val in snmp_bulk_walk(ip, "1.3.6.1.2.1.17.7.1.4.3.1.1", community, timeout=0.9):
        try:
            vid = int(oid.split(".")[-1])
            vlans[vid] = str(val or f"VLAN {vid}").strip() or f"VLAN {vid}"
        except Exception:
            pass

    pvid_by_bp = {}  # bridge_port -> vlan_id
    for oid, val in snmp_bulk_walk(ip, "1.3.6.1.2.1.17.7.1.4.5.1.1", community, timeout=0.9):
        try:
            bp = int(oid.split(".")[-1])
            if isinstance(val, int) and val > 0:
                pvid_by_bp[bp] = val
                vlans.setdefault(val, f"VLAN {val}")
        except Exception:
            pass

    # POWER-ETHERNET-MIB PoE detection status (1.3.6.1.2.1.105.1.1.1.6: 3 = deliveringPower)
    poe_ports = set()
    for oid, val in snmp_bulk_walk(ip, "1.3.6.1.2.1.105.1.1.1.6", community, timeout=0.8):
        try:
            if val == 3:
                poe_ports.add(int(oid.split(".")[-1]))
        except Exception:
            pass

    ports = {}
    all_if = sorted(set(if_descr) | set(if_name) | set(if_oper))
    for idx in all_if:
        speed_mbps = 0
        hs = if_high_speed.get(idx)
        sp = if_speed.get(idx)
        if isinstance(hs, int) and hs > 0:
            speed_mbps = hs
        elif isinstance(sp, int) and sp > 0:
            speed_mbps = int(sp // 1_000_000)
        name = if_name.get(idx) or if_descr.get(idx) or str(idx)
        bp = if_to_bp.get(idx, idx)
        ports[idx] = {
            "ifIndex": idx,
            "bridgePort": bp,
            "name": name,
            "shortName": _short_port_name(name, bp),
            "descr": if_descr.get(idx, name),
            "alias": if_alias.get(idx, ""),
            "ifType": if_type.get(idx),
            "adminUp": if_admin.get(idx) == 1,
            "operUp": if_oper.get(idx) == 1,
            "speed_mbps": speed_mbps,
            "pvid": pvid_by_bp.get(bp, 1),
            "poe": (bp in poe_ports) or (idx in poe_ports),
        }

    # Physical ethernet ports for patch-panel view (ifType 6 = ethernetCsmacd, or in bp_to_if)
    physical_ports = []
    for idx in all_if:
        p = ports[idx]
        is_eth = (p.get("ifType") == 6) or (idx in if_to_bp)
        low_name = (p["name"] + " " + p["descr"]).lower()
        if any(skip in low_name for skip in ("vlan", "loopback", "null", "cpu", "trk", "lag", "po", "oobm")):
            continue
        if is_eth and len(physical_ports) < 56:
            physical_ports.append({
                "portNum": p["bridgePort"],
                "portName": p["shortName"],
                "descr": p["descr"],
                "alias": p["alias"],
                "operUp": p["operUp"],
                "adminUp": p["adminUp"],
                "speedMbps": p["speed_mbps"],
                "pvid": p["pvid"],
                "poe": p["poe"],
                "isSfp": p["speed_mbps"] >= 10000 or "sfp" in low_name or "te" in low_name or p["bridgePort"] >= 25,
            })

    # Bridge-MIB FDB (dot1dTpFdbPort)
    fdb = {}
    for oid, val in snmp_bulk_walk(ip, "1.3.6.1.2.1.17.4.3.1.2", community):
        parts = oid.split(".")
        if len(parts) >= 6 and isinstance(val, int) and val > 0:
            mac = ":".join(f"{int(x):02X}" for x in parts[-6:])
            fdb[mac] = val

    # Q-BRIDGE-MIB FDB fallback (dot1qTpFdbPort)
    fdb_vlan = {}
    for oid, val in snmp_bulk_walk(ip, "1.3.6.1.2.1.17.7.1.2.2.1.2", community, timeout=0.9):
        parts = oid.split(".")
        if len(parts) >= 7 and isinstance(val, int) and val > 0:
            mac = ":".join(f"{int(x):02X}" for x in parts[-6:])
            vid = int(parts[-7])
            fdb_vlan[mac] = vid
            if mac not in fdb:
                fdb[mac] = val

    mac_table = {}
    for mac, bp in fdb.items():
        if_idx = bp_to_if.get(bp, bp)
        pinfo = ports.get(if_idx, {"shortName": f"p{bp}", "speed_mbps": 0, "pvid": 1})
        mac_table[mac] = {
            "bridge_port": bp,
            "ifIndex": if_idx,
            "port_name": pinfo.get("shortName", f"p{bp}"),
            "speed_mbps": pinfo.get("speed_mbps", 0),
            "vlan": fdb_vlan.get(mac) or pinfo.get("pvid", 1),
        }

    # LLDP remote neighbors
    lldp_raw = {}
    for oid, val in snmp_bulk_walk(ip, "1.0.8802.1.1.2.1.4.1.1", community):
        parts = oid.split(".")
        if len(parts) < 14:
            continue
        col = int(parts[10])
        local_port = int(parts[12])
        rem_idx = int(parts[13])
        key = (local_port, rem_idx)
        entry = lldp_raw.setdefault(key, {"local_port": local_port})
        if col == 5:
            entry["chassis"] = str(val)
        elif col == 7:
            entry["remote_port"] = str(val)
        elif col == 8:
            entry["remote_port_desc"] = str(val)
        elif col == 9:
            entry["sys_name"] = str(val)
        elif col == 10:
            entry["sys_desc"] = str(val)

    lldp_neighbors = []
    for (_, _), entry in lldp_raw.items():
        lp = entry["local_port"]
        if_idx = bp_to_if.get(lp, lp)
        pinfo = ports.get(if_idx, {"shortName": f"p{lp}", "speed_mbps": 0, "pvid": 1})
        entry["local_port_name"] = pinfo.get("shortName", f"p{lp}")
        entry["speed_mbps"] = pinfo.get("speed_mbps", 0)
        entry["vlan"] = pinfo.get("pvid", 1)
        lldp_neighbors.append(entry)

    # Cisco CDP remote neighbors
    cdp_raw = {}
    for oid, val in snmp_bulk_walk(ip, "1.3.6.1.4.1.9.9.23.1.2.1.1", community, timeout=0.8):
        parts = oid.split(".")
        if len(parts) < 16:
            continue
        col = int(parts[13])
        if_idx = int(parts[14])
        dev_idx = int(parts[15])
        key = (if_idx, dev_idx)
        entry = cdp_raw.setdefault(key, {"local_port": if_idx})
        if col == 6:
            entry["sys_name"] = str(val)
        elif col == 7:
            entry["remote_port"] = str(val)
        elif col == 8:
            entry["sys_desc"] = str(val)
    for (_, _), entry in cdp_raw.items():
        if_idx = entry["local_port"]
        pinfo = ports.get(if_idx, {"shortName": f"p{if_idx}", "speed_mbps": 0, "pvid": 1})
        entry["local_port_name"] = pinfo.get("shortName", f"p{if_idx}")
        entry["speed_mbps"] = pinfo.get("speed_mbps", 0)
        entry["vlan"] = pinfo.get("pvid", 1)
        lldp_neighbors.append(entry)

    return {
        "ip": ip,
        "community": community,
        "sysDescr": sys_info.get("sysDescr", ""),
        "sysName": sys_info.get("sysName", ""),
        "ports": ports,
        "physical_ports": physical_ports,
        "vlans": vlans,
        "mac_table": mac_table,
        "lldp": lldp_neighbors,
        "fdb_count": len(mac_table),
    }


def _short_port_name(raw_name: str, fallback_num: int) -> str:
    s = str(raw_name or "").strip()
    if re.fullmatch(r"\d+", s):
        return f"p{s}"
    s = re.sub(r"^GigabitEthernet", "Gi", s, flags=re.IGNORECASE)
    s = re.sub(r"^TenGigabitEthernet", "Te", s, flags=re.IGNORECASE)
    s = re.sub(r"^FastEthernet", "Fa", s, flags=re.IGNORECASE)
    s = re.sub(r"^Ethernet", "Eth", s, flags=re.IGNORECASE)
    if len(s) > 12:
        return f"p{fallback_num}"
    return s or f"p{fallback_num}"
