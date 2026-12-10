"""Smart credentials parser supporting free-form admin notes (ranges, user/pass, quoted passwords, Wi-Fi, CSV)."""

import csv
import io
import re


def _expand_ip_token(token: str):
    """Expand single IP or range like 10.222.100.107-9 or 10.222.100.121-136 or 10.222.100.160:8006."""
    token = token.strip().rstrip(",;)")
    # Strip port suffix :8006
    port_suffix = ""
    m_port = re.match(r"^(\d+\.\d+\.\d+\.\d+(?:-\d+)?)(?::(\d+))$", token)
    if m_port:
        token = m_port.group(1)
        port_suffix = m_port.group(2)

    m_range = re.match(r"^(\d+\.\d+\.\d+)\.(\d+)-(\d+)$", token)
    if m_range:
        prefix, s_start, s_end = m_range.group(1), m_range.group(2), m_range.group(3)
        start = int(s_start)
        end = int(s_end)
        # Handle shorthand like 107-9 -> 107..109
        if end < start and len(s_end) < len(s_start):
            end = int(s_start[: len(s_start) - len(s_end)] + s_end)
        if 0 <= start <= end <= 255 and (end - start) <= 254:
            return [f"{prefix}.{i}" for i in range(start, end + 1)], port_suffix
        return [f"{prefix}.{start}"], port_suffix

    if re.fullmatch(r"\d+\.\d+\.\d+\.\d+", token):
        return [token], port_suffix
    return [], port_suffix


def parse_credentials_text(text: str):
    """
    Parse free-form text or CSV/TSV into a dict:
      {
        "by_ip": { "10.222.100.160": [ {"label": "...", "user": "root", "pass": "GetAdmin1"} ] },
        "notes_by_ip": { "10.222.100.105": "dhcp(...) dns(dnsmasq)" },
        "roles_by_ip": { "10.222.100.106": "Сервер Караван" },
        "extra_entries": [ {"name": "...", "ip": "...", "user": "...", "pass": "...", "note": "..."} ],
        "matched_count": int
      }
    """
    by_ip = {}
    notes_by_ip = {}
    roles_by_ip = {}
    extra_entries = []

    def add_cred(ip, label, user, pwd):
        lst = by_ip.setdefault(ip, [])
        for existing in lst:
            if existing["user"] == user and existing["pass"] == pwd and existing["label"] == label:
                return
        lst.append({"label": label, "user": user, "pass": pwd})

    lines = [ln.strip() for ln in text.splitlines()]

    # Check if CSV with header (ip,user,pass...)
    non_empty = [ln for ln in lines if ln and not ln.startswith("#")]
    if non_empty and ("," in non_empty[0] or ";" in non_empty[0]) and re.search(r"(ip|адрес)", non_empty[0], re.I) and re.search(r"(pass|парол|user|логин)", non_empty[0], re.I):
        delim = ";" if non_empty[0].count(";") >= non_empty[0].count(",") else ","
        reader = csv.DictReader(io.StringIO("\n".join(non_empty)), delimiter=delim)
        for row in reader:
            norm = {k.strip().lower(): (v or "").strip() for k, v in row.items() if k}
            ip_raw = norm.get("ip") or norm.get("ip-адрес") or norm.get("address") or ""
            user = norm.get("user") or norm.get("login") or norm.get("логин") or ""
            pwd = norm.get("pass") or norm.get("password") or norm.get("пароль") or ""
            label = norm.get("label") or norm.get("role") or norm.get("роль") or norm.get("service") or "Доступ"
            note = norm.get("note") or norm.get("notes") or norm.get("описание") or ""
            ips, _ = _expand_ip_token(ip_raw)
            for ip in ips:
                if user or pwd:
                    add_cred(ip, label, user, pwd)
                if note:
                    notes_by_ip[ip] = note
        return {
            "by_ip": by_ip,
            "notes_by_ip": notes_by_ip,
            "roles_by_ip": roles_by_ip,
            "extra_entries": extra_entries,
            "matched_count": sum(len(v) for v in by_ip.values()),
        }

    last_ips = []
    for raw_line in lines:
        line = raw_line.strip()
        if not line or line.startswith("#"):
            continue

        # Continuation line for Wi-Fi SSID / password (e.g. "SID get пароль 1z2x3c4v" or "SSID: xxx pass: yyy")
        m_wifi = re.search(r"(?:S?SID)\s*[:=]?\s*(\S+)\s+(?:пароль|pass(?:word)?|ключ|key)\s*[:=]?\s*(?:\"([^\"]+)\"|(\S+))", line, re.I)
        if m_wifi and last_ips:
            ssid = m_wifi.group(1)
            wpwd = m_wifi.group(2) or m_wifi.group(3)
            for ip in last_ips:
                add_cred(ip, f"Wi-Fi SSID", ssid, wpwd)
            continue

        # Continuation note line without IPs (e.g. "На нем: dhcp(...) dns(dnsmasq)")
        ip_matches = list(re.finditer(r"\b\d+\.\d+\.\d+\.\d+(?:-\d+)?(?::\d+)?\b", line))
        if not ip_matches:
            if last_ips and len(line) > 3:
                for ip in last_ips:
                    prev = notes_by_ip.get(ip, "")
                    notes_by_ip[ip] = f"{prev}; {line}".strip("; ")
            continue

        # Extract all IPs/ranges on this line
        line_ips = []
        port_hint = ""
        for m in ip_matches:
            expanded, p = _expand_ip_token(m.group(0))
            line_ips.extend(expanded)
            if p and not port_hint:
                port_hint = p

        # Role / title hint = text before the first IP
        role_hint = line[: ip_matches[0].start()].strip(" :-–—\t")
        # Tail = text after the last IP
        tail = line[ip_matches[-1].end():].strip()

        # Check for Astra / OS-specific credentials in tail
        # e.g. "user/user либо(в астре) adminsvu/uvsnimda opsvu/uvsnimda"
        # Extract quoted credential: user "pass with spaces"
        creds_found = []
        tail_work = tail

        # Pattern 1: user "quoted password"
        for m_q in re.finditer(r"([A-Za-z0-9._-]+)\s+\"([^\"]+)\"", tail_work):
            creds_found.append(("Доступ", m_q.group(1), m_q.group(2)))
        tail_work = re.sub(r"([A-Za-z0-9._-]+)\s+\"([^\"]+)\"", " ", tail_work)

        # Pattern 2: user/pass pairs (skip paths like /var/lib/...)
        # Split on OS markers like "либо(в астре)" or "в астре"
        segments = re.split(r"(?:либо\s*\([^)]*\)|в\s+астре|astra(?:\s+linux)?)", tail_work, flags=re.I)
        for idx, seg in enumerate(segments):
            lbl = "Astra Linux" if idx > 0 else (f"Web :{port_hint}" if port_hint else (role_hint or "Доступ"))
            # Remove parenthetical file paths like (/var/lib/dhcpd/dhcpd.leases)
            seg_clean = re.sub(r"\([^)]*/[^)]*\)", " ", seg)
            for m_up in re.finditer(r"(?<![/\w])([A-Za-z0-9._@-]{1,32})/([A-Za-z0-9._@!#$%^&*+-]{1,48})(?![/\w])", seg_clean):
                u, p = m_up.group(1), m_up.group(2)
                # Skip obvious non-credentials like L2/L3 or 24/7 or path fragments
                if u.lower() in ("var", "etc", "usr", "opt", "home", "lib", "bin", "http", "https"):
                    continue
                creds_found.append((lbl, u, p))

        # Pattern 3: explicit "login: X pass: Y"
        if not creds_found:
            m_lp = re.search(r"(?:логин|login|user)\s*[:=]?\s*(\S+)\s+(?:пароль|pass(?:word)?)\s*[:=]?\s*(\S+)", tail_work, re.I)
            if m_lp:
                creds_found.append((role_hint or "Доступ", m_lp.group(1), m_lp.group(2)))

        # Capture parenthetical note if present (e.g. "(ntp сервер)")
        m_paren = re.search(r"\(([^)]+)\)", tail)
        note_hint = ""
        if m_paren:
            cand = m_paren.group(1).strip()
            if not re.match(r"^(vp\d+|ws\d+|в астре)", cand, re.I):
                note_hint = cand

        for ip in line_ips:
            if role_hint and len(role_hint) <= 40:
                roles_by_ip[ip] = role_hint
            if note_hint:
                notes_by_ip[ip] = note_hint
            for lbl, u, p in creds_found:
                add_cred(ip, lbl, u, p)

        last_ips = line_ips

    return {
        "by_ip": by_ip,
        "notes_by_ip": notes_by_ip,
        "roles_by_ip": roles_by_ip,
        "extra_entries": extra_entries,
        "matched_count": sum(len(v) for v in by_ip.values()),
    }
