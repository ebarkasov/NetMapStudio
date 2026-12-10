"""1-click Windows admin quick actions (SSH, RDP, Web, SMB, Ping, Traceroute, Live Online Ping)."""

import concurrent.futures
import os
import re
import shutil
import subprocess
import webbrowser


def _run_hidden(args, timeout=10):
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
    except Exception as e:
        return f"ERROR: {e}"


def launch_ssh(ip: str, user: str = ""):
    target = f"{user}@{ip}" if user else ip
    wt = shutil.which("wt.exe")
    try:
        if wt:
            subprocess.Popen([wt, "new-tab", "ssh", target])
        else:
            subprocess.Popen(["cmd.exe", "/c", "start", "cmd.exe", "/k", f"ssh {target}"])
        return {"ok": True, "msg": f"Запущен SSH: {target}"}
    except Exception as e:
        return {"ok": False, "error": str(e)}


def launch_rdp(ip: str):
    try:
        subprocess.Popen(["mstsc.exe", f"/v:{ip}"])
        return {"ok": True, "msg": f"Запущен RDP: {ip}"}
    except Exception as e:
        return {"ok": False, "error": str(e)}


def open_web(ip: str, ports=None):
    ports_str = " ".join(str(p) for p in (ports or []))
    if "8006" in ports_str:
        url = f"https://{ip}:8006"
    elif "8443" in ports_str:
        url = f"https://{ip}:8443"
    elif "443" in ports_str:
        url = f"https://{ip}"
    elif "8080" in ports_str:
        url = f"http://{ip}:8080"
    elif "8888" in ports_str:
        url = f"http://{ip}:8888"
    else:
        url = f"http://{ip}"
    try:
        webbrowser.open(url)
        return {"ok": True, "msg": f"Открыт браузер: {url}"}
    except Exception as e:
        return {"ok": False, "error": str(e)}


def open_smb(ip: str):
    try:
        os.startfile(f"\\\\{ip}")
        return {"ok": True, "msg": f"Открыт Проводник: \\\\{ip}"}
    except Exception as e:
        return {"ok": False, "error": str(e)}


def run_ping_detail(ip: str) -> str:
    return _run_hidden(["ping", "-n", "4", "-w", "800", ip], timeout=12).strip()


def run_tracert_detail(ip: str) -> str:
    return _run_hidden(["tracert", "-d", "-h", "10", "-w", "600", ip], timeout=25).strip()


def _ping_one(ip: str):
    out = _run_hidden(["ping", "-n", "1", "-w", "450", ip], timeout=3)
    m_ttl = re.search(r"TTL[=:]\s*(\d+)", out, re.IGNORECASE)
    if m_ttl:
        m_rtt = re.search(r"(?:time|время)\s*([<=])\s*(\d+)\s*(?:ms|мс)", out, re.IGNORECASE)
        rtt = f"{m_rtt.group(1)}{m_rtt.group(2)}ms" if m_rtt else "ok"
        return ip, {"online": True, "rtt": rtt, "ttl": int(m_ttl.group(1))}
    return ip, {"online": False, "rtt": "offline", "ttl": None}


def ping_nodes_live(ips: list) -> dict:
    """Fast parallel live online check for all nodes on the diagram."""
    results = {}
    with concurrent.futures.ThreadPoolExecutor(max_workers=48) as ex:
        for ip, status in ex.map(_ping_one, ips):
            results[ip] = status
    return results
