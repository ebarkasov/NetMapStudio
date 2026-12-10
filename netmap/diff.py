"""Scan Diff / Audit Engine: compare current project against a saved baseline project."""


def compute_diff(current_project: dict, baseline_project: dict) -> dict:
    """
    Compare current_project vs baseline_project by IP address.
    Returns:
      {
        "summary": {"added": int, "removed": int, "changed": int, "unchanged": int},
        "byNodeId": { nodeId: {"status": "new"|"changed", "changes": [...]} },
        "added": [ {ip, title, switchPort, mac} ],
        "removed": [ {ip, title, switchPort, mac, category} ],
        "changed": [ {id, ip, title, changes: [...]} ],
        "baselineMeta": {...}
      }
    """
    cur_nodes = [n for n in current_project.get("nodes", []) if not n.get("hidden")]
    base_nodes = [n for n in baseline_project.get("nodes", []) if not n.get("hidden")]

    cur_by_ip = {n["ip"]: n for n in cur_nodes}
    base_by_ip = {n["ip"]: n for n in base_nodes}

    added = []
    removed = []
    changed = []
    by_node_id = {}
    unchanged = 0

    for ip, n in cur_by_ip.items():
        if ip not in base_by_ip:
            added.append({
                "id": n["id"],
                "ip": ip,
                "title": n.get("title", ""),
                "subtitle": n.get("subtitle", ""),
                "switchPort": n.get("switchPort", ""),
                "mac": n.get("mac", ""),
            })
            by_node_id[n["id"]] = {"status": "new", "changes": ["Новый узел в сети"]}
            continue

        b = base_by_ip[ip]
        diffs = []
        if (n.get("mac") or "—") != (b.get("mac") or "—"):
            diffs.append(f"MAC: {b.get('mac', '—')} → {n.get('mac', '—')}")
        if (n.get("rawPort") or "") != (b.get("rawPort") or "") or (n.get("sw") or "") != (b.get("sw") or ""):
            diffs.append(f"Порт: {b.get('switchPort', '—')} → {n.get('switchPort', '—')}")
        if str(n.get("vlan") or "") != str(b.get("vlan") or ""):
            diffs.append(f"VLAN: {b.get('vlan', '—')} → {n.get('vlan', '—')}")

        cur_ports = set(n.get("ports") or [])
        base_ports = set(b.get("ports") or [])
        opened = sorted(cur_ports - base_ports)
        closed = sorted(base_ports - cur_ports)
        if opened:
            diffs.append(f"Открылись порты: {', '.join(opened)}")
        if closed:
            diffs.append(f"Закрылись порты: {', '.join(closed)}")

        if diffs:
            changed.append({
                "id": n["id"],
                "ip": ip,
                "title": n.get("title", ""),
                "changes": diffs,
            })
            by_node_id[n["id"]] = {"status": "changed", "changes": diffs}
        else:
            unchanged += 1

    for ip, b in base_by_ip.items():
        if ip not in cur_by_ip:
            removed.append({
                "ip": ip,
                "title": b.get("title", ""),
                "subtitle": b.get("subtitle", ""),
                "switchPort": b.get("switchPort", ""),
                "mac": b.get("mac", ""),
                "category": b.get("category", "pc"),
            })

    return {
        "summary": {
            "added": len(added),
            "removed": len(removed),
            "changed": len(changed),
            "unchanged": unchanged,
        },
        "byNodeId": by_node_id,
        "added": added,
        "removed": removed,
        "changed": changed,
        "baselineMeta": baseline_project.get("meta", {}),
    }
