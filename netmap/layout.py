"""Universal automatic L2/L3 topology layout engine for NetMap Studio.

Computes collision-free SVG coordinates for any network (0..N switches, uplinks,
10G/1G/100M spine taps, nested VMs & shared iLOs, dedicated iLO routes, and compact PC grids).
"""

import re

from .merger import infer_node_subnet


ZONE_W = 592
ZONE_GAP = 44
MARGIN_X = 34
TOP_BASE_Y = 34
SW_CARD_W = 384
SW_CARD_H = 84
NODE_W = 204
CHILD_INDENT = 18
CHILD_W = NODE_W - CHILD_INDENT
COMPACT_W = 276
COMPACT_H = 54
COMPACT_GAP_Y = 8


def _ip_sort_key(ip: str):
    parts = ip.split(".")
    if len(parts) == 4 and all(p.isdigit() for p in parts):
        return tuple(int(p) for p in parts)
    return (999, 999, 999, 999)


def _order_switches_by_uplinks(sw_nodes, uplinks):
    """Order switches so uplink-connected switches sit next to each other (chain-friendly)."""
    if len(sw_nodes) <= 2 or not uplinks:
        return sorted(sw_nodes, key=lambda n: _ip_sort_key(n["ip"]))

    by_id = {s["id"]: s for s in sw_nodes}
    adj = {s["id"]: [] for s in sw_nodes}
    for u in uplinks:
        a, b = u.get("fromSw"), u.get("toSw")
        if a in adj and b in adj:
            adj[a].append(b)
            adj[b].append(a)

    # Start from a leaf (degree 1) with lowest IP if available, else lowest IP
    leaves = [sid for sid, nbs in adj.items() if len(nbs) == 1]
    leaves.sort(key=lambda sid: _ip_sort_key(by_id[sid]["ip"]))
    all_sorted = sorted(by_id.keys(), key=lambda sid: _ip_sort_key(by_id[sid]["ip"]))

    visited = []
    seen = set()

    def walk(start):
        stack = [start]
        while stack:
            cur = stack.pop(0)
            if cur in seen:
                continue
            seen.add(cur)
            visited.append(by_id[cur])
            nbs = sorted(adj[cur], key=lambda sid: _ip_sort_key(by_id[sid]["ip"]))
            for nb in nbs:
                if nb not in seen:
                    stack.append(nb)

    if leaves:
        walk(leaves[0])
    for sid in all_sorted:
        if sid not in seen:
            walk(sid)
    return visited


def compute_layout(project: dict) -> dict:
    """Compute full SVG geometry for all visible nodes, zones, spines, links, and canvas dimensions."""
    all_nodes = project.get("nodes", [])
    visible_nodes = [n for n in all_nodes if not n.get("hidden")]
    vis_by_id = {n["id"]: n for n in visible_nodes}
    uplinks = project.get("uplinks", [])

    sw_nodes = [n for n in visible_nodes if n.get("category") == "switch"]
    sw_nodes = _order_switches_by_uplinks(sw_nodes, uplinks)
    sw_ids = [s["id"] for s in sw_nodes]

    # Identify nested children (VM or Shared LOM iLO attached to a visible parent)
    nested_children = {}  # parent_id -> [child nodes]
    nested_ids = set()
    for n in visible_nodes:
        pid = n.get("parentId") or ""
        ptype = n.get("parentLinkType") or ""
        if pid and pid in vis_by_id and pid != n["id"] and ptype in ("vm", "ilo_shared"):
            nested_children.setdefault(pid, []).append(n)
            nested_ids.add(n["id"])

    for pid in nested_children:
        nested_children[pid].sort(key=lambda x: (0 if x.get("parentLinkType") == "ilo_shared" else 1, _ip_sort_key(x["ip"])))

    # Partition top-level non-switch nodes into segments (by switch ID, or unassigned)
    seg_nodes = {sid: [] for sid in sw_ids}
    unassigned = []
    for n in visible_nodes:
        if n.get("category") == "switch" or n["id"] in nested_ids:
            continue
        sw = n.get("sw") or ""
        if sw in seg_nodes:
            seg_nodes[sw].append(n)
        else:
            unassigned.append(n)

    # Build segments list (switches first, then switchless/unassigned nodes grouped cleanly BY SUBNET!)
    networks_meta = project.get("networks") or {}
    segments = []
    for idx, sw in enumerate(sw_nodes):
        sw_sub = infer_node_subnet(sw)
        net_name = (networks_meta.get(sw_sub) or {}).get("name", "").strip()
        net_tag = f" · [{net_name}]" if net_name else ""
        segments.append({
            "id": sw["id"],
            "header": f"СЕГМЕНТ SW-{idx + 1} · {sw['title']} ({sw['ip']}){net_tag}",
            "subnet": sw_sub,
            "switchNode": sw,
            "nodes": seg_nodes[sw["id"]],
        })

    if unassigned:
        by_sub = {}
        for n in unassigned:
            sn = infer_node_subnet(n, project.get("meta", {}).get("subnet", ""))
            by_sub.setdefault(sn, []).append(n)
        for sn in sorted(by_sub.keys()):
            slug = re.sub(r"[^a-zA-Z0-9]", "_", sn)
            net_name = (networks_meta.get(sn) or {}).get("name", "").strip()
            label_sn = f"{net_name} ({sn})" if net_name else sn
            hdr = f"СЕГМЕНТ LAN · {label_sn} (L3 / Неуправляемый сегмент)" if not segments or len(by_sub) >= 1 else f"ПРОЧИЕ / L3 УЗЛЫ · {label_sn}"
            segments.append({
                "id": f"seg_{slug}",
                "header": hdr,
                "subnet": sn,
                "switchNode": None,
                "nodes": by_sub[sn],
            })
    elif not segments:
        subnet = project.get("meta", {}).get("subnet", "LAN")
        net_name = (networks_meta.get(subnet) or {}).get("name", "").strip()
        label_sn = f"{net_name} ({subnet})" if net_name else subnet
        segments.append({
            "id": "seg_lan",
            "header": f"СЕГМЕНТ LAN · {label_sn}",
            "subnet": subnet,
            "switchNode": None,
            "nodes": [],
        })

    # Check if we need extra top corridor for non-adjacent inter-switch uplinks
    sw_index = {seg["id"]: i for i, seg in enumerate(segments)}
    top_uplinks = []
    adj_uplinks = []
    for u in uplinks:
        a, b = u.get("fromSw"), u.get("toSw")
        if a in sw_index and b in sw_index and a != b:
            if abs(sw_index[a] - sw_index[b]) == 1:
                adj_uplinks.append(u)
            else:
                top_uplinks.append(u)

    zone_y = TOP_BASE_Y + (len(top_uplinks) * 34)

    placed_nodes = {}  # id -> layout rect + metadata
    zones_out = []
    spines_out = []
    taps_out = []
    child_links_out = []
    compact_headers_out = []
    uplink_lines_out = []

    max_zone_bottom = zone_y + 260

    for seg_idx, seg in enumerate(segments):
        zx = MARGIN_X + seg_idx * (ZONE_W + ZONE_GAP)
        bus_x = zx + ZONE_W // 2
        sw = seg["switchNode"]

        # Place top switch card (or virtual LAN bus card)
        if sw:
            sw_x = zx + (ZONE_W - SW_CARD_W) // 2
            sw_y = zone_y + 30
            placed_nodes[sw["id"]] = {
                "id": sw["id"],
                "x": sw_x, "y": sw_y, "w": SW_CARD_W, "h": SW_CARD_H,
                "isCompact": False, "tapSide": None,
            }
            content_top_y = sw_y + SW_CARD_H + 26
            spine_start_y = sw_y + SW_CARD_H
        else:
            content_top_y = zone_y + 42
            spine_start_y = zone_y + 34

        # Split segment nodes into spine blocks vs compact PC grid
        seg_list = seg["nodes"]
        leaf_pcs = [n for n in seg_list if n.get("category") == "pc" and n["id"] not in nested_children]
        use_compact_grid = len(leaf_pcs) >= 4

        if use_compact_grid:
            compact_pcs = sorted(leaf_pcs, key=lambda n: (n.get("title", "").lower(), _ip_sort_key(n["ip"])))
            compact_ids = {n["id"] for n in compact_pcs}
            spine_nodes = [n for n in seg_list if n["id"] not in compact_ids]
        else:
            compact_pcs = []
            spine_nodes = list(seg_list)

        # Priority order for spine blocks: hypervisors/servers with children first, then servers, infra, comm, pc
        cat_order = {"server": 0, "vm": 1, "infra": 2, "comm": 3, "pc": 4}
        spine_nodes.sort(key=lambda n: (
            0 if n["id"] in nested_children else 1,
            0 if n.get("linkType") == "10g" else 1,
            cat_order.get(n.get("category", "pc"), 5),
            _ip_sort_key(n["ip"]),
        ))

        def block_height(node):
            h = 66 if (node["id"] in nested_children or node.get("category") == "server") else 58
            kids = nested_children.get(node["id"], [])
            if kids:
                h += sum(54 + 8 for _ in kids)
            return h

        # Greedy two-column balancing (left / right of vertical spine bus)
        left_blocks = []
        right_blocks = []
        left_h = 0
        right_h = 0
        for n in spine_nodes:
            bh = block_height(n)
            # Prefer left column for 10G / hypervisors, balance overall heights
            if left_h <= right_h:
                left_blocks.append((n, bh))
                left_h += bh + 14
            else:
                right_blocks.append((n, bh))
                right_h += bh + 14

        max_spine_tap_y = spine_start_y

        def place_column(blocks, side):
            nonlocal max_spine_tap_y
            cur_y = content_top_y
            col_x = (zx + 12) if side == "left" else (zx + ZONE_W - 12 - NODE_W)
            tap_side = "right" if side == "left" else "left"

            for node, _ in blocks:
                kids = nested_children.get(node["id"], [])
                card_h = 66 if (kids or node.get("category") == "server") else 58
                placed_nodes[node["id"]] = {
                    "id": node["id"],
                    "x": col_x, "y": cur_y, "w": NODE_W, "h": card_h,
                    "isCompact": False, "tapSide": tap_side,
                }
                cy = cur_y + card_h / 2
                if cy > max_spine_tap_y:
                    max_spine_tap_y = cy

                taps_out.append({
                    "nodeId": node["id"],
                    "busX": bus_x,
                    "spineStartY": spine_start_y,
                    "tx": (col_x + NODE_W) if tap_side == "right" else col_x,
                    "cy": cy,
                    "linkType": node.get("linkType", "1g"),
                    "portLabel": node.get("portLabel", ""),
                })

                cur_y += card_h + 8
                for child in kids:
                    ch_x = col_x + CHILD_INDENT
                    ch_h = 54
                    placed_nodes[child["id"]] = {
                        "id": child["id"],
                        "x": ch_x, "y": cur_y, "w": CHILD_W, "h": ch_h,
                        "isCompact": False, "tapSide": None,
                    }
                    child_links_out.append({
                        "parentId": node["id"],
                        "childId": child["id"],
                        "rx": col_x + 8,
                        "py": placed_nodes[node["id"]]["y"] + card_h,
                        "cx": ch_x,
                        "cy": cur_y + ch_h / 2,
                        "color": "var(--chart-3)" if child.get("isVm") else "var(--chart-6)",
                    })
                    cur_y += ch_h + 8
                cur_y += 6
            return cur_y

        end_left_y = place_column(left_blocks, "left")
        end_right_y = place_column(right_blocks, "right")
        after_spine_y = max(end_left_y, end_right_y, content_top_y + 20)

        # Spine line down to last tapped node (or to compact grid)
        if spine_nodes:
            spines_out.append({
                "x": bus_x,
                "y1": spine_start_y,
                "y2": max_spine_tap_y,
            })

        # Place compact PC grid at bottom of zone (2 cols for <=10 PCs, 3 cols for >10 PCs for balanced height!)
        zone_bottom_y = after_spine_y + 12
        if compact_pcs:
            grid_top_y = after_spine_y + 10
            spines_out.append({
                "x": bus_x,
                "y1": max_spine_tap_y if spine_nodes else spine_start_y,
                "y2": grid_top_y,
            })
            compact_headers_out.append({
                "x": zx + 14,
                "y": grid_top_y,
                "w": ZONE_W - 28,
                "label": f"Рабочие станции и панели ({len(compact_pcs)} шт.)",
            })
            rows_start_y = grid_top_y + 30
            num_cols = 3 if len(compact_pcs) > 10 else 2
            gap_x = 9 if num_cols == 3 else 12
            card_w = (ZONE_W - 28 - gap_x * (num_cols - 1)) // num_cols
            for i, pc in enumerate(compact_pcs):
                col = i % num_cols
                row = i // num_cols
                px = zx + 14 + col * (card_w + gap_x)
                py = rows_start_y + row * (COMPACT_H + COMPACT_GAP_Y)
                placed_nodes[pc["id"]] = {
                    "id": pc["id"],
                    "x": px, "y": py, "w": card_w, "h": COMPACT_H,
                    "isCompact": True,
                    "compactPort": pc.get("rawPort") or pc.get("portLabel", ""),
                }
            num_rows = (len(compact_pcs) + num_cols - 1) // num_cols
            zone_bottom_y = rows_start_y + num_rows * (COMPACT_H + COMPACT_GAP_Y) + 10

        zone_h = max(240, zone_bottom_y - zone_y)
        zones_out.append({
            "id": seg["id"],
            "x": zx,
            "y": zone_y,
            "w": ZONE_W,
            "h": zone_h,
            "header": seg["header"],
            "busX": bus_x,
        })
        if zone_y + zone_h > max_zone_bottom:
            max_zone_bottom = zone_y + zone_h

    # Uniform zone height? Keep actual height or match tallest for cleaner visual framing
    for z in zones_out:
        z["h"] = max_zone_bottom - z["y"]

    # Inter-switch uplink paths
    for u in adj_uplinks:
        a = placed_nodes.get(u["fromSw"])
        b = placed_nodes.get(u["toSw"])
        if not a or not b:
            continue
        left_n, right_n = (a, b) if a["x"] < b["x"] else (b, a)
        left_p = u["fromPort"] if a["x"] < b["x"] else u["toPort"]
        right_p = u["toPort"] if a["x"] < b["x"] else u["fromPort"]
        spd = u.get("speedMbps", 1000) or 1000
        spd_lbl = "10G" if spd >= 10000 else ("1G" if spd >= 1000 else "100M")
        y_mid = left_n["y"] + left_n["h"] / 2
        uplink_lines_out.append({
            "path": f"M {left_n['x'] + left_n['w']} {y_mid} L {right_n['x']} {y_mid}",
            "labelX": (left_n["x"] + left_n["w"] + right_n["x"]) / 2,
            "labelY": y_mid - 16,
            "label": f"{left_p} ↔ {right_p} · {spd_lbl}",
            "is10g": spd >= 10000,
        })

    for idx, u in enumerate(top_uplinks):
        a = placed_nodes.get(u["fromSw"])
        b = placed_nodes.get(u["toSw"])
        if not a or not b:
            continue
        ax = a["x"] + a["w"] / 2
        bx = b["x"] + b["w"] / 2
        corridor_y = TOP_BASE_Y - 8 + idx * 28
        spd = u.get("speedMbps", 1000) or 1000
        spd_lbl = "10G" if spd >= 10000 else ("1G" if spd >= 1000 else "100M")
        uplink_lines_out.append({
            "path": f"M {ax} {a['y']} L {ax} {corridor_y} L {bx} {corridor_y} L {bx} {b['y']}",
            "labelX": (ax + bx) / 2,
            "labelY": corridor_y - 10,
            "label": f"{u['fromPort']} ↔ {u['toPort']} · {spd_lbl}",
            "is10g": spd >= 10000,
        })

    # Dedicated iLO / custom cross-links routed strictly along OUTER zone gutters & bottom corridor (ZERO card crossings!)
    def find_zone_for_rect(rect):
        cx = rect["x"] + rect["w"] / 2
        for z in zones_out:
            if z["x"] <= cx <= z["x"] + z["w"]:
                return z
        return None

    custom_links_out = []
    bottom_lane = 0
    gutter_counts = {}  # (zone_id, side) -> count

    for n in visible_nodes:
        pid = n.get("parentId") or ""
        ptype = n.get("parentLinkType") or ""
        if pid and pid in placed_nodes and n["id"] in placed_nodes and ptype not in ("vm", "ilo_shared"):
            src = placed_nodes[n["id"]]
            dst = placed_nodes[pid]
            src_z = find_zone_for_rect(src)
            dst_z = find_zone_for_rect(dst)

            # Pick outer side for each endpoint (left column -> left gutter outside zone; right column -> right gutter outside zone)
            def outer_gutter(rect, z):
                if not z:
                    return rect["x"], max(6, rect["x"] - 12)
                is_left = (rect["x"] + rect["w"] / 2) < z["busX"]
                side = "L" if is_left else "R"
                idx = gutter_counts.get((z["id"], side), 0)
                gutter_counts[(z["id"], side)] = idx + 1
                if is_left:
                    return rect["x"], max(6, z["x"] - 10 - idx * 8)
                return rect["x"] + rect["w"], z["x"] + z["w"] + 10 + idx * 8

            src_edge_x, out_x1 = outer_gutter(src, src_z)
            dst_edge_x, out_x2 = outer_gutter(dst, dst_z)
            sy = src["y"] + src["h"] / 2
            dy = dst["y"] + dst["h"] / 2

            dst_node = vis_by_id[pid]
            lbl = f"{n['title'].split(' ')[0]} (.{n['ip'].split('.')[-1]}) → {dst_node['title'].split(' ')[0]} (.{dst_node['ip'].split('.')[-1]})"

            # Same zone AND same outer side -> direct vertical margin link (zero bottom corridor needed!)
            if src_z and dst_z and src_z["id"] == dst_z["id"] and ((src["x"] + src["w"] / 2 < src_z["busX"]) == (dst["x"] + dst["w"] / 2 < dst_z["busX"])):
                gx = min(out_x1, out_x2) if (src["x"] + src["w"] / 2 < src_z["busX"]) else max(out_x1, out_x2)
                path = f"M {src_edge_x} {sy:.1f} L {gx} {sy:.1f} L {gx} {dy:.1f} L {dst_edge_x} {dy:.1f}"
                custom_links_out.append({
                    "path": path,
                    "labelX": None,
                    "labelY": None,
                    "label": "",
                    "color": "var(--chart-6)",
                })
            else:
                lane_y = max_zone_bottom + 24 + bottom_lane * 30
                bottom_lane += 1
                path = (
                    f"M {src_edge_x} {sy:.1f} "
                    f"L {out_x1} {sy:.1f} "
                    f"L {out_x1} {lane_y} "
                    f"L {out_x2} {lane_y} "
                    f"L {out_x2} {dy:.1f} "
                    f"L {dst_edge_x} {dy:.1f}"
                )
                custom_links_out.append({
                    "path": path,
                    "labelX": (out_x1 + out_x2) / 2,
                    "labelY": lane_y,
                    "label": lbl,
                    "color": "var(--chart-6)",
                })

    # Apply user custom Drag & Drop positions (if saved on nodes) and recompute affected connector endpoints
    for n in visible_nodes:
        cp = n.get("customPos")
        if isinstance(cp, dict) and "x" in cp and "y" in cp and n["id"] in placed_nodes:
            placed_nodes[n["id"]]["x"] = float(cp["x"])
            placed_nodes[n["id"]]["y"] = float(cp["y"])
            placed_nodes[n["id"]]["custom"] = True

    # Re-sync tap endpoints if node was dragged
    for t in taps_out:
        r = placed_nodes.get(t["nodeId"])
        if r and r.get("custom"):
            t["cy"] = r["y"] + r["h"] / 2
            t["tx"] = (r["x"] + r["w"]) if (r["x"] + r["w"] / 2) < t["busX"] else r["x"]

    # Re-sync child links if parent or child was dragged
    for cl in child_links_out:
        pr = placed_nodes.get(cl["parentId"])
        cr = placed_nodes.get(cl["childId"])
        if pr and cr and (pr.get("custom") or cr.get("custom")):
            cl["rx"] = pr["x"] + 8
            cl["py"] = pr["y"] + pr["h"]
            cl["cx"] = cr["x"]
            cl["cy"] = cr["y"] + cr["h"] / 2

    # Manual user-drawn links between any two nodes
    manual_links_out = []
    for ml in project.get("manualLinks") or []:
        a = placed_nodes.get(ml.get("fromId"))
        b = placed_nodes.get(ml.get("toId"))
        if not a or not b or ml.get("fromId") == ml.get("toId"):
            continue
        ax, ay = a["x"] + a["w"] / 2, a["y"] + a["h"] / 2
        bx, by = b["x"] + b["w"] / 2, b["y"] + b["h"] / 2
        mx = (ax + bx) / 2
        style = ml.get("style", "dashed")
        col_map = {"10g": "var(--chart-3)", "1g": "var(--chart-1)", "dashed": "var(--chart-5)", "ilo": "var(--chart-6)"}
        manual_links_out.append({
            "id": ml.get("id", ""),
            "path": f"M {ax:.1f} {ay:.1f} L {mx:.1f} {ay:.1f} L {mx:.1f} {by:.1f} L {bx:.1f} {by:.1f}",
            "labelX": mx,
            "labelY": (ay + by) / 2,
            "label": ml.get("label", ""),
            "style": style,
            "color": col_map.get(style, "var(--chart-5)"),
        })

    # Expand canvas if any dragged node extends beyond default bounds
    max_x = MARGIN_X * 2 + len(segments) * ZONE_W + max(0, len(segments) - 1) * ZONE_GAP
    max_y = max_zone_bottom + 36 + bottom_lane * 32
    for r in placed_nodes.values():
        if r["x"] + r["w"] + 40 > max_x:
            max_x = int(r["x"] + r["w"] + 40)
        if r["y"] + r["h"] + 40 > max_y:
            max_y = int(r["y"] + r["h"] + 40)

    canvas_w = max(920, int(max_x))
    canvas_h = max(460, int(max_y))

    return {
        "width": canvas_w,
        "height": canvas_h,
        "zones": zones_out,
        "spines": spines_out,
        "taps": taps_out,
        "childLinks": child_links_out,
        "compactHeaders": compact_headers_out,
        "uplinks": uplink_lines_out,
        "customLinks": custom_links_out,
        "manualLinks": manual_links_out,
        "placedNodes": placed_nodes,
    }
