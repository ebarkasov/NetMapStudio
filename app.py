"""NetMap Studio by Barkasov v2.0 — Windows 11 Desktop Application (PyWebView + Edge WebView2)."""

import base64
import json
import os
import sys
import threading

import webview

from netmap.actions import (
    launch_rdp,
    launch_ssh,
    open_smb,
    open_web,
    ping_nodes_live,
    run_ping_detail,
    run_tracert_detail,
)
from netmap.creds_parser import parse_credentials_text
from netmap.crypto import decrypt_project, encrypt_project, is_encrypted_blob
from netmap.diff import compute_diff
from netmap.editor import (
    bulk_update_nodes,
    create_empty_project,
    delete_network,
    delete_nodes,
    duplicate_node,
    normalize_project_state,
    upsert_network,
)
from netmap.exporter import export_csv, export_standalone_html, export_svg
from netmap.html_importer import (
    WEBVIEW2_EXTRACT_JS,
    normalize_extracted_payload,
    try_fast_parse_netmap_html,
)
from netmap.hypervisors import enrich_project_with_hypervisor
from netmap.interfaces import list_local_interfaces
from netmap.layout import compute_layout
from netmap.merger import ensure_project_subnets, merge_projects
from netmap.pro_exporters import (
    build_passport_html,
    export_drawio,
    export_pdf_passport,
    export_visio_vsdx,
    strip_passwords,
)
from netmap.scanner import scan_network
from netmap.storage import AppStorage


BASE_WINDOW_TITLE = "NetMap Studio by Barkasov"


def resource_path(rel_path: str) -> str:
    """Resolve resource path both in dev mode and inside PyInstaller --onefile bundle."""
    base = getattr(sys, "_MEIPASS", os.path.dirname(os.path.abspath(__file__)))
    return os.path.join(base, rel_path)


class NetMapAPI:
    def __init__(self, initial_project_path: str = None, storage_dir: str = None):
        self._window = None
        self._scan_cancel = threading.Event()
        self._scan_thread = None
        self._initial_project_path = initial_project_path
        self._pending_encrypted_path = None
        self._storage = AppStorage(data_dir=storage_dir)
        self._is_dirty = False
        self._force_close = False
        self._active_netmap_password = None
        self._active_project_path = None

    def attach_window(self, window):
        self._window = window
        events = getattr(window, "events", None)
        closing = getattr(events, "closing", None)
        if closing is not None:
            try:
                closing += self._on_window_closing
            except Exception:
                pass

    def _on_window_closing(self):
        if self._force_close or not self._is_dirty or getattr(self._window, "hidden", False):
            return True
        if self._window is not None:
            def notify_js():
                try:
                    self._window.evaluate_js("window.__onCloseRequested && window.__onCloseRequested()")
                except Exception:
                    pass
            threading.Thread(target=notify_js, daemon=True).start()
        return False

    def set_dirty_state(self, is_dirty: bool, title: str = "", file_path: str = ""):
        self._is_dirty = bool(is_dirty)
        if file_path is not None:
            self._active_project_path = file_path or None
        clean_title = (title or "").strip()
        prefix = "* " if self._is_dirty else ""
        if clean_title and clean_title != BASE_WINDOW_TITLE:
            win_title = f"{prefix}{clean_title} — {BASE_WINDOW_TITLE}"
        else:
            win_title = f"{prefix}{BASE_WINDOW_TITLE} — Схема сети L2/L3"

        if self._window is not None and not getattr(self._window, "hidden", False):
            events = getattr(self._window, "events", None)
            shown = getattr(events, "shown", None)
            if shown is None or shown.is_set():
                try:
                    self._window.set_title(win_title)
                except Exception:
                    pass
        return {"ok": True, "title": win_title, "dirty": self._is_dirty}

    def confirm_close_window(self, clear_draft: bool = True):
        self._force_close = True
        self._is_dirty = False
        if clear_draft:
            self._storage.clear_autosave()
        if self._window is not None:
            def do_destroy():
                try:
                    self._window.destroy()
                except Exception:
                    pass
            threading.Thread(target=do_destroy, daemon=True).start()
        return {"ok": True}

    def get_initial_project_path(self):
        return self._initial_project_path if (self._initial_project_path and os.path.isfile(self._initial_project_path)) else ""

    def get_initial_project(self):
        if self._initial_project_path and os.path.isfile(self._initial_project_path):
            try:
                if self._initial_project_path.lower().endswith((".html", ".htm")):
                    proj = self._load_html_project(self._initial_project_path)
                    self._storage.add_recent(self._initial_project_path, proj)
                    return proj
                raw = open(self._initial_project_path, "rb").read()
                if is_encrypted_blob(raw):
                    return None
                proj = ensure_project_subnets(json.loads(raw.decode("utf-8")))
                self._storage.add_recent(self._initial_project_path, proj)
                return proj
            except Exception:
                return None
        return None

    # ---- Recent Projects & Auto-Save Drafts ----
    def get_recent_projects(self):
        return self._storage.list_recent()

    def remove_recent_project(self, path: str):
        return self._storage.remove_recent(path)

    def clear_recent_projects(self):
        return self._storage.clear_recent()

    def autosave_project(self, project: dict, source_path: str = "", is_encrypted: bool = False):
        try:
            return self._storage.save_autosave(
                project,
                source_path=source_path or "",
                is_encrypted=bool(is_encrypted),
                password=self._active_netmap_password if is_encrypted else None,
            )
        except Exception as e:
            return {"ok": False, "error": str(e)}

    def get_autosave_info(self):
        return self._storage.get_autosave_info()

    def restore_autosave(self, password: str = None):
        res = self._storage.load_autosave(password=password)
        if res.get("project"):
            if res.get("encrypted") and password:
                self._active_netmap_password = password
            elif not res.get("encrypted"):
                self._active_netmap_password = None
        return res

    def discard_autosave(self):
        return self._storage.clear_autosave()

    def _load_html_project(self, path: str) -> dict:
        """Import a NetMap Studio HTML, legacy JS topology HTML (network_10_222 / tar_nvup), or HTML table."""
        import time

        raw = open(path, "rb").read()
        html_text = None
        for enc in ("utf-8-sig", "utf-8", "cp1251", "latin-1"):
            try:
                html_text = raw.decode(enc)
                break
            except Exception:
                continue
        html_text = html_text or ""

        # 1. Fast path for native NetMap Studio exported HTML (0ms, 100% lossless)
        fast = try_fast_parse_netmap_html(html_text)
        if fast is not None:
            return fast

        # 2. Evaluate legacy JS HTML / HTML tables inside hidden Edge WebView2 instance
        if len(html_text) < 1_800_000:
            imp_win = webview.create_window("NetMap HTML Import", html=html_text, hidden=True)
        else:
            file_url = "file:///" + os.path.abspath(path).replace("\\", "/")
            imp_win = webview.create_window("NetMap HTML Import", url=file_url, hidden=True)
        try:
            imp_win.events.loaded.wait(timeout=10.0)
            time.sleep(0.5)
            extracted_str = imp_win.evaluate_js(WEBVIEW2_EXTRACT_JS)
        finally:
            try:
                imp_win.destroy()
            except Exception:
                pass

        if not extracted_str:
            raise ValueError("Не удалось извлечь данные из HTML-файла")
        payload = json.loads(extracted_str) if isinstance(extracted_str, str) else extracted_str
        return normalize_extracted_payload(payload, source_filename=path)

    def list_interfaces(self):
        return list_local_interfaces()

    def compute_layout(self, project: dict):
        return compute_layout(project)

    # ---- Full Node & Network Editing API ----
    def create_empty_project(self, title: str = "Новая схема сети", subnet: str = "192.168.1.0/24", domain: str = "", gateway: str = "—"):
        return create_empty_project(title=title, subnet=subnet, domain=domain, gateway=gateway)

    def normalize_project(self, project: dict):
        return normalize_project_state(project)

    def upsert_network(self, project: dict, opts: dict):
        try:
            return upsert_network(
                project,
                old_cidr=opts.get("oldCidr", ""),
                new_cidr=opts.get("newCidr", ""),
                name=opts.get("name", ""),
                gateway=opts.get("gateway", ""),
                domain=opts.get("domain", ""),
                vlan=int(opts.get("vlan") or 1),
                description=opts.get("description", ""),
                rebase_ips=bool(opts.get("rebaseIps", True)),
                create_switch=bool(opts.get("createSwitch", False)),
            )
        except Exception as e:
            return {"error": str(e)}

    def delete_network(self, project: dict, cidr: str, mode: str = "delete_nodes", target_cidr: str = ""):
        try:
            return delete_network(project, cidr=cidr, mode=mode, target_cidr=target_cidr)
        except Exception as e:
            return {"error": str(e)}

    def delete_nodes(self, project: dict, node_ids: list):
        try:
            return delete_nodes(project, node_ids)
        except Exception as e:
            return {"error": str(e)}

    def duplicate_node(self, project: dict, node_id: str):
        try:
            return duplicate_node(project, node_id)
        except Exception as e:
            return {"error": str(e)}

    def bulk_update_nodes(self, project: dict, node_ids: list, patch: dict):
        try:
            return bulk_update_nodes(project, node_ids, patch)
        except Exception as e:
            return {"error": str(e)}

    def render_svg_string(self, project: dict, theme: str = "dark"):
        return export_svg(project, theme=theme)

    def parse_credentials_text(self, text: str):
        return parse_credentials_text(text)

    # ---- Quick Admin Actions & Live Status ----
    def action_ssh(self, ip: str, user: str = ""):
        return launch_ssh(ip, user)

    def action_rdp(self, ip: str):
        return launch_rdp(ip)

    def action_web(self, ip: str, ports=None):
        return open_web(ip, ports)

    def action_smb(self, ip: str):
        return open_smb(ip)

    def action_ping_detail(self, ip: str):
        return {"output": run_ping_detail(ip)}

    def action_tracert_detail(self, ip: str):
        return {"output": run_tracert_detail(ip)}

    def ping_all_live(self, ips: list):
        return ping_nodes_live(ips)

    # ---- Hypervisor API Enrichment (Proxmox VE / VMware ESXi) ----
    def enrich_hypervisor(self, project: dict, hv_ip: str, hv_type: str, username: str, password: str, port: int = 8006):
        try:
            stats = enrich_project_with_hypervisor(project, hv_ip, hv_type, username, password, int(port or 8006))
            return {"ok": True, "project": project, "stats": stats}
        except Exception as e:
            return {"ok": False, "error": str(e)}

    # ---- Multi-Subnet Network Scanning ----
    def start_scan(self, opts: dict):
        if self._scan_thread and self._scan_thread.is_alive():
            return {"ok": False, "error": "Сканирование уже выполняется"}
        self._scan_cancel.clear()

        def worker():
            try:
                def on_progress(pct, msg):
                    if self._window:
                        js = f"window.__onScanProgress({int(pct)}, {json.dumps(msg, ensure_ascii=False)})"
                        self._window.evaluate_js(js)

                proj = scan_network(
                    cidr=opts.get("cidr", ""),
                    snmp_communities=opts.get("snmpCommunities", "public"),
                    exclude_self=bool(opts.get("excludeSelf", True)),
                    deep_ports=bool(opts.get("deepPorts", False)),
                    enable_snmp=bool(opts.get("enableSnmp", True)),
                    progress_cb=on_progress,
                    cancel_event=self._scan_cancel,
                )
                payload = {"cancelled": True} if proj is None else {"project": proj}
            except Exception as exc:
                payload = {"error": str(exc)}

            if self._window:
                js = f"window.__onScanDone({json.dumps(payload, ensure_ascii=False)})"
                self._window.evaluate_js(js)

        self._scan_thread = threading.Thread(target=worker, daemon=True)
        self._scan_thread.start()
        return {"ok": True}

    def cancel_scan(self):
        self._scan_cancel.set()
        return {"ok": True}

    # ---- File Dialog Helpers ----
    def _safe_slug(self, name: str) -> str:
        s = "".join(c if c.isalnum() or c in "-_." else "_" for c in str(name or "network"))
        return s.strip("_")[:48] or "network"

    def _dialog_first(self, res):
        if not res:
            return None
        if isinstance(res, (list, tuple)):
            return res[0] if res else None
        return str(res)

    def _open_project_from_path(self, path: str) -> dict:
        if not path or not os.path.isfile(path):
            return {"error": f"Файл не найден: {path}", "missing": True}
        try:
            if path.lower().endswith((".html", ".htm")):
                proj = self._load_html_project(path)
                self._active_netmap_password = None
                recent = self._storage.add_recent(path, proj)
                return {"project": proj, "path": path, "importedHtml": True, "recent": recent}
            with open(path, "rb") as f:
                raw = f.read()
            if is_encrypted_blob(raw):
                self._pending_encrypted_path = path
                return {"needsPassword": True, "path": path, "mode": "open"}
            proj = ensure_project_subnets(json.loads(raw.decode("utf-8")))
            self._active_netmap_password = None
            recent = self._storage.add_recent(path, proj)
            return {"project": proj, "path": path, "recent": recent}
        except Exception as e:
            return {"error": str(e)}

    # ---- Open / Save (Plain JSON, AES-256 .netmap, and HTML Import!) ----
    def open_project(self):
        path = self._dialog_first(self._window.create_file_dialog(
            webview.FileDialog.OPEN,
            allow_multiple=False,
            file_types=(
                "Все поддерживаемые (*.json;*.netmap;*.html;*.htm)",
                "HTML схемы (*.html;*.htm)",
                "NetMap Projects (*.json;*.netmap)",
                "All files (*.*)",
            ),
        ))
        if not path:
            return {"cancelled": True}
        return self._open_project_from_path(path)

    def open_project_by_path(self, path: str):
        return self._open_project_from_path(path)

    def import_html_file(self):
        path = self._dialog_first(self._window.create_file_dialog(
            webview.FileDialog.OPEN,
            allow_multiple=False,
            file_types=("HTML схемы сети (*.html;*.htm)", "All files (*.*)"),
        ))
        if not path:
            return {"cancelled": True}
        try:
            proj = self._load_html_project(path)
            self._active_netmap_password = None
            recent = self._storage.add_recent(path, proj)
            return {"project": proj, "path": path, "importedHtml": True, "recent": recent}
        except Exception as e:
            return {"error": str(e)}

    def decrypt_pending_file(self, password: str, current_project: dict = None, mode: str = "open"):
        path = self._pending_encrypted_path
        if not path or not os.path.isfile(path):
            return {"error": "Файл не выбран"}
        try:
            raw = open(path, "rb").read()
            proj = ensure_project_subnets(decrypt_project(raw, password))
            self._pending_encrypted_path = None
            if mode == "diff" and current_project:
                return {"diff": compute_diff(current_project, proj), "path": path}
            if mode == "merge" and current_project:
                res = merge_projects(current_project, proj)
                res["path"] = path
                return res
            self._active_netmap_password = password
            recent = self._storage.add_recent(path, proj)
            return {"project": proj, "path": path, "encrypted": True, "recent": recent}
        except Exception as e:
            return {"error": str(e)}

    def save_project_direct(self, project: dict, path: str, strip_creds: bool = False):
        if not path:
            return {"error": "Путь к файлу не указан"}
        try:
            if path.lower().endswith(".netmap"):
                if not self._active_netmap_password:
                    return {"needsPassword": True, "path": path}
                blob = encrypt_project(project, self._active_netmap_password)
                with open(path, "wb") as f:
                    f.write(blob)
                self._storage.clear_autosave()
                recent = self._storage.add_recent(path, project)
                return {"path": path, "encrypted": True, "recent": recent}

            work = strip_passwords(project) if strip_creds else project
            if not path.lower().endswith(".json"):
                path += ".json"
            with open(path, "w", encoding="utf-8") as f:
                json.dump(work, f, ensure_ascii=False, indent=2)
            self._active_netmap_password = None
            self._storage.clear_autosave()
            recent = self._storage.add_recent(path, work)
            return {"path": path, "encrypted": False, "recent": recent}
        except Exception as e:
            return {"error": str(e)}

    def save_project(self, project: dict, strip_creds: bool = False):
        work = strip_passwords(project) if strip_creds else project
        slug = self._safe_slug(work.get("meta", {}).get("subnet", "network"))
        path = self._dialog_first(self._window.create_file_dialog(
            webview.FileDialog.SAVE,
            save_filename=f"netmap_{slug}.json",
            file_types=("NetMap Project JSON (*.json)",),
        ))
        if not path:
            return {"cancelled": True}
        if not path.lower().endswith(".json"):
            path += ".json"
        try:
            with open(path, "w", encoding="utf-8") as f:
                json.dump(work, f, ensure_ascii=False, indent=2)
            if not strip_creds:
                self._active_netmap_password = None
                self._storage.clear_autosave()
            recent = self._storage.add_recent(path, work)
            return {"path": path, "recent": recent}
        except Exception as e:
            return {"error": str(e)}

    def save_project_encrypted(self, project: dict, password: str):
        slug = self._safe_slug(project.get("meta", {}).get("subnet", "network"))
        path = self._dialog_first(self._window.create_file_dialog(
            webview.FileDialog.SAVE,
            save_filename=f"netmap_{slug}.netmap",
            file_types=("Зашифрованный проект NetMap (*.netmap)",),
        ))
        if not path:
            return {"cancelled": True}
        if not path.lower().endswith(".netmap"):
            path += ".netmap"
        try:
            blob = encrypt_project(project, password)
            with open(path, "wb") as f:
                f.write(blob)
            self._active_netmap_password = password
            self._storage.clear_autosave()
            recent = self._storage.add_recent(path, project)
            return {"path": path, "encrypted": True, "recent": recent}
        except Exception as e:
            return {"error": str(e)}

    # ---- Multi-Network Merge (e.g. 10.222 + 192.168 into one unified table & diagram) ----
    def merge_projects_data(self, base_project: dict, incoming_project: dict):
        try:
            return merge_projects(base_project, incoming_project)
        except Exception as e:
            return {"error": str(e)}

    def merge_with_project_file(self, current_project: dict):
        path = self._dialog_first(self._window.create_file_dialog(
            webview.FileDialog.OPEN,
            allow_multiple=False,
            file_types=(
                "Все поддерживаемые (*.json;*.netmap;*.html;*.htm)",
                "HTML схемы (*.html;*.htm)",
                "NetMap Projects (*.json;*.netmap)",
                "All files (*.*)",
            ),
        ))
        if not path:
            return {"cancelled": True}
        try:
            if path.lower().endswith((".html", ".htm")):
                inc_proj = self._load_html_project(path)
            else:
                raw = open(path, "rb").read()
                if is_encrypted_blob(raw):
                    self._pending_encrypted_path = path
                    return {"needsPassword": True, "path": path, "mode": "merge"}
                inc_proj = ensure_project_subnets(json.loads(raw.decode("utf-8")))
            res = merge_projects(current_project, inc_proj)
            res["path"] = path
            return res
        except Exception as e:
            return {"error": str(e)}

    # ---- Scan Diff / Audit ----
    def compare_with_project_file(self, current_project: dict):
        path = self._dialog_first(self._window.create_file_dialog(
            webview.FileDialog.OPEN,
            allow_multiple=False,
            file_types=("NetMap и HTML проекты (*.json;*.netmap;*.html;*.htm)", "All files (*.*)"),
        ))
        if not path:
            return {"cancelled": True}
        try:
            if path.lower().endswith((".html", ".htm")):
                base_proj = self._load_html_project(path)
            else:
                raw = open(path, "rb").read()
                if is_encrypted_blob(raw):
                    self._pending_encrypted_path = path
                    return {"needsPassword": True, "path": path, "mode": "diff"}
                base_proj = ensure_project_subnets(json.loads(raw.decode("utf-8")))
            return {"diff": compute_diff(current_project, base_proj), "path": path}
        except Exception as e:
            return {"error": str(e)}

    # ---- Credentials Import ----
    def import_credentials_file(self):
        path = self._dialog_first(self._window.create_file_dialog(
            webview.FileDialog.OPEN,
            allow_multiple=False,
            file_types=("Текстовые файлы и CSV (*.txt;*.csv)", "All files (*.*)"),
        ))
        if not path:
            return {"cancelled": True}
        try:
            raw = open(path, "rb").read()
            text = None
            for enc in ("utf-8-sig", "utf-8", "cp1251", "latin-1"):
                try:
                    text = raw.decode(enc)
                    break
                except Exception:
                    continue
            parsed = parse_credentials_text(text or "")
            return {"parsed": parsed, "path": path}
        except Exception as e:
            return {"error": str(e)}

    # ---- Multi-Format Export (HTML, SVG, CSV, Draw.io, Visio .vsdx, PDF Passport, PNG) ----
    def export_file(self, project: dict, fmt: str, theme: str = "dark", strip_creds: bool = False):
        work = strip_passwords(project) if strip_creds else project
        slug = self._safe_slug(work.get("meta", {}).get("subnet", "network"))
        suffix = "_nopass" if strip_creds else ""
        ext_map = {
            "html": (".html", ("Автономный HTML (*.html)",)),
            "svg": (".svg", ("Векторная графика SVG (*.svg)",)),
            "csv": (".csv", ("Таблица CSV для Excel (*.csv)",)),
            "drawio": (".drawio", ("Диаграмма Drawio (*.drawio)",)),
            "vsdx": (".vsdx", ("Microsoft Visio (*.vsdx)",)),
            "pdf": (".pdf", ("PDF паспорт сети (*.pdf)",)),
        }
        if fmt not in ext_map:
            return {"error": f"Неизвестный формат: {fmt}"}
        ext, ftypes = ext_map[fmt]
        path = self._dialog_first(self._window.create_file_dialog(
            webview.FileDialog.SAVE,
            save_filename=f"network_{slug}{suffix}{ext}",
            file_types=ftypes,
        ))
        if not path:
            return {"cancelled": True}
        if not path.lower().endswith(ext):
            path += ext
        try:
            if fmt == "html":
                with open(path, "w", encoding="utf-8") as f:
                    f.write(export_standalone_html(work, default_theme=theme))
            elif fmt == "svg":
                with open(path, "w", encoding="utf-8") as f:
                    f.write(export_svg(work, theme=theme))
            elif fmt == "csv":
                with open(path, "w", encoding="utf-8") as f:
                    f.write(export_csv(work))
            elif fmt == "drawio":
                with open(path, "w", encoding="utf-8") as f:
                    f.write(export_drawio(work, theme=theme))
            elif fmt == "vsdx":
                with open(path, "wb") as f:
                    f.write(export_visio_vsdx(work, theme=theme))
            elif fmt == "pdf":
                self._export_pdf_native(work, path, include_passwords=not strip_creds)
            return {"path": path}
        except Exception as e:
            return {"error": str(e)}

    def _export_pdf_native(self, project: dict, out_pdf_path: str, include_passwords: bool = True):
        """Render landscape PDF Passport natively via hidden Edge CoreWebView2.PrintToPdfAsync (no subprocess!)."""
        import time

        html_str = build_passport_html(project, include_passwords=include_passwords)
        out_abs = os.path.abspath(out_pdf_path)
        if os.path.exists(out_abs):
            try:
                os.remove(out_abs)
            except Exception:
                pass

        try:
            from System import Action

            pdf_win = webview.create_window("NetMap PDF Export", html=html_str, hidden=True)
            pdf_win.events.loaded.wait(timeout=10.0)
            time.sleep(0.5)
            inst = pdf_win.gui.BrowserView.instances.get(pdf_win.uid)

            if inst is None:
                try:
                    pdf_win.destroy()
                except Exception:
                    pass
                return export_pdf_passport(project, out_abs, include_passwords=include_passwords)

            done = threading.Event()
            err_box = [None]

            def on_ui():
                try:
                    cw = inst.browser.webview.CoreWebView2
                    ps = cw.Environment.CreatePrintSettings()
                    ps.Orientation = type(ps.Orientation).Landscape
                    ps.ShouldPrintBackgrounds = True
                    task = cw.PrintToPdfAsync(out_abs, ps)

                    def wait_task():
                        for _ in range(100):
                            if task.IsCompleted:
                                break
                            time.sleep(0.1)
                        done.set()

                    threading.Thread(target=wait_task, daemon=True).start()
                except Exception as exc:
                    err_box[0] = str(exc)
                    done.set()

            inst.Invoke(Action(on_ui))
            done.wait(timeout=15.0)
            try:
                pdf_win.destroy()
            except Exception:
                pass

            if err_box[0]:
                raise RuntimeError(err_box[0])
            if os.path.isfile(out_abs) and os.path.getsize(out_abs) > 500:
                return out_abs
        except Exception:
            pass

        return export_pdf_passport(project, out_abs, include_passwords=include_passwords)

    def export_png_base64(self, b64_data: str, subnet_name: str = "network"):
        slug = self._safe_slug(subnet_name)
        path = self._dialog_first(self._window.create_file_dialog(
            webview.FileDialog.SAVE,
            save_filename=f"network_{slug}.png",
            file_types=("Изображение PNG (*.png)",),
        ))
        if not path:
            return {"cancelled": True}
        if not path.lower().endswith(".png"):
            path += ".png"
        try:
            with open(path, "wb") as f:
                f.write(base64.b64decode(b64_data))
            return {"path": path}
        except Exception as e:
            return {"error": str(e)}


def main():
    initial_file = sys.argv[1] if len(sys.argv) > 1 else None
    api = NetMapAPI(initial_project_path=initial_file)
    ui_entry = resource_path(os.path.join("ui", "index.html"))

    window = webview.create_window(
        title="NetMap Studio by Barkasov — Схема сети L2/L3",
        url=ui_entry,
        js_api=api,
        width=1480,
        height=900,
        min_size=(1060, 680),
        background_color="#0f172a",
    )
    api.attach_window(window)
    webview.start(gui="edgechromium", debug=False)


if __name__ == "__main__":
    main()
