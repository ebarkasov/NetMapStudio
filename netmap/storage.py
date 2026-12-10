"""Persistent local storage for NetMap Studio by Barkasov: Recent Projects & Auto-Save drafts."""

from __future__ import annotations

import json
import os
import tempfile
import time
from typing import Any, Optional

from netmap.crypto import decrypt_project, encrypt_project
from netmap.merger import ensure_project_subnets

MAX_RECENT_PROJECTS = 10


def default_app_data_dir() -> str:
    """Return per-user writable data directory on Windows (%LOCALAPPDATA%\\NetMapStudio)."""
    base = os.environ.get("LOCALAPPDATA") or os.environ.get("APPDATA") or os.path.expanduser("~")
    return os.path.join(base, "NetMapStudio")


def _now_str() -> str:
    return time.strftime("%Y-%m-%d %H:%M:%S")


def _short_time_str() -> str:
    return time.strftime("%H:%M")


def _detect_format(path: str) -> str:
    low = (path or "").lower()
    if low.endswith(".netmap"):
        return "netmap"
    if low.endswith((".html", ".htm")):
        return "html"
    return "json"


def _write_bytes_atomic(target_path: str, data: bytes) -> None:
    parent = os.path.dirname(os.path.abspath(target_path))
    os.makedirs(parent, exist_ok=True)
    fd, tmp_path = tempfile.mkstemp(prefix=".nm_tmp_", dir=parent)
    try:
        with os.fdopen(fd, "wb") as f:
            f.write(data)
            f.flush()
            os.fsync(f.fileno())
        os.replace(tmp_path, target_path)
    except Exception:
        try:
            os.remove(tmp_path)
        except OSError:
            pass
        raise


def _write_json_atomic(target_path: str, payload: Any) -> None:
    raw = json.dumps(payload, ensure_ascii=False, indent=2).encode("utf-8")
    _write_bytes_atomic(target_path, raw)


class AppStorage:
    """Manages recent_projects.json and crash-safe autosave drafts."""

    def __init__(self, data_dir: Optional[str] = None):
        self.data_dir = os.path.abspath(data_dir or default_app_data_dir())
        self.recent_file = os.path.join(self.data_dir, "recent_projects.json")
        self.autosave_json_file = os.path.join(self.data_dir, "autosave_draft.json")
        self.autosave_enc_file = os.path.join(self.data_dir, "autosave_draft.netmap")
        self.autosave_meta_file = os.path.join(self.data_dir, "autosave_meta.json")

    # ---------------- Recent Projects ----------------

    def _read_recent_raw(self) -> list[dict]:
        if not os.path.isfile(self.recent_file):
            return []
        try:
            with open(self.recent_file, "r", encoding="utf-8") as f:
                data = json.load(f)
            if isinstance(data, list):
                return [item for item in data if isinstance(item, dict) and item.get("path")]
        except Exception:
            pass
        return []

    def list_recent(self) -> list[dict]:
        entries = self._read_recent_raw()
        result = []
        for item in entries[:MAX_RECENT_PROJECTS]:
            p = str(item.get("path") or "")
            rec = dict(item)
            rec["basename"] = os.path.basename(p) or p
            rec["exists"] = os.path.isfile(p)
            result.append(rec)
        return result

    def add_recent(self, path: str, project: Optional[dict] = None) -> list[dict]:
        if not path:
            return self.list_recent()
        abs_path = os.path.abspath(path)
        norm_new = os.path.normcase(abs_path)

        meta = (project or {}).get("meta") or {}
        nodes = (project or {}).get("nodes") or []
        visible_cnt = sum(1 for n in nodes if isinstance(n, dict) and not n.get("hidden"))

        entry = {
            "path": abs_path,
            "basename": os.path.basename(abs_path),
            "title": str(meta.get("title") or os.path.splitext(os.path.basename(abs_path))[0]),
            "subnet": str(meta.get("subnet") or ""),
            "nodesCount": visible_cnt,
            "format": _detect_format(abs_path),
            "lastOpened": _now_str(),
        }

        existing = [
            it for it in self._read_recent_raw()
            if os.path.normcase(os.path.abspath(str(it.get("path") or ""))) != norm_new
        ]
        updated = [entry] + existing[: MAX_RECENT_PROJECTS - 1]
        try:
            _write_json_atomic(self.recent_file, updated)
        except Exception:
            pass
        return self.list_recent()

    def remove_recent(self, path: str) -> list[dict]:
        norm_target = os.path.normcase(os.path.abspath(path)) if path else ""
        updated = [
            it for it in self._read_recent_raw()
            if os.path.normcase(os.path.abspath(str(it.get("path") or ""))) != norm_target
        ]
        try:
            _write_json_atomic(self.recent_file, updated)
        except Exception:
            pass
        return self.list_recent()

    def clear_recent(self) -> list[dict]:
        try:
            _write_json_atomic(self.recent_file, [])
        except Exception:
            pass
        return []

    # ---------------- Auto-Save Drafts ----------------

    def _remove_if_exists(self, path: str) -> None:
        try:
            if os.path.isfile(path):
                os.remove(path)
        except OSError:
            pass

    def save_autosave(
        self,
        project: dict,
        source_path: str = "",
        is_encrypted: bool = False,
        password: Optional[str] = None,
    ) -> dict:
        if not isinstance(project, dict):
            return {"ok": False, "error": "Пустой проект"}

        meta = project.get("meta") or {}
        nodes = project.get("nodes") or []
        visible_cnt = sum(1 for n in nodes if isinstance(n, dict) and not n.get("hidden"))
        saved_at = _now_str()
        saved_short = _short_time_str()
        summary = {
            "savedAt": saved_at,
            "savedTime": saved_short,
            "sourcePath": os.path.abspath(source_path) if source_path else "",
            "title": str(meta.get("title") or "Без названия"),
            "subnet": str(meta.get("subnet") or ""),
            "nodesCount": visible_cnt,
            "encrypted": bool(is_encrypted),
        }

        if is_encrypted:
            if not password:
                # Never write plaintext credentials for an encrypted .netmap project!
                return {"ok": False, "skipped": True, "reason": "no_session_password"}
            blob = encrypt_project(project, password)
            _write_bytes_atomic(self.autosave_enc_file, blob)
            _write_json_atomic(self.autosave_meta_file, summary)
            self._remove_if_exists(self.autosave_json_file)
            return {"ok": True, **summary}

        payload = dict(summary)
        payload["project"] = project
        _write_json_atomic(self.autosave_json_file, payload)
        self._remove_if_exists(self.autosave_enc_file)
        self._remove_if_exists(self.autosave_meta_file)
        return {"ok": True, **summary}

    def get_autosave_info(self) -> Optional[dict]:
        # Prefer encrypted draft if present with metadata
        if os.path.isfile(self.autosave_enc_file) and os.path.isfile(self.autosave_meta_file):
            try:
                with open(self.autosave_meta_file, "r", encoding="utf-8") as f:
                    meta = json.load(f)
                if isinstance(meta, dict):
                    meta["exists"] = True
                    meta["encrypted"] = True
                    return meta
            except Exception:
                pass

        if os.path.isfile(self.autosave_json_file):
            try:
                with open(self.autosave_json_file, "r", encoding="utf-8") as f:
                    data = json.load(f)
                if isinstance(data, dict) and isinstance(data.get("project"), dict):
                    return {
                        "exists": True,
                        "savedAt": data.get("savedAt", ""),
                        "savedTime": data.get("savedTime", ""),
                        "sourcePath": data.get("sourcePath", ""),
                        "title": data.get("title", "Черновик"),
                        "subnet": data.get("subnet", ""),
                        "nodesCount": int(data.get("nodesCount", 0)),
                        "encrypted": False,
                    }
            except Exception:
                pass

        return None

    def load_autosave(self, password: Optional[str] = None) -> dict:
        if os.path.isfile(self.autosave_enc_file) and os.path.isfile(self.autosave_meta_file):
            meta = self.get_autosave_info() or {}
            if not password:
                return {"needsPassword": True, "meta": meta}
            try:
                with open(self.autosave_enc_file, "rb") as f:
                    raw = f.read()
                proj = ensure_project_subnets(decrypt_project(raw, password))
                return {
                    "project": proj,
                    "sourcePath": meta.get("sourcePath", ""),
                    "savedAt": meta.get("savedAt", ""),
                    "encrypted": True,
                }
            except Exception as e:
                return {"error": str(e)}

        if os.path.isfile(self.autosave_json_file):
            try:
                with open(self.autosave_json_file, "r", encoding="utf-8") as f:
                    data = json.load(f)
                proj = ensure_project_subnets(data["project"])
                return {
                    "project": proj,
                    "sourcePath": data.get("sourcePath", ""),
                    "savedAt": data.get("savedAt", ""),
                    "encrypted": False,
                }
            except Exception as e:
                return {"error": str(e)}

        return {"error": "Черновик автосохранения не найден"}

    def clear_autosave(self) -> dict:
        self._remove_if_exists(self.autosave_json_file)
        self._remove_if_exists(self.autosave_enc_file)
        self._remove_if_exists(self.autosave_meta_file)
        return {"ok": True}
