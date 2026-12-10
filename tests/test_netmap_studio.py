r"""Comprehensive automated test suite for NetMap Studio by Barkasov.

Run with:
    .\.venv\Scripts\python.exe -m unittest discover -s tests -v
"""

import ast
import base64
import copy
import io
import json
import os
import re
import subprocess
import sys
import tempfile
import unittest
import xml.etree.ElementTree as ET
import zipfile

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if ROOT not in sys.path:
    sys.path.insert(0, ROOT)

import webview
from webview.util import parse_file_type

import app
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
from netmap.html_importer import normalize_extracted_payload, try_fast_parse_netmap_html
from netmap.layout import compute_layout
from netmap.merger import ensure_project_subnets, merge_projects
from netmap.pro_exporters import export_drawio, export_visio_vsdx, strip_passwords
from netmap.scanner import _parse_cidrs

SAMPLE_JSON = os.path.join(ROOT, "examples", "network_10_222_sample.json")


class _ValidatingMockWindow:
    """Mock PyWebView window that validates EVERY file_types tuple using real webview.util.parse_file_type!"""

    def __init__(self, return_path=None):
        self.return_path = return_path
        self.calls = []

    def create_file_dialog(self, dialog_type, directory="", allow_multiple=False, save_filename="", file_types=()):
        self.calls.append((dialog_type, file_types))
        for ft in file_types:
            # This is the EXACT call WinForms makes — raises ValueError on invalid characters like '-', '/', '.'
            desc, exts = parse_file_type(ft)
            assert desc and exts
        return (self.return_path,) if self.return_path else None


class TestFileDialogFilters(unittest.TestCase):
    """Ensure NO PyWebView WinForms file_types filter can ever silently fail again."""

    def test_ast_all_file_filters_in_app_py_are_valid(self):
        with open(os.path.join(ROOT, "app.py"), "r", encoding="utf-8") as f:
            src = f.read()
        tree = ast.parse(src)
        checked = []

        for node in ast.walk(tree):
            if isinstance(node, ast.Constant) and isinstance(node.value, str):
                if "(*." in node.value and node.value.endswith(")"):
                    checked.append(node.value)
                    desc, exts = parse_file_type(node.value)
                    self.assertTrue(desc, f"Empty description in filter: {node.value}")
                    self.assertTrue(exts, f"Empty extensions in filter: {node.value}")

        self.assertGreaterEqual(len(checked), 12, f"Expected >= 12 file filters in app.py, found {len(checked)}")

    def test_all_api_dialog_methods_invoke_valid_winforms_filters(self):
        with open(SAMPLE_JSON, "r", encoding="utf-8") as f:
            proj = json.load(f)
        api = app.NetMapAPI()
        mock_win = _ValidatingMockWindow(return_path=None)  # simulate user clicking Cancel after dialog opens
        api.attach_window(mock_win)

        self.assertEqual(api.open_project(), {"cancelled": True})
        self.assertEqual(api.import_html_file(), {"cancelled": True})
        self.assertEqual(api.save_project(proj, False), {"cancelled": True})
        self.assertEqual(api.save_project_encrypted(proj, "pass123"), {"cancelled": True})
        self.assertEqual(api.merge_with_project_file(proj), {"cancelled": True})
        self.assertEqual(api.compare_with_project_file(proj), {"cancelled": True})
        self.assertEqual(api.import_credentials_file(), {"cancelled": True})
        for fmt in ("html", "svg", "csv", "drawio", "vsdx", "pdf"):
            self.assertEqual(api.export_file(proj, fmt, "dark", False), {"cancelled": True})
        self.assertEqual(api.export_png_base64("", "net"), {"cancelled": True})

        self.assertEqual(len(mock_win.calls), 14)


class TestUIBindingsAndAPI(unittest.TestCase):
    """Static verification of HTML onclick handlers <-> JS functions <-> Python NetMapAPI methods."""

    def setUp(self):
        with open(os.path.join(ROOT, "ui", "index.html"), "r", encoding="utf-8") as f:
            self.html = f.read()
        with open(os.path.join(ROOT, "ui", "app.js"), "r", encoding="utf-8") as f:
            self.js = f.read()

    def test_every_html_event_handler_exists_in_app_js(self):
        defined_fns = set(re.findall(r"(?:async\s+)?function\s+([A-Za-z0-9_]+)\s*\(", self.js))
        attrs = re.findall(r'\bon(?:click|change|input|keydown)="([^"]+)"', self.html)
        missing = []
        for expr in attrs:
            for call in re.findall(r"\b([A-Za-z_][A-Za-z0-9_]*)\s*\(", expr):
                if call in ("if", "event", "stopPropagation"):
                    continue
                if call not in defined_fns:
                    missing.append(call)
        self.assertEqual(missing, [], f"HTML calls undefined JS functions: {missing}")

    def test_every_js_api_call_exists_on_python_netmap_api(self):
        api_methods = {m for m in dir(app.NetMapAPI) if not m.startswith("_") and callable(getattr(app.NetMapAPI, m))}
        js_calls = set(re.findall(r"api\(\)\.([A-Za-z0-9_]+)\s*\(", self.js))
        js_calls |= set(re.findall(r"pywebview\.api\.([A-Za-z0-9_]+)\s*\(", self.js))
        missing = sorted(js_calls - api_methods)
        self.assertEqual(missing, [], f"JS calls missing Python NetMapAPI methods: {missing}")

    def test_branding_present(self):
        self.assertIn("NetMap Studio by Barkasov", self.html)
        with open(os.path.join(ROOT, "app.py"), "r", encoding="utf-8") as f:
            app_src = f.read()
        self.assertIn("NetMap Studio by Barkasov", app_src)


class TestBackendEngines(unittest.TestCase):
    """Unit tests for scanning helpers, creds parser, encryption, diff, merge, layout, and exporters."""

    @classmethod
    def setUpClass(cls):
        with open(SAMPLE_JSON, "r", encoding="utf-8") as f:
            cls.sample = ensure_project_subnets(json.load(f))

    def test_multi_subnet_cidr_parser(self):
        nets = _parse_cidrs("10.222.100.0/24, 192.168.1.0/24\n172.16.5.0/24")
        self.assertEqual([str(n) for n in nets], ["10.222.100.0/24", "192.168.1.0/24", "172.16.5.0/24"])
        with self.assertRaises(ValueError):
            _parse_cidrs("10.0.0.0/16")

    def test_credentials_parser_ranges_quotes_wifi_and_csv(self):
        text = (
            'ESXi 10.222.100.101 root "TARroot 1"\n'
            "Арубы 10.222.100.107-9 admin/taradmin1\n"
            "Точка доступа 10.222.100.104 admin/taradmin\n"
            "SID get пароль 1z2x3c4v\n"
            "Панели 10.222.100.121-125 user/user\n"
        )
        p = parse_credentials_text(text)
        self.assertEqual(p["by_ip"]["10.222.100.101"][0]["pass"], "TARroot 1")
        for ip in ("10.222.100.107", "10.222.100.108", "10.222.100.109"):
            self.assertEqual(p["by_ip"][ip][0]["pass"], "taradmin1")
        self.assertEqual(len(p["by_ip"]["10.222.100.104"]), 2)
        self.assertEqual(p["by_ip"]["10.222.100.104"][1]["user"], "get")
        self.assertEqual(p["by_ip"]["10.222.100.125"][0]["user"], "user")

        csv_p = parse_credentials_text("ip;user;pass;label\n192.168.1.1;admin;secret;Router")
        self.assertEqual(csv_p["by_ip"]["192.168.1.1"][0]["pass"], "secret")

    def test_aes_256_gcm_netmap_encrypt_decrypt(self):
        blob = encrypt_project(self.sample, "MasterKey#2026")
        self.assertTrue(is_encrypted_blob(blob))
        restored = decrypt_project(blob, "MasterKey#2026")
        self.assertEqual(len(restored["nodes"]), len(self.sample["nodes"]))
        with self.assertRaises(ValueError):
            decrypt_project(blob, "WrongKey")

    def test_strip_passwords(self):
        clean = strip_passwords(self.sample)
        self.assertTrue(all(len(n.get("creds") or []) == 0 for n in clean["nodes"]))
        self.assertTrue(any(len(n.get("creds") or []) > 0 for n in self.sample["nodes"]))

    def test_diff_engine(self):
        base = copy.deepcopy(self.sample)
        cur = copy.deepcopy(self.sample)
        cur["nodes"].pop(-1)
        cur["nodes"][3]["rawPort"] = "p24"
        cur["nodes"][3]["ports"].append("3389 RDP")
        cur["nodes"].append({
            "id": "h_new", "ip": "10.222.100.251", "title": "new-box", "subtitle": "Test",
            "category": "server", "isVm": False, "mac": "AA:BB:CC:DD:EE:01", "ports": ["22 SSH"],
            "switchPort": "aruba1 p5", "rawPort": "p5", "sw": "sw_10_222_100_107", "hidden": False
        })
        d = compute_diff(cur, base)
        self.assertEqual(d["summary"]["added"], 1)
        self.assertEqual(d["summary"]["removed"], 1)
        self.assertEqual(d["summary"]["changed"], 1)

    def test_merge_two_networks_10_222_and_192_168(self):
        net2 = {
            "version": 2,
            "meta": {"title": "192.168.1.0/24", "subnet": "192.168.1.0/24", "gateway": "gw (.1)"},
            "switches": [], "uplinks": [], "vlans": {"10": "Office"}, "switchPorts": {}, "manualLinks": [],
            "nodes": [
                {"id": "h_192_168_1_1", "ip": "192.168.1.1", "title": "router", "subtitle": "GW", "category": "comm", "isVm": False, "mac": "D4:CA:6D:00:00:01", "ports": ["80 HTTP"], "switchPort": "L3", "sw": "", "rawPort": "", "creds": [], "hidden": False},
                {"id": "h_192_168_1_20", "ip": "192.168.1.20", "title": "pc-1", "subtitle": "PC", "category": "pc", "isVm": False, "mac": "38:A7:46:00:00:20", "ports": ["3389 RDP"], "switchPort": "L3", "sw": "", "rawPort": "", "creds": [], "hidden": False},
            ],
        }
        res = merge_projects(self.sample, net2)
        merged = res["project"]
        self.assertEqual(res["added"], 2)
        self.assertEqual(res["subnets"], ["10.222.100.0/24", "192.168.1.0/24"])
        self.assertEqual(len(merged["nodes"]), len(self.sample["nodes"]) + 2)

        lay = compute_layout(merged)
        self.assertEqual(len(lay["zones"]), 4)

        # Verify all exports on merged multi-subnet project
        html_str = export_standalone_html(merged, "dark")
        self.assertIn("192.168.1.0/24", html_str)
        roundtrip = try_fast_parse_netmap_html(html_str)
        self.assertIsNotNone(roundtrip)
        self.assertEqual(len(roundtrip["nodes"]), len(merged["nodes"]))
        self.assertEqual(roundtrip["meta"]["subnets"], ["10.222.100.0/24", "192.168.1.0/24"])

        svg_str = export_svg(merged, "dark")
        ET.fromstring(svg_str)

        csv_str = export_csv(merged)
        self.assertTrue(csv_str.startswith("\ufeffПодсеть;IP-адрес;"))
        self.assertIn("192.168.1.0/24;192.168.1.1;", csv_str)

        drawio_str = export_drawio(merged, "light")
        ET.fromstring(drawio_str)

        vsdx_bytes = export_visio_vsdx(merged, "light")
        zf = zipfile.ZipFile(io.BytesIO(vsdx_bytes))
        ET.fromstring(zf.read("visio/pages/page1.xml"))

    def test_full_node_and_network_editor_engine(self):
        # 1. Create empty project & add a second network with auto-created switch
        proj = create_empty_project("Офисная сеть", "192.168.1.0/24", "corp.local", "192.168.1.1")
        r1 = upsert_network(proj, new_cidr="192.168.1.0/24", name="Офис", gateway="192.168.1.1", create_switch=True)
        proj = r1["project"]
        self.assertIsNotNone(r1["createdSwitchId"])
        sw1_id = r1["createdSwitchId"]

        r2 = upsert_network(proj, new_cidr="10.10.20.0/24", name="Серверная", gateway="10.10.20.1", vlan=20, create_switch=True)
        proj = r2["project"]
        sw2_id = r2["createdSwitchId"]
        self.assertEqual(proj["meta"]["subnets"], ["10.10.20.0/24", "192.168.1.0/24"])

        # Add an uplink between the two switches and verify layout zone headers show custom network names
        proj["uplinks"].append({"fromSw": sw1_id, "toSw": sw2_id, "fromPort": "p25", "toPort": "p26", "speedMbps": 10000, "via": "manual"})
        normalize_project_state(proj)
        lay = compute_layout(proj)
        self.assertTrue(any("Офис" in z["header"] for z in lay["zones"]))
        self.assertTrue(any("Серверная" in z["header"] for z in lay["zones"]))
        self.assertTrue(any("p25" in u["label"] and "10G" in u["label"] for u in lay["uplinks"]))

        # 2. Duplicate a node -> next free IP & unique ID
        dup = duplicate_node(proj, sw1_id)
        proj = dup["project"]
        clone_id = dup["node"]["id"]
        self.assertNotEqual(clone_id, sw1_id)
        self.assertNotEqual(dup["node"]["ip"], "192.168.1.1")

        # 3. Bulk update nodes (move clone into 10.10.20.0/24 with IP rebase + VLAN 20 + shared cred)
        blk = bulk_update_nodes(proj, [clone_id], {
            "subnet": "10.10.20.0/24",
            "rebaseIps": True,
            "category": "server",
            "sw": sw2_id,
            "vlan": 20,
            "linkType": "10g",
            "addCred": {"label": "SSH", "user": "admin", "pass": "Pass123"},
        })
        proj = blk["project"]
        cloned = next(n for n in proj["nodes"] if n["id"] == clone_id)
        self.assertTrue(cloned["ip"].startswith("10.10.20."))
        self.assertEqual(cloned["category"], "server")
        self.assertEqual(cloned["sw"], sw2_id)
        self.assertEqual(cloned["vlan"], 20)
        self.assertEqual(cloned["creds"][0]["user"], "admin")

        # 4. Rebase an entire network CIDR (10.10.20.0/24 -> 10.50.60.0/24) and verify node IPs migrate!
        reb = upsert_network(proj, old_cidr="10.10.20.0/24", new_cidr="10.50.60.0/24", name="ЦОД", gateway="10.50.60.1", vlan=20, rebase_ips=True)
        proj = reb["project"]
        self.assertGreaterEqual(reb["rebasedIps"], 2)
        self.assertIn("10.50.60.0/24", proj["meta"]["subnets"])
        self.assertNotIn("10.10.20.0/24", proj["meta"]["subnets"])
        self.assertTrue(all(n["ip"].startswith("10.50.60.") for n in proj["nodes"] if n["subnet"] == "10.50.60.0/24"))

        # 5. HTML round-trip preserves custom network names!
        html_out = export_standalone_html(proj, "dark")
        rt = try_fast_parse_netmap_html(html_out)
        self.assertEqual(rt["networks"]["10.50.60.0/24"]["name"], "ЦОД")

        # 6. Permanent delete of a switch cleans up dangling uplinks and node.sw refs
        dres = delete_nodes(proj, [sw2_id])
        proj = dres["project"]
        self.assertEqual(dres["removed"], 1)
        self.assertEqual(proj["uplinks"], [])
        cloned_after = next(n for n in proj["nodes"] if n["id"] == clone_id)
        self.assertEqual(cloned_after["sw"], "")

        # 7. Delete network by moving its nodes into remaining network
        mv = delete_network(proj, "10.50.60.0/24", mode="move_nodes", target_cidr="192.168.1.0/24")
        proj = mv["project"]
        self.assertEqual(proj["meta"]["subnets"], ["192.168.1.0/24"])
        self.assertEqual(mv["affected"], 1)


class TestLiveWebView2Pipeline(unittest.TestCase):
    """End-to-end test inside real Edge WebView2: Open HTML, Import legacy HTML, Merge, Tabs, and PDF Export."""

    def test_webview2_e2e_open_import_merge_and_pdf(self):
        script = r"""
import json, os, sys, tempfile, time
sys.path.insert(0, %r)
import webview, app

sample_json = %r
legacy_html = r"c:\Users\Barkasov\Gemini\network_10_222.html"
tar_html = r"c:\Users\Barkasov\Gemini\tar_nvup_network.html"
tmp_dir = tempfile.mkdtemp(prefix="nm_e2e_")

api = app.NetMapAPI()
win = webview.create_window("E2E", app.resource_path(os.path.join("ui", "index.html")), js_api=api, width=1360, height=840, hidden=True)
api.attach_window(win)

def run():
    time.sleep(1.8)
    try:
        # 1. Mock OpenFileDialog returning network_10_222.html and click openProjectFile() from JS!
        orig_dialog = win.create_file_dialog
        selected = [legacy_html]
        def fake_dialog(dialog_type, directory="", allow_multiple=False, save_filename="", file_types=()):
            for ft in file_types:
                webview.util.parse_file_type(ft)
            return (selected[0],)
        win.create_file_dialog = fake_dialog

        win.evaluate_js("openProjectFile()")
        time.sleep(2.2)
        state1 = json.loads(win.evaluate_js(
            "JSON.stringify({"
            "nodes: PROJECT ? PROJECT.nodes.length : 0,"
            "svgNodes: document.querySelectorAll('.node-group').length,"
            "title: document.getElementById('proj-title').textContent,"
            "uplinkLabels: (LAYOUT && LAYOUT.uplinks || []).map(u => u.label),"
            "scrollW: document.documentElement.scrollWidth,"
            "innerW: window.innerWidth,"
            "inspectorRight: Math.round(document.querySelector('.inspector').getBoundingClientRect().right)"
            "})"
        ))
        assert state1["nodes"] == 58 and state1["svgNodes"] == 58, f"openProjectFile HTML failed: {state1}"
        assert any("p19" in u and "p22" in u for u in state1["uplinkLabels"]), f"Wrong uplink labels: {state1['uplinkLabels']}"
        assert state1["scrollW"] <= state1["innerW"] + 2, f"Horizontal overflow! scrollW={state1['scrollW']} > innerW={state1['innerW']}"
        assert state1["inspectorRight"] <= state1["innerW"] + 2, f"Inspector clipped! right={state1['inspectorRight']} > innerW={state1['innerW']}"

        # 2. Test live node editing, duplication, network editing, uplink editing, and Undo/Redo inside WebView2!
        win.evaluate_js('''
            (async () => {
                // Edit first non-switch node via Inspector form
                const firstNode = PROJECT.nodes.find(n => n.category !== 'switch');
                selectNode(firstNode.id);
                toggleEditMode();
                document.getElementById('ed-title').value = 'edited-host-e2e';
                document.getElementById('ed-mac').value = 'AA:BB:CC:11:22:33';
                document.getElementById('ed-ports').value = '22 SSH, 443 HTTPS';
                await saveNodeEdits();

                // Duplicate selected node
                await duplicateSelectedNode();

                // Open Network Editor and add a second network with switch
                openNetworkEditorModal('networks');
                document.getElementById('net-cidr').value = '192.168.55.0/24';
                document.getElementById('net-name').value = 'Филиал';
                document.getElementById('net-create-sw').checked = true;
                await saveNetworkForm();
                closeModal('modal-network-editor');
            })()
        ''')
        time.sleep(1.5)
        edit_state = json.loads(win.evaluate_js(
            "JSON.stringify({"
            "nodes: PROJECT.nodes.length,"
            "hasEdited: PROJECT.nodes.some(n => n.title === 'edited-host-e2e' && n.mac === 'AA:BB:CC:11:22:33' && n.ports.length === 2),"
            "subnets: getAllSubnets(),"
            "undoLen: UNDO_STACK.length,"
            "scrollW: document.documentElement.scrollWidth,"
            "innerW: window.innerWidth"
            "})"
        ))
        assert edit_state["nodes"] == 60, f"Expected 58 + 1 dup + 1 new switch = 60 nodes: {edit_state}"
        assert edit_state["hasEdited"], f"Node edit did not persist: {edit_state}"
        assert "192.168.55.0/24" in edit_state["subnets"], f"New network missing: {edit_state}"
        assert edit_state["undoLen"] >= 3, f"Undo stack not populated: {edit_state}"
        assert edit_state["scrollW"] <= edit_state["innerW"] + 2, f"Overflow after edits: {edit_state}"

        # Undo adding the new network and verify node count reverts from 60 -> 59
        win.evaluate_js("undoProject()")
        time.sleep(0.8)
        after_undo = json.loads(win.evaluate_js("JSON.stringify({nodes: PROJECT.nodes.length, subnets: getAllSubnets()})"))
        assert after_undo["nodes"] == 59 and "192.168.55.0/24" not in after_undo["subnets"], f"Undo failed: {after_undo}"

        # 3. Test importHtmlProject() button on tar_nvup_network.html (if present)
        if os.path.isfile(tar_html):
            selected[0] = tar_html
            win.evaluate_js("importHtmlProject()")
            time.sleep(2.2)
            state2 = json.loads(win.evaluate_js("JSON.stringify({nodes: PROJECT ? PROJECT.nodes.length : 0, svgNodes: document.querySelectorAll('.node-group').length})"))
            assert state2["nodes"] >= 60 and state2["svgNodes"] >= 60, f"importHtmlProject failed: {state2}"

        # 4. Test native PDF export inside live app
        out_pdf = os.path.join(tmp_dir, "e2e_passport.pdf")
        proj = json.load(open(sample_json, encoding="utf-8"))
        api._export_pdf_native(proj, out_pdf, include_passwords=False)
        assert os.path.isfile(out_pdf) and os.path.getsize(out_pdf) > 10000, "PDF export failed"

        print("E2E_ALL_PASSED", state1, flush=True)
    except Exception as exc:
        import traceback
        traceback.print_exc()
        print("E2E_FAILED:", exc, flush=True)
    finally:
        win.destroy()

webview.start(run, gui="edgechromium")
""" % (ROOT, SAMPLE_JSON)

        with tempfile.NamedTemporaryFile("w", suffix=".py", delete=False, encoding="utf-8") as tf:
            tf.write(script)
            script_path = tf.name

        try:
            res = subprocess.run([sys.executable, script_path], capture_output=True, text=True, timeout=45)
            self.assertEqual(res.returncode, 0, f"WebView2 E2E exited {res.returncode}:\n{res.stdout}\n{res.stderr}")
            self.assertIn("E2E_ALL_PASSED", res.stdout, f"WebView2 E2E did not pass:\n{res.stdout}\n{res.stderr}")
        finally:
            try:
                os.remove(script_path)
            except Exception:
                pass


if __name__ == "__main__":
    unittest.main(verbosity=2)
