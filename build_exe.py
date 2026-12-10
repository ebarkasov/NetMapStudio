"""Build script for NetMapStudio.exe (generates crisp .ico icon + runs PyInstaller --onefile --windowed)."""

import os
import struct
import subprocess
import sys
import zlib

ROOT = os.path.dirname(os.path.abspath(__file__))
ASSETS = os.path.join(ROOT, "assets")
ICON_PATH = os.path.join(ASSETS, "icon.ico")


def make_png_rgba(w: int, h: int, pixels: bytearray) -> bytes:
    """Minimal pure-Python RGBA PNG encoder."""
    def chunk(ctype: bytes, data: bytes) -> bytes:
        c = ctype + data
        return struct.pack("!I", len(data)) + c + struct.pack("!I", zlib.crc32(c) & 0xFFFFFFFF)

    raw = bytearray()
    stride = w * 4
    for y in range(h):
        raw.append(0)  # filter type 0
        raw.extend(pixels[y * stride:(y + 1) * stride])

    ihdr = struct.pack("!IIBBBBB", w, h, 8, 6, 0, 0, 0)
    return (
        b"\x89PNG\r\n\x1a\n"
        + chunk(b"IHDR", ihdr)
        + chunk(b"IDAT", zlib.compress(bytes(raw), 9))
        + chunk(b"IEND", b"")
    )


def generate_icon(path: str):
    """Draw a modern 64x64 Windows 11 network topology icon and save as PNG-inside-ICO."""
    os.makedirs(os.path.dirname(path), exist_ok=True)
    w = h = 64
    px = bytearray(w * h * 4)

    def blend(x, y, r, g, b, a=255):
        if not (0 <= x < w and 0 <= y < h):
            return
        idx = (y * w + x) * 4
        if a >= 255:
            px[idx:idx + 4] = bytes([r, g, b, 255])
            return
        fa = a / 255.0
        ba = px[idx + 3] / 255.0
        oa = fa + ba * (1.0 - fa)
        if oa <= 0:
            return
        px[idx] = int((r * fa + px[idx] * ba * (1.0 - fa)) / oa)
        px[idx + 1] = int((g * fa + px[idx + 1] * ba * (1.0 - fa)) / oa)
        px[idx + 2] = int((b * fa + px[idx + 2] * ba * (1.0 - fa)) / oa)
        px[idx + 3] = int(oa * 255)

    # Rounded dark slate background with subtle border
    rad = 14
    for y in range(h):
        for x in range(w):
            dx = max(rad - x, 0, x - (w - 1 - rad))
            dy = max(rad - y, 0, y - (h - 1 - rad))
            dist = (dx * dx + dy * dy) ** 0.5
            if dist <= rad:
                # Subtle vertical gradient (#0f172a -> #1e293b)
                t = y / (h - 1)
                r = int(15 + 18 * t)
                g = int(23 + 22 * t)
                b = int(42 + 24 * t)
                if dist >= rad - 1.6:
                    blend(x, y, 56, 189, 248, 220)
                else:
                    blend(x, y, r, g, b, 255)

    # Draw crisp lines connecting topology nodes
    def draw_line(x0, y0, x1, y1, color, thickness=2.2):
        r, g, b = color
        steps = int(max(abs(x1 - x0), abs(y1 - y0)) * 2) + 1
        for i in range(steps + 1):
            cx = x0 + (x1 - x0) * i / steps
            cy = y0 + (y1 - y0) * i / steps
            for oy in range(-3, 4):
                for ox in range(-3, 4):
                    px_x, px_y = int(round(cx + ox)), int(round(cy + oy))
                    d = ((px_x - cx) ** 2 + (px_y - cy) ** 2) ** 0.5
                    if d <= thickness:
                        alpha = int(255 * max(0.0, min(1.0, (thickness - d) * 1.4)))
                        blend(px_x, px_y, r, g, b, alpha)

    def draw_circle(cx, cy, radius, fill, ring=None):
        for y in range(int(cy - radius - 2), int(cy + radius + 3)):
            for x in range(int(cx - radius - 2), int(cx + radius + 3)):
                d = ((x - cx) ** 2 + (y - cy) ** 2) ** 0.5
                if d <= radius:
                    if ring and d >= radius - 1.7:
                        blend(x, y, *ring, 255)
                    else:
                        blend(x, y, *fill, 255)

    # Topology links (core switch -> 3 lower nodes)
    draw_line(32, 19, 17, 45, (56, 189, 248), 2.2)
    draw_line(32, 19, 32, 47, (167, 139, 250), 2.4)
    draw_line(32, 19, 47, 45, (52, 211, 153), 2.2)
    draw_line(17, 45, 47, 45, (100, 116, 139), 1.5)

    # Nodes
    draw_circle(32, 19, 8.2, (56, 189, 248), (241, 245, 249))   # Core switch (cyan)
    draw_circle(17, 45, 6.4, (52, 211, 153), (241, 245, 249))   # Server (emerald)
    draw_circle(32, 47, 6.4, (167, 139, 250), (241, 245, 249))  # VM (violet)
    draw_circle(47, 45, 6.4, (251, 191, 36), (241, 245, 249))   # PC (amber)

    png_bytes = make_png_rgba(w, h, px)
    # Wrap PNG directly in ICO container (standard Vista/Win10/Win11 ICO format)
    ico_header = struct.pack("<HHH", 0, 1, 1)
    ico_entry = struct.pack("<BBBBHHII", w, h, 0, 0, 1, 32, len(png_bytes), 6 + 16)
    with open(path, "wb") as f:
        f.write(ico_header + ico_entry + png_bytes)
    print(f"Generated icon: {path} ({len(png_bytes)} bytes)")


def build():
    generate_icon(ICON_PATH)
    pyinstaller = os.path.join(ROOT, ".venv", "Scripts", "pyinstaller.exe")
    cmd = [
        pyinstaller,
        "--noconfirm",
        "--clean",
        "--onefile",
        "--windowed",
        "--name", "NetMapStudio",
        "--icon", ICON_PATH,
        "--add-data", f"{os.path.join(ROOT, 'ui')};ui",
        "--collect-all", "webview",
        "--collect-all", "clr_loader",
        "--collect-all", "pythonnet",
        "--collect-all", "cryptography",
        "--hidden-import", "clr",
        "--hidden-import", "bottle",
        os.path.join(ROOT, "app.py"),
    ]
    print("Running:", " ".join(cmd))
    res = subprocess.run(cmd, cwd=ROOT)
    sys.exit(res.returncode)


if __name__ == "__main__":
    build()
