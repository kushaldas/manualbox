#!/usr/bin/env python3
"""Generate app and tray icons from SVG, or just the macOS icon from PNG.

Usage:
    python3 scripts/generate_icons.py
    python3 scripts/generate_icons.py --icns-from-png src/assets/icons/manualbox.png
"""

from __future__ import annotations

import argparse
import shutil
import struct
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
APP_SVG = ROOT / "src" / "assets" / "icons" / "manualbox.svg"
TRAY_SVG = ROOT / "src" / "assets" / "icons" / "trayicon.svg"
APP_PNG = ROOT / "src" / "assets" / "icons" / "manualbox.png"
TAURI_ICONS = ROOT / "src-tauri" / "icons"


def render_svg_to_png_bytes(svg_path: Path, size: int) -> bytes:
    """Render an SVG file to a square RGBA PNG of `size x size` pixels."""
    # Prefer rsvg-convert CLI if installed.
    rsvg_cli = shutil.which("rsvg-convert")
    if rsvg_cli:
        return subprocess.check_output(
            [rsvg_cli, "-w", str(size), "-h", str(size), "-f", "png", str(svg_path)]
        )

    # Otherwise use GdkPixbuf (backed by librsvg) via PyGObject.
    try:
        import gi

        gi.require_version("GdkPixbuf", "2.0")
        from gi.repository import GdkPixbuf

        pixbuf = GdkPixbuf.Pixbuf.new_from_file_at_scale(
            str(svg_path), size, size, True
        )
        ok, data = pixbuf.save_to_bufferv("png", [], [])
        if not ok:
            raise RuntimeError("GdkPixbuf failed to encode PNG")
        return bytes(data)
    except Exception as exc:
        raise RuntimeError(
            "Could not render SVG to PNG. Install `rsvg-convert` (librsvg2-tools) "
            "or Python `PyGObject` with `gdk-pixbuf2` + `librsvg2`."
        ) from exc


def write_png(svg_path: Path, dest: Path, size: int) -> bytes:
    data = render_svg_to_png_bytes(svg_path, size)
    dest.parent.mkdir(parents=True, exist_ok=True)
    dest.write_bytes(data)
    return data


def build_ico(png_by_size: dict[int, bytes]) -> bytes:
    """Pack multiple RGBA PNG images into a standard Windows .ico container."""
    sizes = sorted(png_by_size.keys())
    header = struct.pack("<HHH", 0, 1, len(sizes))
    entries = bytearray()
    payload = bytearray()
    offset = 6 + 16 * len(sizes)

    for size in sizes:
        png_data = png_by_size[size]
        dim = 0 if size >= 256 else size
        entries.extend(
            struct.pack(
                "<BBBBHHII",
                dim,
                dim,
                0,
                0,
                1,
                32,
                len(png_data),
                offset,
            )
        )
        payload.extend(png_data)
        offset += len(png_data)

    return header + bytes(entries) + bytes(payload)


def build_icns(png_by_size: dict[int, bytes]) -> bytes:
    """Pack PNG chunks into an Apple .icns container (macOS 10.7+ RGBA PNG format)."""
    chunks_spec = [
        (b"icp4", 16),
        (b"icp5", 32),
        (b"icp6", 64),
        (b"ic07", 128),
        (b"ic08", 256),
        (b"ic09", 512),
        (b"ic10", 1024),
        (b"ic11", 32),   # 16x16@2x
        (b"ic12", 64),   # 32x32@2x
        (b"ic13", 256),  # 128x128@2x
        (b"ic14", 512),  # 256x256@2x
    ]
    body = bytearray()
    for ostype, size in chunks_spec:
        png_data = png_by_size[size]
        body.extend(struct.pack(">4sI", ostype, 8 + len(png_data)))
        body.extend(png_data)
    return struct.pack(">4sI", b"icns", 8 + len(body)) + bytes(body)


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument(
        "--icns-from-png",
        metavar="PNG",
        help="Build only icon.icns from the given PNG using ImageMagick",
    )
    args = parser.parse_args()

    if args.icns_from_png:
        pngs = {}
        for size in (16, 32, 64, 128, 256, 512, 1024):
            pngs[size] = subprocess.check_output(
                ["convert", args.icns_from_png, "-resize", f"{size}x{size}", "-strip", "PNG32:-"]
            )
        TAURI_ICONS.mkdir(parents=True, exist_ok=True)
        (TAURI_ICONS / "icon.icns").write_bytes(build_icns(pngs))
        return 0

    for src in (APP_SVG, TRAY_SVG):
        if not src.is_file():
            print(f"Missing SVG source: {src}", file=sys.stderr)
            return 1

    app_pngs: dict[int, bytes] = {}
    for size in (16, 24, 32, 48, 64, 128, 256, 512, 1024):
        app_pngs[size] = render_svg_to_png_bytes(APP_SVG, size)

    TAURI_ICONS.mkdir(parents=True, exist_ok=True)
    APP_PNG.write_bytes(app_pngs[256])
    (TAURI_ICONS / "32x32.png").write_bytes(app_pngs[32])
    (TAURI_ICONS / "128x128.png").write_bytes(app_pngs[128])
    (TAURI_ICONS / "128x128@2x.png").write_bytes(app_pngs[256])
    (TAURI_ICONS / "icon.png").write_bytes(app_pngs[512])

    ico_sizes = {s: app_pngs[s] for s in (16, 24, 32, 48, 64, 128, 256)}
    (TAURI_ICONS / "icon.ico").write_bytes(build_ico(ico_sizes))
    (TAURI_ICONS / "icon.icns").write_bytes(build_icns(app_pngs))

    write_png(TRAY_SVG, TAURI_ICONS / "trayicon.png", 48)

    print(f"Generated transparent app and tray icons in {TAURI_ICONS} and {APP_PNG}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
