#!/usr/bin/env python3
"""Generate a crisp macOS AppIcon.icns for Retro Net Proxy (zero external deps)."""

import math
import os
import shutil
import struct
import subprocess
import sys
import tempfile
import zlib


def write_png(path: str, w: int, h: int, rgba: bytearray) -> None:
    def chunk(tag: bytes, data: bytes) -> bytes:
        crc = zlib.crc32(tag + data) & 0xFFFFFFFF
        return struct.pack(">I", len(data)) + tag + data + struct.pack(">I", crc)

    raw = bytearray()
    stride = w * 4
    for y in range(h):
        raw.append(0)
        raw.extend(rgba[y * stride : (y + 1) * stride])
    ihdr = struct.pack(">IIBBBBB", w, h, 8, 6, 0, 0, 0)
    png = (
        b"\x89PNG\r\n\x1a\n"
        + chunk(b"IHDR", ihdr)
        + chunk(b"IDAT", zlib.compress(bytes(raw), 6))
        + chunk(b"IEND", b"")
    )
    with open(path, "wb") as f:
        f.write(png)


def render_icon(size: int) -> bytearray:
    buf = bytearray(size * size * 4)
    cx = size * 0.5
    cy = size * 0.5
    rad = size * 0.42
    corner = size * 0.20
    margin = size * 0.06
    for y in range(size):
        for x in range(size):
            # Rounded squircle background (deep C64 blue -> twilight gradient)
            dx = max(0.0, abs(x - cx) - (size * 0.5 - margin - corner))
            dy = max(0.0, abs(y - cy) - (size * 0.5 - margin - corner))
            dist_box = math.hypot(dx, dy) - corner
            if dist_box > 0.5:
                continue
            alpha = 255 if dist_box < -0.5 else int(max(0.0, min(1.0, 0.5 - dist_box)) * 255)
            t = y / float(size)
            r = int(28 + 26 * (1.0 - t))
            g = int(34 + 34 * (1.0 - t))
            b = int(106 + 68 * (1.0 - t))

            # Retro CRT frame border
            if dist_box > -size * 0.045:
                r, g, b = 112, 164, 178  # C64 cyan accent

            # Inner glowing globe / proxy latitude & longitude arcs
            gx = (x - cx) / rad
            gy = (y - cy) / rad
            gdist = math.hypot(gx, gy)
            if 0.62 <= gdist <= 0.72:
                r, g, b = 112, 224, 176  # bright mint ring
            elif gdist < 0.62:
                # Subtle scanline + grid lines
                if abs(gy) < 0.045 or abs(abs(gy) - 0.32) < 0.032:
                    r, g, b = 108, 210, 232
                elif abs(gx) < 0.045 or abs(abs(gx) - 0.34 * math.sqrt(max(0.05, 1.0 - gy * gy))) < 0.035:
                    r, g, b = 108, 210, 232
                elif (y % max(2, size // 32)) == 0:
                    r = min(255, r + 14)
                    g = min(255, g + 18)
                    b = min(255, b + 28)

            # Retro rainbow stripe accent along bottom inside bezel
            if size * 0.77 <= y <= size * 0.84 and size * 0.22 <= x <= size * 0.78:
                band = int(((x - size * 0.22) / (size * 0.56)) * 5)
                colors = [
                    (224, 72, 72),
                    (236, 148, 56),
                    (244, 216, 78),
                    (92, 208, 120),
                    (88, 168, 236),
                ]
                r, g, b = colors[max(0, min(4, band))]

            idx = (y * size + x) * 4
            buf[idx] = r
            buf[idx + 1] = g
            buf[idx + 2] = b
            buf[idx + 3] = alpha
    return buf


def main() -> int:
    if len(sys.argv) != 2:
        print("Usage: generate_icon.py <output.icns>", file=sys.stderr)
        return 2
    out_icns = sys.argv[1]
    tmp = tempfile.mkdtemp(prefix="bs_icon_")
    try:
        iconset = os.path.join(tmp, "AppIcon.iconset")
        os.makedirs(iconset, exist_ok=True)
        specs = [
            ("icon_16x16.png", 16),
            ("icon_16x16@2x.png", 32),
            ("icon_32x32.png", 32),
            ("icon_32x32@2x.png", 64),
            ("icon_128x128.png", 128),
            ("icon_128x128@2x.png", 256),
            ("icon_256x256.png", 256),
            ("icon_256x256@2x.png", 512),
            ("icon_512x512.png", 512),
            ("icon_512x512@2x.png", 1024),
        ]
        cache = {}
        for fname, sz in specs:
            if sz not in cache:
                cache[sz] = render_icon(sz)
            write_png(os.path.join(iconset, fname), sz, sz, cache[sz])
        subprocess.check_call(["iconutil", "-c", "icns", iconset, "-o", out_icns])
    finally:
        shutil.rmtree(tmp, ignore_errors=True)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
