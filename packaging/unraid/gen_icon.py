#!/usr/bin/env python3
"""Generates a crisp 64x64 RGBA PNG plugin icon for Unraid Settings -> Network Services."""
import math
import struct
import sys
import zlib


def make_png(width: int, height: int, rgba: bytes) -> bytes:
    def chunk(ctype: bytes, data: bytes) -> bytes:
        c = ctype + data
        return struct.pack(">I", len(data)) + c + struct.pack(">I", zlib.crc32(c) & 0xFFFFFFFF)

    raw = bytearray()
    stride = width * 4
    for y in range(height):
        raw.append(0)
        raw.extend(rgba[y * stride : (y + 1) * stride])

    ihdr = struct.pack(">IIBBBBB", width, height, 8, 6, 0, 0, 0)
    return (
        b"\x89PNG\r\n\x1a\n"
        + chunk(b"IHDR", ihdr)
        + chunk(b"IDAT", zlib.compress(bytes(raw), 9))
        + chunk(b"IEND", b"")
    )


def render_hypha_icon(size: int = 64) -> bytes:
    buf = bytearray(size * size * 4)
    cx = (size - 1) / 2.0
    cy = (size - 1) / 2.0
    sats = [
        (cx, cy - 21.0),
        (cx - 18.2, cy + 10.5),
        (cx + 18.2, cy + 10.5),
    ]

    for y in range(size):
        for x in range(size):
            dx = x - cx
            dy = y - cy
            dist = math.hypot(dx, dy)

            # Dark rounded badge backdrop
            r, g, b, a = 15.0, 23.0, 42.0, 0.0
            if dist < 30.5:
                a = min(1.0, max(0.0, (30.5 - dist) / 1.5))

            # Subtle outer border
            if abs(dist - 29.0) < 1.5:
                ba = min(1.0, max(0.0, 1.0 - abs(dist - 29.0) / 1.5)) * 0.65
                r = 56.0 * ba + r * (1.0 - ba)
                g = 189.0 * ba + g * (1.0 - ba)
                b = 248.0 * ba + b * (1.0 - ba)

            # Mesh ring
            ring_d = abs(dist - 19.5)
            if ring_d < 3.0:
                ra = min(1.0, max(0.0, 1.0 - ring_d / 3.0)) * 0.92
                r = 56.0 * ra + r * (1.0 - ra)
                g = 189.0 * ra + g * (1.0 - ra)
                b = 248.0 * ra + b * (1.0 - ra)

            # 3 satellite nodes
            for sx, sy in sats:
                sd = math.hypot(x - sx, y - sy)
                if sd < 5.8:
                    sa = min(1.0, max(0.0, (5.8 - sd) / 1.5))
                    r = 129.0 * sa + r * (1.0 - sa)
                    g = 140.0 * sa + g * (1.0 - sa)
                    b = 248.0 * sa + b * (1.0 - sa)

            # Emerald glowing hub core
            if dist < 10.5:
                ca = min(1.0, max(0.0, (10.5 - dist) / 1.8))
                r = 16.0 * ca + r * (1.0 - ca)
                g = 185.0 * ca + g * (1.0 - ca)
                b = 129.0 * ca + b * (1.0 - ca)

            idx = (y * size + x) * 4
            buf[idx] = int(round(min(255.0, max(0.0, r))))
            buf[idx + 1] = int(round(min(255.0, max(0.0, g))))
            buf[idx + 2] = int(round(min(255.0, max(0.0, b))))
            buf[idx + 3] = int(round(min(255.0, max(0.0, a * 255.0))))

    return make_png(size, size, bytes(buf))


if __name__ == "__main__":
    out_path = sys.argv[1]
    with open(out_path, "wb") as f:
        f.write(render_hypha_icon(64))
