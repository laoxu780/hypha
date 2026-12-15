#!/usr/bin/env python3
"""Render the Hypha mesh mark and write a PNG or a macOS ICNS container."""

import argparse
import math
from pathlib import Path
import struct
import zlib


def render(size):
    # Signed distance to the rounded-square tile and the three-node mesh mark.
    pixels = bytearray()
    for y in range(size):
        pixels.append(0)
        for x in range(size):
            u, v = (x + 0.5) / size, (y + 0.5) / size
            dx, dy = abs(u - 0.5), abs(v - 0.5)
            tile = math.hypot(max(dx - 0.31, 0), max(dy - 0.31, 0)) - 0.14
            alpha = max(0, min(1, 0.5 - tile * size))
            gradient = min(1, u * 0.55 + v * 0.45)
            background = (23 + 28 * gradient, 47 + 31 * gradient, 89 + 60 * gradient)
            center = math.hypot(dx, dy)
            ring = abs(center - 0.241) - 0.023
            satellites = min(math.hypot(u - cx, v - cy) for cx, cy in ((0.5, 0.259), (0.291, 0.6205), (0.709, 0.6205))) - 0.062
            highlight = max(0, min(1, 0.5 - min(ring, satellites) * size))
            core = max(0, min(1, 0.5 - (center - 0.105) * size))
            color = [base * (1 - highlight) + bright * highlight for base, bright in zip(background, (111, 219, 248))]
            color = [base * (1 - core) + bright * core for base, bright in zip(color, (84, 239, 170))]
            pixels.extend((*map(round, color), round(alpha * 255)))
    return pixels


def chunk(kind, data):
    return struct.pack(">I", len(data)) + kind + data + struct.pack(">I", zlib.crc32(kind + data))


def png(size):
    return (b"\x89PNG\r\n\x1a\n" + chunk(b"IHDR", struct.pack(">IIBBBBB", size, size, 8, 6, 0, 0, 0))
            + chunk(b"IDAT", zlib.compress(render(size), 9)) + chunk(b"IEND", b""))


def icns():
    icons = bytearray()
    for kind, size in ((b"icp4", 16), (b"icp5", 32), (b"icp6", 64), (b"ic07", 128),
                       (b"ic08", 256), (b"ic09", 512), (b"ic10", 1024)):
        data = png(size)
        icons.extend(kind + struct.pack(">I", 8 + len(data)) + data)
    return b"icns" + struct.pack(">I", 8 + len(icons)) + icons


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("output", type=Path)
    args = parser.parse_args()
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_bytes(png(256) if args.output.suffix == ".png" else icns())
