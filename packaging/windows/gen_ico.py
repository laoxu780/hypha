#!/usr/bin/env python3
"""Generate the multi-resolution Hypha Windows icon without an image dependency."""

import argparse
from pathlib import Path
import struct
import sys

sys.dont_write_bytecode = True
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "macos"))
from gen_icon import png


def ico():
    sizes = (16, 24, 32, 48, 64, 128, 256)
    header = bytearray(struct.pack("<HHH", 0, 1, len(sizes)))
    images = bytearray()
    for size in sizes:
        image = png(size)
        width = size % 256
        offset = 6 + 16 * len(sizes) + len(images)
        header.extend(struct.pack("<BBBBHHII", width, width, 0, 0, 1, 32, len(image), offset))
        images.extend(image)
    return header + images


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("output", type=Path)
    args = parser.parse_args()
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_bytes(ico())
