"""Write a plainly visible test image: four coloured quadrants, 480 by 320."""

import struct
import sys
import zlib

WIDTH, HEIGHT = 480, 320
COLORS = (((230, 40, 40), (40, 200, 60)), ((40, 80, 230), (240, 220, 30)))


def chunk(kind, body):
    return (
        struct.pack(">I", len(body))
        + kind
        + body
        + struct.pack(">I", zlib.crc32(kind + body))
    )


rows = b"".join(
    b"\x00"
    + b"".join(bytes(COLORS[y >= HEIGHT // 2][x >= WIDTH // 2]) for x in range(WIDTH))
    for y in range(HEIGHT)
)
with open(sys.argv[1], "wb") as handle:
    handle.write(
        b"\x89PNG\r\n\x1a\n"
        + chunk(b"IHDR", struct.pack(">IIBBBBB", WIDTH, HEIGHT, 8, 2, 0, 0, 0))
        + chunk(b"IDAT", zlib.compress(rows))
        + chunk(b"IEND", b"")
    )
