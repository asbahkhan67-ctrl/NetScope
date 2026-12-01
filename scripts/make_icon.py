"""Pure-Python crisp multi-resolution NetScope Windows Icon generator (zero dependencies)."""

from __future__ import annotations

import math
import struct
import zlib
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
OUT_ICO = ROOT / "assets" / "netscope.ico"
OUT_PNG = ROOT / "assets" / "netscope.png"


def _png_chunk(tag: bytes, data: bytes) -> bytes:
    crc = zlib.crc32(tag + data) & 0xFFFFFFFF
    return struct.pack("!I", len(data)) + tag + data + struct.pack("!I", crc)


def encode_png(width: int, height: int, rgba: bytearray) -> bytes:
    raw = bytearray()
    stride = width * 4
    for y in range(height):
        raw.append(0)  # Filter type 0 (None)
        raw.extend(rgba[y * stride : (y + 1) * stride])
    ihdr = struct.pack("!IIBBBBB", width, height, 8, 6, 0, 0, 0)
    return (
        b"\x89PNG\r\n\x1a\n"
        + _png_chunk(b"IHDR", ihdr)
        + _png_chunk(b"IDAT", zlib.compress(bytes(raw), 9))
        + _png_chunk(b"IEND", b"")
    )


def _blend(dst: tuple[float, float, float, float], src: tuple[float, float, float, float]) -> tuple[float, float, float, float]:
    sa = src[3]
    da = dst[3]
    out_a = sa + da * (1.0 - sa)
    if out_a <= 1e-6:
        return (0.0, 0.0, 0.0, 0.0)
    r = (src[0] * sa + dst[0] * da * (1.0 - sa)) / out_a
    g = (src[1] * sa + dst[1] * da * (1.0 - sa)) / out_a
    b = (src[2] * sa + dst[2] * da * (1.0 - sa)) / out_a
    return (r, g, b, out_a)


def _dist_seg(px: float, py: float, ax: float, ay: float, bx: float, by: float) -> float:
    vx, vy = bx - ax, by - ay
    wx, wy = px - ax, py - ay
    l2 = vx * vx + vy * vy
    t = 0.0 if l2 < 1e-9 else max(0.0, min(1.0, (wx * vx + wy * vy) / l2))
    dx = px - (ax + t * vx)
    dy = py - (ay + t * vy)
    return math.hypot(dx, dy)


def _sample_bezier(p0, p1, p2, steps=28):
    pts = []
    for i in range(steps + 1):
        t = i / steps
        x = (1 - t) ** 2 * p0[0] + 2 * (1 - t) * t * p1[0] + t ** 2 * p2[0]
        y = (1 - t) ** 2 * p0[1] + 2 * (1 - t) * t * p1[1] + t ** 2 * p2[1]
        pts.append((x, y))
    return pts


def render_rgba(size: int) -> bytearray:
    buf = bytearray(size * size * 4)
    # Precompute 3 orbital arcs in normalized [-1, 1] coordinates
    origin = (0.20, 0.06)
    arcs = [
        (_sample_bezier(origin, (-0.10, -0.78), (-0.54, -0.22)), (16, 185, 129)),  # Emerald
        (_sample_bezier(origin, (0.04, -0.60), (-0.28, -0.40)), (244, 63, 94)),    # Crimson tracker
        (_sample_bezier(origin, (0.70, -0.28), (0.50, 0.34)), (56, 189, 248)),     # Electric cyan CDN
    ]
    nodes = [
        (origin, (56, 189, 248), 0.085),
        ((-0.54, -0.22), (16, 185, 129), 0.068),
        ((-0.28, -0.40), (244, 63, 94), 0.068),
        ((0.50, 0.34), (56, 189, 248), 0.068),
    ]

    for py in range(size):
        ny = (py + 0.5) / size * 2.0 - 1.0
        for px in range(size):
            nx = (px + 0.5) / size * 2.0 - 1.0
            # Rounded squircle SDF
            q_x = abs(nx) - 0.56
            q_y = abs(ny) - 0.56
            sdf = math.hypot(max(q_x, 0.0), max(q_y, 0.0)) + min(max(q_x, q_y), 0.0) - 0.34
            if sdf > 0.03:
                continue

            aa = max(0.0, min(1.0, (0.02 - sdf) / 0.04))
            col = (5.0, 12.0, 26.0, aa)

            # Subtle squircle border
            if abs(sdf) < 0.028:
                b_alpha = max(0.0, 1.0 - abs(sdf) / 0.028) * 0.45 * aa
                col = _blend(col, (56.0, 189.0, 248.0, b_alpha))

            r = math.hypot(nx, ny)
            r_earth = 0.62

            # Atmospheric blue halo around globe
            if r_earth * 0.85 < r < r_earth * 1.28:
                halo = math.exp(-((r - r_earth) / 0.14) ** 2) * 0.55 * aa
                col = _blend(col, (37.0, 99.0, 235.0, halo))

            # Earth sphere body + continents + grid
            if r <= r_earth + 0.015:
                e_aa = max(0.0, min(1.0, (r_earth + 0.01 - r) / 0.025))
                # Subtle 3D shading (lit from top-left)
                shade = max(0.35, min(1.15, 0.82 - nx * 0.32 - ny * 0.28))
                ocean = (12.0 * shade, 54.0 * shade, 108.0 * shade, e_aa)
                col = _blend(col, ocean)

                # Stylized procedural continents
                land_val = (
                    math.sin(nx * 4.2 + 0.5) * math.cos(ny * 3.8 - 0.4)
                    + 0.45 * math.sin((nx + ny) * 6.5)
                )
                if land_val > 0.25 and r < r_earth - 0.01:
                    l_aa = min(1.0, (land_val - 0.25) * 4.0) * e_aa * 0.85
                    col = _blend(col, (22.0 * shade, 138.0 * shade, 98.0 * shade, l_aa))

                # Crisp rim highlight
                rim = max(0.0, 1.0 - abs(r - r_earth) / 0.026) * 0.8
                if rim > 0.01:
                    col = _blend(col, (125.0, 211.0, 252.0, rim))

            # Glowing orbital arcs
            for pts, (ar, ag, ab) in arcs:
                min_d = 9.0
                for i in range(len(pts) - 1):
                    d = _dist_seg(nx, ny, pts[i][0], pts[i][1], pts[i + 1][0], pts[i + 1][1])
                    if d < min_d:
                        min_d = d
                if min_d < 0.085:
                    glow_a = math.exp(-((min_d / 0.042) ** 2)) * 0.55 * aa
                    col = _blend(col, (float(ar), float(ag), float(ab), glow_a))
                if min_d < 0.032:
                    core_a = max(0.0, min(1.0, (0.030 - min_d) / 0.014)) * aa
                    col = _blend(col, (float(ar), float(ag), float(ab), core_a))

            # Endpoint beacon dots
            for (gx, gy), (nr, ng, nb), rad in nodes:
                dn = math.hypot(nx - gx, ny - gy)
                if dn < rad * 1.45:
                    if dn <= rad * 0.72:
                        col = _blend(col, (float(nr), float(ng), float(nb), 1.0))
                    elif dn <= rad:
                        col = _blend(col, (255.0, 255.0, 255.0, 0.95))
                    else:
                        ga = max(0.0, 1.0 - (dn - rad) / (rad * 0.45)) * 0.5
                        col = _blend(col, (float(nr), float(ng), float(nb), ga))

            idx = (py * size + px) * 4
            buf[idx] = max(0, min(255, int(col[0])))
            buf[idx + 1] = max(0, min(255, int(col[1])))
            buf[idx + 2] = max(0, min(255, int(col[2])))
            buf[idx + 3] = max(0, min(255, int(col[3] * 255)))
    return buf


def build_ico(png_blobs: list[tuple[int, bytes]]) -> bytes:
    header = struct.pack("<HHH", 0, 1, len(png_blobs))
    entries = bytearray()
    offset = 6 + 16 * len(png_blobs)
    for sz, blob in png_blobs:
        dim = 0 if sz >= 256 else sz
        entries.extend(struct.pack("<BBBBHHII", dim, dim, 0, 0, 1, 32, len(blob), offset))
        offset += len(blob)
    return header + bytes(entries) + b"".join(b for _, b in png_blobs)


def main() -> None:
    OUT_ICO.parent.mkdir(parents=True, exist_ok=True)
    sizes = [256, 64, 48, 32, 16]
    blobs: list[tuple[int, bytes]] = []
    for s in sizes:
        png = encode_png(s, s, render_rgba(s))
        blobs.append((s, png))
        if s == 256:
            OUT_PNG.write_bytes(png)
    OUT_ICO.write_bytes(build_ico(blobs))
    print(f"[OK] Generated {OUT_ICO} ({OUT_ICO.stat().st_size:,} bytes) and {OUT_PNG}")


if __name__ == "__main__":
    main()
