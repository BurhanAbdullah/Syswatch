"""Build the SYSWATCH app icons from packaging/icons/syswatch.svg.

Writes syswatch.ico (Windows, multi-size) and syswatch.icns (macOS) next to
this script. Needs rsvg-convert (librsvg) and Pillow; run it after editing the SVG.
"""
import io
import shutil
import struct
import subprocess
import tempfile
from pathlib import Path

from PIL import Image

HERE = Path(__file__).resolve().parent
SVG = HERE / "syswatch.svg"
ICO_SIZES = [16, 32, 48, 64, 128, 256]
# icns type code -> pixel size (PNG payloads)
ICNS_TYPES = [
    ("icp4", 16), ("icp5", 32), ("icp6", 64), ("ic07", 128),
    ("ic08", 256), ("ic09", 512), ("ic10", 1024),
    ("ic11", 32), ("ic12", 64), ("ic13", 256), ("ic14", 512),
]


def render(size: int, out: Path) -> None:
    subprocess.run(
        ["rsvg-convert", "-w", str(size), "-h", str(size), str(SVG), "-o", str(out)],
        check=True,
    )


def build_ico(tmp: Path) -> None:
    frames = []
    for size in ICO_SIZES:
        png = tmp / f"ico_{size}.png"
        render(size, png)
        frames.append(Image.open(png).convert("RGBA"))
    frames[-1].save(HERE / "syswatch.ico", format="ICO",
                    sizes=[(s, s) for s in ICO_SIZES], append_images=frames[:-1])


def build_icns(tmp: Path) -> None:
    rendered = {}
    chunks = []
    for code, size in ICNS_TYPES:
        if size not in rendered:
            png = tmp / f"icns_{size}.png"
            render(size, png)
            rendered[size] = png.read_bytes()
        data = rendered[size]
        chunks.append(code.encode("ascii") + struct.pack(">I", len(data) + 8) + data)
    body = b"".join(chunks)
    (HERE / "syswatch.icns").write_bytes(b"icns" + struct.pack(">I", len(body) + 8) + body)


def main() -> None:
    tmp = Path(tempfile.mkdtemp(prefix="syswatch-icons-"))
    try:
        build_ico(tmp)
        build_icns(tmp)
    finally:
        shutil.rmtree(tmp, ignore_errors=True)
    print("wrote syswatch.ico and syswatch.icns")


if __name__ == "__main__":
    main()
