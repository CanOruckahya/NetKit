"""Build NetKit.exe (single-file, no-console Windows executable) with PyInstaller."""

from __future__ import annotations

import subprocess
import sys
from pathlib import Path

from PIL import Image, ImageDraw

ROOT = Path(__file__).resolve().parent
ICON_PATH = ROOT / "netkit" / "static" / "favicon.ico"


def generate_icon(path: Path) -> None:
    """Render a crisp minimalist 256x256 dark-indigo network node icon and save multi-size .ico."""
    size = 256
    img = Image.new("RGBA", (size, size), (0, 0, 0, 0))
    draw = ImageDraw.Draw(img)

    pad = 12
    draw.rounded_rectangle(
        [pad, pad, size - pad, size - pad],
        radius=54,
        fill=(17, 22, 34, 255),
        outline=(55, 65, 95, 255),
        width=6,
    )

    n1 = (80, 80)
    n2 = (176, 80)
    n3 = (80, 176)
    n4 = (176, 176)

    draw.line([n1, n2], fill=(99, 102, 241, 255), width=10)
    draw.line([n1, n3], fill=(99, 102, 241, 255), width=10)
    draw.line([n1, n4], fill=(129, 140, 248, 220), width=10)
    draw.line([n2, n4], fill=(16, 185, 129, 240), width=10)

    r = 20
    for (x, y), color in [
        (n1, (99, 102, 241, 255)),
        (n2, (129, 140, 248, 255)),
        (n3, (129, 140, 248, 255)),
        (n4, (16, 185, 129, 255)),
    ]:
        draw.ellipse([x - r, y - r, x + r, y + r], fill=color, outline=(17, 22, 34, 255), width=4)

    path.parent.mkdir(parents=True, exist_ok=True)
    img.save(
        path,
        format="ICO",
        sizes=[(16, 16), (24, 24), (32, 32), (48, 48), (64, 64), (128, 128), (256, 256)],
    )


def build() -> int:
    print(f"Generating icon: {ICON_PATH}")
    generate_icon(ICON_PATH)

    sep = ";" if sys.platform.startswith("win") else ":"
    cmd = [
        sys.executable,
        "-m",
        "PyInstaller",
        "--noconfirm",
        "--clean",
        "--onefile",
        "--noconsole",
        "--name",
        "NetKit",
        "--icon",
        str(ICON_PATH),
        "--add-data",
        f"{ROOT / 'netkit' / 'templates'}{sep}netkit/templates",
        "--add-data",
        f"{ROOT / 'netkit' / 'static'}{sep}netkit/static",
        "--add-data",
        f"{ROOT / 'netkit' / 'core' / 'data'}{sep}netkit/core/data",
        "--collect-submodules",
        "netkit",
        "--hidden-import",
        "werkzeug.serving",
        str(ROOT / "launch.py"),
    ]
    print("Running PyInstaller...")
    proc = subprocess.run(cmd, cwd=str(ROOT))
    if proc.returncode == 0:
        exe = ROOT / "dist" / ("NetKit.exe" if sys.platform.startswith("win") else "NetKit")
        if exe.exists():
            mb = exe.stat().st_size / (1024 * 1024)
            print(f"Build succeeded: {exe} ({mb:.2f} MB)")
    return proc.returncode


if __name__ == "__main__":
    raise SystemExit(build())
