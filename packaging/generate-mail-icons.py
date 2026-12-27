#!/usr/bin/env python3
"""Regenerate Parr Mail desktop icons using Inkscape and Pillow."""
import pathlib
import subprocess
import tempfile

from PIL import Image


def main():
    assets = pathlib.Path(__file__).resolve().parents[1] / "crates/mail-gui/assets"
    source = assets / "parr-mail.svg"
    subprocess.run([
        "inkscape", str(source), "--export-type=png",
        "--export-width=256", "--export-height=256",
        f"--export-filename={assets / 'parr-mail.png'}",
    ], check=True)
    with tempfile.TemporaryDirectory(prefix="parr-icons-", dir=assets) as directory:
        large = pathlib.Path(directory) / "1024.png"
        subprocess.run([
            "inkscape", str(source), "--export-type=png",
            "--export-width=1024", "--export-height=1024",
            f"--export-filename={large}",
        ], check=True)
        with Image.open(large) as image:
            rgba = image.convert("RGBA")
            rgba.save(assets / "parr-mail.ico",
                      sizes=[(size, size) for size in (16, 24, 32, 48, 64, 128, 256)])
            rgba.save(assets / "parr-mail.icns")


if __name__ == "__main__":
    main()
