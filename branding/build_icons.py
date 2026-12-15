"""Génère les icônes de l'application à partir des SVG de branding/.

    .venv\\Scripts\\python.exe branding\\build_icons.py

Produit dans gui/assets/ :
  - lympha.ico        icône Windows multi-tailles (16 → 256 px) ; 16-24 px utilisent lympha-small.svg
  - lympha-256.png    icône en PNG
  - lympha-mark.svg   symbole sans fond pour la barre latérale
Nécessite Pillow (outil de build uniquement, pas une dépendance de l'application).
"""
from __future__ import annotations

import io
import shutil
import sys
from pathlib import Path

from PIL import Image
from PySide6.QtCore import QBuffer, QByteArray, QIODevice, Qt
from PySide6.QtGui import QGuiApplication, QImage, QPainter
from PySide6.QtSvg import QSvgRenderer

BRANDING = Path(__file__).resolve().parent
ASSETS = BRANDING.parent / "gui" / "assets"
SMALL_SIZES = (16, 20, 24)
ICO_SIZES = (16, 20, 24, 32, 40, 48, 64, 128, 256)


def render(svg: Path, size: int) -> Image.Image:
    renderer = QSvgRenderer(str(svg))
    image = QImage(size, size, QImage.Format.Format_ARGB32_Premultiplied)
    image.fill(Qt.GlobalColor.transparent)
    painter = QPainter(image)
    painter.setRenderHint(QPainter.RenderHint.Antialiasing)
    renderer.render(painter)
    painter.end()
    data = QByteArray()
    buffer = QBuffer(data)
    buffer.open(QIODevice.OpenModeFlag.WriteOnly)
    image.save(buffer, "PNG")
    return Image.open(io.BytesIO(bytes(data))).convert("RGBA")


def main() -> None:
    QGuiApplication.instance() or QGuiApplication(sys.argv)
    ASSETS.mkdir(parents=True, exist_ok=True)
    images = [render(BRANDING / ("lympha-small.svg" if s in SMALL_SIZES else "lympha.svg"), s) for s in ICO_SIZES]
    largest = images[-1]
    largest.save(ASSETS / "lympha.ico", format="ICO", sizes=[(s, s) for s in ICO_SIZES], append_images=images[:-1])
    largest.save(ASSETS / "lympha-256.png")
    shutil.copy(BRANDING / "lympha-mark.svg", ASSETS / "lympha-mark.svg")

    # Planche de contrôle : toutes les tailles côte à côte, sur fond clair puis sombre
    width = sum(ICO_SIZES) + 12 * (len(ICO_SIZES) + 1)
    sheet = Image.new("RGBA", (width, 2 * (256 + 24)), "#F4F5F7")
    sheet.paste(Image.new("RGBA", (width, 256 + 24), "#141619"), (0, 256 + 24))
    for row in range(2):
        x = 12
        for img in images:
            y = row * (256 + 24) + 12 + (256 - img.height)
            sheet.alpha_composite(img, (x, y))
            x += img.width + 12
    sheet.save(BRANDING / "apercu-tailles.png")
    print("OK :", ", ".join(p.name for p in ASSETS.iterdir()))


if __name__ == "__main__":
    main()
