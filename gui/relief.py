"""Relief doux : ombre et reflet derrière les cartes et les boutons, creux dans le menu et les sélecteurs.

La feuille de style de Qt ne sait pas dessiner d'ombre. Le relief est donc peint par le widget parent, juste avant ses
enfants, à partir d'une petite image calculée une seule fois par thème puis étirée : le coût reste négligeable.
"""
from __future__ import annotations

import math
from functools import lru_cache

import shiboken6
from PySide6.QtCore import QEvent, QObject, QPoint, QRect, QRectF, Qt
from PySide6.QtGui import QColor, QImage, QPainter, QPixmap
from PySide6.QtWidgets import QAbstractItemView, QAbstractScrollArea, QFrame, QWidget

from . import theme

CARD, BUTTON = (16, 4, 10), (10, 2, 5)  # rayon, décalage, étendue de l'ombre
MOVES = {QEvent.Type.Move, QEvent.Type.Resize, QEvent.Type.Show, QEvent.Type.Hide, QEvent.Type.ParentChange}
PRESSES = {QEvent.Type.MouseButtonPress, QEvent.Type.MouseButtonRelease, QEvent.Type.EnabledChange}


def _soft_box(size: int, inset: float, radius: float, spread: float, color: str) -> QImage:
    """Carré arrondi aux bords flous : plein au centre, transparent à ``spread`` du bord."""
    tint = QColor(color)
    r, g, b, peak = tint.red(), tint.green(), tint.blue(), tint.alpha()
    half, sigma = size / 2, spread / 2
    straight = half - inset - radius
    data = bytearray(size * size * 4)
    for y in range((size + 1) // 2):
        dy = abs(y + 0.5 - half) - straight
        for x in range(y, (size + 1) // 2):
            dx = abs(x + 0.5 - half) - straight
            distance = math.hypot(max(dx, 0), max(dy, 0)) + min(max(dx, dy), 0) - radius
            alpha = round(peak * 0.5 * math.erfc(distance / (sigma * math.sqrt(2))))
            pixel = bytes((b * alpha // 255, g * alpha // 255, r * alpha // 255, alpha))
            far_x, far_y = size - 1 - x, size - 1 - y
            for px, py in ((x, y), (far_x, y), (x, far_y), (far_x, far_y), (y, x), (y, far_x), (far_y, x), (far_y, far_x)):
                at = (py * size + px) * 4
                data[at:at + 4] = pixel
    return QImage(bytes(data), size, size, size * 4, QImage.Format.Format_ARGB32_Premultiplied).copy()


@lru_cache(maxsize=32)
def _tile(kind: str, shape: tuple, ratio: float, dark: bool) -> tuple[QPixmap, int, int]:
    """(image, largeur d'un coin, débordement autour du widget), en pixels de l'écran."""
    radius, shift, spread = (v * ratio for v in shape)
    t = theme.DARK if dark else theme.LIGHT
    margin = math.ceil(shift + spread) if kind == "out" else 0
    corner = margin + math.ceil(radius + spread + shift)
    size = 2 * corner + 2
    image = QImage(size, size, QImage.Format.Format_ARGB32_Premultiplied)
    image.fill(Qt.GlobalColor.transparent)
    p = QPainter(image)
    step = round(shift)
    if kind == "out":
        p.drawImage(-step, -step, _soft_box(size, margin, radius, spread, t["light"]))
        p.drawImage(step, step, _soft_box(size, margin, radius, spread, t["shade"]))
    else:
        p.fillRect(image.rect(), QColor(t["well"]))
        for color, side in ((t["shade"], step), (t["light"], -step)):
            hole = QImage(size, size, QImage.Format.Format_ARGB32_Premultiplied)
            hole.fill(QColor(color))
            q = QPainter(hole)
            q.setCompositionMode(QPainter.CompositionMode.CompositionMode_DestinationOut)
            q.drawImage(side, side, _soft_box(size, 0, radius, spread, "#FF000000"))
            q.end()
            p.drawImage(0, 0, hole)
        mask = QImage(size, size, QImage.Format.Format_ARGB32_Premultiplied)
        mask.fill(Qt.GlobalColor.transparent)
        q = QPainter(mask)
        q.setRenderHint(QPainter.RenderHint.Antialiasing)
        q.setPen(Qt.PenStyle.NoPen)
        q.setBrush(QColor("black"))
        q.drawRoundedRect(QRectF(0, 0, size, size), radius, radius)
        q.end()
        p.setCompositionMode(QPainter.CompositionMode.CompositionMode_DestinationIn)
        p.drawImage(0, 0, mask)
    p.end()
    return QPixmap.fromImage(image), corner, margin


def _draw(p: QPainter, rect: QRect, kind: str, shape: tuple, ratio: float) -> None:
    pixmap, corner, margin = _tile(kind, shape, ratio, theme.is_dark())
    out = margin / ratio
    area = QRectF(rect).adjusted(-out, -out, out, out)
    side = min(corner / ratio, area.width() / 2, area.height() / 2)
    cut, size = side * ratio, pixmap.width()
    xs, ys = ((area.left(), area.left() + side, area.right() - side, area.right()),
              (area.top(), area.top() + side, area.bottom() - side, area.bottom()))
    source = (0, cut, size - cut, size)
    for i in range(3):
        for j in range(3):
            if kind == "out" and i == j == 1:
                continue  # caché par le widget
            target = QRectF(xs[i], ys[j], xs[i + 1] - xs[i], ys[j + 1] - ys[j])
            if target.width() > 0 and target.height() > 0:
                p.drawPixmap(target, pixmap, QRectF(source[i], source[j], source[i + 1] - source[i], source[j + 1] - source[j]))


class _Relief(QObject):
    """Suit les widgets en relief et les fait dessiner par leur « support » : page, carte ou zone défilante."""

    def __init__(self):
        super().__init__()
        self.kinds: dict[QWidget, tuple[str, tuple]] = {}
        self.hosts: dict[QWidget, QWidget] = {}          # widget -> support
        self.children_of: dict[QWidget, list[QWidget]] = {}
        self.between: dict[QWidget, QWidget] = {}        # conteneur intermédiaire -> support

    def add(self, widget: QWidget, kind: str, shape: tuple) -> None:
        self.kinds[widget] = (kind, shape)
        widget.installEventFilter(self)
        widget.destroyed.connect(lambda _=None, w=widget: self._forget(w))

    def _forget(self, widget: QWidget) -> None:
        self.kinds.pop(widget, None)
        host = self.hosts.pop(widget, None)
        if host in self.children_of and widget in self.children_of[host]:
            self.children_of[host].remove(widget)
        self.children_of.pop(widget, None)
        self.between.pop(widget, None)

    def _attach(self, widget: QWidget) -> QWidget | None:
        """Cherche le support : le premier parent qui a son propre fond."""
        path, host = [], widget.parentWidget()
        while host is not None:
            above = host.parentWidget()
            if isinstance(above, QAbstractItemView):
                host = None  # cellule de tableau : pas de relief
                break
            scrolled = isinstance(above and above.parentWidget(), QAbstractScrollArea)
            if host.isWindow() or scrolled or host.property("reliefHost") or (
                    isinstance(host, QFrame) and host.objectName() in ("card", "row", "alert", "banner", "sidebar", "statusStrip")):
                break
            path.append(host)
            host = above
        old = self.hosts.get(widget)
        if host is old:
            return host
        if old is not None and widget in self.children_of.get(old, ()):
            self.children_of[old].remove(widget)
        self.hosts.pop(widget, None)
        if host is not None:
            self.hosts[widget] = host
            if host not in self.children_of:
                self.children_of[host] = []
                host.installEventFilter(self)
                if host not in self.kinds:
                    host.destroyed.connect(lambda _=None, w=host: self._forget(w))
            self.children_of[host].append(widget)
            for step in path:
                if step not in self.between:
                    step.installEventFilter(self)
                    step.destroyed.connect(lambda _=None, w=step: self._forget(w))
                self.between[step] = host
        return host

    def eventFilter(self, watched, event) -> bool:
        kind = event.type()
        if kind == QEvent.Type.Paint:
            if self.children_of.get(watched):
                if isinstance(watched, QFrame):
                    watched.paintEvent(event)  # le fond de la carte d'abord, puis le relief de ses boutons
                    self._paint(watched, event)
                    return True
                self._paint(watched, event)
        elif kind in MOVES:
            if watched in self.kinds:
                host = self._attach(watched)
                if host is not None:
                    host.update()
            if watched in self.between:
                self.between[watched].update()
        elif kind in PRESSES and watched in self.hosts:
            self.hosts[watched].update()
        return False

    def _paint(self, host: QWidget, event) -> None:
        painter = QPainter(host)
        ratio, dirty = host.devicePixelRatioF(), event.rect()
        for child in self.children_of[host]:
            if not shiboken6.isValid(child) or not child.isVisibleTo(host):
                continue
            kind, shape = self.kinds[child]
            if child.objectName() == "fab" or (child.objectName() == "nav" and kind == "out"):
                continue
            if kind == "checked":
                if not child.isChecked():
                    continue
                kind = "in"
            elif kind == "out" and (not child.isEnabled() or (shape is BUTTON and child.isDown())):
                continue
            rect = QRect(child.mapTo(host, QPoint(0, 0)), child.size())
            if rect.adjusted(-16, -16, 16, 16).intersects(dirty):
                _draw(painter, rect, kind, shape, ratio)
        painter.end()


_relief: _Relief | None = None


def _manager() -> _Relief:
    global _relief
    if _relief is None:
        _relief = _Relief()
    return _relief


def raised(widget: QWidget, shape: tuple = CARD) -> None:
    """Widget qui sort du fond."""
    _manager().add(widget, "out", shape)


def sunken(widget: QWidget, only_checked: bool = False) -> None:
    """Widget creusé dans le fond : son propre fond doit être transparent."""
    _manager().add(widget, "checked" if only_checked else "in", (10, 2, 5))
