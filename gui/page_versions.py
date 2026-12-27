"""Page Notes de version : frise des versions à gauche, changements de la version choisie à droite."""
from __future__ import annotations

from PySide6.QtCore import QRectF, QSize, Qt
from PySide6.QtGui import QColor, QFont, QPainter
from PySide6.QtWidgets import (
    QButtonGroup, QFrame, QGridLayout, QHBoxLayout, QListWidget, QListWidgetItem, QScrollArea, QStyle,
    QStyledItemDelegate, QVBoxLayout, QWidget,
)

from core.changelog import CHANGED, FIXED, KINDS, NEW, RELEASES, Release
from core.version import CHANNEL, VERSION

from . import theme
from .common import DATA_ROLE
from .widgets import Badge, Card, Page, button, label

TONES = {NEW: "accent", CHANGED: "", FIXED: "success"}


def _plural(count: int, word: str) -> str:
    return f"{count} {word}{'s' if count > 1 else ''}"


class TimelineDelegate(QStyledItemDelegate):
    """Dessine la frise : un trait, un point par version et le nombre de changements."""

    RAIL = 12

    def sizeHint(self, _option, index) -> QSize:
        return QSize(0, 38 if index.data(DATA_ROLE) else 34)

    def paint(self, painter: QPainter, option, index) -> None:
        t = theme.tokens()
        rect, release = QRectF(option.rect), index.data(DATA_ROLE)
        selected = bool(option.state & QStyle.StateFlag.State_Selected)
        hovered = bool(option.state & QStyle.StateFlag.State_MouseOver)
        x, middle = rect.left() + self.RAIL, rect.center().y()
        painter.save()
        painter.setRenderHint(QPainter.RenderHint.Antialiasing)
        painter.setPen(QColor(t["border"]))
        painter.drawLine(int(x), int(rect.top()), int(x), int(rect.bottom()) + 1)
        text = rect.adjusted(self.RAIL * 2 + 10, 0, -12, 0)
        font = QFont(option.font)
        if not release:
            font.setPointSizeF(font.pointSizeF() - 1)
            painter.setFont(font)
            painter.setPen(QColor(t["muted"]))
            painter.drawText(text, Qt.AlignmentFlag.AlignVCenter, index.data())
            painter.restore()
            return
        painter.setPen(Qt.PenStyle.NoPen)
        if selected or hovered:
            painter.setBrush(QColor(t["selection" if selected else "hover"]))
            painter.drawRoundedRect(rect.adjusted(self.RAIL * 2, 2, -2, -2), 8, 8)
        painter.setBrush(QColor(t["accent" if selected else "border_strong"]))
        radius = 5 if selected else 3
        painter.drawEllipse(QRectF(x - radius + .5, middle - radius, radius * 2, radius * 2))

        painter.setPen(QColor(t["muted"]))
        painter.drawText(text, Qt.AlignmentFlag.AlignVCenter | Qt.AlignmentFlag.AlignRight, str(release.total))
        font.setBold(True)
        painter.setFont(font)
        painter.setPen(QColor(t["text"]))
        painter.drawText(text, Qt.AlignmentFlag.AlignVCenter, index.data())
        if release.version == VERSION:
            left = text.left() + painter.fontMetrics().horizontalAdvance(index.data()) + 10
            font.setBold(False)
            font.setPointSizeF(font.pointSizeF() - 1)
            painter.setFont(font)
            painter.setPen(QColor(t["accent"]))
            painter.drawText(text.adjusted(left - text.left(), 0, 0, 0), Qt.AlignmentFlag.AlignVCenter, "Installée")
        painter.restore()


class VersionsPage(Page):
    def __init__(self, main):
        super().__init__("Notes de version", "Ce qui a changé dans Lympha, version par version.")
        self.main = main
        self._release: Release = RELEASES[0]
        row = QHBoxLayout()
        row.setSpacing(18)

        self.list = QListWidget()
        self.list.setObjectName("timeline")
        self.list.setFixedWidth(224)
        self.list.setMouseTracking(True)
        self.list.setVerticalScrollMode(QListWidget.ScrollMode.ScrollPerPixel)
        self.list.setHorizontalScrollBarPolicy(Qt.ScrollBarPolicy.ScrollBarAlwaysOff)
        self.list.setItemDelegate(TimelineDelegate(self.list))
        for published, title in ((True, "Publiées"), (False, "Avant la publication")):
            releases = [r for r in RELEASES if r.published == published]
            header = QListWidgetItem(f"{title}  ·  {_plural(len(releases), 'version')}")
            header.setFlags(Qt.ItemFlag.NoItemFlags)
            self.list.addItem(header)
            for release in releases:
                item = QListWidgetItem(f"v{release.version}")
                item.setData(DATA_ROLE, release)
                self.list.addItem(item)
        self.list.currentItemChanged.connect(self._on_selected)
        row.addWidget(self.list)

        card = Card(margins=(28, 22, 12, 12), spacing=10)
        title = QHBoxLayout()
        title.setSpacing(10)
        self.title = label("", "title")
        self.installed = Badge("Installée", "accent")
        title.addWidget(self.title)
        title.addWidget(self.installed)
        title.addWidget(Badge("Bêta") if CHANNEL else label(""))
        title.addStretch(1)
        card.layout_.addLayout(title)
        self.summary = label("", "small")
        card.layout_.addWidget(self.summary)
        chips = QHBoxLayout()
        chips.setSpacing(8)
        self.filters = QButtonGroup(self)
        for i, name in enumerate(("Tout", *KINDS)):
            chip = button(name, "chip")
            chip.setCheckable(True)
            self.filters.addButton(chip, i)
            chips.addWidget(chip)
        self.filters.idClicked.connect(lambda _i: self._fill())
        chips.addStretch(1)
        card.layout_.addSpacing(2)
        card.layout_.addLayout(chips)
        self.scroll = QScrollArea()
        self.scroll.setWidgetResizable(True)
        self.scroll.setFrameShape(QFrame.Shape.NoFrame)
        self.scroll.setHorizontalScrollBarPolicy(Qt.ScrollBarPolicy.ScrollBarAlwaysOff)
        card.layout_.addWidget(self.scroll, 1)
        row.addWidget(card, 1)
        self.body.addLayout(row, 1)
        self.show_version(VERSION)

    # ------------------------------------------------------------------
    def show_version(self, version: str) -> None:
        items = [self.list.item(i) for i in range(self.list.count())]
        found = [i for i in items if i.data(DATA_ROLE)]
        self.list.setCurrentItem(next((i for i in found if i.data(DATA_ROLE).version == version), found[0]))

    def _on_selected(self, item: QListWidgetItem | None, _previous=None) -> None:
        release = item.data(DATA_ROLE) if item else None
        if not release:
            return
        self._release = release
        self.title.setText(f"v{release.version}")
        self.installed.setVisible(release.version == VERSION)
        self.summary.setText(f"{release.date}  ·  {_plural(release.total, 'changement')}  ·  "
                             f"{_plural(len(release.sections), 'partie')}")
        self.filters.button(0).setText(f"Tout  {release.total}")
        for i, kind in enumerate(KINDS, 1):
            self.filters.button(i).setText(f"{kind}  {release.counts[kind]}")
            self.filters.button(i).setVisible(bool(release.counts[kind]))
        self.filters.button(0).setChecked(True)
        self._fill()

    def _fill(self) -> None:
        index = self.filters.checkedId()
        wanted = KINDS if index <= 0 else (KINDS[index - 1],)
        content = QWidget()
        column = QVBoxLayout(content)
        column.setContentsMargins(0, 0, 14, 8)
        column.setSpacing(0)
        for name, changes in self._release.sections:
            changes = [c for c in changes if c[0] in wanted]
            if not changes:
                continue
            line = QFrame()
            line.setObjectName("separator")
            line.setFixedHeight(1)
            column.addWidget(line)
            grid = QGridLayout()
            grid.setContentsMargins(0, 16, 0, 16)
            grid.setHorizontalSpacing(14)
            grid.setVerticalSpacing(12)
            grid.setColumnMinimumWidth(0, 124)
            grid.setColumnMinimumWidth(1, 82)
            grid.setColumnStretch(2, 1)
            section = label(name, "rowTitle", wrap=True)
            section.setFixedWidth(124)
            grid.addWidget(section, 0, 0, Qt.AlignmentFlag.AlignTop)
            for i, (kind, text) in enumerate(changes):
                tag = label(f"●  {kind}", "kind")
                tag.setProperty("tone", TONES[kind])
                grid.addWidget(tag, i, 1, Qt.AlignmentFlag.AlignTop)
                body = label(text, wrap=True)
                body.setTextFormat(Qt.TextFormat.PlainText)
                body.setTextInteractionFlags(Qt.TextInteractionFlag.TextSelectableByMouse)
                grid.addWidget(body, i, 2)
            column.addLayout(grid)
        column.addStretch(1)
        self.scroll.setWidget(content)  # Qt détruit l'ancien contenu

    def apply_config(self) -> None:
        pass

    def set_busy(self, busy: bool) -> None:
        pass
