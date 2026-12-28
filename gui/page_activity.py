"""Page Activité : alertes, nettoyages, rangements et fermetures réunis, jour par jour."""
from __future__ import annotations

from datetime import date, datetime, timedelta

from PySide6.QtCore import Qt
from PySide6.QtWidgets import QComboBox, QFrame, QScrollArea, QVBoxLayout, QWidget

from core import activity

from . import theme
from .page_home import Advice
from .page_security import LEVEL_TEXT, LEVEL_TONE, SOURCE
from .widgets import Card, EmptyOr, EmptyState, LinkRow, Page, button, label

STEP = 40  # lignes affichées à la fois
ALERT = "alert"
MONTHS = ("janvier", "février", "mars", "avril", "mai", "juin", "juillet", "août", "septembre", "octobre", "novembre", "décembre")
FILTERS = [("Tout", None), ("Alertes", {ALERT}), ("Nettoyages", {activity.CLEAN}), ("Rangements", {activity.TIDY, activity.UNDO}),
           ("Programmes", {activity.CLOSE, activity.STARTUP, activity.QUARANTINE})]


def day_name(day: date, today: date) -> str:
    if day == today:
        return "Aujourd'hui"
    if day == today - timedelta(days=1):
        return "Hier"
    return f"{day.day} {MONTHS[day.month - 1]}" + (f" {day.year}" if day.year != today.year else "")


class ActivityPage(Page):
    def __init__(self, main):
        super().__init__("Activité", "Ce que Lympha a fait et ce qu'il a remarqué, réuni au même endroit.")
        self.main = main
        self._limit, self._shown = STEP, None
        self.filter = QComboBox()
        self.filter.setAccessibleName("Afficher")
        self.filter.setMinimumWidth(150)
        self.filter.setFixedHeight(32)
        for text, _kinds in FILTERS:
            self.filter.addItem(text)
        self.filter.currentIndexChanged.connect(self._on_filter)
        self.header_actions.addWidget(self.filter)

        self.scroll = QScrollArea()
        self.scroll.setWidgetResizable(True)
        self.scroll.setFrameShape(QFrame.Shape.NoFrame)
        self.scroll.setHorizontalScrollBarPolicy(Qt.ScrollBarPolicy.ScrollBarAlwaysOff)
        self.view = EmptyOr(EmptyState(theme.Glyph.JOURNAL, "Rien pour l'instant",
                                       "Les alertes, nettoyages et rangements apparaîtront ici."), self.scroll)
        self.body.addWidget(self.view, 1)
        main.security_page.alert_changed.connect(lambda _text: self.refresh())

    # ------------------------------------------------------------------
    def _items(self) -> list[tuple]:
        """(date, sorte, objet) du plus récent au plus ancien."""
        kinds = FILTERS[self.filter.currentIndex()][1]
        items = [(e["time"], ALERT, e) for e in self.main.security_page.security.events()]
        items += [(e.time, e.kind, e) for e in self.main.activity.entries()]
        return sorted((i for i in items if kinds is None or i[1] in kinds), key=lambda i: -i[0])

    def refresh(self) -> None:
        if not self.isVisible():
            return
        items, undo = self._items(), activity.undoable()
        content = ([(t, k, e["id"], e["seen"], e["count"]) if k == ALERT else (t, k) for t, k, e in items[:self._limit]],
                   len(items), undo, date.today())
        if content == self._shown:
            return  # rien de neuf : ne pas recréer les lignes sous la souris
        self._shown = content
        position = self.scroll.verticalScrollBar().value()
        page = QWidget()
        column = QVBoxLayout(page)
        column.setContentsMargins(6, 0, 14, 14)
        column.setSpacing(10)
        day, card = None, None
        for when, kind, entry in items[:self._limit]:
            moment = datetime.fromtimestamp(when)
            if moment.date() != day:
                if day:
                    column.addSpacing(10)
                day, card = moment.date(), Card(margins=(6, 4, 6, 4), spacing=0)
                column.addWidget(label(day_name(day, date.today()), "section"))
                column.addWidget(card)
            card.layout_.addWidget(self._alert_row(entry, moment) if kind == ALERT else self._row(entry, moment, undo))
        if len(items) > self._limit:
            more = button(f"Afficher plus ({len(items) - self._limit})")
            more.clicked.connect(self._more)
            column.addWidget(more, 0, Qt.AlignmentFlag.AlignHCenter)
        column.addStretch(1)
        self.scroll.setWidget(page)  # l'ancien contenu est détruit par Qt
        self.view.show_content(bool(items))
        page.adjustSize()
        self.scroll.verticalScrollBar().setValue(position)

    def _alert_row(self, event: dict, moment: datetime) -> QWidget:
        security = self.main.security_page
        tone = "" if event["seen"] else LEVEL_TONE.get(event["level"], "")
        state = "classé" if event["seen"] else "à traiter"
        count = f", vu {event['count']} fois" if event["count"] > 1 else ""
        row = LinkRow(theme.Glyph.SHIELD, event["title"],
                      f"{moment:%H:%M} · {SOURCE.get(event['kind'], 'Protection')}, {state}{count}", tone)
        row.set_value(LEVEL_TEXT[event["level"]], tone)

        def opened() -> None:
            self.main.go_to(security)
            security.show_alert(event["id"])
        row.clicked.connect(opened)
        return row

    def _row(self, entry: activity.Entry, moment: datetime, undo: str) -> QWidget:
        main, glyph = self.main, theme.Glyph
        hint = f"{moment:%H:%M}" + (f" · {entry.detail}" if entry.detail else "")
        if entry.kind == activity.TIDY and entry.ref and entry.ref == undo:
            row = Advice(glyph.FOLDER, "Annuler", main.organizer_page.undo)
            row.set(entry.title, hint)
            row.button.setToolTip("Remet ces fichiers à leur place d'origine")
            row.show()
            return row
        icon, target = {
            activity.CLEAN: (glyph.CLEAN, lambda: main.go_to(main.cleaner_page)),
            activity.TIDY: (glyph.FOLDER, lambda: main.go_to(main.organizer_page)),
            activity.UNDO: (glyph.UNDO, lambda: main.go_to(main.organizer_page)),
            activity.CLOSE: (glyph.MEMORY, lambda: self._memory(0)),
            activity.STARTUP: (glyph.FLASH, lambda: self._memory(1)),
            activity.QUARANTINE: (glyph.SHIELD, lambda: self._memory(1)),
        }[entry.kind]
        row = LinkRow(icon, entry.title, hint)
        row.clicked.connect(lambda _on=False: target())
        return row

    def _memory(self, part: int) -> None:
        self.main.memory_page.show_part(part)
        self.main.go_to(self.main.memory_page)

    def _more(self) -> None:
        self._limit += STEP
        self.refresh()

    def _on_filter(self, _index: int) -> None:
        self._limit = STEP
        self.scroll.verticalScrollBar().setValue(0)
        self.refresh()

    def showEvent(self, event) -> None:
        super().showEvent(event)
        self.refresh()

    def apply_config(self) -> None:
        pass

    def set_busy(self, busy: bool) -> None:
        pass
