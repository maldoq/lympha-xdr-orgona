"""Page Accueil : état du PC, chiffres essentiels et actions conseillées. Elle montre et guide, sans rien modifier."""
from __future__ import annotations

import os
import time

import psutil
from PySide6.QtCore import Qt, QTimer, Signal
from PySide6.QtWidgets import QHBoxLayout, QLabel, QWidget

from core import cleaner, defender, launches, memory, organizer
from core.report import Kind
from core.utils import format_size

from . import theme
from .common import Worker
from .page_cleaner import COUNTED
from .updates import UpdateDialog
from .widgets import Card, GaugeCard, Page, button, label, set_prop

FRESH = 10 * 60          # secondes pendant lesquelles les conseils restent valables
WORTH = 200 * 1024 ** 2  # en dessous, un nettoyage n'apporte rien


def _look(targets, recycle_bin, config, sources, progress, log):
    """Ce qui pourrait être nettoyé et rangé. Lecture seule."""
    size = 0
    if targets or recycle_bin:
        size = sum(a.size for a in cleaner.plan_cleanup(targets, include_recycle_bin=recycle_bin) if a.kind in COUNTED)
    actions = organizer.plan_organize(config, sources) if sources else []
    return size, sum(1 for a in actions if a.kind is Kind.MOVE)


class Tile(GaugeCard):
    """Chiffre essentiel ; un clic ouvre la page concernée."""

    clicked = Signal()

    def __init__(self, caption: str, gauge: bool = True):
        super().__init__(caption)
        self.bar.setVisible(gauge)
        self.layout_.addStretch(1)  # textes alignés en haut d'une tuile à l'autre
        self.setProperty("clickable", True)
        self.setCursor(Qt.CursorShape.PointingHandCursor)
        self.setFocusPolicy(Qt.FocusPolicy.TabFocus)
        self.setAccessibleName(caption)

    def mouseReleaseEvent(self, event) -> None:
        if event.button() == Qt.MouseButton.LeftButton and self.rect().contains(event.position().toPoint()):
            self.clicked.emit()

    def keyPressEvent(self, event) -> None:
        if event.key() in (Qt.Key.Key_Return, Qt.Key.Key_Enter, Qt.Key.Key_Space):
            self.clicked.emit()
        else:
            super().keyPressEvent(event)


class Advice(QWidget):
    """Une action conseillée : icône, texte et bouton."""

    def __init__(self, glyph: str, action_text: str, action):
        super().__init__()
        self.glyph = glyph
        row = QHBoxLayout(self)
        row.setContentsMargins(12, 9, 10, 9)
        row.setSpacing(14)
        self.icon = QLabel()
        self.title, self.hint = label("", "rowTitle"), label("", "small", wrap=True)
        self.button = button(action_text)
        self.button.clicked.connect(lambda: action())
        row.addWidget(self.icon)
        row.addLayout(Card.column(self.title, self.hint), 1)
        row.addWidget(self.button)
        self.hide()

    def set(self, title: str, hint: str) -> None:
        self.title.setText(title)
        self.hint.setText(hint)
        self.button.setAccessibleName(f"{self.button.text()} : {title}")

    def showEvent(self, event) -> None:
        super().showEvent(event)
        self.icon.setPixmap(theme.pixmap(self.glyph, size=20))


class HomePage(Page):
    def __init__(self, main):
        super().__init__("Accueil", "L'essentiel de ton PC en un coup d'œil.")
        self.main = main
        self._worker: Worker | None = None
        self._looked = 0.0
        self._found: tuple[int, int] | None = None

        self.state = Card(margins=(18, 16, 16, 16), spacing=0)
        row = QHBoxLayout()
        row.setSpacing(16)
        self.state_icon = QLabel()
        self.state_title, self.state_text = label("", "section", wrap=True), label("", "muted", wrap=True)
        for widget in (self.state_title, self.state_text):
            widget.setTextFormat(Qt.TextFormat.PlainText)
        texts = Card.column(self.state_title, self.state_text)
        self.btn_see = button("Voir", "primary")
        self.btn_see.clicked.connect(self._see)
        row.addWidget(self.state_icon)
        row.addLayout(texts, 1)
        row.addWidget(self.btn_see)
        self.state.layout_.addLayout(row)
        self.body.addWidget(self.state)

        tiles = QHBoxLayout()
        tiles.setSpacing(16)
        self.protection, self.ram, self.disk = Tile("Protection", gauge=False), Tile("Mémoire"), Tile("Disque système")
        self.protection.clicked.connect(lambda: main.go_to(main.security_page))
        self.ram.clicked.connect(lambda: self._open_memory(0))
        self.disk.clicked.connect(lambda: main.go_to(main.cleaner_page))
        for tile in (self.protection, self.ram, self.disk):
            tiles.addWidget(tile, 1)
        self.body.addLayout(tiles)

        self.body.addSpacing(4)
        self.body.addWidget(label("Conseillé", "section"))
        glyph = theme.Glyph
        self.advice = Card(margins=(6, 6, 6, 6), spacing=0)
        self.update_row = Advice(glyph.UPDATE, "Voir", lambda: UpdateDialog(main, main.updates).exec())
        self.clean_row = Advice(glyph.CLEAN, "Nettoyer", self._clean)
        self.tidy_row = Advice(glyph.FOLDER, "Ranger", self._tidy)
        self.nothing = label("", "muted", wrap=True)
        self.nothing.setContentsMargins(12, 12, 12, 12)
        for widget in (self.update_row, self.clean_row, self.tidy_row, self.nothing):
            self.advice.layout_.addWidget(widget)
        self.body.addWidget(self.advice)
        self.body.addStretch(1)

        self._timer = QTimer(self, interval=3000, timeout=self._tick)
        main.updates.changed.connect(self._show_advice)

    # ------------------------------------------------------------------
    def refresh(self) -> None:
        self._show_state()
        self._show_numbers()
        self._show_advice()

    def _tick(self) -> None:
        self._show_state()
        self._show_numbers()

    def _show_state(self) -> None:
        alert = self.main.current_alert()
        health = self.main.security_page.security.health
        if alert:
            grave = alert.startswith("Alerte grave")
            title, text = "Une alerte grave à regarder" if grave else "Quelque chose à regarder", alert.partition(" : ")[2] or alert
            text, tone = text[:1].upper() + text[1:], "danger" if grave else "warn"
        elif health == defender.GOOD:
            title, text, tone = "Ton PC va bien", "Ton antivirus est actif et Lympha ne voit rien d'anormal.", "success"
        else:
            title, text, tone = "Rien à signaler", "Lympha ne voit rien d'anormal, mais Windows ne confirme pas que l'antivirus est actif.", "warn"
        if (title, text, theme.is_dark()) == getattr(self, "_state", None):
            return
        self._state = title, text, theme.is_dark()
        self.state_title.setText(title)
        self.state_text.setText(text)
        set_prop(self.state_title, "tone", tone)
        self.state_icon.setPixmap(theme.pixmap(theme.Glyph.CHECK if tone == "success" else theme.Glyph.SHIELD,
                                               theme.tokens()[tone], 30))
        self.btn_see.setVisible(bool(alert))

    def _show_numbers(self) -> None:
        security = self.main.security_page
        watching = 1 + sum((security.usb.monitor.locked, security.launches.monitor.state == launches.ON, security.files.auto()))
        good, off = security.security.health == defender.GOOD, security.security.health == defender.OFF
        self.protection.set("Active" if good else "Coupée" if off else "À vérifier",
                            f"Antivirus, et {watching} surveillance{'s' if watching > 1 else ''} sur 4",
                            "success" if good else "danger" if off else "warn")
        ram = memory.system_memory()
        self.ram.set_gauge(ram["percent"], f"{ram['percent']:.0f} %", f"{format_size(ram['used'])} sur {format_size(ram['total'])}")
        drive = os.environ.get("SystemDrive", "C:")
        try:
            usage = psutil.disk_usage(drive + "\\")
        except OSError:
            return
        self.disk.set_gauge(usage.percent, f"{usage.percent:.0f} %", f"{drive} · {format_size(usage.free)} libres")

    def _show_advice(self) -> None:
        update = self.main.updates.update
        size, files = self._found or (0, 0)
        self.update_row.set("Mise à jour disponible", "Une nouvelle version de Lympha est prête à installer")
        self.clean_row.set(f"Libérer {format_size(size)}", "Fichiers inutiles. Tu vois la liste avant toute suppression")
        self.tidy_row.set(f"Ranger {files} fichier{'s' if files > 1 else ''}", "Reconnus par tes règles. Tu vérifies avant de valider")
        shown = [bool(update), size >= WORTH, files > 0]
        for row, visible in zip((self.update_row, self.clean_row, self.tidy_row), shown):
            row.setVisible(visible)
        self.nothing.setText("Rien à faire pour l'instant : ton PC est propre et rangé." if self._found else "Lympha regarde ce qui peut être amélioré…")
        self.nothing.setVisible(not any(shown))

    # ------------------------------------------------------------------
    def _look(self) -> None:
        if self._worker or self.main.is_busy() or time.monotonic() - self._looked < FRESH and self._found:
            return
        targets, recycle_bin = self.main.cleaner_page.selected_targets()
        self._worker = Worker(_look, (targets, recycle_bin, self.main.config, self.main.organizer_page.sources()), {}, self)
        self._worker.quiet = True  # simple lecture : n'empêche pas de quitter
        self._worker.succeeded.connect(self._on_look)
        self._worker.failed.connect(self._on_look_failed)
        self._worker.finished.connect(self._on_look_done)
        self._worker.start()

    def _on_look(self, found) -> None:
        self._found, self._looked = found, time.monotonic()

    def _on_look_failed(self, details: str) -> None:
        self._found, self._looked = (0, 0), time.monotonic()
        self.main.log(f"Accueil : conseils indisponibles.\n{details}")

    def _on_look_done(self) -> None:
        worker, self._worker = self._worker, None
        if worker:
            worker.deleteLater()
        self._show_advice()

    def forget(self) -> None:
        """Un nettoyage, un rangement ou un réglage a eu lieu : les conseils sont à refaire."""
        self._found = None

    # ------------------------------------------------------------------
    def _see(self) -> None:
        self.main.show_alert()

    def _open_memory(self, part: int) -> None:
        self.main.memory_page.show_part(part)
        self.main.go_to(self.main.memory_page)

    def _clean(self) -> None:
        self.main.go_to(self.main.cleaner_page)
        self.main.cleaner_page.analyze()

    def _tidy(self) -> None:
        self.main.go_to(self.main.organizer_page)
        self.main.organizer_page.analyze()

    def showEvent(self, event) -> None:
        super().showEvent(event)
        self.refresh()
        self._timer.start()
        QTimer.singleShot(400, self._look)

    def hideEvent(self, event) -> None:
        super().hideEvent(event)
        self._timer.stop()

    def shutdown(self) -> None:
        self._timer.stop()
        if self._worker:
            self._worker.wait(20000)

    def apply_config(self) -> None:
        self.forget()

    def set_busy(self, busy: bool) -> None:
        if busy:
            self.forget()
