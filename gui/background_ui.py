"""Arrière-plan : question posée quand une application fermée reste active, réglages et historique."""
from __future__ import annotations

import ctypes
import threading
from collections import deque
from datetime import datetime

from PySide6.QtCore import QSettings, QThread, Qt, QTimer, Signal
from PySide6.QtGui import QGuiApplication
from PySide6.QtWidgets import QFrame, QHBoxLayout, QVBoxLayout, QWidget

from core import activity, leftovers
from core.process_info import CARE, UNKNOWN
from core.utils import format_size

from . import theme
from .common import RIGHT, Item, Worker, keep_position, make_table
from .widgets import EmptyOr, EmptyState, SettingRow, StateLine, Switch, button, label

ASK_KEY = "background/ask"
ANSWER_TIME = 30  # secondes avant que la question disparaisse : sans réponse, rien n'est fermé


class LeftoverWatch(QThread):
    """Fait tourner core.leftovers.Monitor ; ``found`` arrive dans le thread graphique."""

    found = Signal(object)
    INTERVAL = 3

    def __init__(self, parent, protected, ignored):
        super().__init__(parent)
        self._stop = threading.Event()
        self.monitor = leftovers.Monitor(protected, ignored)

    def run(self) -> None:
        while not self._stop.wait(self.INTERVAL):
            try:
                for item in self.monitor.poll():
                    self.found.emit(item)
            except Exception:  # noqa: BLE001 - un processus qui disparaît ne doit pas arrêter la surveillance
                pass

    def shutdown(self) -> None:
        self._stop.set()
        self.wait(5000)


def _fullscreen() -> bool:
    """Jeu, film ou présentation en plein écran : ce n'est pas le moment."""
    state = ctypes.c_int()
    ctypes.windll.shell32.SHQueryUserNotificationState(ctypes.byref(state))
    return state.value in (2, 3, 4)


class LeftoverPrompt(QWidget):
    """Petite carte en bas à droite de l'écran. Elle ne prend jamais le clavier à l'application en cours."""

    answered = Signal(str)  # close, keep, never ou missed

    def __init__(self, item: leftovers.Leftover, seconds: int = ANSWER_TIME):
        super().__init__(None, Qt.WindowType.Tool | Qt.WindowType.FramelessWindowHint
                         | Qt.WindowType.WindowStaysOnTopHint | Qt.WindowType.WindowDoesNotAcceptFocus)
        self.setAttribute(Qt.WidgetAttribute.WA_ShowWithoutActivating)
        self.setAttribute(Qt.WidgetAttribute.WA_TranslucentBackground)
        self.setWindowTitle("Application en arrière-plan")
        self._left = seconds
        self._done = False
        outer = QVBoxLayout(self)
        outer.setContentsMargins(0, 0, 0, 0)
        card = QFrame()
        card.setObjectName("prompt")
        outer.addWidget(card)
        layout = QVBoxLayout(card)
        layout.setContentsMargins(20, 16, 20, 16)
        layout.setSpacing(8)
        layout.addWidget(self._plain(f"{item.name} tourne encore", "section"))
        count = len(item.processes)
        layout.addWidget(self._plain(
            f"Tu as fermé sa fenêtre, mais {'un processus utilise' if count == 1 else f'{count} processus utilisent'} "
            f"encore {format_size(item.memory)} de mémoire."))
        if item.info and item.info.advice in (CARE, UNKNOWN):
            effect = (item.info.effect if item.info.known else
                      "ses notifications et ses tâches en arrière-plan s'arrêteraient. Dans le doute, laisse-le.")
            layout.addWidget(self._plain(f"Si tu le fermes : {effect}", "small"))
        row = QHBoxLayout()
        never = button("Ne plus demander", "ghost", tooltip=f"Laisser toujours {item.name} tourner. Modifiable dans "
                                                            "Entretien › Applications restées actives.")
        self.btn_keep = button("")
        close = button("Fermer", "danger")
        for widget, answer in ((never, "never"), (self.btn_keep, "keep"), (close, "close")):
            widget.clicked.connect(lambda _=False, a=answer: self._answer(a))
        row.addWidget(never)
        row.addStretch(1)
        row.addWidget(self.btn_keep)
        row.addWidget(close)
        layout.addLayout(row)
        self.setFixedWidth(430)
        self._timer = QTimer(self, interval=1000, timeout=self._tick)
        self._show_time()

    @staticmethod
    def _plain(text: str, role: str | None = None):
        widget = label(text, role, wrap=True)
        widget.setTextFormat(Qt.TextFormat.PlainText)
        return widget

    def popup(self) -> None:
        self.adjustSize()
        area = QGuiApplication.primaryScreen().availableGeometry()
        self.move(area.right() - self.width() - 16, area.bottom() - self.height() - 16)
        self.show()
        self._timer.start()

    def _show_time(self) -> None:
        self.btn_keep.setText(f"Laisser ({self._left})")

    def _tick(self) -> None:
        if self.underMouse():  # le temps de lire
            return
        self._left -= 1
        self._show_time()
        if self._left <= 0:
            self._answer("missed")

    def _answer(self, answer: str) -> None:
        if self._done:
            return
        self._done = True
        self._timer.stop()
        self.hide()
        self.answered.emit(answer)

    def dismiss(self) -> None:
        """Retire la question sans réponse (Lympha se ferme, réglage désactivé)."""
        self._done = True
        self._timer.stop()
        self.hide()
        self.deleteLater()


class BackgroundPanel(QWidget):
    """Entretien › Applications restées actives."""

    COLS = ["Application", "Fermée", "Laissée", "Sans réponse", "Mémoire libérée", "Dernière fois", "Me demander"]

    def __init__(self, main):
        super().__init__()
        self.main = main
        self.history = leftovers.History()
        self._watch: LeftoverWatch | None = None
        self._queue: deque[leftovers.Leftover] = deque()
        self._prompt: LeftoverPrompt | None = None
        self._worker: Worker | None = None
        self._result = None
        self._retry = QTimer(self, singleShot=True, interval=10000, timeout=self._next)

        layout = QVBoxLayout(self)
        layout.setContentsMargins(0, 0, 0, 0)
        layout.setSpacing(10)
        # Affichés dans Paramètres.
        self.row_ask = SettingRow("Me demander quand une application fermée continue de tourner",
                                  "Lympha attend au moins 15 secondes, et que l'application ne travaille plus. "
                                  "Sans réponse de ta part, rien n'est fermé.", self.set_ask)
        self.row_tray = SettingRow("Garder Lympha près de l'horloge quand je ferme sa fenêtre",
                                   "Clique sur son icône pour la rouvrir. Pour l'arrêter : clic droit › Quitter.",
                                   self.main.tray.set_keep)
        self.row_start = SettingRow("Lancer Lympha discrètement avec Windows",
                                    "Seule l'icône apparaît, sans ouvrir la fenêtre.", self.main.tray.set_autostart)
        self.sw_ask, self.sw_tray, self.sw_start = (r.switch for r in (self.row_ask, self.row_tray, self.row_start))
        self.state = StateLine(lambda: self.main.show_settings("Entretien"))
        layout.addWidget(self.state)
        self.table = make_table(self.COLS)
        self.view = EmptyOr(EmptyState(theme.Glyph.MEMORY, "Aucune application pour l'instant",
                                       "Les applications qui restent actives après leur fermeture apparaîtront ici."),
                            self.table)
        layout.addWidget(self.view, 1)
        self.main.tray.changed.connect(self.refresh_settings)
        self.refresh_settings()
        self._fill()

    def refresh_settings(self) -> None:
        tray = self.main.tray
        self.sw_ask.set_silent(self.asking())
        self.state.set("Lympha te demande quoi faire de chaque application fermée qui tourne encore." if self.asking()
                       else "Lympha ne demande rien pour l'instant : la question est désactivée.")
        self.sw_tray.set_silent(tray.keeps())
        self.sw_tray.setEnabled(tray.available)
        self.sw_start.set_silent(tray.autostart())
        self.sw_start.setEnabled(tray.can_autostart())
        self.sw_start.setToolTip("" if tray.can_autostart() else "Disponible quand Lympha est installé sur ce PC.")

    # ------------------------------------------------------------------
    # Surveillance
    # ------------------------------------------------------------------
    @staticmethod
    def asking() -> bool:
        return QSettings().value(ASK_KEY, False, type=bool)

    def set_ask(self, on: bool) -> None:
        QSettings().setValue(ASK_KEY, on)
        self.main.log("Arrière-plan : Lympha demandera quoi faire des applications fermées qui tournent encore." if on
                      else "Arrière-plan : Lympha ne demande plus rien.")
        self.refresh_settings()
        self.restart()

    def restart(self) -> None:
        """À appeler quand un réglage ou la liste des programmes protégés change."""
        self._stop_watch()
        if self.asking():
            self._watch = LeftoverWatch(self, self.main.config["memory"].get("protected", []), self.history.ignored())
            self._watch.found.connect(self._on_found)
            self._watch.start()
        else:
            self._drop_questions()

    def _stop_watch(self) -> None:
        watch, self._watch = self._watch, None
        if watch:
            watch.found.disconnect(self._on_found)
            watch.shutdown()
            watch.deleteLater()

    def _drop_questions(self) -> None:
        self._queue.clear()
        self._retry.stop()
        prompt, self._prompt = self._prompt, None
        if prompt:
            prompt.dismiss()

    def shutdown(self) -> None:
        self._stop_watch()
        self._drop_questions()
        if self._worker:
            self._worker.wait(20000)

    def _on_found(self, item: leftovers.Leftover) -> None:
        self._queue.append(item)
        self._next()

    def _next(self) -> None:
        while self._queue and not self._prompt and not self._worker:
            if _fullscreen():
                self._retry.start()
                return
            item = self._queue.popleft()
            if item.key not in self.history.ignored():
                self._prompt = LeftoverPrompt(item)
                self._prompt.answered.connect(lambda answer, i=item: self._on_answer(i, answer))
                self._prompt.popup()

    def _on_answer(self, item: leftovers.Leftover, answer: str) -> None:
        prompt, self._prompt = self._prompt, None
        prompt.deleteLater()
        if answer == "close":
            self._close(item)
            return
        if answer == "never":
            self._set_ignored(item.key, item.name, True)
        else:
            self.history.record(item.key, item.name, "kept" if answer == "keep" else "missed")
            self.main.log(f"Arrière-plan : {item.name} laissé actif"
                          + (" (pas de réponse)" if answer == "missed" else "") + f", {format_size(item.memory)}.")
        self._fill()
        self._next()

    def _close(self, item: leftovers.Leftover) -> None:
        self._result = None
        self._worker = Worker(leftovers.close, (item,), {}, self)
        self._worker.succeeded.connect(self._succeeded)
        self._worker.failed.connect(self._failed)
        self._worker.finished.connect(lambda: self._on_closed(item))
        self._worker.start()

    def _succeeded(self, freed: int) -> None:
        self._result = freed

    def _failed(self, details: str) -> None:
        self._result = details.split("\n\n", 1)[0]

    def _on_closed(self, item: leftovers.Leftover) -> None:
        worker, self._worker = self._worker, None
        worker.deleteLater()
        if isinstance(self._result, int):
            text = (f"{item.name} fermé, environ {format_size(self._result)} de mémoire libérée." if self._result
                    else f"{item.name} s'était déjà fermé.")
            if self._result:
                self.history.record(item.key, item.name, "closed", self._result)
                self.main.activity.add(activity.CLOSE, f"{item.name} fermé",
                                       f"Restait actif, environ {format_size(self._result)} de mémoire libérée")
            self.main.log(f"Arrière-plan : {text}")
        else:
            text = self._result or f"{item.name} n'a pas pu être fermé."
            self.main.log(f"⚠ Arrière-plan : {text}")
        self.main.toast(text)
        self._fill()
        self._next()

    # ------------------------------------------------------------------
    # Historique
    # ------------------------------------------------------------------
    def _set_ignored(self, key: str, name: str, ignored: bool) -> None:
        self.history.set_ignored(key, name, ignored)
        if self._watch:
            self._watch.monitor.tracker.ignored = self.history.ignored()
        self.main.log(f"Arrière-plan : Lympha {'ne demandera plus' if ignored else 'demandera de nouveau'} "
                      f"pour {name}.")

    def _fill(self) -> None:
        with keep_position(self.table):
            self._fill_table()
        self.view.show_content(bool(self.history.apps))

    def _fill_table(self) -> None:
        t = self.table
        t.setSortingEnabled(False)
        t.setRowCount(0)
        for key, app in self.history.apps.items():
            row = t.rowCount()
            t.insertRow(row)
            name, last, freed = str(app.get("name") or key), float(app.get("last") or 0), int(app.get("freed") or 0)
            cells = [Item(name), *(Item(app.get(k, 0), sort_key=app.get(k, 0), align=RIGHT)
                                   for k in ("closed", "kept", "missed")),
                     Item(format_size(freed) if freed else "—", sort_key=freed, align=RIGHT),
                     Item(datetime.fromtimestamp(last).strftime("%d/%m %H:%M"), sort_key=last),
                     Item("", sort_key=int(bool(app.get("ignored"))))]
            cells[0].setToolTip(key)
            for col, item in enumerate(cells):
                t.setItem(row, col, item)
            cell = QWidget()
            holder = QHBoxLayout(cell)
            holder.setContentsMargins(10, 0, 4, 0)
            switch = Switch()
            switch.set_silent(not app.get("ignored"))
            switch.setAccessibleName(f"Me demander pour {name}")
            switch.toggled.connect(lambda on, k=key, n=name: self._set_ignored(k, n, not on))
            holder.addWidget(switch)
            holder.addStretch(1)
            t.setCellWidget(row, 6, cell)
        t.setSortingEnabled(True)
        t.sortItems(5, Qt.SortOrder.DescendingOrder)
        for col, width in enumerate((230, 90, 90, 120, 140, 130)):
            t.setColumnWidth(col, width)
