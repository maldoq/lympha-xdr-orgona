"""Protection › Lancements : active Sysmon et montre chaque programme lancé, avec celui qui l'a lancé."""
from __future__ import annotations

import threading
import time
from datetime import datetime

from PySide6.QtCore import QThread, Qt, Signal
from PySide6.QtGui import QColor
from PySide6.QtWidgets import QAbstractItemView, QApplication, QHBoxLayout, QLineEdit, QVBoxLayout, QWidget

from core import launches, process_info
from core.threats import RISK_DANGER, file_risks

from . import theme
from .common import DATA_ROLE, Item, keep_position, make_table, short_path
from .threat_ui import is_trusted
from .widgets import Card, EmptyOr, EmptyState, SettingRow, StateLine, TextDelegate, button, confirm, label, notice

_STEPS = {"composant": "Windows installe le composant…", "reglage": "Réglage de Sysmon…", "journal": "Ouverture du journal…",
          "arret": "Arrêt de Sysmon…"}


class LaunchWatch(QThread):
    polled = Signal(object)
    INTERVAL = 3

    def __init__(self, parent, monitor: launches.Monitor):
        super().__init__(parent)
        self.monitor = monitor
        self._stop = threading.Event()

    def run(self) -> None:
        while True:
            try:
                found = self.monitor.poll()
                self.monitor.error = ""
            except Exception as exc:  # noqa: BLE001 - une lecture ratée ne doit pas arrêter la surveillance
                self.monitor.error, found = str(exc), []
            self.polled.emit(found)
            if self._stop.wait(self.INTERVAL):
                return

    def shutdown(self) -> None:
        self._stop.set()
        self.wait(10000)


class LaunchesPanel(QWidget):
    COLS = ["Heure", "Programme", "Lancé par", "Commande"]
    noticed = Signal(object)

    def __init__(self, main):
        super().__init__()
        self.main = main
        self.monitor = launches.Monitor(trusted=is_trusted)
        self._selected: int | None = None
        self._shown = None         # ce que montre le tableau
        self._expected = None      # (échéance, activé ?) après une demande à Windows
        self._started = 0.0

        layout = QVBoxLayout(self)
        layout.setContentsMargins(0, 0, 0, 0)
        layout.setSpacing(12)
        setting = SettingRow(
            "Enregistrer chaque lancement de programme",
            "Active Sysmon, un composant de Windows créé par Microsoft. Lympha repère alors les enchaînements d'une attaque, "
            "même très courts : un document qui ouvre une fenêtre de commandes, un script téléchargé, des sauvegardes effacées.",
            self._set_active)
        self.sw_active, self.status = setting.switch, setting.note
        self.settings = [setting]  # affiché dans Paramètres
        self.state = StateLine(lambda: self.main.show_settings("Protection"))
        layout.addWidget(self.state)

        tools = QHBoxLayout()
        self.search = QLineEdit(placeholderText="Rechercher un programme ou une commande…")
        self.search.setClearButtonEnabled(True)
        self.search.setMaximumWidth(360)
        self.search.textChanged.connect(lambda _t: self._refresh(force=True))
        tools.addWidget(self.search, 1)
        self.btn_new = button("", "ghost", glyph=theme.Glyph.REFRESH)
        self.btn_new.clicked.connect(self._show_newest)
        self.btn_new.hide()
        tools.addWidget(self.btn_new)
        tools.addStretch(1)
        layout.addLayout(tools)

        self.table = make_table(self.COLS, sortable=False)
        self.table.setSelectionMode(QAbstractItemView.SelectionMode.SingleSelection)
        self.table.setItemDelegateForColumn(3, TextDelegate(self.table))
        self.table.itemSelectionChanged.connect(self._on_selection)
        for col, width in enumerate((90, 210, 180)):
            self.table.setColumnWidth(col, width)
        self.empty = EmptyState(theme.Glyph.SHIELD, "Enregistrement coupé", "Active-le dans Paramètres pour voir les lancements.")
        self.view = EmptyOr(self.empty, self.table)
        layout.addWidget(self.view, 1)

        self.details = Card(margins=(16, 12, 16, 12), spacing=4)
        self.d_title = label("", "rowTitle", wrap=True)
        self.d_text = label("", "small", wrap=True)
        self.d_text.setTextInteractionFlags(Qt.TextInteractionFlag.TextSelectableByMouse)
        for widget in (self.d_title, self.d_text):
            widget.setTextFormat(Qt.TextFormat.PlainText)  # une commande peut contenir n'importe quoi
            self.details.layout_.addWidget(widget)
        row = QHBoxLayout()
        row.addStretch(1)
        self.btn_copy = button("Copier la commande", "ghost", glyph=theme.Glyph.COPY)
        self.btn_copy.clicked.connect(self._copy)
        row.addWidget(self.btn_copy)
        self.details.layout_.addLayout(row)
        self.details.hide()
        layout.addWidget(self.details)

        self.watch = LaunchWatch(self, self.monitor)
        self.watch.polled.connect(self._on_polled)
        self.watch.start()

    def shutdown(self) -> None:
        self.watch.shutdown()

    # ------------------------------------------------------------------
    def _on_polled(self, notices: list[launches.Notice]) -> None:
        self._check_expected()
        self._refresh_state()
        if self.isVisible():
            self._refresh()
        for item in notices:
            self.noticed.emit(item)

    def showEvent(self, event) -> None:
        super().showEvent(event)
        self._refresh()

    def _check_expected(self) -> None:
        if not self._expected:
            return
        deadline, on = self._expected
        result, state = launches.last_result(self._started), self.monitor.state
        if on and result == "ok" and state == launches.ON:
            text = "Lympha enregistre maintenant chaque lancement."
        elif not on and result == "off" and state in (launches.OFF, launches.MISSING):
            text = "L'enregistrement des lancements est arrêté."
        elif result == "redemarrer":
            text = "Redémarre le PC, puis active de nouveau l'interrupteur : Windows doit finir l'installation."
        elif result.startswith("erreur"):
            text = f"Windows n'a pas pu terminer ({result.partition(': ')[2]})."
        elif time.monotonic() > deadline:
            text = "Windows n'a pas répondu à temps. Réessaie."
        else:
            return
        self._expected = None
        self.main.log(f"Lancements : {text}")
        self.main.toast(text)

    def _refresh_state(self) -> None:
        state, waiting = self.monitor.state, bool(self._expected)
        self.sw_active.setEnabled(not waiting and state in (launches.OFF, launches.ON, launches.LOCKED))
        if not waiting:
            self.sw_active.set_silent(state in (launches.ON, launches.LOCKED))
        text = {
            launches.MISSING: "Sysmon n'est pas proposé par cette version de Windows. Installe les dernières mises à jour.",
            launches.FOREIGN: "Une autre version de Sysmon est déjà installée. Désinstalle-la d'abord (sysmon -u).",
            launches.LOCKED: "Sysmon est actif, mais Lympha ne peut pas lire son journal. Éteins puis rallume l'interrupteur.",
        }.get(state, "")
        if waiting:
            text = (_STEPS.get(launches.last_result(self._started), "Windows prépare le changement…")
                    + " Cela peut prendre quelques minutes.")
        elif launches.last_result() == "redemarrer" and state == launches.OFF:
            text = "Redémarre le PC, puis active l'interrupteur."
        elif self.monitor.error:
            text = f"Lecture impossible : {self.monitor.error}"
        self.state.set(text or ("Chaque lancement est enregistré." if state == launches.ON else "L'enregistrement est éteint."))
        self.status.setText(text)
        self.status.setVisible(bool(text))

    def _matching(self) -> list[launches.Launch]:
        words = self.search.text().lower().split()
        return [r for r in self.monitor.rows()
                if all(w in f"{r.path} {r.parent} {r.command}".lower() for w in words)]

    def _refresh(self, force: bool = False) -> None:
        """Les nouveaux lancements arrivent en haut : si tu es en train de lire, ils attendent au lieu de pousser la liste."""
        rows = self._matching()
        records = [r.record for r in rows]
        if records == self._shown and not force:
            return
        reading = self._selected is not None or self.table.verticalScrollBar().value() > 0
        if reading and self._shown and records and not force:
            fresh = sum(r > self._shown[0] for r in records)
            plural = "x" if fresh > 1 else "", "s" if fresh > 1 else ""
            self.btn_new.setText(f"{fresh} nouveau{plural[0]} lancement{plural[1]}")
            self.btn_new.setVisible(bool(fresh))
            return
        self.btn_new.hide()
        self._shown = records
        with keep_position(self.table):
            self._fill(rows)
        self._on_selection()
        if self.search.text():
            self.empty.set("Aucun résultat", "Aucun lancement récent ne correspond à cette recherche.")
        elif self.monitor.state == launches.ON:
            self.empty.set("En attente", "Les prochains programmes lancés apparaîtront ici.")
        else:
            self.empty.set("Enregistrement coupé", "Active-le dans Paramètres pour voir les lancements.")
        self.view.show_content(bool(rows))

    def _fill(self, rows: list[launches.Launch]) -> None:
        t = self.table
        danger = QColor(theme.tokens()["danger"])
        t.blockSignals(True)
        t.setRowCount(len(rows))
        for i, row in enumerate(rows):
            when = datetime.fromtimestamp(row.time)
            cells = [Item(when.strftime("%H:%M:%S"), data=row.record), Item(row.name),
                     Item(row.parent.rpartition("\\")[2]), Item(" ".join(row.command.split())[:300])]
            cells[0].setToolTip(when.strftime("%d/%m/%Y %H:%M:%S"))
            for col, cell in enumerate(cells):
                if row.level >= RISK_DANGER:
                    cell.setForeground(danger)
                t.setItem(i, col, cell)
        found = next((i for i, r in enumerate(rows) if r.record == self._selected), None)
        if found is None:
            t.clearSelection()
        else:
            t.selectRow(found)
        t.blockSignals(False)

    def _show_newest(self) -> None:
        self.table.clearSelection()
        self.table.scrollToTop()
        self._refresh(force=True)

    def show_record(self, record: int) -> None:
        """Ouvre la fiche de ce lancement (clic sur une alerte)."""
        self.search.clear()
        self._selected = record
        self._refresh(force=True)
        picked = self.table.selectionModel().selectedRows()
        if picked:
            self.table.scrollTo(picked[0])

    def _on_selection(self) -> None:
        picked = self.table.selectionModel().selectedRows()
        self._selected = self.table.item(picked[0].row(), 0).data(DATA_ROLE) if picked else None
        row = self._row()
        self.details.setVisible(row is not None)
        if row is None:
            return
        self.d_title.setText(row.name)
        lines = [process_info.describe(row.name, row.path, file_risks(row.path)[0]).what, short_path(row.path),
                 *(f"•  {r}" for r in row.reasons),
                 f"Lancé par : {short_path(row.parent) or 'inconnu'}", f"Compte : {row.user}",
                 f"Commande : {_cut(launches.decoded(row.command))}"]
        self.d_text.setText("\n".join(lines))

    def _row(self) -> launches.Launch | None:
        return next((r for r in self.monitor.rows() if r.record == self._selected), None)

    def _copy(self) -> None:
        row = self._row()
        if row:
            QApplication.clipboard().setText(row.command)
            self.main.toast("Commande copiée. Ne l'exécute pas si tu ne la connais pas.")

    # ------------------------------------------------------------------
    def _set_active(self, on: bool) -> None:
        if on:
            ok = confirm(self, "Enregistrer chaque lancement ?",
                         "Windows va demander l'accord administrateur, puis installer Sysmon. Cela peut prendre quelques minutes.",
                         ["Sysmon reste actif même quand Lympha est fermé, jusqu'à ce que tu éteignes l'interrupteur.",
                          "Le journal garde les commandes, qui contiennent parfois un mot de passe. Seuls les administrateurs et "
                          "ton compte pourront le lire. Rien n'est envoyé.",
                          "Il occupe au plus 64 Mo : les plus anciens lancements s'effacent d'eux-mêmes.",
                          "L'anti-triche de certains jeux en ligne peut mal réagir à Sysmon."], "Activer")
        else:
            ok = confirm(self, "Arrêter l'enregistrement ?",
                         "Sysmon sera retiré et Lympha ne verra plus les lancements très courts. Windows va demander l'accord "
                         "administrateur.", None, "Arrêter", danger=True)
        if ok:
            self._started = time.time() - 1
            try:
                accepted = self.monitor.set_active(on)
            except (ValueError, OSError) as exc:
                notice(self, "Demande impossible", str(exc))
                accepted = False
            if accepted:
                self._expected = time.monotonic() + 600, on
                self.main.toast("Demande envoyée à Windows…")
            else:
                self.main.toast("Demande annulée : rien n'a changé.")
        self._refresh_state()


def _cut(text: str, size: int = 500) -> str:
    text = " ".join(text.split())
    return text if len(text) <= size else text[:size] + "…"
