"""Protection › USB : verrou des clés, appareils connus, autorisation et blocage."""
from __future__ import annotations

import threading
import time
from datetime import datetime

from PySide6.QtCore import QSettings, QThread, Qt, Signal
from PySide6.QtGui import QColor
from PySide6.QtWidgets import QAbstractItemView, QHBoxLayout, QVBoxLayout, QWidget

from core import usb

from . import theme
from .common import DATA_ROLE, RIGHT, Item, keep_position, make_table
from .widgets import Card, EmptyOr, EmptyState, SettingRow, StateLine, button, confirm, label, notice

TELL_KEY = "usb/tell"
STATE = {usb.ACTIVE: ("Branché", "success"), usb.LOCKED: ("Bloqué par le verrou", "danger"),
         usb.BLOCKED: ("Bloqué", "danger"), usb.TROUBLE: ("Branché, avec un problème", "warn"), usb.ABSENT: ("Débranché", "")}


# Ce que l'on perd en bloquant l'appareil, du plus gênant au moins gênant.
EFFECTS = {
    usb.HUB: "Tout ce qui est branché sur cette multiprise sera coupé : clés, souris, clavier, écran ou réseau.",
    usb.KEYBOARD: "Ce clavier, ou le récepteur sans fil qui le contient, ne tapera plus rien.",
    usb.MOUSE: "Cette souris ne bougera plus le curseur. Garde un pavé tactile ou une autre souris.",
    usb.BLUETOOTH: "Tout le Bluetooth s'arrêtera : casque, souris, clavier, manette et partage avec le téléphone.",
    usb.NETWORK: "Si tu passes par cet appareil pour Internet, la connexion sera coupée.",
    usb.CAMERA: "Plus d'image dans Teams, Zoom ou Discord. Windows Hello ne reconnaîtra plus ton visage si tu l'utilises.",
    usb.AUDIO: "Ce casque, ce micro ou cette manette n'aura plus de son.",
    usb.PHONE: "Plus de transfert de fichiers ni de partage de connexion par câble. Il peut quand même se charger.",
    usb.STORAGE: "Ses fichiers seront inaccessibles. Éjecte-le d'abord, sinon une copie en cours peut être perdue.",
    usb.OTHER: "Lympha ne sait pas à quoi il sert : une fonction de ton PC peut s'arrêter.",
}


class UsbWatch(QThread):
    polled = Signal(object)
    INTERVAL = 2

    def __init__(self, parent, monitor: usb.Monitor):
        super().__init__(parent)
        self.monitor = monitor
        self._stop = threading.Event()

    def run(self) -> None:
        while True:
            try:
                self.polled.emit(self.monitor.poll())
            except Exception as exc:  # noqa: BLE001 - un appareil débranché en pleine lecture ne doit rien arrêter
                self.monitor.error = str(exc)
                self.polled.emit([])
            if self._stop.wait(self.INTERVAL):
                return

    def shutdown(self) -> None:
        self._stop.set()
        self.wait(5000)


class UsbPanel(QWidget):
    COLS = ["Appareil", "Type", "État", "Branchements", "Première fois", "Dernière fois"]
    noticed = Signal(object)

    def __init__(self, main):
        super().__init__()
        self.main = main
        self.monitor = usb.Monitor()
        self._selected = ""
        self._snapshot = None
        self._expected = None  # (échéance, condition, texte si réussi) après une demande à Windows

        layout = QVBoxLayout(self)
        layout.setContentsMargins(0, 0, 0, 0)
        layout.setSpacing(12)
        lock = SettingRow("Verrou USB : bloquer les clés et disques",
                          "Une clé branchée reste inaccessible tant que tu ne l'autorises pas. Actif même quand Lympha est fermé. "
                          "Souris, claviers, webcams et téléphones continuent de marcher.", self._set_lock)
        tell = SettingRow("Me prévenir à chaque branchement d'une clé", "Un appareil jamais vu est toujours signalé.",
                          lambda on: QSettings().setValue(TELL_KEY, on))
        self.sw_lock, self.sw_tell = lock.switch, tell.switch
        self.sw_tell.set_silent(QSettings().value(TELL_KEY, True, type=bool))
        self.settings = [lock, tell]  # affichés dans Paramètres
        self.state = StateLine(lambda: self.main.show_settings("Protection"))
        layout.addWidget(self.state)

        self.table = make_table(self.COLS)
        self.table.setSelectionMode(QAbstractItemView.SelectionMode.SingleSelection)
        self.table.itemSelectionChanged.connect(self._on_selection)
        for col, width in enumerate((230, 150, 170, 105, 125)):
            self.table.setColumnWidth(col, width)
        self.table.sortItems(2, Qt.SortOrder.AscendingOrder)
        self.empty = EmptyState(theme.Glyph.SHIELD, "Aucun appareil", "Les appareils USB branchés apparaîtront ici.")
        self.view = EmptyOr(self.empty, self.table)
        layout.addWidget(self.view, 1)

        self.details = Card(margins=(16, 12, 16, 12), spacing=4)
        self.d_title = label("", "rowTitle", wrap=True)
        self.d_text = label("", "small", wrap=True)
        for widget in (self.d_title, self.d_text):
            widget.setTextFormat(Qt.TextFormat.PlainText)  # noms choisis par l'appareil : jamais interprétés
            self.details.layout_.addWidget(widget)
        row = QHBoxLayout()
        row.addStretch(1)
        self.btn_block = button("Bloquer cet appareil…", "danger")
        self.btn_allow = button("Autoriser…", "primary")
        self.btn_block.clicked.connect(self._block)
        self.btn_allow.clicked.connect(self._allow)
        row.addWidget(self.btn_block)
        row.addWidget(self.btn_allow)
        self.details.layout_.addLayout(row)
        self.details.hide()
        layout.addWidget(self.details)

        self.watch = UsbWatch(self, self.monitor)
        self.watch.polled.connect(self._on_polled)
        self.watch.start()

    def shutdown(self) -> None:
        self.watch.shutdown()

    @staticmethod
    def telling() -> bool:
        return QSettings().value(TELL_KEY, True, type=bool)

    # ------------------------------------------------------------------
    def _on_polled(self, notices: list[usb.Notice]) -> None:
        self._check_expected()
        self._refresh()
        for item in notices:
            self.noticed.emit(item)

    def _check_expected(self) -> None:
        if not self._expected:
            return
        deadline, reached, text = self._expected
        if reached():
            self._expected = None
            self.main.log(f"USB : {text}")
            self.main.toast(text)
        elif time.monotonic() > deadline:
            self._expected = None
            self.main.log("⚠ USB : Windows n'a pas appliqué le changement demandé.")
            self.main.toast("Windows n'a pas appliqué le changement. Débranche l'appareil, rebranche-le, puis réessaie.")

    def _refresh(self) -> None:
        m = self.monitor
        if not self._expected:  # sinon l'interrupteur reviendrait en arrière pendant que Windows travaille
            self.sw_lock.set_silent(m.locked)
        self.state.set("Verrou actif : une clé jamais autorisée reste bloquée." if m.locked
                       else "Verrou éteint : toutes les clés fonctionnent.")
        rows = m.rows()
        snapshot = [(r["key"], r["name"], r["state"], r["count"], r["last"], tuple(r["kinds"])) for r in rows], m.error
        if snapshot == self._snapshot:
            return
        self._snapshot = snapshot
        with keep_position(self.table):
            self._fill(rows)
        self._on_selection()
        if m.error:
            self.empty.set("Lecture impossible", m.error)
        self.view.show_content(bool(rows))

    def _fill(self, rows: list[dict]) -> None:
        t = self.table
        t.blockSignals(True)
        t.setSortingEnabled(False)
        t.setRowCount(len(rows))
        for i, row in enumerate(rows):
            text, tone = STATE[row["state"]]
            state = Item(text, sort_key={usb.LOCKED: 0, usb.BLOCKED: 0, usb.ABSENT: 2}.get(row["state"], 1))
            if tone:
                state.setForeground(QColor(theme.tokens()[tone]))
            first, last = (datetime.fromtimestamp(row[k]).strftime("%d/%m/%Y %H:%M") for k in ("first", "last"))
            cells = [Item(row["name"], data=row["key"]), Item(usb.describe(row["kinds"])), state,
                     Item(row["count"], sort_key=row["count"], align=RIGHT), Item(first, sort_key=row["first"]),
                     Item(last, sort_key=row["last"])]
            for col, cell in enumerate(cells):
                t.setItem(i, col, cell)
        t.setSortingEnabled(True)
        t.blockSignals(False)
        for i in range(t.rowCount()):
            if t.item(i, 0).data(DATA_ROLE) == self._selected:
                t.selectRow(i)
                break
        else:
            t.clearSelection()

    def select(self, key: str) -> None:
        """Ouvre la fiche de cet appareil (clic sur une notification)."""
        for i in range(self.table.rowCount()):
            if self.table.item(i, 0).data(DATA_ROLE) == key:
                self.table.selectRow(i)

    def _row(self) -> dict | None:
        return next((r for r in self.monitor.rows() if r["key"] == self._selected), None)

    def _on_selection(self) -> None:
        picked = self.table.selectionModel().selectedRows()
        self._selected = self.table.item(picked[0].row(), 0).data(DATA_ROLE) if picked else ""
        row = self._row()
        self.details.setVisible(row is not None)
        if row is None:
            return
        self.d_title.setText(row["name"])
        lines = [f"{usb.describe(row['kinds'])} · {STATE[row['state']][0]}", f"Identifiant : {row['key']}"]
        if "\\" not in row["key"]:
            lines.append("Sans numéro de série : Lympha ne peut pas le distinguer d'un autre du même modèle.")
        device = row["device"]
        if device and row["state"] == usb.ACTIVE and usb.STORAGE in row["kinds"] and self.monitor.locked:
            lines.append("Accès autorisé jusqu'à son débranchement.")
        elif row["state"] == usb.ABSENT:
            lines.append("Branche-le pour pouvoir l'autoriser ou le bloquer.")
        if row["state"] == usb.BLOCKED:
            lines.append("Conséquence : " + " ".join(EFFECTS[k] for k in EFFECTS if k in row["kinds"]))
        self.d_text.setText("\n".join(lines))
        self.btn_allow.setVisible(row["state"] in (usb.LOCKED, usb.BLOCKED))
        self.btn_allow.setText("Autoriser cette fois…" if row["state"] == usb.LOCKED else "Débloquer…")
        self.btn_block.setVisible(row["state"] in (usb.ACTIVE, usb.TROUBLE))

    # ------------------------------------------------------------------
    # Décisions
    # ------------------------------------------------------------------
    def _request(self, ask, reached, text: str) -> None:
        try:
            accepted = ask()
        except ValueError as exc:
            notice(self, "Appareil refusé", str(exc))
            return
        if accepted:
            self._expected = time.monotonic() + 40, reached, text
            self.main.toast("Demande envoyée à Windows…")
        else:
            self.main.toast("Demande annulée : rien n'a changé.")
        self._refresh()

    def _set_lock(self, on: bool) -> None:
        if on:
            ok = confirm(self, "Activer le verrou USB ?",
                         "Les prochaines clés et prochains disques USB seront bloqués, même si Lympha est fermé. "
                         "Windows va demander l'accord administrateur.",
                         ["Si une clé est déjà branchée, éjecte-la et débranche-la d'abord.",
                          "Un lecteur de carte SD ou un disque de sauvegarde USB peut aussi être bloqué.",
                          "Pour revenir en arrière, éteins cet interrupteur."], "Activer")
        else:
            ok = confirm(self, "Retirer le verrou USB ?",
                         "Toutes les clés fonctionneront de nouveau. Windows va demander l'accord administrateur.",
                         None, "Retirer", danger=True)
        if not ok:
            self.sw_lock.set_silent(self.monitor.locked)
            return
        self._request(lambda: self.monitor.set_lock(on), lambda: self.monitor.locked == on,
                      "Verrou USB activé." if on else "Verrou USB retiré.")

    def _allow(self) -> None:
        row = self._row()
        if not row or not row["device"]:
            return
        locked = row["state"] == usb.LOCKED
        if confirm(self, f"Autoriser « {row['name']} » ?",
                   ("Ses fichiers seront accessibles jusqu'à son débranchement. " if locked else "Il fonctionnera de nouveau. ")
                   + "Windows va demander l'accord administrateur.",
                   ["N'autorise que ce que tu as branché toi-même.",
                    "Une clé peut copier le nom et le numéro d'une autre.",
                    *(["Pendant ce temps, une autre clé pourrait passer aussi : n'en branche qu'une."] if locked else [])],
                   "Autoriser"):
            key = row["key"]
            self._request(lambda: self.monitor.allow(row["device"]), lambda: self._state(key) == usb.ACTIVE,
                          f"{row['name']} est autorisé.")

    def _block(self) -> None:
        row = self._row()
        if not row or not row["device"]:
            return
        for kind, name in ((usb.KEYBOARD, "clavier"), (usb.MOUSE, "souris ou pavé tactile")):
            if kind in row["device"].kinds and not usb.others_present(kind, row["device"]):
                notice(self, "Blocage refusé", f"Windows ne voit aucun autre {name}. En bloquant cet appareil, tu ne pourrais "
                                               "peut-être plus utiliser ton PC. Branche-en un autre d'abord.")
                return
        warnings = [EFFECTS[k] for k in EFFECTS if k in row["kinds"]]
        if usb.BLOCKED_MODES & set(row["kinds"]):
            warnings.append("Le blocage vaut pour son mode actuel. S'il en change, Lympha te préviendra.")
        if "\\" not in row["key"]:
            warnings.append("Sans numéro de série, le blocage peut ne valoir que pour cette prise USB.")
        if confirm(self, f"Bloquer « {row['name']} » ?",
                   "Voici ce que ça va changer. Il restera bloqué même après un redémarrage, jusqu'à ce que tu le débloques ici. "
                   "Windows va demander l'accord administrateur.", warnings, "Bloquer", danger=True):
            key = row["key"]
            self._request(lambda: self.monitor.block(row["device"]), lambda: self._state(key) in (usb.BLOCKED, usb.ABSENT),
                          f"{row['name']} est bloqué.")

    def _state(self, key: str) -> str:
        return next((r["state"] for r in self.monitor.rows() if r["key"] == key), usb.ABSENT)
