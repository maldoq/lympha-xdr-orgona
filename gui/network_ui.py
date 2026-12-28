"""Onglet Sécurité › Réseau : programmes qui parlent à Internet, et blocage par le pare-feu de Windows."""
from __future__ import annotations

import os
import subprocess
import threading
import time

from PySide6.QtCore import QThread, Qt, Signal
from PySide6.QtGui import QColor
from PySide6.QtWidgets import QAbstractItemView, QHBoxLayout, QVBoxLayout, QWidget

from core import network, process_info
from core.threats import RISK_DANGER, norm

from . import theme
from .common import DATA_ROLE, RIGHT, Item, keep_position, make_table, short_path
from .threat_ui import is_trusted
from .widgets import AlertBar, Card, EmptyOr, EmptyState, button, confirm, label, notice, set_prop

ORIGIN = {network.WINDOWS: ("Windows", ""), network.SIGNED: ("Éditeur vérifié", "success"),
          network.INSTALLED: ("Installé, sans signature", ""), network.UNSIGNED: ("Sans signature", "warn"),
          network.UNKNOWN: ("Inconnue", "")}
_SHARED = {"python.exe", "pythonw.exe", "java.exe", "javaw.exe", "node.exe"}


class NetworkWatch(QThread):
    polled = Signal(object)
    INTERVAL = 3

    def __init__(self, parent, monitor: network.Monitor):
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


class NetworkPanel(QWidget):
    COLS = ["Programme", "Origine", "État", "Connexions", "Processeur", "Dernière adresse"]
    noticed = Signal(object)

    def __init__(self, main):
        super().__init__()
        self.main = main
        self.monitor = network.Monitor(trusted=is_trusted)
        self._selected = ""
        self._snapshot = None
        self._expected = None  # (échéance, chemin, bloqué ?, texte si réussi) après une demande à Windows

        layout = QVBoxLayout(self)
        layout.setContentsMargins(0, 0, 0, 0)
        layout.setSpacing(12)
        self.warning = AlertBar()
        self.warning.set("Le pare-feu de Windows est coupé : les blocages n'ont aucun effet.", "warn")
        self.warning.hide()
        layout.addWidget(self.warning)
        summary = Card(margins=(18, 12, 18, 12), spacing=2)
        self.s_title = label("Première lecture…", "section")
        self.s_title.setTextFormat(Qt.TextFormat.PlainText)
        self.s_text = label("", "small", wrap=True)
        summary.layout_.addWidget(self.s_title)
        summary.layout_.addWidget(self.s_text)
        layout.addWidget(summary)
        self.table = make_table(self.COLS)
        self.table.setSelectionMode(QAbstractItemView.SelectionMode.SingleSelection)
        self.table.itemSelectionChanged.connect(self._on_selection)
        for col, width in enumerate((240, 170, 130, 100, 100)):
            self.table.setColumnWidth(col, width)
        self.table.sortItems(2, Qt.SortOrder.AscendingOrder)
        self.empty = EmptyState(theme.Glyph.SHIELD, "Aucune connexion", "Les programmes qui utilisent Internet apparaîtront ici.")
        self.view = EmptyOr(self.empty, self.table)
        layout.addWidget(self.view, 1)

        self.details = Card(margins=(16, 12, 16, 12), spacing=4)
        self.d_title = label("", "rowTitle", wrap=True)
        self.d_text = label("", "small", wrap=True)
        self.d_text.setTextInteractionFlags(Qt.TextInteractionFlag.TextSelectableByMouse)
        for widget in (self.d_title, self.d_text):
            widget.setTextFormat(Qt.TextFormat.PlainText)  # noms choisis par le programme : jamais interprétés
            self.details.layout_.addWidget(widget)
        row = QHBoxLayout()
        row.addStretch(1)
        self.btn_folder = button("Ouvrir l'emplacement", "ghost")
        self.btn_block = button("Bloquer Internet…", "danger")
        self.btn_allow = button("Rétablir Internet…", "primary")
        self.btn_folder.clicked.connect(self._open_folder)
        self.btn_block.clicked.connect(self._block)
        self.btn_allow.clicked.connect(self._allow)
        for btn in (self.btn_folder, self.btn_block, self.btn_allow):
            row.addWidget(btn)
        self.details.layout_.addLayout(row)
        self.details.hide()
        layout.addWidget(self.details)
        layout.addWidget(label("Lympha voit les adresses contactées, jamais le contenu des échanges. Une connexion très courte "
                               "peut lui échapper, et un malware peut passer par un port ordinaire.", "small", wrap=True))

        self.watch = NetworkWatch(self, self.monitor)
        self.watch.polled.connect(self._on_polled)
        self.watch.start()

    def shutdown(self) -> None:
        self.watch.shutdown()

    # ------------------------------------------------------------------
    def _on_polled(self, notices: list[network.Notice]) -> None:
        self._check_expected()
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
        deadline, path, wanted, text = self._expected
        if (norm(path) in network.blocked()) == wanted:
            self._expected = None
            self.main.log(f"Réseau : {text}")
            self.main.toast(text)
        elif time.monotonic() > deadline:
            self._expected = None
            self.main.log("⚠ Réseau : Windows n'a pas appliqué le changement demandé.")
            self.main.toast("Windows n'a pas appliqué le changement. Réessaie.")

    def _refresh(self) -> None:
        m = self.monitor
        self.warning.setVisible(not m.firewall)
        rows = m.rows()
        snapshot = [(r["key"], r["count"], r["blocked"], r["level"], r["share"] and round(r["share"], 2), r["remotes"][:1])
                    for r in rows], m.error, theme.is_dark()
        if snapshot == self._snapshot:
            return
        self._snapshot = snapshot
        self._summarize(rows)
        with keep_position(self.table):
            self._fill(rows)
        self._on_selection()
        if m.error:
            self.empty.set("Lecture impossible", m.error)
        self.view.show_content(bool(rows))

    def _summarize(self, rows: list[dict]) -> None:
        suspects = [r["program"].name for r in rows if r["level"] >= RISK_DANGER and not r["blocked"]]
        connected = sum(bool(r["count"]) for r in rows)
        if suspects:
            self.s_title.setText(f"À vérifier : {', '.join(suspects[:3])}")
        else:
            self.s_title.setText("Rien de suspect")
        set_prop(self.s_title, "tone", "danger" if suspects else "success")
        self.s_text.setText(
            f"{connected} programme{'s utilisent' if connected > 1 else ' utilise'} Internet en ce moment. Lympha cherche ceux "
            "qui le font en cachette, comme un mineur de cryptomonnaie. "
            + ("Clique sur la ligne rouge pour décider." if suspects else "Tu n'as rien à faire : il te préviendra."))

    def _fill(self, rows: list[dict]) -> None:
        t = self.table
        colors = theme.tokens()
        t.blockSignals(True)
        t.setSortingEnabled(False)
        t.setRowCount(len(rows))
        for i, row in enumerate(rows):
            origin, tone = ORIGIN[row["program"].origin]
            source = Item(origin)
            if tone:
                source.setForeground(QColor(colors[tone]))
            text, rank, tone = self._state(row)
            state = Item(text, sort_key=(rank, row["program"].name.lower(), row["key"]))
            if tone:
                state.setForeground(QColor(colors[tone]))
            share = row["share"]
            last = f"{row['remotes'][0][0][0]}, port {row['remotes'][0][0][1]}" if row["remotes"] else ""
            cells = [Item(row["program"].name, data=row["key"]), source, state,
                     Item(row["count"], sort_key=row["count"], align=RIGHT),
                     Item("—" if share is None else f"{share:.0%}", sort_key=share or 0, align=RIGHT), Item(last)]
            for col, cell in enumerate(cells):
                t.setItem(i, col, cell)
        t.setSortingEnabled(True)
        t.blockSignals(False)
        self._pick(self._selected)

    @staticmethod
    def _state(row: dict) -> tuple[str, int, str]:
        if row["blocked"]:
            return "Internet bloqué", 1, "danger"
        if row["level"] >= RISK_DANGER:
            return "Suspect", 0, "danger"
        return ("Connecté" if row["count"] else "Récent", 2, "")  # même rang : une ligne ne change pas de place sans cesse

    def select(self, key: str) -> None:
        self._pick(key)
        self._on_selection()

    def _pick(self, key: str) -> None:
        for i in range(self.table.rowCount()):
            if key and self.table.item(i, 0).data(DATA_ROLE) == key:
                self.table.selectRow(i)
                break
        else:
            self.table.clearSelection()

    def show_program(self, path: str) -> None:
        """Ouvre la fiche de ce programme (clic sur une notification)."""
        self._snapshot = None
        self._refresh()
        self.select(norm(path))

    def _row(self) -> dict | None:
        return next((r for r in self.monitor.rows() if r["key"] == self._selected), None)

    def _on_selection(self) -> None:
        picked = self.table.selectionModel().selectedRows()
        self._selected = self.table.item(picked[0].row(), 0).data(DATA_ROLE) if picked else ""
        row = self._row()
        self.details.setVisible(row is not None)
        if row is None:
            return
        program = row["program"]
        self.d_title.setText(program.name)
        lines = [short_path(program.path) if program.path else "Windows ne donne pas l'emplacement de ce programme."]
        what = process_info.describe(program.name, program.path, program.level).what
        if what:
            lines.insert(0, what)
        lines += [f"•  {r}" for r in row["reasons"]]
        if not row["reasons"] and not row["blocked"]:
            lines.append({network.UNSIGNED: "Rien d'anormal dans ses connexions, mais son éditeur est inconnu : garde-le seulement "
                                            "si tu sais d'où il vient.",
                          network.UNKNOWN: "Windows ne laisse pas Lympha vérifier d'où il vient."}.get(
                program.origin, "Rien d'anormal."))
        remotes = [f"{ip} (port {port})" for (ip, port), _when in row["remotes"]]
        if remotes:
            more = f" et {len(remotes) - 4} autre(s)" if len(remotes) > 4 else ""
            lines.append(f"Adresses : {', '.join(remotes[:4])}{more}")
        if row["listening"]:
            lines.append("Peut aussi recevoir des connexions d'autres machines.")
        blockable = network.can_block(program.path)
        if not blockable and program.origin == network.WINDOWS:
            lines.append("Fait partie de Windows : Lympha ne le bloque pas, car d'autres fonctions peuvent en dépendre.")
        self.d_text.setText("\n".join(lines))
        self.btn_folder.setVisible(bool(program.path) and os.path.exists(program.path))
        set_prop(self.btn_block, "variant", "danger" if row["level"] >= RISK_DANGER else "")
        self.btn_block.setVisible(blockable and not row["blocked"])
        self.btn_allow.setVisible(row["blocked"])

    # ------------------------------------------------------------------
    # Décisions
    # ------------------------------------------------------------------
    def _open_folder(self) -> None:
        row = self._row()
        if row and os.path.exists(row["program"].path):
            subprocess.Popen(f'explorer.exe /select,"{os.path.normpath(row["program"].path)}"')

    def _request(self, ask, path: str, wanted: bool, text: str) -> None:
        try:
            accepted = ask(path)
        except ValueError as exc:
            notice(self, "Blocage refusé", str(exc))
            return
        if accepted:
            self._expected = time.monotonic() + 40, path, wanted, text
            self.main.toast("Demande envoyée à Windows…")
        else:
            self.main.toast("Demande annulée : rien n'a changé.")

    def _block(self) -> None:
        row = self._row()
        if not row:
            return
        program = row["program"]
        effects = ["Mises à jour, connexion au compte et jeu en ligne ne marcheront plus dans ce programme.",
                   "Une connexion déjà ouverte peut continuer : ferme puis relance le programme.",
                   "S'il change de dossier en se mettant à jour, il faudra le bloquer de nouveau."]
        if os.path.basename(program.path).lower() in _SHARED:
            effects.insert(0, "Ce fichier fait tourner plusieurs applications : toutes perdront Internet.")
        if not self.monitor.firewall:
            effects.insert(0, "Le pare-feu de Windows est coupé : ce blocage n'aura aucun effet pour l'instant.")
        if confirm(self, f"Bloquer Internet pour « {program.name} » ?",
                   "Le programme restera utilisable, sans Internet ni réseau local, même quand Lympha est fermé. "
                   "Windows va demander l'accord administrateur.", effects, "Bloquer", danger=True):
            self._request(network.block, program.path, True, f"{program.name} n'a plus accès à Internet.")

    def _allow(self) -> None:
        row = self._row()
        if row and confirm(self, f"Rétablir Internet pour « {row['program'].name} » ?",
                           "Il pourra de nouveau se connecter. Windows va demander l'accord administrateur.", None, "Rétablir"):
            name = row["program"].name
            self._request(network.unblock, row["program"].path, False, f"{name} a de nouveau accès à Internet.")
