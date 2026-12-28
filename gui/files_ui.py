"""Protection › Fichiers : compare l'empreinte d'un fichier à une base de malwares connus."""
from __future__ import annotations

from datetime import datetime
from pathlib import Path

from PySide6.QtCore import QSettings, Qt, Signal
from PySide6.QtGui import QColor
from PySide6.QtWidgets import QAbstractItemView, QApplication, QFileDialog, QHBoxLayout, QVBoxLayout, QWidget

from core import quarantine, reputation
from core.threats import RISK_DANGER, norm

from . import theme
from .common import DATA_ROLE, Item, keep_position, make_table, short_path
from .threat_ui import is_trusted
from .widgets import Card, EmptyOr, EmptyState, SettingRow, StateLine, TextDelegate, button, confirm, label

_AUTO, _CONSENT = "files/auto", "files/consent"
_PRIVACY = ["Seule l'empreinte sort du PC : un code calculé à partir du contenu. Ni le fichier, ni son nom.",
            "Elle n'est pas chiffrée : ton fournisseur Internet et Team Cymru, qui tient la base, peuvent la voir.",
            "Un fichier inconnu de la base n'est pas forcément sain."]
_MANY = 50


class FilesPanel(QWidget):
    COLS = ["Vérifié", "Fichier", "Résultat", "Dossier"]
    checked = Signal(object)
    _done = Signal(object)

    def __init__(self, main):
        super().__init__()
        self.main = main
        self.checker = reputation.Checker(self._done.emit)
        self._done.connect(self._on_done)
        self._selected = ""
        self._asked: set[str] = set()   # demandes faites par l'utilisateur : le résultat lui est dit
        self._tried: set[str] = set()   # fichiers déjà vérifiés automatiquement depuis l'ouverture
        self.setAcceptDrops(True)

        layout = QVBoxLayout(self)
        layout.setContentsMargins(0, 0, 0, 0)
        layout.setSpacing(12)
        setting = SettingRow(
            "Vérifier les fichiers suspects automatiquement",
            "Quand Lympha trouve un programme suspect, il compare son empreinte à la base de malwares de Team Cymru, qui réunit "
            "les résultats de plus de 30 antivirus. Le fichier lui-même n'est jamais envoyé.", self._set_auto)
        self.sw_auto = setting.switch
        self.sw_auto.set_silent(self.auto())
        self.settings = [setting]  # affiché dans Paramètres
        self.state = StateLine(lambda: self.main.show_settings("Protection"))
        layout.addWidget(self.state)

        tools = QHBoxLayout()
        self.btn_choose = button("Vérifier un fichier…", "primary", glyph=theme.Glyph.SEARCH)
        self.btn_choose.clicked.connect(self._choose)
        tools.addWidget(self.btn_choose)
        self.status = label("ou dépose-le ici", "small")
        tools.addWidget(self.status)
        tools.addStretch(1)
        self.btn_clear = button("Effacer la liste", "ghost")
        self.btn_clear.clicked.connect(self._clear)
        tools.addWidget(self.btn_clear)
        layout.addLayout(tools)

        self.table = make_table(self.COLS, sortable=False)
        self.table.setSelectionMode(QAbstractItemView.SelectionMode.SingleSelection)
        for col in (1, 2, 3):
            self.table.setItemDelegateForColumn(col, TextDelegate(self.table))
        self.table.itemSelectionChanged.connect(self._on_selection)
        for col, width in enumerate((130, 230, 340)):
            self.table.setColumnWidth(col, width)
        empty = EmptyState(theme.Glyph.SHIELD, "Aucun fichier vérifié", "Choisis un fichier dont tu doutes, ou dépose-le ici.")
        self.view = EmptyOr(empty, self.table)
        layout.addWidget(self.view, 1)

        self.details = Card(margins=(16, 12, 16, 12), spacing=4)
        self.d_title = label("", "rowTitle", wrap=True)
        self.d_text = label("", "small", wrap=True)
        self.d_text.setTextInteractionFlags(Qt.TextInteractionFlag.TextSelectableByMouse)
        for widget in (self.d_title, self.d_text):
            widget.setTextFormat(Qt.TextFormat.PlainText)
            self.details.layout_.addWidget(widget)
        row = QHBoxLayout()
        row.setSpacing(8)
        row.addStretch(1)
        self.btn_copy = button("Copier l'empreinte", "ghost", glyph=theme.Glyph.COPY)
        self.btn_copy.clicked.connect(self._copy)
        self.btn_again = button("Vérifier de nouveau", "ghost", glyph=theme.Glyph.REFRESH)
        self.btn_again.clicked.connect(lambda: self.request([self._selected]))
        self.btn_isolate = button("Mettre en quarantaine…", "danger")
        self.btn_isolate.clicked.connect(self._isolate)
        for btn in (self.btn_copy, self.btn_again, self.btn_isolate):
            row.addWidget(btn)
        self.details.layout_.addLayout(row)
        self.details.hide()
        layout.addWidget(self.details)
        self._refresh()

    def shutdown(self) -> None:
        self.checker.shutdown()

    # ------------------------------------------------------------------
    # Demandes
    # ------------------------------------------------------------------
    @staticmethod
    def auto() -> bool:
        return QSettings().value(_AUTO, False, type=bool)

    def _set_auto(self, on: bool) -> None:
        if on and not confirm(self, "Vérifier les fichiers suspects automatiquement ?",
                              "Lympha interrogera la base sur Internet pour chaque programme suspect qu'il trouve.",
                              _PRIVACY, "Activer"):
            self.sw_auto.set_silent(False)
            return
        QSettings().setValue(_AUTO, on)
        if on:
            QSettings().setValue(_CONSENT, True)
        self._update_status()
        self.main.log(f"Fichiers : vérification automatique {'activée' if on else 'arrêtée'}.")

    def consider(self, paths: list[str]) -> None:
        """Programmes des alertes récentes : vérifiés une fois, si l'utilisateur l'a accepté."""
        if not self.auto():
            return
        for path in paths:
            if norm(path) in self._tried:
                continue
            self._tried.add(norm(path))
            if reputation.worth_checking(path) and not is_trusted(path) and self.checker.find(path) is None:
                self.checker.submit(path)
        self._update_status()

    def request(self, paths: list[str]) -> bool:
        """Vérification demandée par un clic. La première fois, Lympha explique ce qui sort du PC."""
        files = [p for p in dict.fromkeys(paths) if reputation.is_local_file(p)]
        if not files:
            self.main.toast("Choisis un fichier présent sur ce PC. Un dossier ou un fichier resté dans le cloud ne se vérifie pas.")
            return False
        if len(files) > _MANY:
            self.main.toast(f"Choisis {_MANY} fichiers au plus à la fois.")
            return False
        if not QSettings().value(_CONSENT, False, type=bool):
            if not confirm(self, "Interroger la base de malwares ?",
                           "Lympha va comparer l'empreinte de ce fichier à une base sur Internet.", _PRIVACY, "Vérifier"):
                return False
            QSettings().setValue(_CONSENT, True)
        for path in files:
            self._asked.add(norm(path))
            self.checker.submit(path)
        self._update_status()
        return True

    def _choose(self) -> None:
        paths, _ = QFileDialog.getOpenFileNames(self, "Vérifier un fichier", str(Path.home() / "Downloads"))
        if paths:
            self.request([str(Path(p)) for p in paths])

    def dragEnterEvent(self, event) -> None:
        if any(u.isLocalFile() for u in event.mimeData().urls()):
            event.acceptProposedAction()

    def dropEvent(self, event) -> None:
        paths = [str(Path(u.toLocalFile())) for u in event.mimeData().urls() if u.isLocalFile()]
        event.acceptProposedAction()
        self.request(paths)

    # ------------------------------------------------------------------
    # Résultats
    # ------------------------------------------------------------------
    def _on_done(self, check: reputation.Check) -> None:
        key = norm(check.path)
        if key in self._asked:
            self._asked.discard(key)
            self._selected = check.path
            self.main.toast(f"{Path(check.path).name} : {check.text}.")
        elif check.status == reputation.ERROR:
            self._tried.discard(key)  # réseau coupé : nouvel essai à la prochaine alerte
        self.main.log(f"Fichiers : {check.path} : {check.text}.")
        self._refresh()
        self.checked.emit(check)

    def _update_status(self) -> None:
        self.state.set("Les programmes suspects sont vérifiés automatiquement." if self.auto()
                       else "Vérification automatique éteinte : Lympha ne vérifie que les fichiers que tu choisis.")
        count = self.checker.waiting()
        self.status.setText(f"Vérification de {count} fichier{'s' if count > 1 else ''}…" if count else "ou dépose-le ici")

    def _refresh(self) -> None:
        self._update_status()
        rows = self.checker.rows()
        t, danger = self.table, QColor(theme.tokens()["danger"])
        with keep_position(t):
            t.blockSignals(True)
            t.setRowCount(len(rows))
            for i, row in enumerate(rows):
                cells = [Item(datetime.fromtimestamp(row.time).strftime("%d/%m/%Y %H:%M"), data=row.path),
                         Item(Path(row.path).name), Item(row.text), Item(short_path(str(Path(row.path).parent)))]
                for col, cell in enumerate(cells):
                    if row.level >= RISK_DANGER:
                        cell.setForeground(danger)
                    t.setItem(i, col, cell)
            found = next((i for i, r in enumerate(rows) if r.path == self._selected), None)
            if found is None:
                t.clearSelection()
            else:
                t.selectRow(found)
            t.blockSignals(False)
        self._on_selection()
        self.btn_clear.setVisible(bool(rows))
        self.view.show_content(bool(rows))

    def _on_selection(self) -> None:
        picked = self.table.selectionModel().selectedRows()
        self._selected = self.table.item(picked[0].row(), 0).data(DATA_ROLE) if picked else ""
        check = self._check()
        self.details.setVisible(check is not None)
        if check is None:
            return
        self.d_title.setText(f"{Path(check.path).name} : {check.text}")
        lines = [short_path(check.path)]
        if check.sha256:
            lines.append(f"Empreinte SHA-256 : {check.sha256}")
        if check.status == reputation.KNOWN:
            seen = datetime.fromtimestamp(check.last_seen).strftime("%d/%m/%Y")
            lines.append(f"Vu pour la dernière fois par la base le {seen}.")
            if check.rate < reputation.SURE:
                lines.append("Peu d'antivirus le signalent : ce peut être un outil de piratage, un crack ou une erreur.")
        elif check.status == reputation.UNKNOWN:
            lines.append("Un malware récent ou légèrement modifié est inconnu aussi. En cas de doute, ne l'ouvre pas et "
                         "analyse-le avec Microsoft Defender.")
        self.d_text.setText("\n".join(lines))
        self.btn_copy.setVisible(bool(check.sha256))
        self.btn_isolate.setVisible(check.status == reputation.KNOWN and quarantine.can_isolate(check.path))

    def _check(self) -> reputation.Check | None:
        return next((r for r in self.checker.rows() if r.path == self._selected), None)

    def select(self, path: str) -> None:
        self._selected = next((r.path for r in self.checker.rows() if norm(r.path) == norm(path)), "")
        self._refresh()

    def _copy(self) -> None:
        check = self._check()
        if check:
            QApplication.clipboard().setText(check.sha256)
            self.main.toast("Empreinte copiée.")

    def _isolate(self) -> None:
        check = self._check()
        if check and confirm(self, "Mettre ce fichier en quarantaine ?",
                             "S'il est en cours d'utilisation, il sera arrêté. Son fichier est mis de côté : c'est réversible depuis "
                             "Entretien › Démarrage de Windows.", [check.path], "Mettre en quarantaine", danger=True):
            self.main.memory_page.isolate(check.path)

    def _clear(self) -> None:
        if confirm(self, "Effacer la liste des vérifications ?", "Tes fichiers ne sont pas touchés.", None, "Effacer"):
            self._selected = ""
            self.checker.forget()
            self._refresh()
