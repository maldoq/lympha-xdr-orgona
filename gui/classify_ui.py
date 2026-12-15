"""« Ranger dans… » : choisir le dossier d'un fichier, et retenir des mots pour les prochains."""
from __future__ import annotations

import os

from PySide6.QtCore import QSize, Qt
from PySide6.QtWidgets import (
    QDialog,
    QFileDialog,
    QHBoxLayout,
    QLineEdit,
    QListWidget,
    QListWidgetItem,
    QVBoxLayout,
)

from core import rules_editor as editor
from core.organizer import words_of
from core.utils import ConfigError, known_folders, path_key

from . import theme
from .widgets import button, label, set_prop


class ClassifyDialog(QDialog):
    """Ne déplace rien : renvoie le dossier choisi (``folder``) et, si des mots sont retenus, les règles à jour
    (``organizer``)."""

    def __init__(self, parent, organizer: dict, chosen: list, others: list, folders: list[str]):
        super().__init__(parent)
        self.base, self.chosen, self.others = organizer, chosen, others
        self.folder = ""
        self.organizer: dict | None = None
        names = [os.path.basename(a.source) for a in chosen]
        self.setWindowTitle("Ranger dans…")
        self.setModal(True)
        self.resize(640, 620)
        layout = QVBoxLayout(self)
        layout.setContentsMargins(24, 22, 24, 20)
        layout.setSpacing(10)
        layout.addWidget(label("Où ranger ce fichier ?" if len(names) == 1 else f"Où ranger ces {len(names)} fichiers ?",
                               "section"))
        shown = label("\n".join(names[:4]) + (f"\n… et {len(names) - 4} autre(s)" if len(names) > 4 else ""),
                      "muted", wrap=True)
        shown.setTextFormat(Qt.TextFormat.PlainText)
        layout.addWidget(shown)

        row = QHBoxLayout()
        self.search = QLineEdit(placeholderText="Chercher un dossier…")
        self.search.setClearButtonEnabled(True)
        self.search.textChanged.connect(self._filter)
        browse = self._button("Autre dossier…", glyph=theme.Glyph.FOLDER,
                              tooltip="Tu peux aussi y créer un nouveau dossier")
        browse.clicked.connect(self._browse)
        row.addWidget(self.search, 1)
        row.addWidget(browse)
        layout.addLayout(row)
        self.list = QListWidget()
        self.list.setObjectName("folders")
        for path in editor.rank_folders(names, folders):
            self._add_folder(path)
        self.list.currentItemChanged.connect(lambda *_a: self._refresh())
        layout.addWidget(self.list, 1)

        layout.addWidget(label("Faire pareil pour les prochains ? (facultatif)", "section"))
        layout.addWidget(label("Choisis des mots : un fichier dont le nom contient l'un d'eux ira dans ce dossier.",
                               "small", wrap=True))
        chips = QHBoxLayout()
        chips.setSpacing(6)
        self.chips = {}
        for word in editor.keyword_candidates(names):
            chip = self._button(word, "chip")
            chip.setCheckable(True)
            chip.clicked.connect(lambda on, w=word: self._toggle(w, on))
            self.chips[word] = chip
            chips.addWidget(chip)
        chips.addStretch(1)
        layout.addLayout(chips)
        self.words = QLineEdit(placeholderText="Ou écris-les, séparés par des virgules : facture, reçu")
        self.words.textChanged.connect(self._refresh)
        layout.addWidget(self.words)
        self.status = label("", "small", wrap=True)
        self.status.setTextFormat(Qt.TextFormat.PlainText)
        layout.addWidget(self.status)

        row = QHBoxLayout()
        row.addStretch(1)
        cancel = self._button("Annuler")
        cancel.clicked.connect(self.reject)
        self.btn_ok = button("Choisir ce dossier", "primary")
        self.btn_ok.setDefault(True)
        self.btn_ok.clicked.connect(self._accept)
        row.addWidget(cancel)
        row.addWidget(self.btn_ok)
        layout.addLayout(row)
        self._refresh()
        theme.set_titlebar_theme(self)

    @staticmethod
    def _button(*args, **kwargs):
        btn = button(*args, **kwargs)
        btn.setAutoDefault(False)
        return btn

    def _add_folder(self, path: str, first: bool = False) -> QListWidgetItem:
        item = QListWidgetItem(editor.friendly_path(editor.to_template(path)))
        item.setData(Qt.ItemDataRole.UserRole, path)
        item.setToolTip(path)
        item.setSizeHint(QSize(0, 32))
        self.list.insertItem(0 if first else self.list.count(), item)
        return item

    def _filter(self) -> None:
        wanted = words_of(self.search.text())
        for i in range(self.list.count()):
            item = self.list.item(i)
            text = " " + " ".join(words_of(item.text()))
            item.setHidden(not all(f" {w}" in text for w in wanted))
        current = self.list.currentItem()
        if current and current.isHidden():
            self.list.setCurrentItem(None)

    def _browse(self) -> None:
        path = QFileDialog.getExistingDirectory(self, "Choisir un dossier",
                                                self._selected() or known_folders()["Documents"])
        if path:
            self.select_folder(os.path.normpath(path))

    def select_folder(self, path: str) -> None:
        self.search.clear()
        item = next((self.list.item(i) for i in range(self.list.count())
                     if path_key(self.list.item(i).data(Qt.ItemDataRole.UserRole)) == path_key(path)), None)
        self.list.setCurrentItem(item or self._add_folder(path, first=True))

    def _selected(self) -> str:
        item = self.list.currentItem()
        return item.data(Qt.ItemDataRole.UserRole) if item else ""

    def _toggle(self, word: str, on: bool) -> None:
        words = [w for w in editor.split_words(self.words.text()) if words_of(w) != words_of(word)]
        self.words.setText(", ".join(words + [word] if on else words))

    def _refresh(self) -> None:
        words = editor.split_words(self.words.text())
        normal = [words_of(w) for w in words]
        for word, chip in self.chips.items():
            chip.setChecked(words_of(word) in normal)
        self.folder, self.organizer, tone, text = self._selected(), None, "", ""
        try:
            if not self.folder:
                text = "Choisis un dossier dans la liste."
            elif editor.is_system_folder(self.folder):
                raise ConfigError("Ce dossier est réservé à Windows ou aux programmes : choisis-en un autre.")
            elif words:
                self.organizer = editor.remember(self.base, words, self.folder, self.chosen)
                changed = editor.changes(self.base, self.organizer, self.others)
                text = "Aucun autre fichier de la liste n'est concerné."
                if changed:
                    names = [os.path.basename(a.source) for a in changed]
                    tone = "warn"
                    text = (f"Concerne aussi {len(names)} autre(s) fichier(s) de la liste : " + ", ".join(names[:3])
                            + ("…" if len(names) > 3 else "") + ". Si ce n'est pas voulu, prends un mot plus précis.")
        except ConfigError as exc:
            tone, text, self.organizer = "danger", str(exc), None
        self.status.setText(text)
        set_prop(self.status, "tone", tone)
        self.btn_ok.setEnabled(bool(self.folder) and tone != "danger")

    def _accept(self) -> None:
        self._refresh()
        if self.btn_ok.isEnabled():
            self.accept()
