"""Page Paramètres : tous les réglages de Lympha au même endroit.

Chaque interrupteur reste géré par la partie qui s'en sert (USB, lancements, fichiers…) : cette page les réunit seulement.
"""
from __future__ import annotations

from PySide6.QtCore import QSettings, Qt, QTimer
from PySide6.QtWidgets import QFrame, QScrollArea, QVBoxLayout, QWidget

from core.utils import is_admin
from core.version import VERSION_LABEL

from . import theme
from .updates import AUTO_KEY, UpdateDialog
from .widgets import Card, LinkRow, Page, SettingRow, label

GENERAL, PROTECTION, UPKEEP, STORAGE, ABOUT, ADVANCED = (
    "Général", "Protection", "Entretien", "Rangement", "Mises à jour et à propos", "Avancé")


class SettingsPage(Page):
    def __init__(self, main):
        super().__init__("Paramètres", "Tous les réglages au même endroit.")
        self.main = main
        content = QWidget()
        self._column = QVBoxLayout(content)
        self._column.setContentsMargins(6, 0, 14, 14)
        self._column.setSpacing(8)
        self._titles: dict[str, QWidget] = {}
        security, background = main.security_page, main.background

        self.dark = SettingRow("Thème sombre", "Éteint : Lympha utilise le thème clair.", lambda _on: main.toggle_theme())
        self._section(GENERAL, [background.row_start, background.row_tray, self.dark])

        self.test = LinkRow(theme.Glyph.INFO, "Essayer une notification", "Vérifie que Windows laisse Lympha te prévenir")
        self.test.clicked.connect(security.try_notification)
        self._section(PROTECTION, [*security.usb.settings, *security.launches.settings, *security.files.settings, self.test])

        self._section(UPKEEP, [background.row_ask, *main.cleaner_page.settings])

        rules = LinkRow(theme.Glyph.FOLDER, "Règles de rangement", "Dossiers analysés, destinations et fichiers ignorés")
        rules.clicked.connect(main.open_config)
        self._section(STORAGE, [rules])

        auto = SettingRow("Rechercher une nouvelle version une fois par jour",
                          "Lympha interroge GitHub. Aucune information sur ton PC ou tes fichiers n'est envoyée.",
                          lambda on: QSettings().setValue(AUTO_KEY, on))
        auto.switch.set_silent(main.updates.auto())
        self.update_row = LinkRow(theme.Glyph.UPDATE, "Mises à jour", f"Lympha {VERSION_LABEL}")
        self.update_row.clicked.connect(lambda: UpdateDialog(main, main.updates).exec())
        versions = LinkRow(theme.Glyph.NOTES, "Notes de version", "Ce qui a changé, version par version")
        versions.clicked.connect(main.show_versions)
        self._section(ABOUT, [auto, self.update_row, versions])

        admin = LinkRow(theme.Glyph.SHIELD, "Relancer en administrateur",
                        "Utile pour nettoyer C:\\Windows\\Temp et modifier le démarrage de tous les comptes")
        admin.clicked.connect(main.relaunch_as_admin)
        admin.setVisible(not is_admin())
        journal = LinkRow(theme.Glyph.JOURNAL, "Journal technique", "Détail de ce qui s'est passé depuis l'ouverture de Lympha")
        journal.clicked.connect(lambda: main.go_to(main.journal_page))
        config = LinkRow(theme.Glyph.EDIT, "Fichier de configuration", "Pour les utilisateurs avancés")
        config.clicked.connect(main.open_config_file)
        reload_ = LinkRow(theme.Glyph.REFRESH, "Recharger la configuration", "Après avoir modifié le fichier à la main")
        reload_.clicked.connect(lambda: main.reload_config())
        self._section(ADVANCED, [admin, journal, config, reload_])
        self._column.addStretch(1)

        self.scroll = QScrollArea()
        self.scroll.setWidgetResizable(True)
        self.scroll.setFrameShape(QFrame.Shape.NoFrame)
        self.scroll.setHorizontalScrollBarPolicy(Qt.ScrollBarPolicy.ScrollBarAlwaysOff)
        self.scroll.setWidget(content)
        self.body.addWidget(self.scroll, 1)
        main.updates.changed.connect(self.refresh)
        self.refresh()

    def _section(self, title: str, rows: list[QWidget]) -> None:
        if self._titles:
            self._column.addSpacing(14)
        heading = label(title, "section")
        self._titles[title] = heading
        self._column.addWidget(heading)
        card = Card(margins=(6, 4, 6, 4), spacing=0)
        for row in rows:
            card.layout_.addWidget(row)
        self._column.addWidget(card)

    def refresh(self) -> None:
        self.dark.switch.set_silent(theme.is_dark())
        update = self.main.updates.update
        self.update_row.set_value("Nouvelle version disponible" if update else "", "accent" if update else "")

    def show_section(self, title: str) -> None:
        # La hauteur des textes n'est connue qu'une fois la page affichée.
        QTimer.singleShot(0, lambda: self.scroll.verticalScrollBar().setValue(max(0, self._titles[title].y() - 4)))

    def showEvent(self, event) -> None:
        super().showEvent(event)
        self.refresh()

    def apply_config(self) -> None:
        pass

    def set_busy(self, busy: bool) -> None:
        pass
