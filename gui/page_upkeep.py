"""Page Entretien : mène au nettoyage, aux programmes et à la fiche du PC, avec l'essentiel de chacun."""
from __future__ import annotations

from PySide6.QtCore import QSettings

from core import memory
from core.utils import format_size

from . import theme
from .widgets import Card, LinkRow, Page


class UpkeepPage(Page):
    def __init__(self, main):
        super().__init__("Entretien", "Garder le PC léger et rapide.")
        self.main = main
        glyph = theme.Glyph
        self.clean = LinkRow(glyph.CLEAN, "Nettoyage du disque", "Fichiers temporaires, rapports d'erreurs et corbeille")
        self.programs = LinkRow(glyph.MEMORY, "Programmes ouverts", "Ce qui occupe la mémoire, et ce que tu peux fermer")
        self.startup = LinkRow(glyph.FLASH, "Démarrage de Windows", "Ce qui se lance tout seul avec le PC")
        self.leftovers = LinkRow(glyph.UNDO, "Applications restées actives", "Celles qui tournent encore après leur fermeture")
        self.machine = LinkRow(glyph.MACHINE, "Fiche du PC", "Matériel et système, en lecture seule")
        self.clean.clicked.connect(lambda: main.go_to(main.cleaner_page))
        for index, row in enumerate((self.programs, self.startup, self.leftovers)):
            row.clicked.connect(lambda _on=False, i=index: self._open_memory(i))
        self.machine.clicked.connect(lambda: main.go_to(main.machine_page))
        card = Card(margins=(6, 4, 6, 4), spacing=0)
        for row in (self.clean, self.programs, self.startup, self.leftovers, self.machine):
            card.layout_.addWidget(row)
        self.body.addWidget(card)
        self.body.addStretch(1)

    def _open_memory(self, index: int) -> None:
        self.main.memory_page.show_part(index)
        self.main.go_to(self.main.memory_page)

    def refresh(self) -> None:
        when, _, freed = str(QSettings().value("cleaner/last", "") or "").partition("|")
        self.clean.set_value(f"Dernier : {when}" if when else "Jamais fait")
        ram = memory.system_memory()
        self.programs.set_value(f"{format_size(ram['used'])} sur {format_size(ram['total'])}")
        page = self.main.memory_page
        risky = page.alert_text()
        entries = page.startup
        self.startup.set_value(f"{sum(e.enabled for e in entries)} actifs sur {len(entries)}")
        self.leftovers.set_value("Lympha te demande" if page.background.asking() else "Question désactivée")
        self.subtitle.setText(risky or "Garder le PC léger et rapide.")

    def showEvent(self, event) -> None:
        super().showEvent(event)
        self.refresh()

    def apply_config(self) -> None:
        pass

    def set_busy(self, busy: bool) -> None:
        pass
