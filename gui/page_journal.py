"""Page Journal : historique détaillé de toutes les opérations de la session."""
from __future__ import annotations

from datetime import datetime

from PySide6.QtWidgets import QApplication, QPlainTextEdit

from . import theme
from .widgets import Page, button


class JournalPage(Page):
    def __init__(self, main):
        super().__init__("Journal", "Détail de tout ce qui s'est passé pendant cette session.")
        self.main = main
        btn_copy = button("Copier", "ghost", glyph=theme.Glyph.COPY)
        btn_clear = button("Effacer", "ghost")
        btn_copy.clicked.connect(lambda: QApplication.clipboard().setText(self.view.toPlainText()))
        btn_clear.clicked.connect(lambda: self.view.clear())
        self.header_actions.addWidget(btn_copy)
        self.header_actions.addWidget(btn_clear)

        self.view = QPlainTextEdit(readOnly=True)
        self.view.setObjectName("log")
        self.view.setMaximumBlockCount(10000)
        self.body.addWidget(self.view, 1)

    def append(self, message: str) -> None:
        stamp = datetime.now().strftime("%H:%M:%S")
        for line in str(message).splitlines() or [""]:
            self.view.appendPlainText(f"{stamp}  {line}")

    def apply_config(self) -> None:
        pass

    def set_busy(self, busy: bool) -> None:
        pass
