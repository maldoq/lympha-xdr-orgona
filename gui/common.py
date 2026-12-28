"""Briques communes de l'interface : thread de travail et tableaux triables."""
from __future__ import annotations

import os
import traceback
from contextlib import contextmanager

from PySide6.QtCore import QThread, Qt, Signal
from PySide6.QtWidgets import QAbstractItemView, QHeaderView, QTableWidget, QTableWidgetItem

from core.utils import known_folders, path_key

DATA_ROLE = Qt.ItemDataRole.UserRole
SORT_ROLE = Qt.ItemDataRole.UserRole + 1
RIGHT = Qt.AlignmentFlag.AlignRight | Qt.AlignmentFlag.AlignVCenter


class Worker(QThread):
    """Exécute une fonction du moteur hors du thread graphique.

    La fonction reçoit ``progress`` et ``log`` en arguments nommés.
    """

    progress = Signal(int)
    message = Signal(str)
    succeeded = Signal(object)
    failed = Signal(str)

    def __init__(self, fn, args, kwargs, parent=None):
        super().__init__(parent)
        self._fn, self._args, self._kwargs = fn, args, kwargs

    def run(self) -> None:
        try:
            result = self._fn(*self._args, progress=self.progress.emit, log=self.message.emit, **self._kwargs)
        except Exception as exc:  # noqa: BLE001
            self.failed.emit(f"{exc}\n\n{traceback.format_exc()}")
        else:
            self.succeeded.emit(result)


class Item(QTableWidgetItem):
    """Cellule en lecture seule, triée selon ``sort_key`` (nombre ou texte)."""

    def __init__(self, text, sort_key=None, data=None, align=None):
        super().__init__(str(text))
        self.setFlags(self.flags() & ~Qt.ItemFlag.ItemIsEditable)
        self.setData(SORT_ROLE, sort_key if sort_key is not None else str(text).lower())
        if data is not None:
            self.setData(DATA_ROLE, data)
        if align is not None:
            self.setTextAlignment(align)

    def __lt__(self, other):
        a, b = self.data(SORT_ROLE), other.data(SORT_ROLE)
        try:
            return a < b
        except TypeError:
            return str(a) < str(b)


def make_table(headers: list[str], sortable: bool = True) -> QTableWidget:
    table = QTableWidget(0, len(headers))
    table.setHorizontalHeaderLabels(headers)
    table.verticalHeader().setVisible(False)
    table.verticalHeader().setDefaultSectionSize(38)
    table.setShowGrid(False)
    table.setAlternatingRowColors(True)
    table.setSelectionBehavior(QAbstractItemView.SelectionBehavior.SelectRows)
    table.setEditTriggers(QAbstractItemView.EditTrigger.NoEditTriggers)
    table.setWordWrap(False)
    table.setTextElideMode(Qt.TextElideMode.ElideMiddle)
    table.setHorizontalScrollMode(QAbstractItemView.ScrollMode.ScrollPerPixel)
    table.setVerticalScrollMode(QAbstractItemView.ScrollMode.ScrollPerPixel)
    header = table.horizontalHeader()
    header.setStretchLastSection(True)
    header.setSectionResizeMode(QHeaderView.ResizeMode.Interactive)
    header.setDefaultAlignment(Qt.AlignmentFlag.AlignLeft | Qt.AlignmentFlag.AlignVCenter)
    header.setHighlightSections(False)
    table.setSortingEnabled(sortable)
    return table


@contextmanager
def keep_position(table: QTableWidget):
    """Remplit de nouveau un tableau sans le faire défiler : resélectionner une ligne le ramènerait jusqu'à elle."""
    bars = table.verticalScrollBar(), table.horizontalScrollBar()
    values = [bar.value() for bar in bars]
    table.setUpdatesEnabled(False)
    try:
        yield
        table.executeDelayedItemsLayout()  # sinon la barre ne connaît pas encore le nouveau nombre de lignes
        for bar, value in zip(bars, values):
            bar.setValue(value)
    finally:
        table.setUpdatesEnabled(True)


def fit_columns(table: QTableWidget, max_width: int = 340, min_width: int = 70) -> None:
    """Ajuste les colonnes à leur contenu, sans qu'une seule n'écrase les autres."""
    table.resizeColumnsToContents()
    for col in range(table.columnCount() - 1):
        width = table.columnWidth(col) + 16
        table.setColumnWidth(col, max(min_width, min(width, max_width)))


def short_path(path: str) -> str:
    """C:\\Users\\moi\\Documents\\x → ~\\Documents\\x (plus lisible)."""
    home = known_folders()["Home"]
    if path_key(path).startswith(path_key(home) + os.sep):
        return "~" + path[len(home):]
    return path
