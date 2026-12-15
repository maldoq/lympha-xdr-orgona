"""Page Machine : fiche d'identité du PC, un compartiment par carte (matériel puis système)."""
from __future__ import annotations

import os

import psutil
from PySide6.QtCore import Qt, QTimer
from PySide6.QtGui import QGuiApplication
from PySide6.QtWidgets import (
    QApplication,
    QFrame,
    QGridLayout,
    QHBoxLayout,
    QProgressBar,
    QScrollArea,
    QVBoxLayout,
    QWidget,
)

from core import machine, memory
from core.utils import format_size

from . import theme
from .common import Worker
from .widgets import Badge, Card, EmptyOr, EmptyState, GaugeCard, Page, SegmentedControl, StatCard, button, label, set_prop

FAMILIES = [None, machine.HARDWARE, machine.SYSTEM]


def _screens() -> machine.Section:
    """Écrans branchés, vus par Qt (à appeler depuis le thread graphique)."""
    groups = []
    for i, screen in enumerate(QGuiApplication.screens(), start=1):
        ratio, size, mm = screen.devicePixelRatio(), screen.size(), screen.physicalSize()
        inches = (mm.width() ** 2 + mm.height() ** 2) ** 0.5 / 25.4
        name = " ".join(p for p in (screen.manufacturer(), screen.model()) if p)
        groups.append(machine.Group([f for f in (
            machine.Field("Modèle", name),
            machine.Field("Définition", f"{round(size.width() * ratio)} × {round(size.height() * ratio)}"),
            machine.Field("Fréquence", f"{screen.refreshRate():.0f} Hz"),
            machine.Field("Diagonale", f"{inches:.1f} pouces" if inches > 1 else ""),
            machine.Field("Mise à l'échelle", f"{ratio * 100:.0f} %"),
        ) if f.value], f"Écran {i}" + (" (principal)" if screen == QGuiApplication.primaryScreen() else "")))
    return machine.Section("screens", "Écrans", machine.HARDWARE, groups)


class SectionCard(Card):
    """Un compartiment : titre, puis des lignes « libellé / valeur » regroupées par élément."""

    def __init__(self, section: machine.Section):
        super().__init__(spacing=10)
        self.layout_.addWidget(label(section.title, "section"))
        for i, group in enumerate(section.groups):
            if i:
                line = QFrame()
                line.setObjectName("separator")
                line.setFixedHeight(1)
                self.layout_.addWidget(line)
            if group.title:
                self.layout_.addWidget(label(group.title, "rowTitle", wrap=True))
            grid = QGridLayout()
            grid.setHorizontalSpacing(14)
            grid.setVerticalSpacing(7)
            grid.setColumnMinimumWidth(0, 130)
            grid.setColumnStretch(1, 1)
            row = 0
            for f in group.fields:
                grid.addWidget(label(f.label, "muted", wrap=True), row, 0, Qt.AlignmentFlag.AlignTop)
                if f.tone:
                    grid.addWidget(Badge(f.value, f.tone), row, 1, Qt.AlignmentFlag.AlignLeft)
                else:
                    value = label(f.value, wrap=True)
                    value.setTextFormat(Qt.TextFormat.PlainText)
                    value.setTextInteractionFlags(Qt.TextInteractionFlag.TextSelectableByMouse)
                    grid.addWidget(value, row, 1)
                row += 1
                if f.percent is not None:
                    bar = QProgressBar()
                    bar.setTextVisible(False)
                    bar.setValue(int(f.percent))
                    set_prop(bar, "tone", "danger" if f.percent >= 90 else "warn" if f.percent >= 75 else "")
                    grid.addWidget(bar, row, 0, 1, 2)
                    row += 1
            self.layout_.addLayout(grid)

    @staticmethod
    def weight(section: machine.Section) -> int:
        """Hauteur approximative, pour équilibrer les deux colonnes."""
        return 3 + sum(len(g.fields) + (2 if g.title else 1) + sum(f.percent is not None for f in g.fields)
                       for g in section.groups)


class MachinePage(Page):
    def __init__(self, main):
        super().__init__("Machine", "Tout ce qu'il y a dans ce PC, du matériel au système. Lecture seule.")
        self.main = main
        self.sections: list[machine.Section] = []
        self._worker: Worker | None = None
        self._reader: machine.MachineReader | None = None

        self.btn_copy = button("Copier le rapport", glyph=theme.Glyph.COPY,
                               tooltip="Copie la fiche sans numéro de série, adresses réseau ni noms")
        self.btn_copy.setEnabled(False)
        self.btn_copy.clicked.connect(self.copy_report)
        self.btn_refresh = button("Actualiser", glyph=theme.Glyph.REFRESH)
        self.btn_refresh.clicked.connect(self.refresh)
        self.header_actions.addWidget(self.btn_copy)
        self.header_actions.addWidget(self.btn_refresh)

        # En direct
        live = QHBoxLayout()
        live.setSpacing(14)
        self.cpu, self.ram, self.disk = GaugeCard("Processeur"), GaugeCard("Mémoire"), GaugeCard("Disque système")
        self.uptime = StatCard("Allumé depuis")
        for card in (self.cpu, self.ram, self.disk, self.uptime):
            live.addWidget(card, 1)
        self.body.addLayout(live)
        psutil.cpu_percent(None)  # première mesure : sert de référence à la suivante
        self.timer = QTimer(self, interval=2000, timeout=self._update_live)

        self.filter = SegmentedControl(["Tout", machine.HARDWARE, machine.SYSTEM])
        self.filter.changed.connect(lambda _i: self._populate())
        self.body.addWidget(self.filter)

        self.scroll = QScrollArea()
        self.scroll.setWidgetResizable(True)
        self.scroll.setFrameShape(QFrame.Shape.NoFrame)
        self.scroll.setHorizontalScrollBarPolicy(Qt.ScrollBarPolicy.ScrollBarAlwaysOff)
        self.empty = EmptyState(theme.Glyph.INFO, "Lecture de la machine…",
                                "Windows rassemble les informations, compte une dizaine de secondes.")
        self.view = EmptyOr(self.empty, self.scroll)
        self.body.addWidget(self.view, 1)

    # ------------------------------------------------------------------
    def apply_config(self) -> None:
        pass

    def set_busy(self, busy: bool) -> None:
        pass  # lecture seule, dans son propre thread : indépendante des autres tâches

    def showEvent(self, event) -> None:
        super().showEvent(event)
        self._update_live()
        self.timer.start()
        if not self.sections and self._worker is None:
            QTimer.singleShot(0, self.refresh)

    def hideEvent(self, event) -> None:
        super().hideEvent(event)
        self.timer.stop()

    def shutdown(self) -> None:
        if self._worker:
            self._reader.cancel()
            self._worker.wait(5000)

    def _update_live(self) -> None:
        cpu = psutil.cpu_percent(None)
        self.cpu.set_gauge(cpu, f"{cpu:.0f} %", f"{psutil.cpu_count()} threads")
        m = memory.system_memory()
        self.ram.set_gauge(m["percent"], f"{m['percent']:.0f} %",
                           f"{format_size(m['used'])} sur {format_size(m['total'])}")
        drive = os.environ.get("SystemDrive", "C:")
        usage = psutil.disk_usage(drive + "\\")
        self.disk.set_gauge(usage.percent, f"{usage.percent:.0f} %", f"{drive} · {format_size(usage.free)} libres")
        self.uptime.set(machine.uptime(), "Depuis le dernier démarrage")

    # ------------------------------------------------------------------
    def refresh(self) -> None:
        if self._worker:
            return
        self.btn_refresh.setEnabled(False)
        self.btn_refresh.setText("Lecture…")
        self._reader = machine.MachineReader()
        worker = Worker(self._reader.read, (), {}, self)
        worker.message.connect(self.main.log)
        worker.succeeded.connect(self._on_read)
        worker.failed.connect(self._on_failed)
        worker.finished.connect(self._on_finished)
        self._worker = worker
        worker.start()

    def _on_read(self, sections: list[machine.Section]) -> None:
        position = next((i + 1 for i, s in enumerate(sections) if s.key == "gpu"), 0)
        sections.insert(position, _screens())
        self.sections = sections
        self.btn_copy.setEnabled(True)
        self._populate()
        self.main.log(f"Machine : {len(sections)} compartiments lus.")

    def _on_failed(self, details: str) -> None:
        self.main.log(f"⚠ Machine : lecture impossible.\n{details}")
        if not self.sections:
            self.empty.set("Lecture impossible", "Le détail est dans le Journal. Clique sur « Actualiser » pour réessayer.")

    def _on_finished(self) -> None:
        worker, self._worker = self._worker, None
        if worker:
            worker.deleteLater()
        self.btn_refresh.setEnabled(True)
        self.btn_refresh.setText("Actualiser")

    def _populate(self) -> None:
        if not self.sections:
            return
        position = self.scroll.verticalScrollBar().value()
        chosen = FAMILIES[self.filter.current()]
        content = QWidget()
        layout = QVBoxLayout(content)
        layout.setContentsMargins(0, 0, 8, 8)
        layout.setSpacing(12)
        for family in FAMILIES[1:]:
            if chosen and family != chosen:
                continue
            if not chosen:
                layout.addWidget(label(family, "caption"))
            layout.addLayout(self._columns([s for s in self.sections if s.family == family]))
        layout.addStretch(1)
        self.scroll.setWidget(content)  # l'ancien contenu est détruit par Qt
        self.view.show_content(True)
        QTimer.singleShot(0, lambda: self.scroll.verticalScrollBar().setValue(position))

    @staticmethod
    def _columns(sections: list[machine.Section]) -> QHBoxLayout:
        """Deux colonnes ; chaque carte va dans la moins remplie."""
        row = QHBoxLayout()
        row.setSpacing(14)
        columns, heights = [], [0, 0]
        for _ in range(2):
            column = QVBoxLayout()
            column.setSpacing(14)
            columns.append(column)
            row.addLayout(column, 1)
        for section in sections:
            i = heights.index(min(heights))
            columns[i].addWidget(SectionCard(section))
            heights[i] += SectionCard.weight(section)
        for column in columns:
            column.addStretch(1)
        return row

    def copy_report(self) -> None:
        QApplication.clipboard().setText(machine.to_text(self.sections))
        self.main.toast("Rapport copié, sans numéro de série, adresses réseau ni noms.")
