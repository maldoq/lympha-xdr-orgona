"""Page Rangement : sources en puces, aperçu filtrable des déplacements, exécution et annulation."""
from __future__ import annotations

import os

from PySide6.QtCore import Qt
from PySide6.QtGui import QAction, QColor
from PySide6.QtWidgets import QFrame, QHBoxLayout, QLineEdit

from core import executor, organizer
from core.report import Kind

from . import theme
from .common import DATA_ROLE, Item, fit_columns, make_table, short_path
from .widgets import (
    EmptyOr,
    EmptyState,
    Page,
    SegmentedControl,
    StatCard,
    button,
    confirm,
    label,
)

CONVENTION = ("<b>Convention :</b> <code>ECOLE_NIVEAU_COURS_TYPE_titre</code> · par exemple "
              "<code>UNIV_M1S1_SecuCloud_TP_Lab-01.docx</code> → "
              "<code>School\\UNIV\\Master 1\\Semestre 1\\Sécurité du cloud\\TP</code>. "
              "Aussi : <code>UNIV_M1S1_Admin_</code>, <code>PRO_</code>, <code>PERSO_</code>, <code>FAM_</code>.")


class OrganizerPage(Page):
    COLS = ["Fichier", "Source", "Règle", "Destination"]

    def __init__(self, main):
        super().__init__("Rangement", "Range Bureau, Téléchargements et Documents selon tes règles. "
                                      "Rien n'est écrasé et tout est annulable.")
        self.main = main
        self.actions = []
        self.chips = []
        self._populating = False

        self.btn_undo = button("Annuler le dernier", "ghost", glyph=theme.Glyph.UNDO,
                               tooltip="Remet les fichiers du dernier rangement à leur place d'origine")
        self.btn_analyze = button("Analyser", glyph=theme.Glyph.SEARCH)
        self.btn_apply = button("Ranger", "primary", glyph=theme.Glyph.FOLDER)
        self.btn_apply.setEnabled(False)
        self.btn_undo.clicked.connect(self.undo)
        self.btn_analyze.clicked.connect(self.analyze)
        self.btn_apply.clicked.connect(self.apply)
        for b in (self.btn_undo, self.btn_analyze, self.btn_apply):
            self.header_actions.addWidget(b)

        # Sources
        self.sources_row = QHBoxLayout()
        self.sources_row.setSpacing(8)
        self.body.addLayout(self.sources_row)

        # Statistiques
        stats = QHBoxLayout()
        stats.setSpacing(14)
        self.stat_moves = StatCard("À ranger", "—", "Fichiers reconnus par une règle")
        self.stat_unmatched = StatCard("Non classés", "—", "Restent en place, à renommer")
        self.stat_rules = StatCard("Règles actives", "—", "Bouton « Modifier les règles »")
        for card in (self.stat_moves, self.stat_unmatched, self.stat_rules):
            stats.addWidget(card, 1)
        self.body.addLayout(stats)

        # Bandeau convention
        banner = QFrame()
        banner.setObjectName("banner")
        banner_layout = QHBoxLayout(banner)
        banner_layout.setContentsMargins(14, 10, 10, 10)
        info = label(CONVENTION, wrap=True)
        info.setTextFormat(Qt.TextFormat.RichText)
        banner_layout.addWidget(info, 1)
        edit_rules = button("Modifier les règles", "ghost", glyph=theme.Glyph.SETTINGS)
        edit_rules.clicked.connect(self.main.open_config)
        banner_layout.addWidget(edit_rules)
        self.body.addWidget(banner)

        # Filtres
        toolbar = QHBoxLayout()
        toolbar.setSpacing(10)
        self.filter = SegmentedControl(["Tous", "À ranger", "Non classés"])
        self.filter.changed.connect(lambda _i: self._apply_filter())
        toolbar.addWidget(self.filter)
        self.search = QLineEdit(placeholderText="Rechercher un fichier…")
        self.search.addAction(QAction(theme.icon(theme.Glyph.SEARCH, size=14), "", self.search),
                              QLineEdit.ActionPosition.LeadingPosition)
        self.search.setClearButtonEnabled(True)
        self.search.setMinimumWidth(220)
        self.search.setMaximumWidth(300)
        self.search.textChanged.connect(self._apply_filter)
        toolbar.addWidget(self.search, 1)
        toolbar.addStretch(1)
        self.btn_all = button("Tout cocher", "ghost")
        self.btn_none = button("Tout décocher", "ghost")
        self.btn_all.clicked.connect(lambda: self._check_visible(True))
        self.btn_none.clicked.connect(lambda: self._check_visible(False))
        toolbar.addWidget(self.btn_all)
        toolbar.addWidget(self.btn_none)
        self.body.addLayout(toolbar)

        # Tableau
        self.table = make_table(self.COLS)
        self.table.itemChanged.connect(self._on_item_changed)
        self.empty = EmptyState(theme.Glyph.FOLDER, "Aucune analyse pour l'instant",
                                "Choisis tes sources puis clique sur « Analyser » : tu verras où chaque fichier "
                                "serait rangé avant que quoi que ce soit ne bouge.")
        self.view = EmptyOr(self.empty, self.table)
        self.body.addWidget(self.view, 1)

    # ------------------------------------------------------------------
    def apply_config(self) -> None:
        while self.sources_row.count():
            item = self.sources_row.takeAt(0)
            if item.widget():
                item.widget().deleteLater()
        self.chips = []
        self.sources_row.addWidget(label("Sources", "caption"))
        for source in self.main.config["organizer"]["source"]:
            chip = button(source["name"], "chip", tooltip=source["path"])
            chip.setCheckable(True)
            chip.setChecked(source.get("enabled", True))
            self.chips.append(chip)
            self.sources_row.addWidget(chip)
        self.sources_row.addStretch(1)
        self.stat_rules.set(str(len(self.main.config["organizer"]["rule"])))
        self._clear()

    def _clear(self) -> None:
        self.actions = []
        self.table.setRowCount(0)
        self.view.show_content(False)
        self.stat_moves.set("—")
        self.stat_unmatched.set("—")
        self._update_apply_button()

    def set_busy(self, busy: bool) -> None:
        for w in (self.btn_analyze, self.btn_undo, *self.chips):
            w.setEnabled(not busy)
        if busy:
            self.btn_apply.setEnabled(False)
        else:
            self._update_apply_button()

    # ------------------------------------------------------------------
    def analyze(self) -> None:
        names = [c.text() for c in self.chips if c.isChecked()]
        if not names:
            self.main.toast("Active au moins une source.")
            return
        self.main.run_task(organizer.plan_organize, self._on_plan, self.main.config, names,
                           _label="Analyse des fichiers…")

    def _on_plan(self, actions) -> None:
        self.actions = sorted(actions, key=lambda a: (a.kind is Kind.UNMATCHED, a.group, a.source.lower()))
        muted = QColor(theme.tokens()["muted"])
        t = self.table
        self._populating = True
        t.setSortingEnabled(False)
        t.setRowCount(0)
        moves = 0
        for i, a in enumerate(self.actions):
            row = t.rowCount()
            t.insertRow(row)
            first = Item(os.path.basename(a.source), data=i)
            first.setToolTip(a.source)
            if a.kind is Kind.MOVE:
                moves += 1
                first.setFlags(first.flags() | Qt.ItemFlag.ItemIsUserCheckable)
                first.setCheckState(Qt.CheckState.Checked)
                dest = Item(short_path(a.target))
                dest.setToolTip(a.target)
                rule = Item(a.reason)
            else:
                dest = Item("Reste en place")
                rule = Item("Non classé")
            cells = [first, Item(a.group), rule, dest]
            for col, item in enumerate(cells):
                if a.kind is Kind.UNMATCHED:
                    item.setForeground(muted)
                t.setItem(row, col, item)
        t.setSortingEnabled(True)
        fit_columns(t, max_width=360)
        self._populating = False

        unmatched = len(self.actions) - moves
        self.stat_moves.set(str(moves), "Fichiers reconnus par une règle", "success" if moves else None)
        self.stat_unmatched.set(str(unmatched), "Restent en place, à renommer", "warn" if unmatched else None)
        self.filter.set_label(0, f"Tous  {len(self.actions)}")
        self.filter.set_label(1, f"À ranger  {moves}")
        self.filter.set_label(2, f"Non classés  {unmatched}")
        if self.actions:
            self.view.show_content(True)
        else:
            self.empty.set("Tout est déjà rangé", "Aucun fichier à traiter dans les sources choisies.")
            self.view.show_content(False)
        self._apply_filter()
        self._update_apply_button()

    def _apply_filter(self) -> None:
        mode = self.filter.current()
        text = self.search.text().strip().lower()
        for row in range(self.table.rowCount()):
            item = self.table.item(row, 0)
            action = self.actions[item.data(DATA_ROLE)]
            hidden = (mode == 1 and action.kind is not Kind.MOVE) or (mode == 2 and action.kind is not Kind.UNMATCHED)
            hidden = hidden or (bool(text) and text not in item.text().lower())
            self.table.setRowHidden(row, hidden)

    def _check_visible(self, checked: bool) -> None:
        state = Qt.CheckState.Checked if checked else Qt.CheckState.Unchecked
        self._populating = True
        for row in range(self.table.rowCount()):
            item = self.table.item(row, 0)
            if not self.table.isRowHidden(row) and item.flags() & Qt.ItemFlag.ItemIsUserCheckable:
                item.setCheckState(state)
        self._populating = False
        self._update_apply_button()

    def _on_item_changed(self, item) -> None:
        if not self._populating and item.column() == 0:
            self._update_apply_button()

    def _checked_moves(self):
        selected = []
        for row in range(self.table.rowCount()):
            item = self.table.item(row, 0)
            action = self.actions[item.data(DATA_ROLE)]
            if action.kind is Kind.MOVE and item.checkState() == Qt.CheckState.Checked:
                selected.append(action)
        return selected

    def _update_apply_button(self) -> None:
        n = len(self._checked_moves()) if self.actions else 0
        self.btn_apply.setText(f"Ranger {n} fichier(s)" if n else "Ranger")
        self.btn_apply.setEnabled(n > 0 and not self.main.is_busy())

    # ------------------------------------------------------------------
    def apply(self) -> None:
        selected = self._checked_moves()
        if not selected:
            return
        details = [f"{os.path.basename(a.source)}  →  {short_path(os.path.dirname(a.target))}" for a in selected]
        if confirm(self, f"Ranger {len(selected)} fichier(s) ?",
                   "Rien n'est écrasé : un doublon devient « nom (1) ». "
                   "« Annuler le dernier » remet tout en place.", details, "Ranger"):
            self.main.run_task(executor.execute, self._on_done, selected, title="Rangement", journal=True,
                               _label="Rangement en cours…")

    def undo(self) -> None:
        if confirm(self, "Annuler le dernier rangement ?",
                   "Les fichiers déplacés lors du dernier rangement reviennent à leur emplacement d'origine.",
                   confirm_text="Annuler le rangement"):
            self.main.run_task(executor.undo_last, self._on_done, _label="Annulation…")

    def _on_done(self, report) -> None:
        self.main.log(report.summary())
        self._clear()
        if report.actions:
            text = f"{report.title} : {report.count('done')} fichier(s) traité(s)"
            errors = report.count("error")
            self.main.toast(text + (f", {errors} erreur(s) (voir le journal)." if errors else "."))
        else:
            self.main.toast(" ".join(report.notes) or "Rien à faire.")
