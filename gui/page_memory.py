"""Page Mémoire : jauges, processus regroupés (avec barre de consommation), programmes au démarrage."""
from __future__ import annotations

import os

from PySide6.QtCore import QThread, Qt, QTimer, Signal
from PySide6.QtGui import QAction, QColor
from PySide6.QtWidgets import (
    QAbstractItemView,
    QCheckBox,
    QHBoxLayout,
    QLabel,
    QLineEdit,
    QStackedWidget,
    QVBoxLayout,
    QWidget,
)

from core import executor, memory, startup
from core.utils import format_size, is_admin

from . import theme
from .common import DATA_ROLE, RIGHT, SORT_ROLE, Item, fit_columns, make_table, short_path
from .widgets import (
    BarDelegate,
    EmptyOr,
    EmptyState,
    GaugeCard,
    Page,
    SegmentedControl,
    StatCard,
    Switch,
    button,
    confirm,
    label,
    notice,
)


class _WatchThread(QThread):
    """Fait tourner core.startup.StartupWatcher ; ``changed`` arrive dans le thread graphique."""

    changed = Signal()

    def __init__(self, parent):
        super().__init__(parent)
        self.watcher = startup.StartupWatcher(self.changed.emit)

    def run(self) -> None:
        self.watcher.run()

    def shutdown(self) -> None:
        self.watcher.stop()
        self.wait(3000)


RISK_TEXT = {startup.RISK_DANGER: "Suspect", startup.RISK_WARN: "À vérifier", startup.RISK_NONE: ""}
RISK_TONE = {startup.RISK_DANGER: "danger", startup.RISK_WARN: "warn"}


class MemoryPage(Page):
    PROC_COLS = ["Processus", "Instances", "Mémoire privée", "Working set", "Fenêtre", "Statut", "Chemin"]
    START_COLS = ["Programme", "Statut", "Risque", "Emplacement", "Commande"]

    def __init__(self, main):
        super().__init__("Mémoire", "Ce qui occupe vraiment ta RAM, ce qui tourne en arrière-plan "
                                    "et ce qui se lance au démarrage.")
        self.main = main
        self.groups: list[memory.ProcessGroup] = []
        self._loaded = False
        self._max_private = 1

        self.btn_refresh = button("Rafraîchir", glyph=theme.Glyph.REFRESH)
        self.btn_refresh.clicked.connect(self.refresh)
        self.header_actions.addWidget(self.btn_refresh)

        # Jauges
        gauges = QHBoxLayout()
        gauges.setSpacing(14)
        self.ram = GaugeCard("RAM utilisée")
        self.swap = GaugeCard("Fichier d'échange")
        self.stat_procs = StatCard("Processus", "—", "")
        gauges.addWidget(self.ram, 2)
        gauges.addWidget(self.swap, 2)
        gauges.addWidget(self.stat_procs, 1)
        self.body.addLayout(gauges)
        self.timer = QTimer(self, interval=2000, timeout=self._update_gauges)
        self.timer.start()
        self._update_gauges()

        # Barre d'outils
        toolbar = QHBoxLayout()
        toolbar.setSpacing(10)
        self.segments = SegmentedControl(["Processus", "Démarrage"])
        self.segments.changed.connect(self._switch)
        toolbar.addWidget(self.segments)
        toolbar.addSpacing(6)
        self.search = QLineEdit(placeholderText="Rechercher un processus…")
        self.search.addAction(QAction(theme.icon(theme.Glyph.SEARCH, size=14), "", self.search),
                              QLineEdit.ActionPosition.LeadingPosition)
        self.search.setClearButtonEnabled(True)
        self.search.setMinimumWidth(240)
        self.search.setMaximumWidth(320)
        self.search.textChanged.connect(self._apply_filter)
        toolbar.addWidget(self.search, 1)
        self.only_background = QCheckBox("Arrière-plan uniquement")
        self.only_background.setToolTip("Masque les programmes qui ont une fenêtre visible")
        self.only_background.toggled.connect(self._apply_filter)
        toolbar.addWidget(self.only_background)
        toolbar.addStretch(1)
        self.btn_kill = button("Fermer la sélection", "danger")
        self.btn_kill.setEnabled(False)
        self.btn_kill.clicked.connect(self.kill_selected)
        toolbar.addWidget(self.btn_kill)
        self.body.addLayout(toolbar)

        # Tableau des processus
        self.proc_table = make_table(self.PROC_COLS)
        self.proc_table.setItemDelegateForColumn(2, BarDelegate(self.proc_table, lambda: self._max_private))
        self.proc_table.itemSelectionChanged.connect(self._update_kill_button)
        self.proc_view = EmptyOr(
            EmptyState(theme.Glyph.MEMORY, "Analyse en cours…", "La liste des processus apparaît dans un instant."),
            self.proc_table,
        )

        # Tableau du démarrage
        self.startup: list[startup.StartupEntry] = []
        self.start_table = make_table(self.START_COLS)
        self.start_table.setSelectionMode(QAbstractItemView.SelectionMode.NoSelection)
        start_page = QWidget()
        start_layout = QVBoxLayout(start_page)
        start_layout.setContentsMargins(0, 0, 0, 0)
        start_layout.setSpacing(8)
        self.risk_banner = label("", "small", wrap=True)
        self.risk_banner.setProperty("tone", "danger")
        self.risk_banner.hide()
        start_layout.addWidget(self.risk_banner)
        start_layout.addWidget(self.start_table, 1)
        start_footer = QHBoxLayout()
        start_footer.addWidget(label(
            "Désactiver empêche le programme de se lancer avec Windows, sans le désinstaller ni supprimer "
            "son entrée : même réglage que le Gestionnaire des tâches, réversible à tout moment, effectif "
            "à la prochaine ouverture de session. La liste se met à jour toute seule dès qu'un programme "
            "s'ajoute ou se retire du démarrage.", "small", wrap=True), 1)
        self.btn_elevate = button("Relancer en administrateur", glyph=theme.Glyph.SHIELD,
                                  tooltip="Nécessaire pour modifier les entrées « machine »")
        self.btn_elevate.clicked.connect(self.main.relaunch_as_admin)
        self.btn_elevate.setVisible(not is_admin())
        start_footer.addWidget(self.btn_elevate)
        start_layout.addLayout(start_footer)

        self.stack = QStackedWidget()
        self.stack.addWidget(self.proc_view)
        self.stack.addWidget(start_page)
        self.body.addWidget(self.stack, 1)
        self.hint = label("Mémoire privée : ce que le processus occupe réellement. Les processus système "
                          "et protégés ne peuvent pas être fermés d'ici.", "small", wrap=True)
        self.body.addWidget(self.hint)

        # Surveillance du démarrage : la liste se met à jour seule et tout nouveau programme est signalé.
        self._startup_loaded = False
        self._known = {e.key for e in startup.startup_entries()}
        self._debounce = QTimer(self, singleShot=True, interval=800, timeout=self._reload_startup)
        self._watch = _WatchThread(self)
        self._watch.changed.connect(self._debounce.start)
        self._watch.start()

    def shutdown(self) -> None:
        self._watch.shutdown()

    # ------------------------------------------------------------------
    def apply_config(self) -> None:
        if self._loaded:
            self.refresh()

    def set_busy(self, busy: bool) -> None:
        self.btn_refresh.setEnabled(not busy)
        if busy:
            self.btn_kill.setEnabled(False)
        else:
            self._update_kill_button()

    def showEvent(self, event) -> None:
        super().showEvent(event)
        if not self._loaded:
            self._loaded = True
            QTimer.singleShot(0, self.refresh)

    def _switch(self, index: int) -> None:
        self.stack.setCurrentIndex(index)
        is_procs = index == 0
        for w in (self.search, self.only_background, self.btn_kill, self.hint):
            w.setVisible(is_procs)

    def _update_gauges(self) -> None:
        m = memory.system_memory()
        self.ram.set_gauge(m["percent"], f"{format_size(m['used'])}",
                           f"sur {format_size(m['total'])} · {m['percent']:.0f} %")
        self.swap.set_gauge(m["swap_percent"], f"{format_size(m['swap_used'])}",
                            f"sur {format_size(m['swap_total'])} · {m['swap_percent']:.0f} %")

    # ------------------------------------------------------------------
    def refresh(self) -> None:
        protected = self.main.config["memory"].get("protected", [])
        self.main.run_task(memory.scan, self._on_scan, protected, _label="Analyse des processus…")

    def _on_scan(self, result: memory.MemoryScan) -> None:
        self.groups = result.groups
        self._max_private = max((g.private for g in self.groups), default=1)
        muted = QColor(theme.tokens()["muted"])
        t = self.proc_table
        t.setSortingEnabled(False)
        t.setRowCount(0)
        for i, g in enumerate(self.groups):
            row = t.rowCount()
            t.insertRow(row)
            status = "Fermable" if g.killable else ("Protégé" if "protégé" in g.reason else "Système")
            cells = [
                Item(g.name, data=i),
                Item(len(g.pids), sort_key=len(g.pids), align=RIGHT),
                Item(format_size(g.private), sort_key=g.private, align=RIGHT),
                Item(format_size(g.working_set), sort_key=g.working_set, align=RIGHT),
                Item("Visible" if g.has_window else "Arrière-plan"),
                Item(status),
                Item(short_path(g.exe)),
            ]
            cells[6].setToolTip(g.exe)
            for col, item in enumerate(cells):
                if not g.killable:
                    item.setForeground(muted)
                    item.setToolTip(g.reason)
                t.setItem(row, col, item)
        t.setSortingEnabled(True)
        t.sortItems(2, Qt.SortOrder.DescendingOrder)
        for col, width in enumerate((210, 90, 150, 110, 115, 95)):
            t.setColumnWidth(col, width)
        self.proc_view.show_content(True)
        self._apply_filter()

        total = sum(len(g.pids) for g in self.groups)
        background = sum(1 for g in self.groups if not g.has_window and g.killable)
        self.stat_procs.set(str(total), f"{len(self.groups)} programmes · {background} fermables sans fenêtre")

        self.segments.set_label(0, f"Processus  {len(self.groups)}")
        self._known = {e.key for e in result.startup}
        self._fill_startup(result.startup)
        self._startup_loaded = True

    def _fill_startup(self, entries: list[startup.StartupEntry]) -> None:
        self.startup = entries
        admin = is_admin()
        tokens = theme.tokens()
        s = self.start_table
        scroll = s.verticalScrollBar().value()
        s.setSortingEnabled(False)
        s.setRowCount(0)
        for i, entry in enumerate(entries):
            row = s.rowCount()
            s.insertRow(row)
            command = entry.command if entry.kind != "store" else f"{entry.command} ({entry.value_name})"
            cells = [Item(entry.name, data=i), Item("", sort_key=int(entry.enabled)),
                     Item(RISK_TEXT[entry.risk], sort_key=-entry.risk), Item(entry.location), Item(command)]
            cells[4].setToolTip(entry.target or command)
            if entry.risks:
                tip = "\n".join(f"• {r}" for r in entry.risks)
                cells[2].setForeground(QColor(tokens[RISK_TONE[entry.risk]]))
                for item in cells:
                    item.setToolTip(tip)
            for col, item in enumerate(cells):
                s.setItem(row, col, item)
            editable = not entry.locked and (admin or not entry.machine_wide)
            s.setCellWidget(row, 1, self._status_cell(i, editable=editable))
            self._paint_startup_row(row, entry.enabled)
        s.setSortingEnabled(True)
        if not self._startup_loaded:  # premier affichage : les suspects en haut ; ensuite on garde le tri choisi
            s.sortItems(2, Qt.SortOrder.AscendingOrder)
        fit_columns(s, max_width=260)
        s.setColumnWidth(1, 150)
        s.setColumnWidth(2, 100)
        s.verticalScrollBar().setValue(scroll)

        danger = sum(1 for e in entries if e.risk == startup.RISK_DANGER)
        warn = sum(1 for e in entries if e.risk == startup.RISK_WARN)
        if danger or warn:
            parts = []
            if danger:
                parts.append(f"<b>{danger} entrée(s) suspecte(s)</b> (programme dans un dossier temporaire, nom "
                             "aléatoire ou imitation d'un programme Windows)")
            if warn:
                parts.append(f"{warn} à vérifier (programme introuvable ou script)")
            self.risk_banner.setText(" · ".join(parts) + ". Survole une ligne pour le détail. Désactive-les ici, "
                                     "puis lance une analyse complète avec Microsoft Defender.")
            self.risk_banner.setVisible(True)
        else:
            self.risk_banner.setVisible(False)
        self._update_startup_label()

    def _reload_startup(self) -> None:
        """Appelé quand le registre ou un dossier Démarrage change."""
        entries = startup.startup_entries()
        keys = {e.key for e in entries}
        added = [e for e in entries if e.key not in self._known]
        removed = self._known - keys
        self._known = keys
        for e in added:
            alert = "⚠ Nouveau programme SUSPECT" if e.risk == startup.RISK_DANGER else "Nouveau programme"
            details = f" : {'; '.join(e.risks)}" if e.risks else ""
            self.main.log(f"{alert} au démarrage : « {e.name} » ({e.location}) → {e.target or e.command}{details}")
        for key in removed:
            self.main.log(f"Démarrage : « {key[2]} » retiré ({key[1]})")
        if added:
            suspect = [e for e in added if e.risk == startup.RISK_DANGER]
            if suspect:
                notice(self, "Programme suspect ajouté au démarrage",
                       f"« {suspect[0].name} » vient d'être ajouté au démarrage de Windows.\n\n"
                       + "\n".join(f"• {r}" for r in suspect[0].risks)
                       + "\n\nSi tu ne l'as pas installé toi-même, désactive-le dans Mémoire › Démarrage.")
            else:
                names = ", ".join(f"« {e.name} »" for e in added[:3])
                self.main.toast(f"Ajouté au démarrage : {names}.")
        state = lambda es: sorted((e.key, e.enabled) for e in es)  # noqa: E731
        if self._startup_loaded and state(entries) != state(self.startup):
            self._fill_startup(entries)

    # ------------------------------------------------------------------
    def _status_cell(self, index: int, editable: bool) -> QWidget:
        entry = self.startup[index]
        cell = QWidget()
        layout = QHBoxLayout(cell)
        layout.setContentsMargins(10, 0, 4, 0)
        layout.setSpacing(8)
        switch = Switch()
        switch.set_silent(entry.enabled)
        switch.setEnabled(editable)
        text = label("Activé" if entry.enabled else "Désactivé", "small")
        if not editable:
            tip = ("Imposé par une stratégie de l'organisation : non modifiable." if entry.locked
                   else "Entrée « machine » : relance Lympha en administrateur pour la modifier.")
            switch.setToolTip(tip)
            text.setToolTip(tip)
        switch.toggled.connect(lambda on, i=index, sw=switch, t=text: self._on_switch(i, sw, t, on))
        layout.addWidget(switch)
        layout.addWidget(text)
        layout.addStretch(1)
        return cell

    def _row_of(self, index: int) -> int:
        for row in range(self.start_table.rowCount()):
            if self.start_table.item(row, 0).data(DATA_ROLE) == index:
                return row
        return -1

    def _paint_startup_row(self, row: int, enabled: bool) -> None:
        tokens = theme.tokens()
        color = QColor(tokens["text" if enabled else "muted"])
        for col in (0, 3, 4):
            self.start_table.item(row, col).setForeground(color)
        entry = self.startup[self.start_table.item(row, 0).data(DATA_ROLE)]
        if entry.risk == startup.RISK_DANGER:
            self.start_table.item(row, 0).setForeground(QColor(tokens["danger"]))

    def _on_switch(self, index: int, switch: Switch, text: QLabel, enabled: bool) -> None:
        entry = self.startup[index]
        try:
            startup.set_startup_enabled(entry, enabled)
        except OSError as exc:
            switch.set_silent(not enabled)
            self.main.log(f"⚠ Démarrage : impossible de modifier « {entry.name} » : {exc}")
            notice(self, "Modification impossible", str(exc))
            return
        text.setText("Activé" if enabled else "Désactivé")
        row = self._row_of(index)
        if row >= 0:
            self.start_table.item(row, 1).setData(SORT_ROLE, int(enabled))
            self._paint_startup_row(row, enabled)
        state = "activé" if enabled else "désactivé"
        self.main.log(f"Démarrage : « {entry.name} » {state} ({entry.location})")
        self.main.toast(f"« {entry.name} » {state} au démarrage. Effet à la prochaine ouverture de session.")
        self._update_startup_label()

    def _update_startup_label(self) -> None:
        enabled = sum(1 for e in self.startup if e.enabled)
        danger = sum(1 for e in self.startup if e.risk == startup.RISK_DANGER)
        self.segments.set_label(1, f"Démarrage  {enabled}/{len(self.startup)}" + (f"  ·  {danger} suspectes" if danger else ""))

    def _apply_filter(self) -> None:
        text = self.search.text().strip().lower()
        background = self.only_background.isChecked()
        for row in range(self.proc_table.rowCount()):
            g = self.groups[self.proc_table.item(row, 0).data(DATA_ROLE)]
            hidden = (text and text not in g.name.lower()) or (background and g.has_window)
            self.proc_table.setRowHidden(row, bool(hidden))

    # ------------------------------------------------------------------
    def _selected_groups(self) -> list[memory.ProcessGroup]:
        rows = {idx.row() for idx in self.proc_table.selectionModel().selectedRows()}
        return [self.groups[self.proc_table.item(r, 0).data(DATA_ROLE)] for r in sorted(rows)]

    def _update_kill_button(self) -> None:
        killable = [g for g in self._selected_groups() if g.killable]
        self.btn_kill.setEnabled(bool(killable) and not self.main.is_busy())
        if killable:
            self.btn_kill.setText(f"Fermer {len(killable)} programme(s) · "
                                  f"{format_size(sum(g.private for g in killable))}")
        else:
            self.btn_kill.setText("Fermer la sélection")

    def kill_selected(self) -> None:
        selected = self._selected_groups()
        killable = [g for g in selected if g.killable]
        if not killable:
            return
        details = [f"{g.name}  ({len(g.pids)}×, {format_size(g.private)})" for g in killable]
        refused = [g.name for g in selected if not g.killable]
        message = "Le travail non enregistré dans ces programmes sera perdu."
        if refused:
            message += f" Ignorés (système/protégés) : {', '.join(refused)}."
        if any(g.name.lower() in ("python.exe", "pythonw.exe") for g in killable):
            message += f" Cette application (PID {os.getpid()}) est exclue automatiquement."
        if confirm(self, "Fermer ces programmes ?", message, details, "Fermer", danger=True):
            self.main.run_task(executor.execute, self._on_killed, memory.plan_kill(killable),
                               title="Fermeture de processus", _label="Fermeture des processus…")

    def _on_killed(self, report) -> None:
        self.main.log(report.summary())
        self.main.toast(f"{report.count('done')} programme(s) fermé(s), "
                        f"environ {format_size(report.ram_freed)} de RAM libérée.")
        self.refresh()
