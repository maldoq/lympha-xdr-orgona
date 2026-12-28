"""Page Mémoire : jauges, processus regroupés (avec barre de consommation), programmes au démarrage."""
from __future__ import annotations

import os

from PySide6.QtCore import QThread, Qt, QTimer, Signal
from PySide6.QtGui import QAction, QColor
from PySide6.QtWidgets import (
    QAbstractItemView,
    QApplication,
    QCheckBox,
    QHBoxLayout,
    QLabel,
    QLineEdit,
    QStackedWidget,
    QVBoxLayout,
    QWidget,
)

from core import activity, executor, installer, memory, process_info, quarantine, startup
from core.activity import plural
from core.security import PROGRAM, STARTUP
from core.threats import RISK_CRITICAL, RISK_DANGER, RISK_WARN, norm
from core.utils import format_size, is_admin

from . import theme
from .background_ui import BackgroundPanel
from .common import DATA_ROLE, RIGHT, SORT_ROLE, Item, fit_columns, make_table, short_path
from .threat_ui import RISK_TEXT, RISK_TONE, ThreatDialog, ThreatWatch, is_trusted, trust
from .widgets import (
    AlertBar,
    BarDelegate,
    Card,
    EmptyOr,
    EmptyState,
    GaugeCard,
    Page,
    StatCard,
    Switch,
    TextDelegate,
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


class MemoryPage(Page):
    PROC_COLS = ["Processus", "Description", "Instances", "Mémoire privée", "Fenêtre", "Statut", "Chemin"]
    START_COLS = ["Programme", "Statut", "Risque", "Action", "Description", "Emplacement", "Commande"]
    PARTS = (("Programmes ouverts", "Ce qui occupe vraiment ta RAM, et ce que tu peux fermer."),
             ("Démarrage de Windows", "Ce qui se lance tout seul quand tu ouvres ta session."),
             ("Applications restées actives", "Celles qui tournent encore après leur fermeture."))
    alert_changed = Signal(str)  # texte de l'alerte, vide s'il n'y en a plus

    def __init__(self, main):
        super().__init__(*self.PARTS[0])
        self.main = main
        self.groups: list[memory.ProcessGroup] = []
        self._loaded = False
        self._max_private = 1

        self.btn_refresh = button("Rafraîchir", glyph=theme.Glyph.REFRESH)
        self.btn_refresh.clicked.connect(self.refresh)
        self.header_actions.addWidget(self.btn_refresh)

        # Jauges
        self.gauges = QWidget()
        gauges = QHBoxLayout(self.gauges)
        gauges.setContentsMargins(0, 0, 0, 0)
        gauges.setSpacing(14)
        self.ram = GaugeCard("RAM utilisée")
        self.swap = GaugeCard("Fichier d'échange")
        self.stat_procs = StatCard("Processus", "—", "")
        gauges.addWidget(self.ram, 2)
        gauges.addWidget(self.swap, 2)
        gauges.addWidget(self.stat_procs, 1)
        self.body.addWidget(self.gauges)
        self.timer = QTimer(self, interval=2000, timeout=self._update_gauges)
        self.timer.start()
        self._update_gauges()

        # Barre d'outils
        toolbar = QHBoxLayout()
        toolbar.setSpacing(10)
        self.search = QLineEdit(placeholderText="Rechercher un processus…")
        self.search.addAction(QAction(theme.icon(theme.Glyph.SEARCH, size=14), "", self.search),
                              QLineEdit.ActionPosition.LeadingPosition)
        self.search.setClearButtonEnabled(True)
        self.search.setMinimumWidth(140)
        self.search.setMaximumWidth(320)
        self.search.textChanged.connect(self._apply_filter)
        toolbar.addWidget(self.search, 1)
        self.only_background = QCheckBox("Sans fenêtre")
        self.only_background.setToolTip("N'affiche que les programmes en arrière-plan")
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
        self.proc_table.setItemDelegateForColumn(1, TextDelegate(self.proc_table))
        self.proc_table.setItemDelegateForColumn(3, BarDelegate(self.proc_table, lambda: self._max_private))
        self.proc_table.itemSelectionChanged.connect(self._on_selection)
        self.proc_view = EmptyOr(
            EmptyState(theme.Glyph.MEMORY, "Analyse en cours…", "La liste des processus apparaît dans un instant."),
            self.proc_table,
        )
        proc_page = QWidget()
        proc_layout = QVBoxLayout(proc_page)
        proc_layout.setContentsMargins(0, 0, 0, 0)
        proc_layout.setSpacing(10)
        proc_layout.addWidget(self.proc_view, 1)
        # Fiche du programme sélectionné
        self.info_card = Card(margins=(16, 10, 16, 10), spacing=2)
        head = QHBoxLayout()
        self.info_title = label("", "rowTitle", wrap=True)
        self.btn_threat = button("Traiter l'alerte…", "danger")
        self.btn_threat.clicked.connect(self._handle_selected_threat)
        head.addWidget(self.info_title, 1)
        head.addWidget(self.btn_threat)
        self.info_card.layout_.addLayout(head)
        self.info_effect = label("", wrap=True)
        self.info_more = label("", "small", wrap=True)
        for w in (self.info_title, self.info_effect, self.info_more):
            w.setTextFormat(Qt.TextFormat.PlainText)
        self.info_card.layout_.addWidget(self.info_effect)
        self.info_card.layout_.addWidget(self.info_more)
        self.info_card.hide()
        proc_layout.addWidget(self.info_card)

        # Tableau du démarrage
        self.startup: list[startup.StartupEntry] = []
        self.start_table = make_table(self.START_COLS)
        self.start_table.setItemDelegateForColumn(4, TextDelegate(self.start_table))
        self.start_table.setSelectionMode(QAbstractItemView.SelectionMode.NoSelection)
        start_page = QWidget()
        start_layout = QVBoxLayout(start_page)
        start_layout.setContentsMargins(0, 0, 0, 0)
        start_layout.setSpacing(8)
        self.risk_banner = AlertBar()
        self.btn_remove_all = button("Tout supprimer…", "danger")
        self.btn_remove_all.clicked.connect(self._remove_all)
        self.risk_banner.actions.addWidget(self.btn_remove_all)
        self.risk_banner.hide()
        start_layout.addWidget(self.risk_banner)
        start_layout.addWidget(self.start_table, 1)
        start_footer = QHBoxLayout()
        start_footer.addWidget(label(
            "Désactiver empêche le programme de se lancer avec Windows, sans le désinstaller. C'est réversible "
            "et effectif à la prochaine ouverture de session.", "small", wrap=True), 1)
        self.btn_restore = button("Annuler la suppression", glyph=theme.Glyph.UNDO,
                                  tooltip="Remet les entrées et les fichiers retirés, en laissant les entrées désactivées")
        self.btn_restore.clicked.connect(self._restore)
        start_footer.addWidget(self.btn_restore)
        self.btn_elevate = button("Relancer en administrateur", glyph=theme.Glyph.SHIELD,
                                  tooltip="Nécessaire pour modifier les entrées « machine »")
        self.btn_elevate.clicked.connect(self.main.relaunch_as_admin)
        start_footer.addWidget(self.btn_elevate)
        if is_admin():
            self.btn_elevate.hide()
        start_layout.addLayout(start_footer)

        self.stack = QStackedWidget()
        self.stack.addWidget(proc_page)
        self.stack.addWidget(start_page)
        self.background = BackgroundPanel(main)
        self.stack.addWidget(self.background)
        self.body.addWidget(self.stack, 1)
        self.hint = label("Clique sur un programme pour savoir à quoi il sert et ce qui se passe si tu le fermes. "
                          "Les processus système et protégés ne peuvent pas être fermés d'ici.", "small", wrap=True)
        self.body.addWidget(self.hint)

        # Surveillance du démarrage : la liste se met à jour seule et tout nouveau programme est signalé.
        self._startup_loaded = False
        self.startup = startup.startup_entries()
        self._known = {e.key for e in self.startup}
        self._removed: set[tuple] = set()      # supprimées pendant cette session : leur retour est très suspect
        self._threats: list[memory.ProcessGroup] = []
        self._announced: set[str] = set()      # programmes déjà signalés par une fenêtre
        self._dialog_open = False
        self._debounce = QTimer(self, singleShot=True, interval=800, timeout=self._reload_startup)
        self._watch = _WatchThread(self)
        self._watch.changed.connect(self._debounce.start)
        self._watch.start()
        self._threat_watch = ThreatWatch(self)
        self._threat_watch.found.connect(self._on_threats)
        self._threat_watch.start()
        self._update_restore()

    def shutdown(self) -> None:
        self.background.shutdown()
        self._threat_watch.shutdown()
        self._watch.shutdown()

    # ------------------------------------------------------------------
    def apply_config(self) -> None:
        self.background.restart()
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

    def show_threats(self) -> None:
        """Ouvre l'onglet où se trouve l'alerte."""
        index = 0 if self._threats else 1
        self.show_part(index)
        if self._threats and self._loaded and not self.main.is_busy():
            self.refresh()

    def show_startup(self) -> None:
        self.show_part(1)

    def isolate(self, path: str) -> None:
        """Met ce programme en quarantaine, avec ses entrées de démarrage."""
        self._remove([e for e in self.startup if norm(e.target) == norm(path) and quarantine.removable(e)], [path])

    def show_part(self, index: int) -> None:
        """0 : programmes ouverts, 1 : démarrage, 2 : applications restées actives."""
        self.title.setText(self.PARTS[index][0])
        self.subtitle.setText(self.PARTS[index][1])
        self.stack.setCurrentIndex(index)
        self._update_startup_label()
        self.gauges.setVisible(index == 0)
        self.btn_refresh.setVisible(index == 0)
        is_procs = index == 0
        for w in (self.search, self.only_background, self.btn_kill, self.hint):
            w.setVisible(is_procs)

    def _update_gauges(self) -> None:
        if self._loaded and not self.isVisible():
            return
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
            risk = 0 if is_trusted(g.exe) else g.risk
            if risk:
                status = RISK_TEXT[risk]
            cells = [
                Item(g.name, data=i),
                Item(g.info.what),
                Item(len(g.pids), sort_key=len(g.pids), align=RIGHT),
                Item(format_size(g.private), sort_key=g.private, align=RIGHT),
                Item("Visible" if g.has_window else "Arrière-plan"),
                Item(status, sort_key=f"{9 - risk}{status}"),
                Item(short_path(g.exe)),
            ]
            for col, item in enumerate(cells):
                if not g.killable:
                    item.setForeground(muted)
                t.setItem(row, col, item)
            cells[1].setToolTip(g.info.what)
            cells[5].setToolTip("\n".join(g.risks) or g.reason)
            cells[6].setToolTip(g.exe)
            if risk:
                color = QColor(theme.tokens()[RISK_TONE[risk]])
                cells[5].setForeground(color)
                if risk >= RISK_DANGER:
                    cells[0].setForeground(color)
        t.setSortingEnabled(True)
        if any(g.risk >= RISK_DANGER and not is_trusted(g.exe) for g in self.groups):
            t.sortItems(5, Qt.SortOrder.AscendingOrder)  # programmes suspects en haut
        else:
            t.sortItems(3, Qt.SortOrder.DescendingOrder)
        for col, width in enumerate((165, 290, 85, 130, 105, 100)):
            t.setColumnWidth(col, width)
        self.proc_view.show_content(True)
        self._apply_filter()

        total = sum(len(g.pids) for g in self.groups)
        background = sum(1 for g in self.groups if not g.has_window and g.killable)
        self.stat_procs.set(str(total), f"{len(self.groups)} programmes · {background} fermables sans fenêtre")

        self._known = {e.key for e in result.startup}
        self._fill_startup(result.startup)
        self._startup_loaded = True
        self._on_selection()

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
            risk = self._risk(entry)
            what = ("Application du Microsoft Store" if entry.kind == "store" else
                    process_info.describe(os.path.basename(entry.target), entry.target, entry.risk).what)
            cells = [Item(entry.name, data=i), Item("", sort_key=int(entry.enabled)),
                     Item(RISK_TEXT.get(risk, ""), sort_key=-risk), Item("", sort_key=-risk), Item(what),
                     Item(entry.location), Item(command)]
            cells[6].setToolTip(entry.target or command)
            if risk:
                tip = "\n".join(f"• {r}" for r in entry.risks)
                cells[2].setForeground(QColor(tokens[RISK_TONE[risk]]))
                for item in cells:
                    item.setToolTip(tip)
            for col, item in enumerate(cells):
                s.setItem(row, col, item)
            editable = not entry.locked and (admin or not entry.machine_wide)
            s.setCellWidget(row, 1, self._status_cell(i, editable=editable))
            if risk and quarantine.removable(entry):
                handle = button("Traiter…", "ghost")
                handle.clicked.connect(lambda _=False, e=entry: self._handle_entry(e))
                s.setCellWidget(row, 3, handle)
            self._paint_startup_row(row, entry.enabled)
        s.setSortingEnabled(True)
        if not self._startup_loaded:  # premier affichage : les suspects en haut ; ensuite on garde le tri choisi
            s.sortItems(2, Qt.SortOrder.AscendingOrder)
        fit_columns(s, max_width=260)
        s.setColumnWidth(0, min(s.columnWidth(0), 210))
        s.setColumnWidth(1, 130)
        s.setColumnWidth(2, 105)
        s.setColumnWidth(3, 90)
        s.verticalScrollBar().setValue(scroll)

        self._update_startup_label()
        self._refresh_alert()

    def _reload_startup(self) -> None:
        """Appelé quand le registre ou un dossier Démarrage change."""
        entries = startup.startup_entries()
        keys = {e.key for e in entries}
        added = [e for e in entries if e.key not in self._known and not installer.is_autostart(e)]  # choisi dans Lympha
        removed = self._known - keys
        self._known = keys
        for e in added:
            alert = "⚠ Nouveau programme SUSPECT" if self._risk(e) >= RISK_DANGER else "Nouveau programme"
            details = f" : {'; '.join(e.risks)}" if e.risks else ""
            self.main.log(f"{alert} au démarrage : « {e.name} » ({e.location}) → {e.target or e.command}{details}")
        for key in removed:
            self.main.log(f"Démarrage : « {key[2]} » retiré ({key[1]})")
        if added:
            suspect = [e for e in added if self._risk(e) >= RISK_DANGER]
            if suspect:
                QTimer.singleShot(0, lambda: self._announce_entry(suspect[0]))
            else:
                names = ", ".join(f"« {e.name} »" for e in added[:3])
                self.main.toast(f"Ajouté au démarrage : {names}.")
        state = lambda es: sorted((e.key, e.enabled, e.command, e.risk) for e in es)  # noqa: E731
        if state(entries) != state(self.startup):
            self._fill_startup(entries)
        self.background.refresh_settings()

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
        for col in (0, 4, 5, 6):
            self.start_table.item(row, col).setForeground(color)
        entry = self.startup[self.start_table.item(row, 0).data(DATA_ROLE)]
        if self._risk(entry) >= RISK_DANGER:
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
        self.main.activity.add(activity.STARTUP, f"{entry.name} {state} au démarrage", "Démarrage de Windows")
        self.main.toast(f"« {entry.name} » {state} au démarrage. Effet à la prochaine ouverture de session.")
        self._update_startup_label()
        self._refresh_alert()

    def _update_startup_label(self) -> None:
        if self.stack.currentIndex() == 1:
            enabled = sum(1 for e in self.startup if e.enabled)
            self.subtitle.setText(f"{self.PARTS[1][1]} {enabled} actifs sur {len(self.startup)}.")

    def _apply_filter(self) -> None:
        text = self.search.text().strip().lower()
        background = self.only_background.isChecked()
        for row in range(self.proc_table.rowCount()):
            g = self.groups[self.proc_table.item(row, 0).data(DATA_ROLE)]
            hidden = (text and text not in f"{g.name} {g.info.what}".lower()) or (background and g.has_window)
            self.proc_table.setRowHidden(row, bool(hidden))

    # ------------------------------------------------------------------
    def _selected_groups(self) -> list[memory.ProcessGroup]:
        rows = {idx.row() for idx in self.proc_table.selectionModel().selectedRows()}
        return [self.groups[self.proc_table.item(r, 0).data(DATA_ROLE)] for r in sorted(rows)]

    def _on_selection(self) -> None:
        self._update_kill_button()
        selected = self._selected_groups()
        self.info_card.setVisible(len(selected) == 1)
        if len(selected) != 1:
            return
        g = selected[0]
        risk = 0 if is_trusted(g.exe) else g.risk
        self.info_title.setText(f"{g.name} : {g.info.what}")
        if risk >= RISK_DANGER:
            effect = f"{RISK_TEXT[risk]} : " + ". ".join(g.risks) + "."
        elif g.killable:
            effect = f"Si tu le fermes ({process_info.CLOSE_LABEL[g.info.advice].lower()}) : {g.info.effect}"
        else:
            effect = f"Lympha ne le ferme pas : {g.reason}. {g.info.effect if g.info.known else ''}"
        self.info_effect.setText(effect.strip())
        more = [f"Éditeur déclaré : {g.info.publisher}" if g.info.publisher else "Éditeur non indiqué",
                f"RAM au total, parts communes incluses : {format_size(g.working_set)}"]
        if g.exe:
            more.append(short_path(g.exe))
        self.info_more.setText("  ·  ".join(more))
        self.btn_threat.setVisible(risk >= RISK_DANGER)

    # ------------------------------------------------------------------
    # Alertes
    # ------------------------------------------------------------------
    @staticmethod
    def _risk(entry: startup.StartupEntry) -> int:
        return 0 if entry.risk and is_trusted(entry.target) else entry.risk

    def _bad_entries(self) -> list[startup.StartupEntry]:
        return [e for e in self.startup if self._risk(e) >= RISK_DANGER]

    def alert_text(self) -> str:
        """Vide s'il n'y a rien à signaler. Une entrée suspecte déjà désactivée ne déclenche plus l'alerte."""
        parts = []
        if self._threats:
            names = ", ".join(g.name for g in self._threats[:3])
            parts.append(f"{len(self._threats)} programme(s) suspect(s) en cours d'exécution ({names})")
        bad = [e for e in self._bad_entries() if e.enabled]
        if bad:
            dead = sum(1 for e in bad if not os.path.exists(os.path.expandvars(e.target)))
            text = f"{len(bad)} entrée(s) suspecte(s) au démarrage de Windows"
            if dead:
                text += f", dont {dead} sans effet car le fichier a disparu"
            parts.append(text)
        if not parts:
            return ""
        worst = max([g.risk for g in self._threats] + [e.risk for e in bad])
        return ("Alerte grave : " if worst >= RISK_CRITICAL else "Alerte : ") + " · ".join(parts) + "."

    def _refresh_alert(self) -> None:
        bad = self._bad_entries()
        warn = sum(1 for e in self.startup if self._risk(e) == RISK_WARN)
        if bad:
            self.risk_banner.set(f"{len(bad)} entrée(s) suspecte(s) au démarrage : dossier temporaire, nom aléatoire ou "
                                 "imitation d'un programme Windows. Clique sur « Traiter… » pour comprendre et décider.")
        elif warn:
            self.risk_banner.set(f"{warn} entrée(s) à vérifier : programme introuvable ou script.", "warn")
        self.risk_banner.setVisible(bool(bad or warn))
        self.btn_remove_all.setVisible(any(quarantine.removable(e) for e in bad))
        self.alert_changed.emit(self.alert_text())

    def _on_threats(self, found: list[memory.ProcessGroup]) -> None:
        self._threats = [g for g in found if not is_trusted(g.exe)]
        self._refresh_alert()
        for g in self._threats:
            if g.exe.lower() not in self._announced and not self._dialog_open:
                self._announced.add(g.exe.lower())
                self.main.log(f"⚠ Programme suspect en cours d'exécution : {g.exe} ({'; '.join(g.risks)})")
                self.main.security_page.security.report(PROGRAM, g.risk, f"Programme suspect : {g.name}", g.risks, g.exe)
                self._notify(f"Programme suspect en cours d'exécution : {g.name}", g.risk)
                self._call_attention()
                self._handle_process(g)
                break

    def _announce_entry(self, entry: startup.StartupEntry) -> None:
        if self._dialog_open:
            return  # le bandeau rouge reste visible
        self.main.security_page.security.report(STARTUP, self._risk(entry), f"Nouvelle entrée au démarrage : {entry.name}",
                                                entry.risks, entry.target or entry.command)
        self._notify(f"Nouveau programme suspect au démarrage : {entry.name}", self._risk(entry))
        self._call_attention()
        if entry.key in self._removed:
            self.main.log(f"⚠ « {entry.name} » est revenu après sa suppression : un programme encore actif le recrée.")
            entry.risks.insert(0, "Revenu après sa suppression : un programme encore actif le recrée")
        self._handle_entry(entry)

    def _notify(self, text: str, risk: int) -> None:
        grave = risk >= RISK_CRITICAL
        self.main.notify(self, "Lympha : alerte grave" if grave else "Lympha : alerte de sécurité",
                         f"{text[:150]}. Clique ici pour décider.", grave)

    def _call_attention(self) -> None:
        if not self.main.isVisible():  # cachée près de l'horloge : l'alerte doit se voir
            self.main.show_window()
        QApplication.alert(self.main)

    def _ask(self, *args, **kwargs) -> int:
        self._dialog_open = True
        try:
            return ThreatDialog(self.main, *args, **kwargs).exec()
        finally:
            self._dialog_open = False

    def _handle_entry(self, entry: startup.StartupEntry) -> None:
        publisher = process_info.file_details(entry.target)[1]
        answer = self._ask(entry.name, entry.target or entry.command, self._risk(entry), entry.risks, False, publisher,
                           quarantine.removable(entry))
        if answer == ThreatDialog.TRUST:
            self._trust(entry.target or entry.command)
        elif answer == ThreatDialog.REMOVE:
            self._remove([entry])

    def _handle_process(self, group: memory.ProcessGroup) -> None:
        publisher = process_info.file_details(group.exe)[1]
        answer = self._ask(group.name, group.exe, group.risk, group.risks, True, publisher,
                           quarantine.can_isolate(group.exe))
        if answer == ThreatDialog.TRUST:
            self._trust(group.exe)
        elif answer == ThreatDialog.REMOVE:
            self.isolate(group.exe)

    def _handle_selected_threat(self) -> None:
        selected = self._selected_groups()
        if selected:
            self._handle_process(selected[0])

    def _trust(self, path: str) -> None:
        trust(path)
        self.main.log(f"Confiance accordée à {path} : il ne sera plus signalé tant que le fichier ne change pas.")
        self._threats = [g for g in self._threats if not is_trusted(g.exe)]
        self._fill_startup(self.startup)
        if self._loaded:
            self.refresh()

    def _remove_all(self) -> None:
        bad = [e for e in self._bad_entries() if quarantine.removable(e)]
        if bad and confirm(self, f"Supprimer {len(bad)} entrée(s) suspecte(s) ?",
                           "Elles seront retirées du démarrage, et leurs fichiers suspects encore présents mis en "
                           "quarantaine. C'est réversible avec « Annuler la suppression ».",
                           [f"{e.name}  →  {e.target or e.command}" for e in bad], "Supprimer", danger=True):
            self._remove(bad)

    def _remove(self, entries: list[startup.StartupEntry], files: list[str] = ()) -> None:
        if self.main.run_task(quarantine.remove, self._on_removed, entries, list(files),
                              _label="Mise en quarantaine…"):
            self._removed.update(e.key for e in entries)

    def _on_removed(self, result: quarantine.Result) -> None:
        if result.entries or result.files:
            self.main.activity.add(activity.QUARANTINE, "Éléments suspects retirés",
                                   f"{plural(result.entries, 'entrée')} de démarrage, {plural(result.files, 'fichier')} en quarantaine")
        self._after_quarantine()
        if result.errors:
            notice(self, "Suppression incomplète", "\n".join(f"• {e}" for e in result.errors[:8]))
        else:
            self.main.toast(f"{result.entries} entrée(s) supprimée(s), {result.files} fichier(s) en quarantaine. "
                            "Pense à lancer une analyse avec Microsoft Defender.")

    def _restore(self) -> None:
        items = quarantine.last_batch()
        if items and confirm(self, "Annuler la dernière suppression ?",
                             "Ces éléments avaient été jugés suspects. Les entrées reviendront désactivées.",
                             [str(i.get("value") or i.get("from", "")) for i in items], "Restaurer", danger=True):
            self._removed.clear()  # un retour demandé n'est pas suspect
            self.main.run_task(quarantine.restore_last, self._on_restored, _label="Restauration…")

    def _on_restored(self, result: quarantine.Result) -> None:
        if result.entries or result.files:
            self.main.activity.add(activity.QUARANTINE, "Suppression annulée",
                                   f"{plural(result.entries, 'entrée')} et {plural(result.files, 'fichier')} remis en place")
        self._known |= {e.key for e in startup.startup_entries()}  # restaurées par l'utilisateur : pas d'alerte
        self._after_quarantine()
        if result.errors:
            notice(self, "Restauration incomplète", "\n".join(f"• {e}" for e in result.errors[:8]))
        else:
            self.main.toast(f"{result.entries} entrée(s) et {result.files} fichier(s) remis en place.")

    def _after_quarantine(self) -> None:
        self._update_restore()
        self._threats = [g for g in self._threats if os.path.exists(g.exe)]
        self._reload_startup()
        self._refresh_alert()
        if self._loaded:
            self.refresh()

    def _update_restore(self) -> None:
        self.btn_restore.setVisible(bool(quarantine.batches()))

    def _update_kill_button(self) -> None:
        killable = [g for g in self._selected_groups() if g.killable]
        self.btn_kill.setEnabled(bool(killable) and not self.main.is_busy())
        if killable:
            self.btn_kill.setText(f"Fermer {len(killable)} · "
                                  f"{format_size(sum(g.private for g in killable))}")
        else:
            self.btn_kill.setText("Fermer la sélection")

    def kill_selected(self) -> None:
        selected = self._selected_groups()
        killable = [g for g in selected if g.killable]
        if not killable:
            return
        advice = {g.info.advice for g in killable}
        order = (process_info.AVOID, process_info.UNKNOWN, process_info.CARE, process_info.SAFE)
        killable.sort(key=lambda g: order.index(g.info.advice))  # les plus délicats en premier
        details = [f"{g.name}  ({len(g.pids)}×, {format_size(g.private)}) : {g.info.what}\n→ {g.info.effect}"
                   for g in killable]
        refused = [g.name for g in selected if not g.killable]
        if process_info.AVOID in advice:
            message = "Attention : au moins un de ces programmes sert à Windows ou à ton matériel. Mieux vaut le laisser."
        elif process_info.UNKNOWN in advice:
            message = "Lympha ne connaît pas tous ces programmes. Vérifie à quoi ils servent avant de continuer."
        else:
            message = "Enregistre ton travail avant de continuer."
        if refused:
            message += f" Ignorés (système/protégés) : {', '.join(refused)}."
        if confirm(self, "Fermer ces programmes ?", message, details, "Fermer", danger=True):
            self.main.run_task(executor.execute, self._on_killed, memory.plan_kill(killable),
                               title="Fermeture de processus", _label="Fermeture des processus…")

    def _on_killed(self, report) -> None:
        self.main.log(report.summary())
        closed = [a.source for a in report.actions if a.status == "done"]
        if closed:
            self.main.activity.add(activity.CLOSE, plural(len(closed), "programme", "fermé"),
                                   f"{', '.join(closed[:3])}{'…' if len(closed) > 3 else ''}, "
                                   f"environ {format_size(report.ram_freed)} de mémoire libérée")
        self.main.toast(f"{report.count('done')} programme(s) fermé(s), "
                        f"environ {format_size(report.ram_freed)} de RAM libérée.")
        self.refresh()
