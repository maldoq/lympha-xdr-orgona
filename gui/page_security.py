"""Page Sécurité : état de Defender, alertes à traiter et historique conservé d'une session à l'autre."""
from __future__ import annotations

import os
import threading
import time
from datetime import datetime

from PySide6.QtCore import QThread, Qt, QTimer, Signal
from PySide6.QtGui import QColor
from PySide6.QtWidgets import QAbstractItemView, QHBoxLayout, QStackedWidget, QVBoxLayout, QWidget

from core import defender, launches, network, persistence, quarantine, reputation, usb
from core.security import (
    CPU, EXCLUSION, FILE, JOURNAL, LAUNCH, NETWORK, OFF, PROGRAM, SERVICE, STARTUP, SYSMON, TASK, USB, VIRUS,
    WITH_PROGRAM, Security, advice, remove_exclusions)
from core.threats import RISK_CRITICAL, RISK_DANGER, RISK_NONE, RISK_WARN

from . import theme
from .common import DATA_ROLE, Item, keep_position, make_table
from .files_ui import FilesPanel
from .launches_ui import LaunchesPanel
from .network_ui import NetworkPanel
from .usb_ui import UsbPanel
from .widgets import Badge, Card, EmptyOr, EmptyState, Page, SegmentedControl, StatCard, TextDelegate, button, confirm, label

LEVEL_TEXT = {RISK_CRITICAL: "Grave", RISK_DANGER: "Suspect", RISK_WARN: "À vérifier", RISK_NONE: "Information"}
LEVEL_TONE = {RISK_CRITICAL: "danger", RISK_DANGER: "danger", RISK_WARN: "warn"}
SOURCE = {EXCLUSION: "Defender", OFF: "Defender", VIRUS: "Defender", JOURNAL: "Defender", TASK: "Tâche planifiée",
          SERVICE: "Service", PROGRAM: "Programme actif", STARTUP: "Démarrage", USB: "USB", NETWORK: "Réseau", CPU: "Processeur",
          LAUNCH: "Lancement", SYSMON: "Sysmon", FILE: "Fichier"}


class SecurityWatch(QThread):
    """Lit le journal de Defender toutes les 20 s, les tâches et les services toutes les 2 minutes."""

    polled = Signal(object)
    INTERVAL, FULL_EVERY = 20, 6

    def __init__(self, parent, security: Security):
        super().__init__(parent)
        self.security = security
        self._wake = threading.Event()
        self._stop = self._full = False

    def run(self) -> None:
        turn = 0
        while not self._stop:
            full, self._full = self._full or turn % self.FULL_EVERY == 0, False
            try:
                self.polled.emit(self.security.poll(full))
            except Exception as exc:  # noqa: BLE001 - une lecture ratée ne doit pas arrêter la surveillance
                self.security.errors["lecture"] = str(exc)
                self.polled.emit([])
            turn += 1
            self._wake.wait(self.INTERVAL)
            self._wake.clear()

    def check_now(self) -> None:
        self._full = True
        self._wake.set()

    def shutdown(self) -> None:
        self._stop = True
        self._wake.set()
        self.wait(10000)


class SecurityPage(Page):
    COLS = ["Date", "Niveau", "Source", "Événement", "État"]
    alert_changed = Signal(str)

    def __init__(self, main):
        super().__init__("Sécurité", "Ce qui a changé sur ton PC et qui pourrait venir d'un malware. "
                                     "Lympha te prévient, Microsoft Defender te protège.")
        self.main = main
        self.security = Security()
        self._selected: int | None = None
        self._shown = False  # première lecture terminée

        self.btn_defender = button("Sécurité Windows", glyph=theme.Glyph.SHIELD,
                                   tooltip="Ouvre Microsoft Defender pour lancer une analyse")
        self.btn_defender.clicked.connect(self._open_defender)
        self.btn_check = button("Vérifier maintenant", glyph=theme.Glyph.REFRESH)
        self.btn_check.clicked.connect(self._check_now)
        self.header_actions.addWidget(self.btn_defender)
        self.header_actions.addWidget(self.btn_check)

        self.cards = QWidget()
        cards = QHBoxLayout(self.cards)
        cards.setContentsMargins(0, 0, 0, 0)
        cards.setSpacing(14)
        self.card_health = StatCard("Antivirus")
        self.card_pending = StatCard("Alertes à traiter")
        self.card_exclusions = StatCard("Exclusions de Defender")
        self.card_items = StatCard("Tâches et services surveillés")
        for card in (self.card_health, self.card_pending, self.card_exclusions, self.card_items):
            card.hint.setWordWrap(True)
            card.layout_.addStretch(1)
            cards.addWidget(card, 1)
        self.body.addWidget(self.cards)

        toolbar = QHBoxLayout()
        self.segments = SegmentedControl(["À traiter", "Historique", "USB", "Réseau", "Lancements", "Fichiers"])
        self.segments.changed.connect(self._switch)
        toolbar.addWidget(self.segments)
        toolbar.addStretch(1)
        self.btn_all_seen = button("Tout classer", "ghost", tooltip="Ces alertes restent dans l'historique")
        self.btn_all_seen.clicked.connect(self._all_seen)
        toolbar.addWidget(self.btn_all_seen)
        btn_try = button("Essayer une notification", "ghost",
                         tooltip="Si rien n'apparaît : Paramètres de Windows › Système › Notifications, puis autorise Lympha")
        btn_try.clicked.connect(lambda: self.main.notify(
            self, "Lympha : essai", "Les notifications fonctionnent. Une vraie alerte ressemblera à ceci."))
        toolbar.addWidget(btn_try)
        self.body.addLayout(toolbar)

        self.table = make_table(self.COLS)
        self.table.setItemDelegateForColumn(3, TextDelegate(self.table))
        self.table.setSelectionMode(QAbstractItemView.SelectionMode.SingleSelection)
        self.table.itemSelectionChanged.connect(self._on_selection)
        for col, width in enumerate((130, 100, 130, 440)):
            self.table.setColumnWidth(col, width)
        self.empty = EmptyState(theme.Glyph.SHIELD, "Première vérification…", "Lympha lit le journal de Defender.")
        self.view = EmptyOr(self.empty, self.table)
        alerts = QWidget()
        column = QVBoxLayout(alerts)
        column.setContentsMargins(0, 0, 0, 0)
        column.setSpacing(14)
        column.addWidget(self.view, 1)
        column.addWidget(self._build_details())
        column.addWidget(label(
            "Lympha n'analyse pas le contenu des fichiers et peut se tromper. Une page vide ne garantit pas que le PC est sain : "
            "un malware avec les droits administrateur peut se cacher de Lympha.", "small", wrap=True))

        self.usb = UsbPanel(main)
        self.usb.noticed.connect(self._on_usb)
        self.stack = QStackedWidget()
        self.stack.addWidget(alerts)
        self.stack.addWidget(self.usb)
        self.network = NetworkPanel(main)
        self.network.noticed.connect(self._on_network)
        self.stack.addWidget(self.network)
        self.launches = LaunchesPanel(main)
        self.launches.noticed.connect(self._on_launch)
        self.stack.addWidget(self.launches)
        self.files = FilesPanel(main)
        self.files.checked.connect(self._on_file)
        self.stack.addWidget(self.files)
        self.body.addWidget(self.stack, 1)

        self.watch = SecurityWatch(self, self.security)
        self.watch.polled.connect(self._on_polled)
        self._refresh()
        self.watch.start()

    def _build_details(self) -> QWidget:
        self.details = Card(margins=(16, 12, 16, 12), spacing=4)
        head = QHBoxLayout()
        self.d_badge = Badge()
        self.d_title = label("", "rowTitle", wrap=True)
        head.addWidget(self.d_badge, 0, Qt.AlignmentFlag.AlignTop)
        head.addWidget(self.d_title, 1)
        self.details.layout_.addLayout(head)
        self.d_text = label("", "small", wrap=True)
        self.d_text.setTextInteractionFlags(Qt.TextInteractionFlag.TextSelectableByMouse)
        self.d_advice = label("", wrap=True)
        for widget in (self.d_title, self.d_text, self.d_advice):
            widget.setTextFormat(Qt.TextFormat.PlainText)  # noms choisis par un malware : jamais interprétés
        self.details.layout_.addWidget(self.d_text)
        self.details.layout_.addWidget(self.d_advice)
        row = QHBoxLayout()
        row.setSpacing(8)
        row.addStretch(1)
        self.btn_seen = button("C'est normal", "ghost", tooltip="Classe l'alerte dans l'historique")
        self.btn_hash = button("Vérifier l'empreinte", "ghost",
                               tooltip="Compare ce programme à une base de malwares connus. Le fichier n'est pas envoyé")
        self.btn_hash.clicked.connect(self._check_hash)
        self.btn_quarantine = button("Mettre en quarantaine…", "danger")
        self.btn_fix = button("", "danger")
        self.btn_seen.clicked.connect(lambda: self._classify({self._selected}))
        self.btn_quarantine.clicked.connect(self._quarantine)
        self.btn_fix.clicked.connect(self._fix)
        for btn in (self.btn_hash, self.btn_seen, self.btn_quarantine, self.btn_fix):
            row.addWidget(btn)
        self.details.layout_.addLayout(row)
        self.details.hide()
        return self.details

    # ------------------------------------------------------------------
    # Surveillance
    # ------------------------------------------------------------------
    def shutdown(self) -> None:
        self.usb.shutdown()
        self.network.shutdown()
        self.launches.shutdown()
        self.files.shutdown()
        self.watch.shutdown()

    def apply_config(self) -> None:
        pass

    def set_busy(self, busy: bool) -> None:
        self.btn_quarantine.setEnabled(not busy)

    def _check_now(self) -> None:
        self.btn_check.setEnabled(False)
        self.watch.check_now()

    def _on_polled(self, alerts: list[dict]) -> None:
        self.btn_check.setEnabled(True)
        self._shown = True
        self._refresh()
        if not alerts:
            return
        for alert in alerts:
            self.main.log(f"⚠ Sécurité : {alert['title']}" + (f" ({alert['path']})" if alert["path"] else ""))
        worst = max(alerts, key=lambda a: a["level"])
        more = f" Et {len(alerts) - 1} autre(s) alerte(s)." if len(alerts) > 1 else ""
        grave = worst["level"] >= RISK_CRITICAL
        self.main.notify(self, "Lympha : alerte grave" if grave else "Lympha : alerte de sécurité",
                         f"{_cut(worst['title'], 130)}.{more} Clique ici pour décider.", grave)

    def _on_usb(self, item: usb.Notice) -> None:
        # Une clé connue qui marche n'encombre pas l'historique : l'onglet USB compte déjà ses branchements.
        blocked = item.text.startswith("Bloqué")
        if item.alert or item.level or blocked:
            self.security.add(USB, item.level, item.title, item.details, ref=item.key, key=item.key if item.alert else "")
            self.security.save()
            self._refresh()
        self.main.log(f"{'⚠ ' if item.alert else ''}USB : {item.title}. {item.text}")
        if item.alert or item.level or blocked or self.usb.telling():
            self.main.notify(self, "Lympha : alerte USB" if item.alert else "Lympha : USB", f"{_cut(item.title, 110)}. {item.text}",
                             False if item.alert else None, lambda: self.show_usb(item.key))

    def show_usb(self, key: str = "") -> None:
        self.segments.buttons[2].setChecked(True)
        self._switch(2)
        self.usb.select(key.rpartition(":")[2])

    def _on_network(self, item: network.Notice) -> None:
        self._on_notice(item, "Réseau")

    def _on_launch(self, item: launches.Notice) -> None:
        self._on_notice(item, "Lancements", str(item.record))

    def _on_notice(self, item, source: str, ref: str = "") -> None:
        added = self.security.add(item.kind, item.level, item.title, item.details, item.path, ref=ref, key=item.key,
                                  seen=item.quiet)
        self.security.save()
        self._refresh()
        self.main.log(f"⚠ {source} : {item.title}" + (f" ({item.path})" if item.path else ""))
        if added and not item.quiet:
            grave = item.level >= RISK_CRITICAL
            self.main.notify(self, "Lympha : alerte grave" if grave else "Lympha : alerte de sécurité",
                             f"{_cut(item.title, 130)}. Clique ici pour décider.", grave)

    def _on_file(self, check: reputation.Check) -> None:
        if check.status != reputation.ERROR:
            self.security.annotate(check.path, check.text)
        if check.level:
            name = os.path.basename(check.path)
            title = f"Malware reconnu : {name}" if check.level >= RISK_CRITICAL else f"Fichier signalé par des antivirus : {name}"
            self._on_notice(launches.Notice(FILE, check.level, title, [check.text], check.path, f"file:{check.sha256}"), "Fichiers")
        else:
            self._refresh()

    def show_file(self, path: str) -> None:
        self.segments.buttons[5].setChecked(True)
        self._switch(5)
        self.files.select(path)

    def show_network(self, path: str) -> None:
        self.segments.buttons[3].setChecked(True)
        self._switch(3)
        self.network.show_program(path)

    def show_launch(self, record: str) -> None:
        self.segments.buttons[4].setChecked(True)
        self._switch(4)
        self.launches.show_record(int(record or 0))

    def _switch(self, index: int) -> None:
        self.stack.setCurrentIndex(max(0, index - 1))
        self.cards.setVisible(index < 2)  # les autres onglets ont leur propre résumé : la place va à la liste
        if index < 2:
            self._fill()

    # ------------------------------------------------------------------
    # Affichage
    # ------------------------------------------------------------------
    def alert_text(self) -> str:
        if self.security.health == defender.OFF:
            return "Alerte : aucun antivirus n'est actif sur ce PC."
        pending = self.security.pending()
        if not pending:
            return ""
        worst = max(pending, key=lambda e: e["level"])
        start = "Alerte grave : " if worst["level"] >= RISK_CRITICAL else "Alerte : "
        return start + worst["title"] + (f" · et {len(pending) - 1} autre(s)" if len(pending) > 1 else "") + "."

    def _refresh(self) -> None:
        s = self.security
        text, hint, tone = {
            defender.GOOD: ("Actif", "Windows confirme que la protection marche.", "success"),
            defender.OFF: ("Coupé", "Réactive-le dans Sécurité Windows.", "danger"),
            defender.POOR: ("À mettre à jour", "Ouvre Sécurité Windows.", "warn"),
        }.get(s.health, ("—", "Windows ne donne pas l'information." if self._shown else "", ""))
        self.card_health.set(text, hint, tone)
        pending = s.pending()
        recent = time.time() - 86400
        self.files.consider([e["path"] for e in s.events() if e["kind"] in WITH_PROGRAM and e["path"]
                             and e["level"] >= RISK_DANGER and (e["time"] > recent or not e["seen"])])
        self.card_pending.set(str(len(pending)), "Rien d'inhabituel." if not pending else "Clique sur une ligne pour décider.",
                              "danger" if pending else "success")
        if "defender" in s.errors:
            self.card_exclusions.set("—", "Le journal de Defender n'est pas lisible.", "warn")
        else:
            count = len(s.exclusions())
            self.card_exclusions.set(str(count), "Ce que Defender ignore, d'après son journal.", "warn" if count else "")
        total = sum(s.counts.values())
        broken = [n for n in (persistence.TASK, persistence.SERVICE) if n in s.errors]
        self.card_items.set(str(total) if total else "—", "Lecture incomplète." if broken else
                            f"{s.counts[persistence.TASK]} tâches, {s.counts[persistence.SERVICE]} services et pilotes.",
                            "warn" if broken else "")
        self.segments.set_label(0, f"À traiter ({len(pending)})" if pending else "À traiter")
        self.btn_all_seen.setVisible(bool(pending))
        self._fill()
        self.alert_changed.emit(self.alert_text())

    def _fill(self) -> None:
        history = self.segments.current() == 1
        events = self.security.events() if history else self.security.pending()
        with keep_position(self.table):
            self._fill_table(events)
        self._on_selection()
        if self._shown:
            self.empty.set("Aucun événement" if history else "Rien à traiter",
                           "Les prochains événements apparaîtront ici." if history else
                           "Lympha surveille Defender, les tâches, les services, le réseau et les programmes actifs.")
        self.view.show_content(bool(events))

    def _fill_table(self, events: list[dict]) -> None:
        t = self.table
        selected = self._selected
        t.blockSignals(True)
        t.setSortingEnabled(False)
        t.setRowCount(len(events))
        for row, event in enumerate(events):
            when = datetime.fromtimestamp(event["time"])
            count = f"  (×{event['count']})" if event["count"] > 1 else ""
            level = Item(LEVEL_TEXT[event["level"]], sort_key=event["level"])
            color = LEVEL_TONE.get(event["level"])
            if color:
                level.setForeground(QColor(theme.tokens()[color]))
            cells = [Item(when.strftime("%d/%m/%Y %H:%M"), sort_key=event["time"], data=event["id"]), level,
                     Item(SOURCE.get(event["kind"], "")), Item(event["title"] + count),
                     Item("Classé" if event["seen"] else "À traiter", sort_key=int(event["seen"]))]
            for col, cell in enumerate(cells):
                t.setItem(row, col, cell)
        t.setSortingEnabled(True)
        t.blockSignals(False)
        for row in range(t.rowCount()):
            if t.item(row, 0).data(DATA_ROLE) == selected:
                t.selectRow(row)
                break
        else:
            t.clearSelection()

    def _event(self) -> dict | None:
        return next((e for e in self.security.events() if e["id"] == self._selected), None)

    def _on_selection(self) -> None:
        rows = self.table.selectionModel().selectedRows()
        self._selected = self.table.item(rows[0].row(), 0).data(DATA_ROLE) if rows else None
        event = self._event()
        self.details.setVisible(event is not None)
        if event is None:
            return
        self.d_badge.set(LEVEL_TEXT[event["level"]], LEVEL_TONE.get(event["level"]))
        self.d_title.setText(event["title"])
        lines = [f"•  {_cut(d)}" for d in event["details"][:8]]
        if len(event["details"]) > 8:
            lines.append(f"…  et {len(event['details']) - 8} autre(s)")
        if event["path"]:
            lines.append(_cut(event["path"]))
        self.d_text.setText("\n".join(lines))
        open_ = not event["seen"]
        self.d_advice.setText(advice(event) if open_ else "")
        self.d_advice.setVisible(open_)
        self.btn_seen.setVisible(open_)
        kind = event["kind"]
        self.btn_seen.setText("Classer l'alerte" if kind in (VIRUS, OFF, JOURNAL, SYSMON, FILE) else "C'est normal")
        fix = {EXCLUSION: "Retirer ces exclusions…" if self.security.active_exclusions(event) else "",
               TASK: "Désactiver la tâche…", SERVICE: "Désactiver le service…", STARTUP: "Voir le démarrage",
               OFF: "Ouvrir Sécurité Windows", VIRUS: "Ouvrir Sécurité Windows",
               JOURNAL: "Ouvrir Sécurité Windows", USB: "Voir l'appareil",
               NETWORK: "Voir le programme",
               LAUNCH: "Voir le lancement", SYSMON: "Ouvrir Sécurité Windows",
               FILE: "Voir l'empreinte"}.get(kind, "")
        self.btn_fix.setText(fix)
        self.btn_fix.setVisible(bool(fix) and (open_ or kind == EXCLUSION))
        self.btn_quarantine.setVisible(kind in (TASK, SERVICE, PROGRAM, NETWORK, CPU, LAUNCH, FILE) and event["level"] >= RISK_DANGER
                                       and quarantine.can_isolate(event["path"]))
        self.btn_hash.setVisible(kind in WITH_PROGRAM and not self.files.checker.is_waiting(event["path"])
                                 and reputation.worth_checking(event["path"]))

    # ------------------------------------------------------------------
    # Décisions
    # ------------------------------------------------------------------
    def _classify(self, ids: set) -> None:
        self.security.set_seen(ids)
        self._refresh()

    def _all_seen(self) -> None:
        pending = self.security.pending()
        if confirm(self, f"Classer {len(pending)} alerte(s) ?",
                   "Rien ne change sur ton PC : les alertes passent seulement dans l'historique.",
                   [e["title"] for e in pending], "Tout classer"):
            self._classify({e["id"] for e in pending})

    def _open_defender(self) -> None:
        try:
            os.startfile("windowsdefender:")
        except OSError:
            self.main.toast("Sécurité Windows ne s'ouvre pas. Cherche « Sécurité Windows » dans le menu Démarrer.")

    def _fix(self) -> None:
        event = self._event()
        if event is None:
            return
        if event["kind"] == EXCLUSION:
            self._remove_exclusions(event)
        elif event["kind"] in (TASK, SERVICE):
            self._disable(event)
        elif event["kind"] == USB:
            self.show_usb(event["ref"])
        elif event["kind"] == NETWORK:
            self.show_network(event["path"])
        elif event["kind"] == LAUNCH:
            self.show_launch(event["ref"])
        elif event["kind"] == FILE:
            self.show_file(event["path"])
        elif event["kind"] == STARTUP:
            self.main.show_startup()
        else:
            self._open_defender()

    def _check_hash(self) -> None:
        event = self._event()
        if event and self.files.request([event["path"]]):
            self.btn_hash.hide()

    def _after_request(self, accepted: bool, log: str) -> None:
        if not accepted:
            self.main.toast("Demande annulée : rien n'a changé.")
            return
        self.main.log(f"Sécurité : {log}")
        self.main.toast("Demande envoyée. L'alerte se classera d'elle-même quand Windows aura confirmé le changement.")
        QTimer.singleShot(4000, self._check_now)

    def _remove_exclusions(self, event: dict) -> None:
        items = self.security.active_exclusions(event)
        if items and confirm(self, f"Retirer {len(items)} exclusion(s) de Defender ?",
                             "Defender analysera de nouveau ces éléments. Windows va demander l'accord administrateur.",
                             [defender.describe_exclusion(*i) for i in items], "Retirer", danger=True):
            self._after_request(remove_exclusions(items), f"retrait demandé pour {len(items)} exclusion(s) de Defender.")

    def _disable(self, event: dict) -> None:
        task = event["kind"] == TASK
        what = "cette tâche" if task else "ce service"
        if confirm(self, f"Désactiver {what} ?",
                   ("Elle ne se lancera plus. " if task else "Il ne se lancera plus au prochain démarrage. ")
                   + "Rien n'est supprimé et c'est réversible. Windows va demander l'accord administrateur.",
                   [event["ref"], *([event["path"]] if event["path"] else [])], "Désactiver", danger=True):
            self._after_request(persistence.disable(event["kind"], event["ref"]), f"désactivation demandée : {event['ref']}")

    def _quarantine(self) -> None:
        event = self._event()
        if event and confirm(self, "Mettre ce programme en quarantaine ?",
                             "Il sera arrêté et son fichier mis de côté. C'est réversible depuis Mémoire › Démarrage.",
                             [event["path"]], "Mettre en quarantaine", danger=True):
            self.main.memory_page.isolate(event["path"])


def _cut(text: str, size: int = 220) -> str:
    """Une commande de malware peut faire des milliers de caractères."""
    return text if len(text) <= size else text[:size] + "…"
