"""Page Nettoyage : cibles cochables avec âge minimum réglable, analyse puis nettoyage,
et bouton flottant « Nettoyage éclair » qui enchaîne les deux en un clic."""
from __future__ import annotations

from collections import defaultdict
from datetime import datetime

from PySide6.QtCore import QSettings, Qt, Signal
from PySide6.QtWidgets import (
    QCheckBox,
    QComboBox,
    QFrame,
    QHBoxLayout,
    QScrollArea,
    QSizePolicy,
    QSpinBox,
    QVBoxLayout,
    QWidget,
)

from core import activity, cleaner, executor
from core.activity import plural
from core.report import IRREVERSIBLE, Kind
from core.utils import format_size

from . import relief, theme
from .widgets import (
    Badge,
    Card,
    FlashButton,
    Page,
    SettingRow,
    button,
    confirm,
    confirm_with_option,
    label,
    set_prop,
)

COUNTED = {Kind.DELETE, Kind.TRASH, Kind.EMPTY_RECYCLE_BIN}
AGE_KEY = "cleaner/age_hours/{}"
FLASH_CONFIRM_KEY = "cleaner/flash_confirm"


def format_age(hours: float) -> str:
    if hours >= 24 and hours % 24 == 0:
        days = hours / 24
        return f"{days:g} jour" + ("s" if days > 1 else "")
    return f"{hours:g} h"


class AgeEditor(QWidget):
    """« Plus de [N] [heures|jours] » + rappel de la valeur recommandée et bouton pour y revenir."""

    changed = Signal()

    def __init__(self, recommended_hours: float, hours: float, why: str):
        super().__init__()
        self.recommended = recommended_hours
        layout = QVBoxLayout(self)
        layout.setContentsMargins(0, 0, 0, 0)
        layout.setSpacing(3)

        self.btn_edit = button("", "ghost", glyph=theme.Glyph.EDIT, tooltip="Choisir l'âge minimum des fichiers à supprimer")
        self.btn_edit.clicked.connect(lambda: self._edit(True))
        layout.addWidget(self.btn_edit, 0, Qt.AlignmentFlag.AlignLeft)
        self.editor = QWidget()
        inner = QVBoxLayout(self.editor)
        inner.setContentsMargins(0, 0, 0, 0)
        inner.setSpacing(3)
        layout.addWidget(self.editor)

        top = QHBoxLayout()
        top.setSpacing(6)
        top.addWidget(label("Plus de", "small"))
        self.spin = QSpinBox()
        self.spin.setRange(0, 999)
        self.spin.setFixedWidth(74)
        self.spin.setToolTip("Seuls les fichiers plus anciens que cette durée sont supprimés.\n"
                             "0 = tous les fichiers, même ceux créés à l'instant.")
        self.unit = QComboBox()
        self.unit.addItems(["heures", "jours"])
        self.unit.setFixedWidth(92)
        top.addWidget(self.spin)
        top.addWidget(self.unit)
        inner.addLayout(top)

        bottom = QHBoxLayout()
        bottom.setSpacing(4)
        self.hint = label("", "small")
        self.hint.setToolTip(why)
        self.btn_reset = button("Rétablir", "ghost", tooltip=f"Revenir à la valeur recommandée ({format_age(recommended_hours)})")
        self.btn_reset.setStyleSheet("padding: 0 6px; font-size: 9pt;")
        self.btn_reset.clicked.connect(lambda: self.set_hours(self.recommended, emit=True))
        bottom.addWidget(self.hint)
        bottom.addWidget(self.btn_reset)
        bottom.addStretch(1)
        inner.addLayout(bottom)

        self.set_hours(hours)
        self._edit(False)
        self.spin.valueChanged.connect(self._on_change)
        self.unit.currentIndexChanged.connect(self._on_change)

    def _edit(self, on: bool) -> None:
        self.btn_edit.setVisible(not on)
        self.editor.setVisible(on)
        if on:
            self.spin.setFocus()

    def hideEvent(self, event) -> None:
        super().hideEvent(event)
        self._edit(False)  # page quittée : la ligne redevient simple

    def mousePressEvent(self, event) -> None:
        event.accept()  # un clic dans la zone de réglage ne coche/décoche pas la ligne

    def hours(self) -> float:
        return float(self.spin.value() * (24 if self.unit.currentIndex() == 1 else 1))

    def set_hours(self, hours: float, emit: bool = False) -> None:
        for w in (self.spin, self.unit):
            w.blockSignals(True)
        if hours >= 24 and hours % 24 == 0:
            self.unit.setCurrentIndex(1)
            self.spin.setValue(int(hours // 24))
        else:
            self.unit.setCurrentIndex(0)
            self.spin.setValue(int(round(hours)))
        for w in (self.spin, self.unit):
            w.blockSignals(False)
        self._refresh()
        if emit:
            self.changed.emit()

    def _on_change(self) -> None:
        self._refresh()
        self.changed.emit()

    def _refresh(self) -> None:
        hours = self.hours()
        below = hours < self.recommended
        self.btn_edit.setText(("Plus de " + format_age(hours) if hours else "Tous les fichiers") + (" (sous le conseil)" if below else ""))
        rec = format_age(self.recommended)
        self.hint.setText(f"Sous le recommandé ({rec})" if below else f"Recommandé : {rec}")
        set_prop(self.hint, "tone", "warn" if below else "")
        set_prop(self.spin, "tone", "warn" if below else "")
        self.btn_reset.setVisible(hours != self.recommended)


class TargetRow(QFrame):
    """Une cible de nettoyage : clic n'importe où (hors réglage d'âge) pour cocher/décocher."""

    toggled = Signal()

    def __init__(self, name: str, detail: str, permanent: bool, checked: bool, index: int,
                 age_editor: AgeEditor | None = None):
        super().__init__()
        self.setObjectName("row")
        relief.raised(self, (14, 3, 7))
        self.setAttribute(Qt.WidgetAttribute.WA_Hover)
        self.setCursor(Qt.CursorShape.PointingHandCursor)
        self.name, self.index, self.age = name, index, age_editor

        layout = QHBoxLayout(self)
        layout.setContentsMargins(16, 12, 18, 12)
        layout.setSpacing(14)
        self.check = QCheckBox()
        self.check.setChecked(checked)
        self.check.toggled.connect(self._sync)
        layout.addWidget(self.check)

        texts = QVBoxLayout()
        texts.setSpacing(1)
        title = label(name, "rowTitle")
        detail_label = label(detail, "small")
        detail_label.setToolTip(detail)
        for lbl in (title, detail_label):  # les chemins longs sont coupés au lieu d'élargir la ligne
            lbl.setSizePolicy(QSizePolicy.Policy.Ignored, QSizePolicy.Policy.Preferred)
            texts.addWidget(lbl)
        layout.addLayout(texts, 1)

        layout.addWidget(Badge("Définitif" if permanent else "Corbeille", "danger" if permanent else "accent"))
        age_slot = age_editor or label("Tout le contenu", "small")
        age_slot.setFixedWidth(236)
        age_slot.setCursor(Qt.CursorShape.ArrowCursor)
        layout.addWidget(age_slot)

        self.result = label("—", "rowValue")
        self.result.setMinimumWidth(130)
        self.result.setAlignment(Qt.AlignmentFlag.AlignRight | Qt.AlignmentFlag.AlignVCenter)
        layout.addWidget(self.result)
        self._sync()

    def mousePressEvent(self, event) -> None:
        if event.button() == Qt.MouseButton.LeftButton and self.isEnabled():
            self.check.toggle()
        super().mousePressEvent(event)

    def _sync(self) -> None:
        set_prop(self, "checked", "true" if self.check.isChecked() else "false")
        self.toggled.emit()

    def is_checked(self) -> bool:
        return self.check.isChecked()

    def set_result(self, text: str) -> None:
        self.result.setText(text)


class CleanerPage(Page):
    def __init__(self, main):
        super().__init__("Nettoyage du disque", "Libère de l'espace disque. L'analyse ne supprime rien : "
                                      "tu vois d'abord ce qui partira.")
        self.main = main
        self.actions = []
        self.rows: list[TargetRow] = []

        self.btn_analyze = button("Analyser", glyph=theme.Glyph.SEARCH)
        self.btn_clean = button("Nettoyer", "primary", glyph=theme.Glyph.CLEAN)
        self.btn_clean.setEnabled(False)
        self.btn_analyze.clicked.connect(self.analyze)
        self.btn_clean.clicked.connect(self.clean)
        self.header_actions.addWidget(self.btn_analyze)
        self.header_actions.addWidget(self.btn_clean)

        self.summary = Card(margins=(18, 14, 18, 14))
        self.sum_title, self.sum_text = label("", "section"), label("", "muted", wrap=True)
        self.summary.layout_.addLayout(Card.column(self.sum_title, self.sum_text))
        self.body.addWidget(self.summary)

        header = QHBoxLayout()
        header.addWidget(label("Ce qui peut être nettoyé", "section"))
        header.addStretch(1)
        flash = SettingRow("Confirmer avant le nettoyage éclair", "Le bouton rond de la page Nettoyage du disque.",
                           lambda on: QSettings().setValue(FLASH_CONFIRM_KEY, on))
        self.confirm_flash = flash.switch
        self.confirm_flash.set_silent(QSettings().value(FLASH_CONFIRM_KEY, True, type=bool))
        self.settings = [flash]  # affiché dans Paramètres
        self.body.addLayout(header)

        self.rows_box = QVBoxLayout()
        self.rows_box.setSpacing(12)
        container = QWidget()
        wrapper = QVBoxLayout(container)
        wrapper.setContentsMargins(6, 6, 12, 0)
        wrapper.addLayout(self.rows_box)
        wrapper.addSpacing(72)  # place pour le bouton flottant
        wrapper.addStretch(1)
        scroll = QScrollArea()
        scroll.setWidgetResizable(True)
        scroll.setFrameShape(QFrame.Shape.NoFrame)
        scroll.setHorizontalScrollBarPolicy(Qt.ScrollBarPolicy.ScrollBarAlwaysOff)
        scroll.setWidget(container)
        self.body.addWidget(scroll, 1)

        footer = QHBoxLayout()
        footer.addWidget(label("Clique sur une ligne pour l'inclure ou l'exclure. Les fichiers verrouillés "
                               "(en cours d'utilisation) sont ignorés automatiquement.", "small", wrap=True), 1)
        footer.addSpacing(250)  # ne pas passer sous le bouton flottant
        self.body.addLayout(footer)

        self.fab = FlashButton(self, "Nettoyage éclair", theme.Glyph.FLASH,
                               "Analyse puis nettoie toutes les cibles cochées, en un clic")
        self.fab.clicked.connect(self.flash)
        self._summarize()

    def resizeEvent(self, event) -> None:
        super().resizeEvent(event)
        self.fab.place(self.width() - 32, self.height() - 22)
        self.fab.raise_()

    # ------------------------------------------------------------------
    def apply_config(self) -> None:
        for row in self.rows:
            row.deleteLater()
        self.rows = []
        cfg = self.main.config["cleaner"]
        settings = QSettings()
        for i, t in enumerate(cfg["target"]):
            recommended = float(t.get("min_age_days", 1)) * 24
            saved = settings.value(AGE_KEY.format(t["name"]), None)
            editor = AgeEditor(recommended, float(saved) if saved is not None else recommended, t.get("why", ""))
            editor.changed.connect(lambda e=editor, n=t["name"]: self._on_age_changed(n, e))
            self._add_row(TargetRow(t["name"], " · ".join(t.get("paths", [])), t.get("mode") != "trash",
                                    t.get("enabled", True), i, editor))
        self._add_row(TargetRow(cleaner.RECYCLE_BIN_GROUP, "Vide la corbeille de tous les disques", True,
                                cfg.get("recycle_bin", {}).get("enabled", False), -1))
        self._reset()

    def _add_row(self, row: TargetRow) -> None:
        row.toggled.connect(self._invalidate)
        self.rows.append(row)
        self.rows_box.addWidget(row)

    def _on_age_changed(self, name: str, editor: AgeEditor) -> None:
        key = AGE_KEY.format(name)
        if editor.hours() == editor.recommended:
            QSettings().remove(key)
        else:
            QSettings().setValue(key, editor.hours())
        self._invalidate()

    def _invalidate(self) -> None:
        """La sélection ou un âge a changé : l'analyse précédente n'est plus valable."""
        if self.actions:
            self._reset()

    def _reset(self) -> None:
        self.actions = []
        for row in self.rows:
            row.set_result("—")
        self._summarize()
        self.btn_clean.setText("Nettoyer")
        self.btn_clean.setEnabled(False)

    def set_busy(self, busy: bool) -> None:
        self.btn_analyze.setEnabled(not busy)
        self.btn_clean.setEnabled(not busy and bool(self.actions))
        self.fab.setEnabled(not busy)
        if not busy:
            self.fab.set_status("")
        for row in self.rows:
            row.setEnabled(not busy)

    def _summarize(self, title: str = "", text: str = "") -> None:
        when, _, freed = str(QSettings().value("cleaner/last", "") or "").partition("|")
        self.sum_title.setText(title or "Clique sur « Analyser » pour voir ce qui peut partir")
        set_prop(self.sum_title, "tone", "success" if title else "")
        self.sum_text.setText(text or (f"Dernier nettoyage le {when} : {freed} libérés." if freed else "Aucun nettoyage fait ici pour l'instant."))

    # ------------------------------------------------------------------
    def _selection(self) -> tuple[list[dict], bool] | None:
        """Cibles cochées, avec l'âge minimum réglé dans l'interface."""
        if not any(r.is_checked() for r in self.rows):
            self.main.toast("Coche au moins une cible.")
            return None
        return self.selected_targets()

    def selected_targets(self) -> tuple[list[dict], bool]:
        targets_cfg = self.main.config["cleaner"]["target"]
        chosen = [r for r in self.rows if r.is_checked()]
        targets = [dict(targets_cfg[r.index], min_age_days=r.age.hours() / 24) for r in chosen if r.index >= 0]
        return targets, any(r.index == -1 for r in chosen)

    def analyze(self) -> None:
        selection = self._selection()
        if selection is None:
            return
        self._reset()
        self.main.run_task(cleaner.plan_cleanup, self._on_plan, selection[0],
                           include_recycle_bin=selection[1], _label="Analyse des fichiers…")

    def _on_plan(self, actions) -> None:
        counts, sizes = defaultdict(int), defaultdict(int)
        for a in actions:
            if a.kind in COUNTED:
                counts[a.group] += a.extra.get("count", 1)
                sizes[a.group] += a.size
        for row in self.rows:
            if row.is_checked():
                n = counts.get(row.name, 0)
                row.set_result(f"{format_size(sizes.get(row.name, 0))}  ·  {n}" if n else "Rien à nettoyer")
        total_n, total_size = sum(counts.values()), sum(sizes.values())
        self.actions = actions if total_n else []
        self._summarize(f"{format_size(total_size)} à libérer" if total_n else "Rien à nettoyer",
                        f"{plural(total_n, 'élément')}. Vérifie la liste, puis clique sur « Nettoyer »." if total_n
                        else "Tout est déjà propre.")
        self.btn_clean.setText(f"Nettoyer {format_size(total_size)}" if total_n else "Nettoyer")
        self.btn_clean.setEnabled(total_n > 0)

    def _confirmation(self) -> tuple[str, list[str], bool]:
        counted = [a for a in self.actions if a.kind in COUNTED]
        per_group = defaultdict(int)
        for a in counted:
            per_group[a.group] += a.size
        details = [f"{name} : {format_size(size)}" for name, size in per_group.items()]
        permanent = any(a.kind in IRREVERSIBLE for a in self.actions)
        message = f"{len(counted)} élément(s), {format_size(sum(per_group.values()))} au total."
        if permanent:
            message += " Une partie sera supprimée définitivement, sans possibilité de récupération."
        return message, details, permanent

    def clean(self) -> None:
        if not self.actions:
            return
        message, details, permanent = self._confirmation()
        if confirm(self, "Lancer le nettoyage ?", message, details, "Nettoyer", danger=permanent):
            self._execute("Nettoyage")

    def _execute(self, title: str) -> None:
        self.main.run_task(executor.execute, self._on_done, self.actions, title=title,
                           _label=f"{title} en cours…")
        self.fab.set_status("Nettoyage…")

    # ------------------------------------------------------------------
    def flash(self) -> None:
        """Nettoyage éclair : analyse puis nettoie les cibles cochées, sans étape intermédiaire."""
        selection = self._selection()
        if selection is None or self.main.is_busy():
            return
        self._reset()
        if self.main.run_task(cleaner.plan_cleanup, self._on_flash_plan, selection[0],
                              include_recycle_bin=selection[1], _label="Nettoyage éclair : analyse…"):
            self.fab.set_status("Analyse…")

    def _on_flash_plan(self, actions) -> None:
        self._on_plan(actions)
        if not self.actions:
            self.main.toast("Rien à nettoyer : tout est déjà propre.")
            return
        if self.confirm_flash.isChecked():
            message, details, permanent = self._confirmation()
            accepted, dont_ask = confirm_with_option(
                self, "Nettoyage éclair", message, details, "Nettoyer", permanent,
                "Ne plus demander (réactivable dans Paramètres)")
            if not accepted:
                return
            if dont_ask:
                self.confirm_flash.setChecked(False)
        self._execute("Nettoyage éclair")

    def _on_done(self, report) -> None:
        self.main.log(report.summary())
        freed = format_size(report.disk_freed + report.trashed)
        QSettings().setValue("cleaner/last", f"{datetime.now():%d/%m à %H:%M}|{freed}")
        self._reset()
        if report.count("done"):
            self.main.activity.add(activity.CLEAN, f"{freed} libérés", plural(report.count("done"), "élément", "nettoyé"))
        skipped = report.count("skipped")
        self.main.toast(f"{report.title} terminé : {freed} libérés"
                        + (f", {skipped} fichier(s) verrouillé(s) laissé(s) en place." if skipped else "."))
