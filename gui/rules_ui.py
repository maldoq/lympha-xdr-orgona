"""Configuration du rangement sans toucher au fichier : règles, dossiers analysés, fichiers ignorés."""
from __future__ import annotations

import copy
import os

from PySide6.QtCore import Qt
from PySide6.QtWidgets import (
    QAbstractItemView,
    QCheckBox,
    QComboBox,
    QDialog,
    QFileDialog,
    QFrame,
    QHBoxLayout,
    QLabel,
    QLineEdit,
    QPlainTextEdit,
    QScrollArea,
    QSpinBox,
    QStackedWidget,
    QTableWidgetItem,
    QVBoxLayout,
    QWidget,
)

from core import rules_editor as editor
from core.config import load_config
from core.utils import ConfigError, known_folders, path_key, resolve_path

from . import theme
from .common import make_table
from .widgets import Card, SegmentedControl, Switch, button, confirm, label, set_prop

NAME_MODES = [(editor.ANY, "Peu importe le nom"), (editor.WORDS, "Le nom contient le mot"),
              (editor.START, "Le nom commence par"), (editor.END, "Le nom se termine par")]
TAILS = [("", "Aucun sous-dossier"), ("{annee}", "Un sous-dossier par année"),
         ("{annee}\\{mois}", "Un sous-dossier par année, puis par mois")]
MAP_TITLES = {"cours": "Cours", "org": "Organisations", "personne": "Personnes", "categorie": "Catégories",
              "type": "Types de document", "cycle": "Cycles"}


def open_rules(main) -> None:
    if main.is_busy():
        main.toast("Attends la fin de l'opération en cours.")
        return
    try:
        organizer = load_config()["organizer"]
    except ConfigError as exc:
        if confirm(main, "Configuration illisible", f"{exc}\n\nCorrige le fichier, puis clique sur "
                   "« Recharger la config ».", confirm_text="Ouvrir le fichier"):
            main.open_config_file()
        return
    if RulesDialog(main, organizer).exec() == QDialog.DialogCode.Accepted:
        main.reload_config(message="Configuration du rangement enregistrée.")


def _plain(text: str = "", role: str | None = None, wrap: bool = False) -> QLabel:
    """Texte venant de l'utilisateur : jamais interprété comme du HTML."""
    lbl = label(text, role, wrap)
    lbl.setTextFormat(Qt.TextFormat.PlainText)
    return lbl


def _button(text: str, variant: str | None = None, glyph: str | None = None, tooltip: str = ""):
    """Bouton qui ne se déclenche pas quand on appuie sur Entrée dans un champ."""
    btn = button(text, variant, glyph, tooltip)
    btn.setAutoDefault(False)
    if not text:
        btn.setAccessibleName(tooltip)
        btn.setFixedWidth(36)
    return btn


def _scroll(content: QWidget) -> QScrollArea:
    area = QScrollArea()
    area.setWidgetResizable(True)
    area.setFrameShape(QFrame.Shape.NoFrame)
    area.setHorizontalScrollBarPolicy(Qt.ScrollBarPolicy.ScrollBarAlwaysOff)
    area.setWidget(content)
    return area


def _clear(layout) -> None:
    while layout.count():
        item = layout.takeAt(0)
        if item.widget():
            item.widget().hide()
            item.widget().deleteLater()


def _pick_folder(parent, start: str) -> str:
    while start and not os.path.isdir(start) and os.path.dirname(start) != start:
        start = os.path.dirname(start)
    path = QFileDialog.getExistingDirectory(parent, "Choisir un dossier", start)
    return os.path.normpath(path) if path else ""


class RuleDialog(QDialog):
    """Une règle : quels fichiers, depuis où, et où les ranger."""

    def __init__(self, parent, rule: dict | None, sources: list[dict]):
        super().__init__(parent)
        self.rule = copy.deepcopy(rule or {})
        self.setWindowTitle("Modifier la règle" if rule else "Nouvelle règle")
        self.setModal(True)
        self.resize(660, 640)
        outer = QVBoxLayout(self)
        outer.setContentsMargins(24, 22, 24, 20)
        outer.setSpacing(12)
        content = QWidget()
        form = QVBoxLayout(content)
        form.setContentsMargins(0, 0, 10, 0)
        form.setSpacing(8)
        outer.addWidget(_scroll(content), 1)

        form.addWidget(label("Nom de la règle", "section"))
        self.name = QLineEdit(self.rule.get("name", ""), placeholderText="Par exemple : Factures")
        form.addWidget(self.name)

        # --- Quels fichiers
        form.addSpacing(8)
        form.addWidget(label("Quels fichiers ?", "section"))
        chips = QHBoxLayout()
        chips.setSpacing(6)
        self.kind_chips = {}
        for kind in editor.KINDS:
            chip = _button(kind, "chip")
            chip.setCheckable(True)
            chip.clicked.connect(lambda checked, k=kind: self._toggle_kind(k, checked))
            self.kind_chips[kind] = chip
            chips.addWidget(chip)
        chips.addStretch(1)
        form.addLayout(chips)
        self.extensions = QLineEdit(", ".join(e.lstrip(".") for e in self.rule.get("extensions", [])),
                                    placeholderText="Tous les types, ou une liste : pdf, docx")
        self.extensions.textChanged.connect(self._refresh_chips)
        form.addWidget(self.extensions)
        row = QHBoxLayout()
        self.mode = QComboBox()
        for key, text in NAME_MODES:
            self.mode.addItem(text, key)
        mode, words = editor.read_condition(self.rule)
        if mode == editor.CONTAINS:
            self.mode.addItem("Le nom contient le texte", editor.CONTAINS)
        if mode == editor.CUSTOM:
            self.mode.addItem("Le nom suit un modèle", editor.CUSTOM)
        self.mode.setCurrentIndex(self.mode.findData(mode))
        self.words = QLineEdit(", ".join(words), placeholderText="Par exemple : facture, reçu")
        self.words.setToolTip("Sépare plusieurs possibilités par des virgules")
        row.addWidget(self.mode)
        row.addWidget(self.words, 1)
        form.addLayout(row)
        model = editor.describe_pattern(self.rule.get("pattern", "")) if mode == editor.CUSTOM else ""
        self.model_note = _plain((f"Forme attendue : {model}\n" if model else "") + "Ce modèle est défini dans le fichier de configuration. Tu peux changer ici le "
                                 "dossier et les noms utilisés.", "small", wrap=True)
        form.addWidget(self.model_note)
        self.mode.currentIndexChanged.connect(self._refresh_mode)

        # --- Depuis où
        form.addSpacing(8)
        form.addWidget(label("Depuis quels dossiers ?", "section"))
        self.source_boxes = []
        chosen = self.rule.get("sources") or []
        for source in sources:
            box = QCheckBox(source["name"].replace("&", "&&"))
            box.setToolTip(source["path"])
            box.setChecked(not chosen or source["name"] in chosen)
            self.source_boxes.append((source["name"], box))
            form.addWidget(box)
        self._initial_sources = self._checked_sources()

        # --- Vers où
        form.addSpacing(8)
        form.addWidget(label("Où les ranger ?", "section"))
        try:
            self.folder, tail = editor.split_destination(self.rule.get("destination", ""))
        except ConfigError:
            self.folder, tail = "", ""
        row = QHBoxLayout()
        self.folder_label = _plain("", "rowValue", wrap=True)
        row.addWidget(self.folder_label, 1)
        pick = _button("Choisir un dossier…", glyph=theme.Glyph.FOLDER)
        pick.clicked.connect(self._pick)
        row.addWidget(pick)
        form.addLayout(row)
        self.tail = QComboBox()
        if tail not in [t for t, _text in TAILS]:
            self.tail.addItem("Selon le nom : " + editor.friendly_path(tail), tail)
        for value, text in TAILS:
            self.tail.addItem(text, value)
        self.tail.setCurrentIndex(self.tail.findData(tail))
        self.tail.setSizeAdjustPolicy(QComboBox.SizeAdjustPolicy.AdjustToMinimumContentsLengthWithIcon)
        form.addWidget(self.tail)
        self.rename = None
        if self.rule.get("rename"):
            form.addWidget(label("Nouveau nom du fichier", "caption"))
            self.rename = QLineEdit(self.rule["rename"])
            form.addWidget(self.rename)

        self._build_maps(form)
        form.addStretch(1)

        self.error = _plain("", "small", wrap=True)
        set_prop(self.error, "tone", "danger")
        self.error.hide()
        outer.addWidget(self.error)
        row = QHBoxLayout()
        row.addStretch(1)
        cancel = _button("Annuler")
        cancel.clicked.connect(self.reject)
        ok = button("Valider", "primary")
        ok.clicked.connect(self._validate)
        ok.setDefault(True)
        row.addWidget(cancel)
        row.addWidget(ok)
        outer.addLayout(row)
        self._refresh_chips()
        self._refresh_mode()
        self._refresh_folder()
        theme.set_titlebar_theme(self)

    # --- Table « code → nom du dossier » -------------------------------
    def _build_maps(self, form) -> None:
        self.tables = {}
        maps = self.rule.get("map", {})
        self.map_box = QWidget()
        form.addWidget(self.map_box)
        if not maps:
            return
        box = QVBoxLayout(self.map_box)
        box.setContentsMargins(0, 8, 0, 0)
        box.setSpacing(8)
        order = [v for v in MAP_TITLES if v in maps] + [v for v in maps if v not in MAP_TITLES]
        box.addWidget(label("Noms des dossiers", "section"))
        box.addWidget(label("Le code écrit dans le nom du fichier devient ce nom de dossier. "
                            "Un code absent de la liste est utilisé tel quel.", "small", wrap=True))
        stack = QStackedWidget()
        for var in order:
            table = make_table(["Code dans le nom", "Nom du dossier"], sortable=False)
            table.setEditTriggers(QAbstractItemView.EditTrigger.AllEditTriggers)
            table.setColumnWidth(0, 190)
            table.setMinimumHeight(190)
            for code, name in maps[var].items():
                self._add_code(table, code, str(name))
            self.tables[var] = table
            stack.addWidget(table)
        if len(order) > 1:
            tabs = SegmentedControl([MAP_TITLES.get(v, v) for v in order])
            for tab in tabs.buttons:
                tab.setAutoDefault(False)
            tabs.changed.connect(stack.setCurrentIndex)
            box.addWidget(tabs)
        box.addWidget(stack)
        row = QHBoxLayout()
        add = _button("Ajouter une ligne", glyph=theme.Glyph.ADD)
        add.clicked.connect(lambda: self._new_code(stack.currentWidget()))
        remove = _button("Retirer la ligne", "ghost", glyph=theme.Glyph.DELETE)
        remove.clicked.connect(lambda: stack.currentWidget().removeRow(stack.currentWidget().currentRow()))
        row.addWidget(add)
        row.addWidget(remove)
        row.addStretch(1)
        box.addLayout(row)

    @staticmethod
    def _add_code(table, code: str, name: str) -> None:
        row = table.rowCount()
        table.insertRow(row)
        table.setItem(row, 0, QTableWidgetItem(code))
        table.setItem(row, 1, QTableWidgetItem(name))

    def _new_code(self, table) -> None:
        self._add_code(table, "", "")
        table.setCurrentCell(table.rowCount() - 1, 0)
        table.setFocus()
        table.editItem(table.item(table.rowCount() - 1, 0))

    # ------------------------------------------------------------------
    def _toggle_kind(self, kind: str, checked: bool) -> None:
        current = editor.split_extensions(self.extensions.text())
        group = editor.KINDS[kind]
        current = [e for e in current if e not in group] + (list(group) if checked else [])
        self.extensions.setText(", ".join(current))
        self._refresh_chips()

    def _refresh_chips(self) -> None:
        current = set(editor.split_extensions(self.extensions.text()))
        for kind, chip in self.kind_chips.items():
            chip.setChecked(set(editor.KINDS[kind]) <= current)

    def _refresh_mode(self) -> None:
        mode = self.mode.currentData()
        self.words.setVisible(mode not in (editor.ANY, editor.CUSTOM))
        self.model_note.setVisible(mode == editor.CUSTOM)
        self.map_box.setVisible(mode == editor.CUSTOM and bool(self.tables))

    def _refresh_folder(self) -> None:
        self.folder_label.setText(editor.friendly_path(self.folder) if self.folder else "Aucun dossier choisi")
        self.folder_label.setToolTip(editor.folder_path(self.folder) if self.folder else "")

    def _pick(self) -> None:
        start = editor.folder_path(self.folder) if self.folder else known_folders()["Documents"]
        path = _pick_folder(self, start)
        if path:
            self.folder = editor.to_template(path)
            self._refresh_folder()

    def _checked_sources(self) -> list[str]:
        return [name for name, box in self.source_boxes if box.isChecked()]

    def result_rule(self) -> dict:
        """Règle décrite par le formulaire ; les champs inconnus de l'interface sont conservés."""
        rule = copy.deepcopy(self.rule)
        rule["name"] = self.name.text().strip()
        mode, words = self.mode.currentData(), editor.split_words(self.words.text())
        if mode != editor.CUSTOM:
            rule.pop("pattern", None)
            rule.pop("keywords", None)
            if mode != editor.ANY and not words:
                raise ConfigError("Écris le texte à chercher dans le nom du fichier.")
            if mode == editor.WORDS:
                rule["keywords"] = words
            elif mode != editor.ANY:
                rule["pattern"] = editor.build_pattern(mode, words)
        extensions = editor.split_extensions(self.extensions.text())
        if extensions:
            rule["extensions"] = extensions
        else:
            rule.pop("extensions", None)
        checked = self._checked_sources()
        if checked != self._initial_sources or "name" not in self.rule:
            if not checked:
                raise ConfigError("Coche au moins un dossier de départ.")
            if len(checked) == len(self.source_boxes):
                rule.pop("sources", None)  # tous, y compris ceux ajoutés plus tard
            else:
                rule["sources"] = checked
        if not self.folder:
            raise ConfigError("Choisis le dossier où ranger les fichiers.")
        rule["destination"] = editor.join_destination(self.folder, self.tail.currentData())
        if self.rename is not None:
            rule["rename"] = self.rename.text().strip()
            if not rule["rename"]:
                del rule["rename"]
        if mode != editor.CUSTOM:
            rule.pop("map", None)
        else:
            for var, table in self.tables.items():
                rule["map"][var] = self._read_table(table)
        editor.check_rule(rule)
        return rule

    @staticmethod
    def _read_table(table) -> dict[str, str]:
        result, seen = {}, set()
        for row in range(table.rowCount()):
            code, name = (table.item(row, col).text().strip() if table.item(row, col) else "" for col in (0, 1))
            if not code and not name:
                continue
            if code.lower() in seen:
                raise ConfigError(f"Le code « {code} » est présent deux fois.")
            seen.add(code.lower())
            result[code] = name
        return result

    def _validate(self) -> None:
        self.setFocus()  # termine la saisie en cours dans la table
        try:
            self.rule = self.result_rule()
        except ConfigError as exc:
            self.error.setText(str(exc))
            self.error.show()
            return
        self.accept()


class RulesDialog(QDialog):
    def __init__(self, main, organizer: dict):
        super().__init__(main)
        self.main = main
        self.original = organizer
        self.draft = copy.deepcopy(organizer)
        self.draft.setdefault("rule", [])
        self.draft.setdefault("source", [])
        self._baseline = copy.deepcopy(self.draft)
        self.setWindowTitle("Configurer le rangement")
        self.setModal(True)
        self.resize(900, 660)
        self.setMinimumSize(760, 560)
        layout = QVBoxLayout(self)
        layout.setContentsMargins(24, 22, 24, 20)
        layout.setSpacing(12)
        layout.addWidget(label("Configurer le rangement", "section"))
        self.tabs = SegmentedControl(["Règles", "Dossiers analysés", "Fichiers ignorés"])
        for tab in self.tabs.buttons:
            tab.setAutoDefault(False)
        layout.addWidget(self.tabs)
        self.stack = QStackedWidget()
        self.stack.addWidget(self._build_rules_tab())
        self.stack.addWidget(self._build_sources_tab())
        self.stack.addWidget(self._build_ignore_tab())
        self.tabs.changed.connect(self._change_tab)
        layout.addWidget(self.stack, 1)

        self.error = _plain("", "small", wrap=True)
        set_prop(self.error, "tone", "danger")
        self.error.hide()
        layout.addWidget(self.error)
        footer = QHBoxLayout()
        footer.setSpacing(8)
        open_file = _button("Ouvrir le fichier", "ghost", tooltip="Pour les utilisateurs avancés : toute la "
                            "configuration de Lympha, nettoyage et mémoire compris")
        open_file.clicked.connect(self._open_file)
        restore = _button("Règles d'origine", "ghost", glyph=theme.Glyph.UNDO,
                          tooltip="Reprendre les règles fournies avec Lympha")
        restore.clicked.connect(self._restore)
        cancel = _button("Annuler")
        cancel.clicked.connect(self.reject)
        self.btn_save = _button("Enregistrer", "primary")
        self.btn_save.clicked.connect(self._save)
        footer.addWidget(open_file)
        footer.addWidget(restore)
        footer.addStretch(1)
        footer.addWidget(cancel)
        footer.addWidget(self.btn_save)
        layout.addLayout(footer)
        self._refresh_all()
        theme.set_titlebar_theme(self)

    # --- Onglet Règles ------------------------------------------------
    def _build_rules_tab(self) -> QWidget:
        tab = QWidget()
        layout = QVBoxLayout(tab)
        layout.setContentsMargins(0, 0, 0, 0)
        layout.setSpacing(10)
        top = QHBoxLayout()
        top.addWidget(label("Pour chaque fichier, Lympha applique la première règle qui convient, de haut en bas. "
                            "Un fichier sans règle reste en place.", "muted", wrap=True), 1)
        add = _button("Nouvelle règle", "primary", glyph=theme.Glyph.ADD)
        add.clicked.connect(lambda: self._edit_rule(None))
        top.addWidget(add)
        layout.addLayout(top)
        content = QWidget()
        self.rules_list = QVBoxLayout(content)
        self.rules_list.setContentsMargins(0, 0, 8, 0)
        self.rules_list.setSpacing(8)
        self.rules_list.setAlignment(Qt.AlignmentFlag.AlignTop)
        layout.addWidget(_scroll(content), 1)

        card = Card(margins=(14, 10, 14, 10))
        row = QHBoxLayout()
        row.addWidget(label("Essayer", "rowTitle"))
        self.try_name = QLineEdit(placeholderText="Écris un nom de fichier, par exemple photo.jpg")
        self.try_source = QComboBox()
        self.try_name.textChanged.connect(self._refresh_try)
        self.try_source.currentIndexChanged.connect(self._refresh_try)
        row.addWidget(self.try_name, 1)
        row.addWidget(label("dans", "muted"))
        row.addWidget(self.try_source)
        card.layout_.addLayout(row)
        self.try_result = _plain("", "small", wrap=True)
        card.layout_.addWidget(self.try_result)
        layout.addWidget(card)
        return tab

    def _refresh_rules(self) -> None:
        _clear(self.rules_list)
        rules = self.draft["rule"]
        if not rules:
            self.rules_list.addWidget(label("Aucune règle : rien ne sera rangé. Clique sur « Nouvelle règle ».",
                                            "muted"))
        for i, rule in enumerate(rules):
            self.rules_list.addWidget(self._rule_row(i, rule, len(rules)))
        self._refresh_try()

    def _rule_row(self, i: int, rule: dict, total: int) -> QFrame:
        frame = QFrame()
        frame.setObjectName("row")
        row = QHBoxLayout(frame)
        row.setContentsMargins(14, 10, 10, 10)
        row.setSpacing(6)
        name = rule.get("name", f"Règle n°{i + 1}")
        switch = Switch()
        switch.set_silent(rule.get("enabled", True))
        switch.setToolTip("Activer ou mettre en pause cette règle")
        switch.setAccessibleName(f"Activer la règle {name}")
        switch.toggled.connect(lambda on: self._enable(rule, on, default=True))
        row.addWidget(switch)
        row.addSpacing(8)
        texts = QVBoxLayout()
        texts.setSpacing(2)
        texts.addWidget(_plain(name, "rowTitle", wrap=True))
        texts.addWidget(_plain(editor.describe(rule), "small", wrap=True))
        texts.addWidget(_plain("→ " + editor.friendly_path(rule["destination"]), "small", wrap=True))
        row.addLayout(texts, 1)
        for glyph, tip, slot, enabled in (
            (theme.Glyph.UP, "Monter", lambda: self._move(i, -1), i > 0),
            (theme.Glyph.DOWN, "Descendre", lambda: self._move(i, 1), i < total - 1),
            (theme.Glyph.EDIT, "Modifier", lambda: self._edit_rule(i), True),
            (theme.Glyph.DELETE, "Supprimer", lambda: self._delete_rule(i), True),
        ):
            btn = _button("", "ghost", glyph, tip)
            btn.setAccessibleName(f"{tip} la règle {name}")
            policy = btn.sizePolicy()
            policy.setRetainSizeWhenHidden(True)  # les boutons restent alignés d'une règle à l'autre
            btn.setSizePolicy(policy)
            btn.clicked.connect(slot)
            row.addWidget(btn)
            if not enabled:
                btn.hide()  # jamais setVisible(True) ici : sans parent, le bouton s'ouvrirait comme une fenêtre
        return frame

    def _enable(self, entry: dict, on: bool, default: bool) -> None:
        if on == default:
            entry.pop("enabled", None)
        else:
            entry["enabled"] = on
        self._refresh_try()

    def _move(self, i: int, step: int) -> None:
        rules = self.draft["rule"]
        rules[i], rules[i + step] = rules[i + step], rules[i]
        self._refresh_rules()

    def _edit_rule(self, i: int | None) -> None:
        if not self.draft["source"]:
            self._say("Ajoute d'abord un dossier à analyser, dans l'onglet « Dossiers analysés ».")
            return
        dialog = RuleDialog(self, None if i is None else self.draft["rule"][i], self.draft["source"])
        if dialog.exec() != QDialog.DialogCode.Accepted:
            return
        if i is None:
            self.draft["rule"].insert(editor.new_rule_index(self.draft["rule"]), dialog.rule)
        else:
            self.draft["rule"][i] = dialog.rule
        self._refresh_rules()

    def _delete_rule(self, i: int) -> None:
        if confirm(self, "Supprimer cette règle ?", f"« {self.draft['rule'][i].get('name', '')} » ne sera plus "
                   "appliquée. Les fichiers déjà rangés ne bougent pas.", confirm_text="Supprimer", danger=True):
            del self.draft["rule"][i]
            self._refresh_rules()

    def _refresh_try(self) -> None:
        source = self.try_source.currentData()
        tone, text = "", "Le résultat s'affiche ici, sans toucher à aucun fichier."
        if self.try_name.text().strip() and source is not None:
            try:
                state, rule, target = editor.try_name(self.draft, self.draft["source"][source], self.try_name.text())
            except ConfigError as exc:
                tone, text = "danger", str(exc)
            else:
                tone, text = {
                    "move": ("success", f"Règle « {rule} » → {editor.friendly_path(editor.to_template(target))}"),
                    "place": ("success", "Déjà à la bonne place : il ne bouge pas."),
                    "ignored": ("warn", "Ignoré : ce nom fait partie des fichiers à ne jamais toucher."),
                    "none": ("warn", "Aucune règle ne convient : il reste en place."),
                }[state]
        self.try_result.setText(text)
        set_prop(self.try_result, "tone", tone)

    # --- Onglet Dossiers ----------------------------------------------
    def _build_sources_tab(self) -> QWidget:
        tab = QWidget()
        layout = QVBoxLayout(tab)
        layout.setContentsMargins(0, 0, 0, 0)
        layout.setSpacing(10)
        top = QHBoxLayout()
        top.addWidget(label("Lympha regarde les fichiers posés directement dans ces dossiers, jamais dans leurs "
                            "sous-dossiers. L'interrupteur indique s'ils sont cochés au départ.", "muted", wrap=True), 1)
        add = _button("Ajouter un dossier…", "primary", glyph=theme.Glyph.ADD)
        add.clicked.connect(self._add_source)
        top.addWidget(add)
        layout.addLayout(top)
        content = QWidget()
        self.sources_list = QVBoxLayout(content)
        self.sources_list.setContentsMargins(0, 0, 8, 0)
        self.sources_list.setSpacing(8)
        self.sources_list.setAlignment(Qt.AlignmentFlag.AlignTop)
        layout.addWidget(_scroll(content), 1)
        return tab

    def _refresh_sources(self) -> None:
        _clear(self.sources_list)
        current = self.try_source.currentText()
        self.try_source.blockSignals(True)
        self.try_source.clear()
        for i, source in enumerate(self.draft["source"]):
            self.try_source.addItem(source["name"], i)
            frame = QFrame()
            frame.setObjectName("row")
            row = QHBoxLayout(frame)
            row.setContentsMargins(14, 10, 10, 10)
            switch = Switch()
            switch.set_silent(source.get("enabled", True))
            switch.setAccessibleName(f"Cocher {source['name']} au départ")
            switch.toggled.connect(lambda on, s=source: self._enable(s, on, default=True))
            row.addWidget(switch)
            row.addSpacing(8)
            texts = QVBoxLayout()
            texts.setSpacing(2)
            texts.addWidget(_plain(source["name"], "rowTitle", wrap=True))
            texts.addWidget(_plain(resolve_path(source["path"]), "small", wrap=True))
            row.addLayout(texts, 1)
            remove = _button("", "ghost", theme.Glyph.DELETE, "Ne plus analyser ce dossier")
            remove.clicked.connect(lambda _c=False, n=i: self._remove_source(n))
            row.addWidget(remove)
            self.sources_list.addWidget(frame)
        if not self.draft["source"]:
            self.sources_list.addWidget(label("Aucun dossier : ajoute celui que tu veux ranger.", "muted"))
        self.try_source.setCurrentIndex(max(0, self.try_source.findText(current)))
        self.try_source.blockSignals(False)
        self._refresh_try()

    def _add_source(self) -> None:
        path = _pick_folder(self, known_folders()["Home"])
        if path:
            self.add_source(path)

    def add_source(self, path: str) -> None:
        if editor.is_system_folder(path):
            self._say("Ce dossier est réservé à Windows ou aux programmes : choisis-en un autre.")
            return
        sources = self.draft["source"]
        if any(path_key(resolve_path(s["path"])) == path_key(path) for s in sources):
            self._say("Ce dossier est déjà dans la liste.")
            return
        template = editor.to_template(path, escape=False)
        base = name = editor.FOLDER_LABELS.get(template.strip("{}")) or os.path.basename(path) or path
        # Un nom encore cité par une règle rattacherait ce dossier à cette règle sans que l'utilisateur le demande.
        taken = {s["name"] for s in sources} | {n for r in self.draft["rule"] for n in r.get("sources", [])}
        n = 2
        while name in taken:
            name, n = f"{base} ({n})", n + 1
        sources.append({"name": name, "path": template})
        self.error.hide()
        self._refresh_sources()

    def _remove_source(self, i: int) -> None:
        name = self.draft["source"][i]["name"]
        only = [r.get("name", "") for r in self.draft["rule"] if r.get("sources") == [name]]
        message = "Lympha n'analysera plus ce dossier. Son contenu ne bouge pas."
        if only:
            message += " Ces règles ne s'appliquaient qu'à lui et ne serviront plus :"
        if confirm(self, f"Retirer « {name} » ?", message, only or None, "Retirer"):
            del self.draft["source"][i]
            self._refresh_sources()

    # --- Onglet Fichiers ignorés --------------------------------------
    def _build_ignore_tab(self) -> QWidget:
        tab = QWidget()
        layout = QVBoxLayout(tab)
        layout.setContentsMargins(0, 0, 0, 0)
        layout.setSpacing(10)
        layout.addWidget(label("Fichiers à ne jamais toucher", "rowTitle"))
        layout.addWidget(label("Un nom par ligne. L'étoile remplace n'importe quel texte : « *.tmp » ignore tous les "
                               "fichiers .tmp, « brouillon* » tous ceux qui commencent par brouillon.",
                               "muted", wrap=True))
        self.ignore = QPlainTextEdit()
        self.ignore.setObjectName("patterns")
        self.ignore.setTabChangesFocus(True)
        layout.addWidget(self.ignore, 1)
        row = QHBoxLayout()
        row.addWidget(label("Laisser tranquilles les fichiers modifiés depuis moins de"))
        self.min_age = QSpinBox()
        self.min_age.setRange(0, 10080)
        self.min_age.setSuffix(" min")
        self.min_age.setMinimumWidth(100)
        row.addWidget(self.min_age)
        row.addStretch(1)
        layout.addLayout(row)
        layout.addWidget(label("Évite de déplacer un téléchargement ou un document en cours d'écriture.", "small"))
        return tab

    def _refresh_ignore(self) -> None:
        self.ignore.setPlainText("\n".join(self.draft.get("ignore", [])))
        self.min_age.setValue(round(float(self.draft.get("min_age_minutes", 2))))
        self._shown_age = self.min_age.value()

    def _read_ignore(self) -> None:
        lines = [line.strip() for line in self.ignore.toPlainText().splitlines()]
        patterns = list(dict.fromkeys(line for line in lines if line))
        if patterns != self.draft.get("ignore", []):
            self.draft["ignore"] = patterns
        if self.min_age.value() != self._shown_age:
            self.draft["min_age_minutes"] = self._shown_age = self.min_age.value()

    # ------------------------------------------------------------------
    def _change_tab(self, index: int) -> None:
        self._read_ignore()
        self._refresh_try()
        self.error.hide()
        self.stack.setCurrentIndex(index)

    def _refresh_all(self) -> None:
        self._refresh_ignore()
        self._refresh_sources()
        self._refresh_rules()

    def _say(self, text: str) -> None:
        self.error.setText(text)
        self.error.show()

    def _changed(self) -> bool:
        self._read_ignore()
        return self.draft != self._baseline

    def _restore(self) -> None:
        if confirm(self, "Reprendre les règles d'origine ?", "Tes règles, dossiers et fichiers ignorés sont remplacés "
                   "par ceux fournis avec Lympha. Rien n'est définitif tant que tu n'as pas cliqué sur « Enregistrer ».",
                   confirm_text="Reprendre"):
            self.draft = editor.default_organizer()
            self._refresh_all()

    def _open_file(self) -> None:
        if self._changed() and not self._confirm_discard():
            return
        super().reject()
        self.main.open_config_file()
        self.main.toast("Après avoir enregistré le fichier, clique sur « Recharger la config ».")

    def _save(self) -> None:
        if self._changed():
            try:
                editor.save_organizer(self.draft, self.original)
            except ConfigError as exc:
                self._say(str(exc))
                return
            self.accept()
        else:
            super().reject()

    def _confirm_discard(self) -> bool:
        return confirm(self, "Abandonner les modifications ?", "Elles ne sont pas encore enregistrées.",
                       confirm_text="Abandonner", danger=True, cancel_text="Continuer")

    def reject(self) -> None:
        if not self._changed() or self._confirm_discard():
            super().reject()
