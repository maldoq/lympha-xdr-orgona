"""Mises à jour côté interface : recherche quotidienne discrète et fenêtre « Mises à jour ». Rien ne s'installe sans clic."""
from __future__ import annotations

import time

from PySide6.QtCore import QObject, QSettings, QTimer, Signal
from PySide6.QtWidgets import QCheckBox, QDialog, QHBoxLayout, QPlainTextEdit, QProgressBar, QVBoxLayout

from core import installer, updater
from core.config import FROZEN
from core.utils import format_size, noop
from core.version import PROJECT_CODE, PROJECT_LABEL, VERSION_LABEL

from . import theme
from .common import Worker
from .widgets import button, label, set_prop

AUTO_KEY, LAST_KEY = "update/auto", "update/last_check"
DAY = 24 * 3600


def _download_and_start(update, progress=noop, log=noop) -> None:
    updater.start_install(update, updater.download(update, progress=progress, log=log), log=log)


class UpdateManager(QObject):
    """État des mises à jour, partagé entre la barre latérale et la fenêtre."""

    changed = Signal()
    progress = Signal(int)
    restarting = Signal()

    def __init__(self, main):
        super().__init__(main)
        self.main = main
        self.update: updater.Update | None = None
        self.text, self.tone = "", ""
        self._worker: Worker | None = None
        self._on_success = None
        self._result = None

    # ------------------------------------------------------------------
    @property
    def working(self) -> bool:
        return self._worker is not None

    def auto(self) -> bool:
        return QSettings().value(AUTO_KEY, True, type=bool)

    def start(self) -> None:
        """Au lancement : cherche une version si la dernière recherche date d'un jour."""
        last = float(QSettings().value(LAST_KEY, 0) or 0)
        if FROZEN and updater.configured() and self.auto() and not 0 <= time.time() - last < DAY:
            QTimer.singleShot(5000, lambda: self.check(silent=True))

    def shutdown(self) -> None:
        if self._worker:
            self._worker.wait(3000)

    def check(self, silent: bool = False) -> None:
        def found(update) -> None:
            QSettings().setValue(LAST_KEY, time.time())
            self.update = update
            if update:
                self._say(f"La version {update.label} est disponible ({format_size(update.size)}).", "success")
                if silent:
                    self.main.toast(f"Lympha {update.label} est disponible : clique sur « Mise à jour disponible ».")
            else:
                self._say("Lympha est à jour.", "success")

        self._run(updater.check, found, "Recherche d'une nouvelle version…")

    def install_update(self) -> None:
        if self.main.is_busy():
            self._say("Attends la fin de l'opération en cours.", "warn")
        elif self.update:
            self._run(_download_and_start, lambda _r: self._restart(),
                      "Téléchargement et vérification… Lympha redémarrera tout seul.", self.update)

    def _restart(self) -> None:
        self.restarting.emit()  # ferme la fenêtre modale, sinon l'application ne se terminerait pas
        QTimer.singleShot(0, self.main.quit)

    # ------------------------------------------------------------------
    def _run(self, fn, on_success, message: str, *args) -> None:
        if self._worker:
            return
        self._on_success, self._result = on_success, None
        worker = Worker(fn, args, {}, self)
        worker.progress.connect(self.progress)
        worker.message.connect(self.main.log)
        worker.succeeded.connect(self._succeeded)
        worker.failed.connect(self._failed)
        worker.finished.connect(self._finished)
        self._worker = worker
        self._say(message)
        worker.start()

    def _succeeded(self, result) -> None:
        self._result = ("ok", result)

    def _failed(self, details: str) -> None:
        message = details.split("\n\n", 1)[0]
        self._result = ("error", message)
        self.main.log(f"⚠ Mise à jour : {message}")

    def _finished(self) -> None:
        worker, self._worker = self._worker, None
        worker.deleteLater()
        status, payload = self._result or ("error", "L'opération s'est arrêtée sans résultat.")
        if status == "ok":
            self._on_success(payload)
        else:
            self._say(payload, "danger")
        self.changed.emit()

    def _say(self, text: str, tone: str = "") -> None:
        self.text, self.tone = text, tone
        self.changed.emit()


class UpdateDialog(QDialog):
    def __init__(self, parent, manager: UpdateManager):
        super().__init__(parent)
        self.manager = manager
        self.setWindowTitle("Mises à jour")
        self.setModal(True)
        self.setMinimumWidth(520)
        layout = QVBoxLayout(self)
        layout.setContentsMargins(24, 22, 24, 20)
        layout.setSpacing(12)
        layout.addWidget(label(f"Lympha {VERSION_LABEL}", "section"))
        layout.addWidget(label(f"Gestiona · {PROJECT_LABEL} ({PROJECT_CODE})", "small"))
        self.status = label("", "small", wrap=True)
        layout.addWidget(self.status)
        self.bar = QProgressBar()
        self.bar.setTextVisible(False)
        layout.addWidget(self.bar)
        self.notes = QPlainTextEdit(readOnly=True)  # texte brut : le contenu vient d'Internet
        self.notes.setFixedHeight(150)
        layout.addWidget(self.notes)
        self.auto = QCheckBox("Rechercher une nouvelle version une fois par jour")
        self.auto.setToolTip("Lympha interroge GitHub. Aucune information sur ton PC ou tes fichiers n'est envoyée.")
        self.auto.setChecked(manager.auto())
        self.auto.toggled.connect(lambda on: QSettings().setValue(AUTO_KEY, on))
        layout.addWidget(self.auto)

        buttons = QHBoxLayout()
        self.btn_here = button("Installer sur ce PC", "ghost",
                               tooltip="Range Lympha dans son propre dossier et crée ses raccourcis")
        self.btn_versions = button("Notes de version", "ghost")
        self.btn_check = button("Rechercher", glyph=theme.Glyph.REFRESH)
        self.btn_install = button("Installer et redémarrer", "primary")
        self.btn_close = button("Fermer")
        self.btn_here.clicked.connect(self._install_here)
        self.btn_versions.clicked.connect(self._show_versions)
        self.btn_check.clicked.connect(lambda: manager.check())
        self.btn_install.clicked.connect(manager.install_update)
        self.btn_close.clicked.connect(self.reject)
        buttons.addWidget(self.btn_here)
        buttons.addWidget(self.btn_versions)
        buttons.addStretch(1)
        for b in (self.btn_close, self.btn_check, self.btn_install):
            buttons.addWidget(b)
        layout.addLayout(buttons)

        manager.changed.connect(self._refresh)
        manager.restarting.connect(self.accept)
        manager.progress.connect(self.bar.setValue)
        self._refresh()
        theme.set_titlebar_theme(self)

    def _refresh(self) -> None:
        m = self.manager
        ready = updater.configured()
        default = ("Clique sur « Rechercher » pour savoir si une nouvelle version existe." if ready
                   else "Les mises à jour ne sont pas encore activées dans cette version.")
        self.status.setText(m.text or default)
        set_prop(self.status, "tone", m.tone)
        self.bar.setVisible(m.working)
        if not m.working:
            self.bar.setValue(0)
        self.notes.setVisible(bool(m.update and m.update.notes))
        if m.update:
            self.notes.setPlainText(m.update.notes)
        self.btn_here.setVisible(FROZEN and not installer.is_installed())
        self.btn_install.setVisible(bool(m.update) and FROZEN)
        self.btn_check.setVisible(ready)
        for b in (self.btn_here, self.btn_versions, self.btn_check, self.btn_install, self.btn_close):
            b.setEnabled(not m.working)
        self.adjustSize()

    def _show_versions(self) -> None:
        self.accept()
        self.manager.main.show_versions()

    def _install_here(self) -> None:
        self.accept()
        self.manager.main.offer_install()

    def reject(self) -> None:
        if not self.manager.working:  # ne pas fermer au milieu d'un remplacement
            super().reject()
