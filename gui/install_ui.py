"""Fenêtres d'installation (premier lancement) et de désinstallation."""
from __future__ import annotations

import os
import sys
from pathlib import Path

from PySide6.QtCore import QSettings
from PySide6.QtWidgets import QCheckBox, QDialog, QHBoxLayout, QVBoxLayout

from core import installer, launches, network, updater, usb
from core.config import FROZEN
from core.version import TAG, VERSION_LABEL

from . import theme
from .common import Worker
from .widgets import button, confirm, confirm_with_option, label, notice, set_prop

ASK_KEY = "install/ask"


def should_offer() -> bool:
    return FROZEN and not installer.is_installed() and QSettings().value(ASK_KEY, True, type=bool)


def _installed_is_newer() -> bool:
    """La version déjà installée est-elle au moins aussi récente que celle-ci ?"""
    installed = updater.parse_version(installer.installed_version().replace(" ", "-"))
    return installed is not None and installed >= updater.parse_version(TAG)


class InstallDialog(QDialog):
    def __init__(self, main):
        super().__init__(main)
        self.main = main
        self._worker: Worker | None = None
        self._result = None
        self.newer = _installed_is_newer()
        current = installer.installed_version()
        self.setWindowTitle("Installer Lympha")
        self.setModal(True)
        self.setMinimumWidth(500)
        layout = QVBoxLayout(self)
        layout.setContentsMargins(24, 22, 24, 20)
        layout.setSpacing(12)
        if self.newer:
            title, text = "Lympha est déjà installé", (
                f"La version {current} est installée sur ce PC. Ouvre-la plutôt que cette copie ({VERSION_LABEL}).")
        elif current:
            title, text = "Mettre à jour Lympha", (
                f"La version {current} est installée sur ce PC. Elle sera remplacée par la {VERSION_LABEL}. "
                "Tes règles et réglages sont conservés.")
        else:
            title, text = "Installer Lympha sur ce PC ?", (
                "Lympha sera rangé dans son propre dossier et ajouté au menu Démarrer, comme les autres applications. "
                "Les mises à jour ne laisseront plus de fichiers dans Téléchargements. "
                "Aucun droit administrateur n'est nécessaire.")
        layout.addWidget(label(title, "section"))
        layout.addWidget(label(text, "muted", wrap=True))
        self.desktop = QCheckBox("Créer un raccourci sur le Bureau")
        self.desktop.setChecked(True)
        self.discard = QCheckBox(f"Mettre ce fichier à la corbeille ensuite ({Path(sys.executable).name})")
        self.discard.setToolTip(sys.executable)
        self.discard.setChecked(True)
        self.never = QCheckBox("Ne plus me le demander")
        for box in (self.desktop, self.discard, self.never):
            layout.addWidget(box)
        self.desktop.setVisible(not self.newer)  # une fois dans la fenêtre, sinon la case s'ouvre à part
        self.status = label("", "small", wrap=True)
        self.status.hide()
        layout.addWidget(self.status)
        row = QHBoxLayout()
        row.addStretch(1)
        self.btn_later = button("Utiliser sans installer")
        self.btn_go = button("Ouvrir la version installée" if self.newer else "Installer", "primary")
        self.btn_later.clicked.connect(self.reject)
        self.btn_go.clicked.connect(self._go)
        self.btn_go.setDefault(True)
        row.addWidget(self.btn_later)
        row.addWidget(self.btn_go)
        layout.addLayout(row)
        theme.set_titlebar_theme(self)

    def _go(self) -> None:
        if self.main.is_busy() or self.main.updates.working:
            self._say("Attends la fin de l'opération en cours.", "warn")
            return
        if self.newer:
            self._finish()
            return
        self._say("Installation…")
        for w in (self.btn_go, self.btn_later, self.desktop, self.discard, self.never):
            w.setEnabled(False)
        self._worker = Worker(installer.install, (self.desktop.isChecked(),), {}, self)
        self._worker.message.connect(self.main.log)
        self._worker.succeeded.connect(self._succeeded)
        self._worker.failed.connect(self._failed)
        self._worker.finished.connect(self._done)
        self._worker.start()

    def _succeeded(self, _path) -> None:
        self._result = ""

    def _failed(self, details: str) -> None:
        self._result = details.split("\n\n", 1)[0]

    def _done(self) -> None:
        self._worker = None
        if self._result == "":
            self._finish()
            return
        self.main.log(f"⚠ Installation : {self._result}")
        self._say(self._result or "L'installation s'est arrêtée sans résultat.", "danger")
        for w in (self.btn_go, self.btn_later, self.desktop, self.discard, self.never):
            w.setEnabled(True)

    def _finish(self) -> None:
        try:
            installer.launch_installed(Path(sys.executable) if self.discard.isChecked() else None)
        except OSError:
            self._say("Lympha est installé. Ouvre-le depuis le menu Démarrer.", "success")
            self.btn_later.setEnabled(True)
            return
        self.accept()
        self.main.quit()

    def _say(self, text: str, tone: str = "") -> None:
        self.status.setText(text)
        set_prop(self.status, "tone", tone)
        self.status.show()

    def reject(self) -> None:
        if self._worker:
            return
        if self.never.isChecked():
            QSettings().setValue(ASK_KEY, False)
        super().reject()


def run_uninstall() -> int:
    """Appelé par Windows (Paramètres › Applications installées › Désinstaller)."""
    if not installer.is_installed():
        notice(None, "Désinstallation impossible", "Cette copie de Lympha n'est pas celle qui est installée.")
        return 1
    if not installer.quit_installed():
        notice(None, "Lympha est ouvert", "Ferme Lympha, puis relance la désinstallation.")
        return 1
    accepted, remove_data = confirm_with_option(
        None, "Désinstaller Lympha ?", "Le programme et ses raccourcis seront retirés. Sans cocher la case, tes règles, "
        "ton journal et la quarantaine restent sur ce PC.", None, "Désinstaller", True,
        "Mettre aussi à la corbeille mes règles, mon journal et la quarantaine")
    if not accepted:
        return 1
    problems = installer.uninstall(remove_data)
    if usb.is_locked() and confirm(
            None, "Le verrou USB est encore actif", "Sans Lympha, les clés USB resteraient bloquées sur ce PC. "
            "Windows va demander l'accord administrateur pour le retirer.", None, "Retirer le verrou",
            cancel_text="Garder le verrou"):
        usb.unlock()
    if network.blocked() and confirm(
            None, "Des programmes sont encore privés d'Internet", "Sans Lympha, ces blocages resteraient dans le pare-feu de "
            "Windows. Windows va demander l'accord administrateur pour les retirer.",
            [os.path.basename(p) for p in network.blocked().values()], "Retirer les blocages",
            cancel_text="Garder les blocages"):
        network.unblock_all()
    if launches.last_result() == "ok" and launches.state() in (launches.ON, launches.LOCKED) and confirm(
            None, "Sysmon enregistre encore les lancements", "Il a été activé par Lympha et continuerait sans lui. "
            "Windows va demander l'accord administrateur pour le retirer.", None, "Retirer Sysmon",
            cancel_text="Garder Sysmon"):
        launches.disable()
    if remove_data:
        from .app import OLD_SETTINGS
        QSettings().clear()
        for names in OLD_SETTINGS:
            QSettings(*names).clear()
    if problems:
        notice(None, "Désinstallation presque terminée", "À retirer à la main :\n" + "\n".join(problems))
    return 0
