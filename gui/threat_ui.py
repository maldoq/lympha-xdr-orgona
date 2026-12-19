"""Alerte sur un programme suspect : surveillance des processus, fenêtre de décision, liste de confiance."""
from __future__ import annotations

import os
import threading

from PySide6.QtCore import QSettings, QThread, Qt, Signal
from PySide6.QtWidgets import QDialog, QHBoxLayout, QVBoxLayout

from core import memory
from core.threats import RISK_CRITICAL, RISK_DANGER, RISK_WARN, norm

from . import theme
from .widgets import Badge, Card, button, label

RISK_TEXT = {RISK_CRITICAL: "Alerte grave", RISK_DANGER: "Suspect", RISK_WARN: "À vérifier"}
RISK_TONE = {RISK_CRITICAL: "danger", RISK_DANGER: "danger", RISK_WARN: "warn"}


# ----------------------------------------------------------------------
# Confiance : liée au fichier exact (taille et date). S'il est remplacé, l'alerte revient.
# ----------------------------------------------------------------------
def _fingerprint(path: str) -> str:
    key = norm(path)
    try:
        st = os.stat(os.path.expandvars(path))
        return f"{key}|{st.st_size}|{st.st_mtime_ns}"
    except OSError:
        return f"{key}|absent"


def _trusted() -> list[str]:
    value = QSettings().value("threats/trusted", [])
    return [value] if isinstance(value, str) else list(value or [])


def is_trusted(path: str) -> bool:
    return bool(path) and _fingerprint(path) in _trusted()


def trust(path: str) -> None:
    QSettings().setValue("threats/trusted", sorted({*_trusted(), _fingerprint(path)}))


# ----------------------------------------------------------------------
class ThreatWatch(QThread):
    """Cherche un programme suspect parmi les processus, toutes les 20 s tant que Lympha est ouvert."""

    found = Signal(object)
    INTERVAL = 20

    def __init__(self, parent):
        super().__init__(parent)
        self._stop = threading.Event()

    def run(self) -> None:
        while True:
            try:
                self.found.emit(memory.running_threats())
            except Exception:  # noqa: BLE001 - un processus qui disparaît ne doit pas arrêter la surveillance
                pass
            if self._stop.wait(self.INTERVAL):
                return

    def shutdown(self) -> None:
        self._stop.set()
        self.wait(5000)


class ThreatDialog(QDialog):
    """Explique le danger et laisse choisir : retirer, faire confiance ou décider plus tard."""

    REMOVE, TRUST = 2, 3

    def __init__(self, parent, name: str, path: str, risk: int, reasons: list[str], running: bool,
                 publisher: str = "", can_remove: bool = True):
        super().__init__(parent)
        self.setWindowTitle("Alerte grave" if risk >= RISK_CRITICAL else "Programme à vérifier")
        self.setMinimumWidth(540)
        layout = QVBoxLayout(self)
        layout.setContentsMargins(24, 22, 24, 20)
        layout.setSpacing(10)
        layout.addWidget(Badge(RISK_TEXT.get(risk, "À vérifier"), RISK_TONE.get(risk, "warn")))
        layout.addWidget(self._plain(f"« {name} »", "section"))
        exists = bool(path) and os.path.exists(os.path.expandvars(path))
        if running:
            state = "Ce programme tourne en ce moment sur ton PC."
        elif exists:
            state = "Ce programme est inscrit au démarrage de Windows."
        else:
            state = "Cette entrée est encore au démarrage de Windows, mais son fichier est introuvable : elle ne lance rien."
        layout.addWidget(self._plain(state, "muted"))
        card = Card(margins=(14, 10, 14, 10), spacing=4)
        for reason in reasons:
            card.layout_.addWidget(self._plain(f"•  {reason}"))
        if path:
            card.layout_.addWidget(self._plain(path, "small"))
        if publisher:
            card.layout_.addWidget(self._plain(f"Éditeur déclaré (non vérifié) : {publisher}", "small"))
        layout.addWidget(card)
        if can_remove:
            if running:
                what = "« Supprimer » arrête le programme, le retire du démarrage et met son fichier en quarantaine."
            elif exists and risk >= RISK_DANGER:
                what = "« Supprimer » retire l'entrée du démarrage et met en quarantaine le fichier suspect."
            else:
                what = "« Supprimer » retire l'entrée du démarrage."
            layout.addWidget(self._plain(what + " C'est réversible.", "small"))
        layout.addWidget(self._plain("Lympha juge le nom, l'emplacement et la signature, pas le contenu du fichier. En cas de doute, "
                                     "lance une analyse hors connexion avec Microsoft Defender.", "small"))
        layout.addSpacing(6)
        row = QHBoxLayout()
        trust_btn = button("Faire confiance", "ghost", tooltip="Ne plus signaler ce fichier, tant qu'il ne change pas")
        trust_btn.clicked.connect(lambda: self.done(self.TRUST))
        row.addWidget(trust_btn)
        if not path:
            trust_btn.hide()
        row.addStretch(1)
        later = button("Plus tard")
        later.setDefault(True)
        later.clicked.connect(self.reject)
        row.addWidget(later)
        if can_remove:
            remove = button("Supprimer", "danger")
            remove.clicked.connect(lambda: self.done(self.REMOVE))
            row.addWidget(remove)
        layout.addLayout(row)
        theme.set_titlebar_theme(self)

    @staticmethod
    def _plain(text: str, role: str | None = None):
        widget = label(text, role, wrap=True)
        widget.setTextFormat(Qt.TextFormat.PlainText)
        return widget
