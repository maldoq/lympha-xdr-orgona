"""Icône près de l'horloge : garder Lympha disponible sans sa fenêtre, et le lancer discrètement avec Windows."""
from __future__ import annotations

from PySide6.QtCore import QObject, QSettings, QTimer, Signal
from PySide6.QtWidgets import QApplication, QMenu, QSystemTrayIcon

from core import installer, instance

KEEP_KEY, TOLD_KEY = "tray/keep", "tray/told"


class Tray(QObject):
    changed = Signal()

    def __init__(self, main):
        super().__init__(main)
        self.main = main
        self.available = QSystemTrayIcon.isSystemTrayAvailable()
        self.icon = QSystemTrayIcon(QApplication.windowIcon(), self)
        self.icon.setToolTip("Lympha")
        self.menu = QMenu()
        self.menu.setDefaultAction(self.menu.addAction("Ouvrir Lympha", main.show_window))
        self.menu.addSeparator()
        self.act_ask = self.menu.addAction("Me demander pour les applications fermées")
        self.act_start = self.menu.addAction("Lancer avec Windows")
        for action in (self.act_ask, self.act_start):
            action.setCheckable(True)
        self.act_ask.triggered.connect(self._set_ask)
        self.act_start.triggered.connect(self.set_autostart)
        self.menu.addSeparator()
        self.menu.addAction("Quitter Lympha", main.quit)
        self.menu.aboutToShow.connect(self._refresh)
        self.icon.setContextMenu(self.menu)
        self.icon.activated.connect(self._activated)
        self.icon.messageClicked.connect(self._message_clicked)
        self._on_click = None
        if self.available:
            self.icon.show()

    def _activated(self, reason) -> None:
        if reason in (QSystemTrayIcon.ActivationReason.Trigger, QSystemTrayIcon.ActivationReason.DoubleClick):
            self.main.show_window()

    def _refresh(self) -> None:
        self.act_ask.setChecked(self.main.background.asking())
        self.act_start.setChecked(self.autostart())
        self.act_start.setEnabled(self.can_autostart())

    def _set_ask(self, on: bool) -> None:
        self.main.background.set_ask(on)
        self.changed.emit()

    # ------------------------------------------------------------------
    def keeps(self) -> bool:
        return self.available and QSettings().value(KEEP_KEY, True, type=bool)

    def set_keep(self, on: bool) -> None:
        QSettings().setValue(KEEP_KEY, on)

    def tell_once(self) -> None:
        """La première fois que la fenêtre se cache, dire où elle est passée."""
        if not QSettings().value(TOLD_KEY, False, type=bool):
            QSettings().setValue(TOLD_KEY, True)
            self.message("Lympha reste ouvert ici. Clique sur l'icône pour revenir, ou clic droit › Quitter.")

    def message(self, text: str) -> None:
        self._on_click = None
        self.icon.showMessage("Lympha", text, QApplication.windowIcon(), 6000)

    def alert(self, title: str, text: str, grave: bool | None, on_click) -> None:
        """Notification Windows d'une alerte. ``on_click`` ouvre la page où décider."""
        icons = QSystemTrayIcon.MessageIcon
        kind = icons.Information if grave is None else icons.Critical if grave else icons.Warning
        self._on_click = on_click
        # Windows coupe les textes trop longs : 63 caractères pour le titre, 255 pour le message.
        self.icon.showMessage(_cut(title, 63), _cut(text, 255), kind, 15000)

    def _message_clicked(self) -> None:
        action, self._on_click = self._on_click, None
        self.main.show_window()
        if action:
            action()

    def hide(self) -> None:
        self.icon.hide()

    # ------------------------------------------------------------------
    @staticmethod
    def can_autostart() -> bool:
        return installer.is_installed()

    def autostart(self) -> bool:
        return self.can_autostart() and installer.autostart_enabled()

    def set_autostart(self, on: bool) -> None:
        try:
            installer.set_autostart(on)
            self.main.log(f"Lympha {'se lancera discrètement' if on else 'ne se lancera plus'} avec Windows.")
        except OSError as exc:
            self.main.log(f"⚠ Lancement avec Windows : modification impossible ({exc}).")
            self.main.toast("Windows a refusé de modifier ce réglage.")
        self.changed.emit()


def _cut(text: str, size: int) -> str:
    return text if len(text) <= size else text[:size - 1] + "…"


class InstanceSignals(QObject):
    """Branche core.instance sur la fenêtre."""

    def __init__(self, main, owned: instance.Instance):
        super().__init__(main)
        self.main, self.owned = main, owned
        self._timer = QTimer(self, interval=300, timeout=self._poll)
        if owned.handles:
            self._timer.start()

    def _poll(self) -> None:
        if self.owned.received(instance.QUIT):
            self.main.quit()
        elif self.owned.received(instance.SHOW):
            self.main.show_window()

    def release(self) -> None:
        self._timer.stop()
        self.owned.release()

    def resume(self) -> None:
        if not self.owned.handles and self.owned.acquire():
            self._timer.start()
