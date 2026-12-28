"""Fenêtre principale : barre latérale, pages, bandeau d'état, notifications et tâches en arrière-plan."""
from __future__ import annotations

import ctypes
import os
import subprocess
import sys

from PySide6.QtCore import QRectF, QSettings, Qt, QTimer
from PySide6.QtGui import QIcon, QPainter, QPixmap
from PySide6.QtSvg import QSvgRenderer
from PySide6.QtWidgets import (
    QApplication,
    QButtonGroup,
    QFrame,
    QHBoxLayout,
    QLabel,
    QMainWindow,
    QProgressBar,
    QSizePolicy,
    QStackedWidget,
    QVBoxLayout,
    QWidget,
)

from pathlib import Path

from core.config import FROZEN, PROJECT_ROOT, config_path, empty_config, load_config
from core import installer, instance, updater
from core.activity import Activity
from core.utils import ConfigError, is_admin
from core.version import PROJECT_CODE, PROJECT_LABEL, VERSION, VERSION_LABEL

from . import relief, theme
from .common import Worker
from .install_ui import InstallDialog, should_offer
from .page_activity import ActivityPage
from .page_cleaner import CleanerPage
from .page_home import HomePage
from .page_journal import JournalPage
from .page_machine import MachinePage
from .page_memory import MemoryPage
from .page_organizer import OrganizerPage
from .page_security import SecurityPage
from .page_settings import SettingsPage
from .page_upkeep import UpkeepPage
from .page_versions import VersionsPage
from .rules_ui import open_rules
from .tray import InstanceSignals, Tray
from .updates import UpdateDialog, UpdateManager
from .widgets import AlertBar, Badge, Toast, button, label, notice

# (nom, icône, page) des entrées de la barre latérale. Les autres pages s'ouvrent depuis l'une d'elles.
NAV = [
    ("Accueil", theme.Glyph.HOME, "home_page"),
    ("Protection", theme.Glyph.SHIELD, "security_page"),
    ("Entretien", theme.Glyph.CLEAN, "upkeep_page"),
    ("Rangement", theme.Glyph.FOLDER, "organizer_page"),
    ("Activité", theme.Glyph.JOURNAL, "activity_page"),
    ("Paramètres", theme.Glyph.SETTINGS, "settings_page"),
]


APP_NAME = "Lympha"
APP_ID = "Gestiona.Lympha"
# Anciens emplacements des préférences (organisation, application), du plus récent au plus ancien.
OLD_SETTINGS = (("Orgona", "Lympha"), ("objectif1", "objectif1"))


def create_app(argv=None) -> QApplication:
    # Sans identifiant propre, Windows regroupe la fenêtre sous l'icône de python.exe dans la barre des tâches.
    try:
        ctypes.windll.shell32.SetCurrentProcessExplicitAppUserModelID(APP_ID)
    except (OSError, AttributeError):
        pass
    app = QApplication(argv if argv is not None else sys.argv)
    app.setApplicationName(APP_NAME)
    app.setApplicationDisplayName(APP_NAME)
    app.setApplicationVersion(VERSION)
    app.setOrganizationName("Gestiona")
    app.setQuitOnLastWindowClosed(False)  # Lympha peut vivre près de l'horloge : voir MainWindow.quit
    app.setWindowIcon(QIcon(str(theme.ASSETS / "lympha.ico")))
    _migrate_settings()
    theme.apply(app, theme.preferred_mode())
    return app


def _migrate_settings() -> None:
    """Reprend les préférences enregistrées sous un ancien nom. L'original est gardé : si une mise à jour échoue,
    la version précédente retrouve ses réglages."""
    settings = QSettings()
    if settings.allKeys():
        return
    for organization, application in OLD_SETTINGS:
        old = QSettings(organization, application)
        old.setFallbacksEnabled(False)
        if old.allKeys():
            for key in old.allKeys():
                settings.setValue(key, old.value(key))
            return


def brand_pixmap(size: int) -> QPixmap:
    ratio = 2
    pixmap = QPixmap(size * ratio, size * ratio)
    pixmap.setDevicePixelRatio(ratio)
    pixmap.fill(Qt.GlobalColor.transparent)
    painter = QPainter(pixmap)
    painter.setRenderHint(QPainter.RenderHint.Antialiasing)
    QSvgRenderer(str(theme.ASSETS / "lympha-mark.svg")).render(painter, QRectF(0, 0, size, size))
    painter.end()
    return pixmap


class MainWindow(QMainWindow):
    def __init__(self, updated_token: str | None = None, installed_from: str | None = None,
                 owned: instance.Instance | None = None):
        super().__init__()
        self.setWindowTitle(APP_NAME)
        self.resize(1240, 800)
        self.setMinimumSize(1060, 680)
        self.config = empty_config()
        self.activity = Activity()
        self._alerts: dict[QWidget, str] = {}  # texte de l'alerte de chaque page qui surveille le PC
        self._worker: Worker | None = None
        self._callback = None
        self._result = None
        self._quitting = self._stopped = False
        self.tray = Tray(self)
        self.signals = InstanceSignals(self, owned or instance.Instance())
        QApplication.instance().commitDataRequest.connect(self._on_session_end)
        self.updates = UpdateManager(self)
        self.updates.changed.connect(self._refresh_update_button)

        root = QWidget()
        root.setObjectName("root")
        layout = QHBoxLayout(root)
        layout.setContentsMargins(0, 0, 0, 0)
        layout.setSpacing(0)
        layout.addWidget(self._build_sidebar())

        content = QWidget()
        content.setObjectName("content")
        content_layout = QVBoxLayout(content)
        content_layout.setContentsMargins(0, 0, 0, 0)
        content_layout.setSpacing(0)

        self.journal_page = JournalPage(self)
        self.cleaner_page = CleanerPage(self)
        self.memory_page = MemoryPage(self)
        self.background = self.memory_page.background
        self.security_page = SecurityPage(self)
        self.organizer_page = OrganizerPage(self)
        self.machine_page = MachinePage(self)
        self.versions_page = VersionsPage(self)
        self.upkeep_page = UpkeepPage(self)
        self.settings_page = SettingsPage(self)
        self.home_page = HomePage(self)
        self.activity_page = ActivityPage(self)
        self.sections = [getattr(self, attribute) for _text, _glyph, attribute in NAV]
        self.parents = {self.cleaner_page: self.upkeep_page, self.memory_page: self.upkeep_page,
                        self.machine_page: self.upkeep_page, self.journal_page: self.settings_page,
                        self.versions_page: self.settings_page}
        self.pages = [*self.sections, *self.parents]
        for page, parent in self.parents.items():
            page.set_back(parent.title.text(), lambda p=parent: self.go_to(p))
        self.stack = QStackedWidget()
        self.stack.setObjectName("pages")
        for page in self.pages:
            self.stack.addWidget(page)
        # Alerte grave : visible sur toutes les pages sauf celle concernée, qui a déjà les actions.
        self.alert_bar = AlertBar()
        see = button("Voir", "danger")
        see.clicked.connect(self.show_alert)
        self.alert_bar.actions.addWidget(see)
        self.alert_holder = QWidget()
        holder = QVBoxLayout(self.alert_holder)
        holder.setContentsMargins(32, 14, 32, 0)
        holder.addWidget(self.alert_bar)
        content_layout.addWidget(self.alert_holder)
        self.stack.currentChanged.connect(self._refresh_alert)
        for page in (self.memory_page, self.security_page):
            page.alert_changed.connect(lambda text, p=page: self._set_alert(p, text))
            self._set_alert(page, page.alert_text())
        content_layout.addWidget(self.stack, 1)
        content_layout.addWidget(self._build_status_strip())
        layout.addWidget(content, 1)
        self.setCentralWidget(root)

        self.toast_widget = Toast(content)
        self.nav_buttons[0].setChecked(True)
        self.reload_config(initial=True)
        if updated_token:
            QTimer.singleShot(1500, lambda: self._confirm_update(updated_token))
        else:
            updater.cleanup()  # sinon l'ancienne version sert encore de secours : voir _confirm_update
        if installer.is_installed():
            try:
                installer.register()
            except OSError:
                pass
        elif should_offer():
            QTimer.singleShot(3000 if updated_token else 600, self.offer_install)
        if installed_from:
            QTimer.singleShot(800, lambda: self.toast("Lympha est installé. Tu le retrouveras dans le menu Démarrer."))
            self._discard(Path(installed_from), 15)
        self.updates.start()

    # ------------------------------------------------------------------
    def _build_sidebar(self) -> QFrame:
        sidebar = QFrame()
        sidebar.setObjectName("sidebar")
        sidebar.setFixedWidth(232)
        layout = QVBoxLayout(sidebar)
        layout.setContentsMargins(14, 22, 14, 16)
        layout.setSpacing(4)

        brand = QHBoxLayout()
        brand.setContentsMargins(4, 0, 0, 0)
        brand.setSpacing(10)
        logo = QLabel()
        logo.setPixmap(brand_pixmap(36))
        brand.addWidget(logo)
        names = QVBoxLayout()
        names.setSpacing(0)
        name = QLabel(APP_NAME)
        name.setObjectName("appName")
        tag = QLabel(f"Gestiona · {VERSION_LABEL}")
        tag.setObjectName("appTag")
        code = QLabel(PROJECT_CODE)
        code.setObjectName("projectCode")
        code.setToolTip(PROJECT_LABEL)
        title = QHBoxLayout()
        title.setSpacing(8)
        title.addWidget(name)
        title.addWidget(code, 0, Qt.AlignVCenter)
        title.addStretch(1)
        names.addLayout(title)
        names.addWidget(tag)
        brand.addLayout(names, 1)
        layout.addLayout(brand)
        layout.addSpacing(24)

        self.nav_group = QButtonGroup(self)
        self.nav_group.setExclusive(True)
        self.nav_buttons = []
        for i, (text, _glyph, _page) in enumerate(NAV):
            btn = button(text)
            btn.setObjectName("nav")
            btn.setCheckable(True)
            btn.setProperty("variant", None)
            relief.sunken(btn, only_checked=True)
            self.nav_group.addButton(btn, i)
            self.nav_buttons.append(btn)
            layout.addWidget(btn)
        self.nav_group.idClicked.connect(lambda i: self.go_to(self.sections[i]))
        layout.addStretch(1)

        self.btn_update = button("Mise à jour disponible")
        self.btn_update.setObjectName("nav")
        self.btn_update.hide()
        self.btn_update.clicked.connect(lambda: UpdateDialog(self, self.updates).exec())
        layout.addWidget(self.btn_update)
        if is_admin():
            layout.addWidget(Badge("Administrateur", "success"))
        self._refresh_icons()
        return sidebar

    def _build_status_strip(self) -> QFrame:
        strip = QFrame()
        strip.setObjectName("statusStrip")
        strip.setFixedHeight(40)
        layout = QHBoxLayout(strip)
        layout.setContentsMargins(32, 0, 20, 0)
        layout.setSpacing(12)
        self.status_label = label("Prêt", "small")
        self.status_label.setSizePolicy(QSizePolicy.Policy.Ignored, QSizePolicy.Policy.Preferred)
        layout.addWidget(self.status_label, 1)
        self.progress = QProgressBar()
        self.progress.setTextVisible(False)
        self.progress.setFixedWidth(200)
        self.progress.hide()
        layout.addWidget(self.progress)
        show_log = button("Voir le journal", "ghost")
        show_log.clicked.connect(lambda: self.go_to(self.journal_page))
        layout.addWidget(show_log)
        return strip

    def _refresh_icons(self) -> None:
        t = theme.tokens()
        warned = [NAV[self.sections.index(self.parents.get(page, page))][0] for page, text in self._alerts.items() if text]
        for btn, (text, glyph, _page) in zip(self.nav_buttons, NAV):
            alert = text in warned
            btn.setIcon(theme.icon(glyph, t["danger" if alert else "muted"], 18,
                                   checked_color=t["danger" if alert else "accent"]))
        self._refresh_update_button()

    def _refresh_update_button(self) -> None:
        self.btn_update.setVisible(bool(self.updates.update))
        self.btn_update.setIcon(theme.icon(theme.Glyph.UPDATE, theme.tokens()["accent"], 18))

    def _set_alert(self, page: QWidget, text: str) -> None:
        self._alerts[page] = text
        self._refresh_alert()
        self._refresh_icons()

    def _refresh_alert(self) -> None:
        elsewhere = self._alert_elsewhere()
        self.alert_bar.set(self._alerts[elsewhere] if elsewhere else "")
        self.alert_holder.setVisible(elsewhere is not None)

    def _alert_elsewhere(self) -> QWidget | None:
        """Page à signaler : celle de l'alerte la plus grave, si elle n'est pas déjà affichée."""
        shown = self.stack.currentWidget()
        if shown is self.home_page:
            return None  # l'accueil affiche déjà l'alerte en grand
        pages = [p for p, text in self._alerts.items() if text and p is not shown]
        return min(pages, key=lambda p: not self._alerts[p].startswith("Alerte grave"), default=None)

    def _worst(self) -> QWidget | None:
        """Page qui porte l'alerte la plus grave."""
        return min((p for p, text in self._alerts.items() if text),
                   key=lambda p: not self._alerts[p].startswith("Alerte grave"), default=None)

    def current_alert(self) -> str:
        page = self._worst()
        return self._alerts[page] if page else ""

    def show_alert(self) -> None:
        if (self._alert_elsewhere() or self._worst()) is self.security_page:
            self.go_to(self.security_page)
            self.security_page.show_pending()
            return
        self.memory_page.show_threats()  # avant l'affichage : la première ouverture analyse déjà d'elle-même
        self.go_to(self.memory_page)

    def show_versions(self) -> None:
        self.versions_page.show_version(VERSION)
        self.go_to(self.versions_page)

    def show_settings(self, section: str) -> None:
        self.go_to(self.settings_page)
        self.settings_page.show_section(section)

    def show_startup(self) -> None:
        self.memory_page.show_startup()
        self.go_to(self.memory_page)

    def _confirm_update(self, token: str) -> None:
        """La fenêtre tourne : l'installateur peut s'arrêter sans remettre l'ancienne version."""
        updater.mark(token, "healthy")
        self.log(f"Lympha a été mis à jour : version {VERSION_LABEL}.")
        self.toast(f"Lympha est à jour : version {VERSION_LABEL}.")
        QTimer.singleShot(5000, updater.cleanup)  # le temps que l'installateur se ferme

    def offer_install(self) -> None:
        InstallDialog(self).exec()

    def _discard(self, source: Path, attempts: int) -> None:
        """Range l'exe téléchargé, dès que l'instance qui a fait l'installation est fermée."""
        if not installer.discard_download(source) and attempts:
            QTimer.singleShot(1000, lambda: self._discard(source, attempts - 1))

    def go_to(self, page: QWidget) -> None:
        section = self.parents.get(page, page)
        self.nav_buttons[self.sections.index(section)].setChecked(True)
        if page is self.security_page:
            page.show_overview()
        self.stack.setCurrentWidget(page)

    def toggle_theme(self) -> None:
        theme.toggle(QApplication.instance())
        self._refresh_icons()
        theme.set_titlebar_theme(self)

    def relaunch_as_admin(self) -> None:
        """Relance Lympha avec les droits administrateur (Windows affiche sa demande de confirmation)."""
        if self.is_busy():
            self.toast("Attends la fin de l'opération en cours.")
            return
        self.signals.release()  # sinon la nouvelle instance se contenterait de réveiller celle-ci
        exe = Path(sys.executable)
        if FROZEN:
            # La nouvelle instance doit s'extraire elle-même, pas réutiliser le dossier de celle qui se ferme.
            os.environ["PYINSTALLER_RESET_ENVIRONMENT"] = "1"
            params, folder = None, exe.parent
        else:
            pythonw = exe.with_name("pythonw.exe")
            exe = pythonw if pythonw.exists() else exe
            params, folder = f'"{PROJECT_ROOT / "main.py"}"', PROJECT_ROOT
        result = ctypes.windll.shell32.ShellExecuteW(None, "runas", str(exe), params, str(folder), 1)
        if result > 32:
            self.quit()
        else:
            self.signals.resume()
            self.toast("Relance annulée : Lympha reste en utilisateur standard.")

    def showEvent(self, event) -> None:
        super().showEvent(event)
        theme.set_titlebar_theme(self)

    # ------------------------------------------------------------------
    def log(self, message: str) -> None:
        self.journal_page.append(message)
        if str(message).startswith("⚠") and any(self._alerts.values()):
            return  # l'alerte est déjà en haut de la fenêtre
        last = [line for line in str(message).splitlines() if line.strip()]
        if last:
            self.status_label.setText(last[-1])

    def toast(self, message: str) -> None:
        if self.isVisible() and not self.isMinimized():
            self.toast_widget.show_message(message)
        elif self.tray.available and not self._stopped:
            self.tray.message(message)

    def notify(self, page: QWidget, title: str, text: str, grave: bool | None = False, then=None) -> None:
        """Alerte de sécurité : notification Windows même si la fenêtre est ouverte, car elle peut être derrière une autre.

        ``grave`` : None pour une simple information. ``then`` : appelé après l'ouverture de la page."""
        if self._stopped:
            return
        if self.tray.available:
            def opened() -> None:
                self.go_to(page)
                if then:
                    then()
            self.tray.alert(title, text, grave, opened)
        else:
            self.toast(f"{title} : {text}")
        if grave is not None:
            QApplication.alert(self)

    def open_config(self) -> None:
        open_rules(self)

    def open_config_file(self) -> None:
        path = str(config_path())
        try:
            os.startfile(path)  # éditeur associé aux .toml
        except OSError:
            subprocess.Popen(["notepad.exe", path])

    def reload_config(self, initial: bool = False, message: str = "Configuration rechargée.") -> None:
        if self.is_busy():
            return
        try:
            self.config = load_config()
        except ConfigError as exc:
            self.log(f"⚠ Configuration invalide : {exc}")
            notice(self, "Configuration invalide", str(exc))
            if not initial:
                return
        for page in self.pages:
            page.apply_config()
        if not initial:
            self.toast(message)

    # ------------------------------------------------------------------
    def is_busy(self) -> bool:
        return self._worker is not None

    def run_task(self, fn, callback, *args, **kwargs) -> bool:
        """Lance ``fn`` dans un thread puis appelle ``callback(résultat)`` dans le thread graphique.

        ``_label`` (facultatif) : texte affiché dans le bandeau d'état pendant la tâche.
        """
        task_label = kwargs.pop("_label", "Traitement en cours…")
        if self.is_busy():
            self.toast("Une opération est déjà en cours.")
            return False
        self._callback, self._result = callback, None
        worker = Worker(fn, args, kwargs, self)
        worker.progress.connect(self.progress.setValue)
        worker.message.connect(self.log)
        worker.succeeded.connect(self._on_succeeded)
        worker.failed.connect(self._on_failed)
        worker.finished.connect(self._on_finished)
        self._worker = worker
        self.status_label.setText(task_label)
        self._set_busy(True)
        worker.start()
        return True

    def _on_succeeded(self, result) -> None:
        self._result = ("ok", result)

    def _on_failed(self, details: str) -> None:
        self._result = ("error", details)

    def _on_finished(self) -> None:
        # Le callback est appelé APRÈS la fin du thread : il peut donc relancer une tâche.
        worker, self._worker = self._worker, None
        if worker:
            worker.deleteLater()
        self._set_busy(False)
        status, payload = self._result or ("error", "La tâche s'est arrêtée sans résultat.")
        if status == "ok":
            self._callback(payload)
        else:
            self.log(f"⚠ Erreur :\n{payload}")
            notice(self, "Une erreur est survenue", payload.split("\n\n", 1)[0] + "\n\nDétails dans le journal.")

    def _set_busy(self, busy: bool) -> None:
        self.progress.setValue(0)
        self.progress.setVisible(busy)
        for page in self.pages:
            page.set_busy(busy)

    def show_window(self) -> None:
        """Ramène la fenêtre au premier plan, qu'elle soit cachée, réduite ou derrière une autre."""
        if self.isMinimized():
            self.setWindowState(self.windowState() & ~Qt.WindowState.WindowMinimized)
        self.show()
        self.raise_()
        self.activateWindow()

    def _working(self) -> bool:
        """Une tâche à ne pas interrompre tourne-t-elle ? Une simple recherche de mise à jour n'en est pas une."""
        return any(w.isRunning() and not getattr(w, "quiet", False) and (w.parent() is not self.updates or self.updates.update)
                   for w in self.findChildren(Worker))

    def quit(self) -> None:
        """Arrête vraiment Lympha (la croix peut seulement cacher la fenêtre)."""
        if self._working():
            self.show_window()
            self.toast("Une opération est en cours : attends qu'elle se termine avant de quitter.")
            return
        self._quitting = True
        self._shutdown()
        QApplication.quit()

    def _on_session_end(self, _manager) -> None:
        self._quitting = True  # Windows s'arrête : ne pas le retenir en se cachant

    def closeEvent(self, event) -> None:
        if not self._quitting:
            event.ignore()
            if self.tray.keeps():
                self.hide()
                self.tray.tell_once()
            else:
                QTimer.singleShot(0, self.quit)
            return
        self._shutdown()
        super().closeEvent(event)

    def _shutdown(self) -> None:
        if self._stopped:
            return
        self._stopped = True
        self.tray.hide()
        self.signals.release()
        for page in self.pages:
            if hasattr(page, "shutdown"):
                page.shutdown()
        self.updates.shutdown()
