"""Installation de Lympha pour l'utilisateur courant, sans droits administrateur.

  %LOCALAPPDATA%\\Programs\\Lympha\\Lympha.exe   le programme, seul fichier de ce dossier
  %LOCALAPPDATA%\\Lympha\\                       règles, journal, quarantaine, téléchargement des mises à jour
  Bureau (au choix) et menu Démarrer            raccourcis
  Paramètres › Applications installées          désinstallation
"""
from __future__ import annotations

import os
import re
import shutil
import subprocess
import sys
import time
import winreg
from pathlib import Path

import psutil
from send2trash import send2trash

from . import instance
from .config import DATA_DIR, FROZEN
from .startup import RUN_KEY, StartupEntry, executable_of, lnk_target, set_startup_enabled, startup_entries
from .threats import norm
from .utils import Callback, known_folders, noop
from .version import VERSION_LABEL

EXE_NAME = "Lympha.exe"
INSTALL_DIR = Path(os.environ.get("LOCALAPPDATA", Path.home())) / "Programs" / "Lympha"
UNINSTALL_KEY = r"Software\Microsoft\Windows\CurrentVersion\Uninstall\Lympha"
START_MENU = Path(os.environ.get("APPDATA", Path.home())) / r"Microsoft\Windows\Start Menu\Programs"
_OWN_EXE = re.compile(r"^Lympha[\w .()-]*\.exe$", re.I)


class InstallError(Exception):
    """Installation impossible ; le message est affichable tel quel."""


def target_exe() -> Path:
    return INSTALL_DIR / EXE_NAME


def is_installed() -> bool:
    """Vrai si c'est la version installée qui tourne (et non une copie dans Téléchargements, par exemple)."""
    return FROZEN and norm(sys.executable) == norm(str(target_exe()))


def installed_version() -> str:
    """Version déjà installée sur ce PC (ex. « 0.12.0 beta »), ou ""."""
    if not target_exe().is_file():
        return ""
    try:
        with winreg.OpenKey(winreg.HKEY_CURRENT_USER, UNINSTALL_KEY) as key:
            return str(winreg.QueryValueEx(key, "DisplayVersion")[0])
    except OSError:
        return ""


# ----------------------------------------------------------------------
# Raccourcis et inscription dans « Applications installées »
# ----------------------------------------------------------------------
# Script fixe : les chemins passent par l'environnement, jamais dans le texte de la commande.
_SHORTCUTS = r"""
$ErrorActionPreference = 'Stop'; $shell = New-Object -ComObject WScript.Shell
foreach ($path in $env:LYMPHA_LINKS -split '\|') {
  $link = $shell.CreateShortcut($path)
  $link.TargetPath = $env:LYMPHA_TARGET; $link.Arguments = ''; $link.WorkingDirectory = Split-Path $env:LYMPHA_TARGET
  $link.IconLocation = "$env:LYMPHA_TARGET,0"; $link.Save()
}
"""
# Un exe ne peut pas s'effacer lui-même : PowerShell attend sa fermeture, puis retire ce fichier et le dossier s'il est vide.
_REMOVE_EXE = r"""
for ($i = 0; $i -lt 60 -and (Test-Path -LiteralPath $env:LYMPHA_TARGET); $i++) {
  Remove-Item -LiteralPath $env:LYMPHA_TARGET -Force -ErrorAction SilentlyContinue; Start-Sleep -Milliseconds 500
}
$folder = Split-Path $env:LYMPHA_TARGET
if (-not (Get-ChildItem -LiteralPath $folder -Force)) { Remove-Item -LiteralPath $folder }
"""


def _powershell(script: str, **env: str) -> subprocess.Popen:
    root = os.environ.get("SystemRoot", r"C:\Windows")
    exe = os.path.join(root, r"System32\WindowsPowerShell\v1.0\powershell.exe")
    return subprocess.Popen([exe, "-NoProfile", "-NonInteractive", "-Command", script], env=dict(os.environ, **env),
                            cwd=root, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                            stderr=subprocess.DEVNULL, creationflags=subprocess.CREATE_NO_WINDOW)


def shortcut_paths() -> tuple[Path, Path]:
    """(Bureau, menu Démarrer)."""
    return Path(known_folders()["Desktop"]) / "Lympha.lnk", START_MENU / "Lympha.lnk"


def _create_shortcuts(paths: list[Path]) -> bool:
    process = _powershell(_SHORTCUTS, LYMPHA_TARGET=str(target_exe()), LYMPHA_LINKS="|".join(map(str, paths)))
    try:
        return process.wait(60) == 0
    except subprocess.TimeoutExpired:
        process.kill()
        return False


def register() -> None:
    """Inscrit Lympha dans « Applications installées ». Rappelé à chaque lancement : la version y reste exacte."""
    exe = target_exe()
    values = {
        "DisplayName": "Lympha", "DisplayVersion": VERSION_LABEL, "Publisher": "Gestiona", "DisplayIcon": f"{exe},0",
        "InstallLocation": str(INSTALL_DIR), "UninstallString": f'"{exe}" --uninstall',
        "EstimatedSize": exe.stat().st_size // 1024, "NoModify": 1, "NoRepair": 1,
    }
    with winreg.CreateKeyEx(winreg.HKEY_CURRENT_USER, UNINSTALL_KEY, 0, winreg.KEY_READ | winreg.KEY_SET_VALUE) as key:
        for name, value in values.items():
            kind = winreg.REG_DWORD if isinstance(value, int) else winreg.REG_SZ
            try:
                if winreg.QueryValueEx(key, name) == (value, kind):
                    continue
            except OSError:
                pass
            winreg.SetValueEx(key, name, 0, kind, value)


# ----------------------------------------------------------------------
# Lancement discret avec Windows
# ----------------------------------------------------------------------
def is_autostart(entry: StartupEntry) -> bool:
    return (entry.kind == "run" and entry.value_name == "Lympha" and not entry.machine_wide
            and norm(executable_of(entry.command)) == norm(str(target_exe())))


def autostart_enabled() -> bool:
    """Tient compte d'une désactivation faite ailleurs (Gestionnaire des tâches, onglet Démarrage)."""
    return any(is_autostart(e) and e.enabled for e in startup_entries())


def set_autostart(on: bool) -> None:
    """Inscrit la version installée au démarrage de la session, ou l'en retire."""
    if on:
        with winreg.CreateKeyEx(winreg.HKEY_CURRENT_USER, RUN_KEY, 0, winreg.KEY_SET_VALUE) as key:
            winreg.SetValueEx(key, "Lympha", 0, winreg.REG_SZ, f'"{target_exe()}" --background')
        for entry in startup_entries():
            if is_autostart(entry) and not entry.enabled:
                set_startup_enabled(entry, True)
    elif any(is_autostart(e) for e in startup_entries()):
        with winreg.OpenKey(winreg.HKEY_CURRENT_USER, RUN_KEY, 0, winreg.KEY_SET_VALUE) as key:
            winreg.DeleteValue(key, "Lympha")


def quit_installed(timeout: float = 10) -> bool:
    """Demande à la version installée, peut-être cachée près de l'horloge, de se fermer. True si elle est fermée."""
    deadline = time.monotonic() + timeout
    if others_running() and instance.send(instance.QUIT, target_exe()):
        while others_running() and time.monotonic() < deadline:
            time.sleep(0.3)
    return not others_running()


# ----------------------------------------------------------------------
# Installation
# ----------------------------------------------------------------------
def install(desktop: bool = True, progress: Callback = noop, log: Callback = noop) -> Path:
    """Copie l'exe en cours à son emplacement fixe, crée les raccourcis et l'entrée de désinstallation."""
    if not FROZEN:
        raise InstallError("L'installation n'est possible que depuis Lympha.exe.")
    target, part = target_exe(), INSTALL_DIR / "Lympha.part"
    quit_installed()
    try:
        INSTALL_DIR.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(sys.executable, part)
        progress(50)
        os.replace(part, target)
    except OSError as exc:
        try:
            part.unlink(missing_ok=True)
        except OSError:
            pass
        raise InstallError("Impossible de copier Lympha. Ferme les autres fenêtres de Lympha, puis réessaie.") from exc
    desktop_link, menu_link = shortcut_paths()
    if not _create_shortcuts([menu_link, desktop_link] if desktop else [menu_link]):
        log("⚠ Installation : les raccourcis n'ont pas pu être créés.")
    try:
        register()
    except OSError as exc:
        log(f"⚠ Installation : inscription dans « Applications installées » impossible ({exc}).")
    log(f"Lympha installé dans {INSTALL_DIR}")
    progress(100)
    return target


def launch_installed(discard: Path | None = None) -> None:
    """Ouvre la version installée. ``discard`` : l'exe téléchargé, qu'elle mettra à la corbeille."""
    args = ["--installed", str(discard)] if discard else []
    # La nouvelle instance doit s'extraire elle-même, pas réutiliser le dossier temporaire de celle-ci.
    subprocess.Popen([str(target_exe()), *args], env=dict(os.environ, PYINSTALLER_RESET_ENVIRONMENT="1"),
                     cwd=str(INSTALL_DIR), close_fds=True)


def discard_download(source: Path) -> bool:
    """Met à la corbeille l'exe qui a servi à l'installation. False s'il est encore ouvert (réessayer plus tard)."""
    if (not _OWN_EXE.match(source.name) or not source.is_absolute() or not source.is_file()
            or norm(str(source)) == norm(str(target_exe()))):
        return True
    try:
        send2trash(str(source))
    except OSError:
        return False
    return not source.exists()


# ----------------------------------------------------------------------
# Désinstallation
# ----------------------------------------------------------------------
def others_running() -> bool:
    """Une autre fenêtre de la version installée est-elle ouverte ?"""
    me = psutil.Process(os.getpid())
    own = {me.pid, me.ppid()}
    wanted = norm(str(target_exe()))
    return any(p.info["exe"] and p.info["pid"] not in own and norm(p.info["exe"]) == wanted
               for p in psutil.process_iter(["pid", "exe"], ad_value=None))


def uninstall(remove_data: bool = False) -> list[str]:
    """Retire raccourcis, inscription et programme. Renvoie ce qui n'a pas pu l'être."""
    problems = []
    for link in shortcut_paths():
        try:
            # Un raccourci du même nom qui ouvre autre chose n'est pas à nous.
            if link.is_file() and norm(lnk_target(str(link))) == norm(str(target_exe())):
                link.unlink()
        except OSError:
            problems.append(str(link))
    try:
        set_autostart(False)
    except OSError:
        problems.append("Lancement avec Windows")
    if remove_data and DATA_DIR.is_dir():
        try:
            send2trash(str(DATA_DIR))
        except OSError:
            problems.append(str(DATA_DIR))
    try:
        winreg.DeleteKey(winreg.HKEY_CURRENT_USER, UNINSTALL_KEY)
    except FileNotFoundError:
        pass
    except OSError:
        problems.append("Applications installées")
    _powershell(_REMOVE_EXE, LYMPHA_TARGET=str(target_exe()))
    return problems
