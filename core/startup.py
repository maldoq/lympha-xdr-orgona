"""Programmes lancés au démarrage de Windows : lecture, activation, détection des entrées suspectes, surveillance.

Sources lues (les mêmes que le Gestionnaire des tâches) :
  - clés Run du registre (utilisateur, machine, machine 32 bits) ;
  - dossiers Démarrage (utilisateur, machine) ;
  - applications du Microsoft Store qui déclarent une tâche de démarrage (StartupTask).

Activer / désactiver ne supprime jamais l'entrée : on écrit le même état que le Gestionnaire des tâches
(StartupApproved pour les entrées classiques, State pour les applications du Store).
"""
from __future__ import annotations

import ctypes
import os
import re
import struct
import time
import winreg
from ctypes import wintypes
from dataclasses import dataclass, field
from typing import Callable

HKCU, HKLM = winreg.HKEY_CURRENT_USER, winreg.HKEY_LOCAL_MACHINE
_VIEW = winreg.KEY_WOW64_64KEY  # toujours la vue 64 bits du registre, même depuis un Python 32 bits

_RUN_KEYS = [
    (HKCU, r"Software\Microsoft\Windows\CurrentVersion\Run", "Registre (utilisateur)", "Run"),
    (HKLM, r"Software\Microsoft\Windows\CurrentVersion\Run", "Registre (machine)", "Run"),
    (HKLM, r"Software\WOW6432Node\Microsoft\Windows\CurrentVersion\Run", "Registre (machine, 32 bits)", "Run32"),
]
_STARTUP_FOLDERS = [
    (HKCU, r"%APPDATA%\Microsoft\Windows\Start Menu\Programs\Startup", "Dossier Démarrage (utilisateur)"),
    (HKLM, r"%ProgramData%\Microsoft\Windows\Start Menu\Programs\StartUp", "Dossier Démarrage (machine)"),
]
_APPROVED_ROOT = r"Software\Microsoft\Windows\CurrentVersion\Explorer\StartupApproved"
_APPROVED = _APPROVED_ROOT + r"\{}"
_APPMODEL = r"Software\Classes\Local Settings\Software\Microsoft\Windows\CurrentVersion\AppModel"
_APP_DATA = _APPMODEL + r"\SystemAppData"
_APP_REPO = _APPMODEL + r"\Repository\Packages"
STORE_LOCATION = "Application du Store"

# État d'une StartupTask (Windows.ApplicationModel.StartupTaskState)
_TASK_DISABLED, _TASK_DISABLED_BY_USER, _TASK_ENABLED = 0, 1, 2
_TASK_BY_POLICY = {3: False, 4: True}  # imposé par une stratégie : non modifiable
_TASK_ENABLED_STATES = {_TASK_ENABLED, 4, 5}

# Niveaux de risque
RISK_NONE, RISK_WARN, RISK_DANGER = 0, 1, 2


@dataclass
class StartupEntry:
    name: str             # nom affiché
    command: str          # commande, chemin du raccourci ou identifiant de l'application
    location: str         # libellé de l'emplacement
    enabled: bool
    hive: int = HKCU      # ruche où stocker l'état
    approved_sub: str = "Run"
    value_name: str = ""  # nom de la valeur dans StartupApproved (ou de la tâche pour le Store)
    kind: str = "run"     # run | folder | store
    target: str = ""      # exécutable réellement lancé, si on a pu le déterminer
    app_key: str = ""     # clé de la tâche de démarrage (Store)
    locked: bool = False  # imposé par une stratégie
    risks: list[str] = field(default_factory=list)
    risk: int = RISK_NONE

    @property
    def machine_wide(self) -> bool:
        return self.hive == HKLM

    @property
    def key(self) -> tuple:
        """Identité stable d'une entrée, pour repérer les nouvelles entre deux lectures."""
        return (self.kind, self.location, self.value_name or self.name)


# ----------------------------------------------------------------------
# Lecture
# ----------------------------------------------------------------------
def _read_state(hive: int, approved_sub: str, value_name: str) -> bool:
    """Premier octet impair = désactivé ; absence de valeur = activé."""
    try:
        with winreg.OpenKey(hive, _APPROVED.format(approved_sub), 0, winreg.KEY_READ | _VIEW) as key:
            data, _ = winreg.QueryValueEx(key, value_name)
            return not (data[0] & 1)
    except (OSError, IndexError, TypeError):
        return True


def _run_entries() -> list[StartupEntry]:
    entries = []
    for hive, path, label, approved in _RUN_KEYS:
        try:
            with winreg.OpenKey(hive, path, 0, winreg.KEY_READ | _VIEW) as key:
                i = 0
                while True:
                    try:
                        name, value, _ = winreg.EnumValue(key, i)
                    except OSError:
                        break
                    i += 1
                    command = str(value)
                    entries.append(StartupEntry(name, command, label, _read_state(hive, approved, name),
                                                hive, approved, name, "run", executable_of(command)))
        except OSError:
            continue
    return entries


def _folder_entries() -> list[StartupEntry]:
    entries = []
    for hive, folder_template, label in _STARTUP_FOLDERS:
        folder = os.path.expandvars(folder_template)
        if not os.path.isdir(folder):
            continue
        for filename in os.listdir(folder):
            if filename.lower() == "desktop.ini":
                continue
            path = os.path.join(folder, filename)
            target = lnk_target(path) if filename.lower().endswith(".lnk") else path
            entries.append(StartupEntry(os.path.splitext(filename)[0], path, label,
                                        _read_state(hive, "StartupFolder", filename), hive, "StartupFolder",
                                        filename, "folder", target or ""))
    return entries


def _store_entries() -> list[StartupEntry]:
    entries = []
    try:
        root = winreg.OpenKey(HKCU, _APP_DATA, 0, winreg.KEY_READ)
    except OSError:
        return entries
    with root:
        for family in _subkeys(root):
            try:
                pkg = winreg.OpenKey(root, family, 0, winreg.KEY_READ)
            except OSError:
                continue
            with pkg:
                full_name = _value(pkg, "Schemas", "PackageFullName")
                for task in _subkeys(pkg):
                    state = _value(pkg, task, "State")
                    if not isinstance(state, int):
                        continue
                    name = _package_display_name(full_name, family)
                    entry = StartupEntry(
                        name, family, STORE_LOCATION,
                        state in _TASK_ENABLED_STATES if state not in _TASK_BY_POLICY else _TASK_BY_POLICY[state],
                        HKCU, "", task, "store", app_key=rf"{_APP_DATA}\{family}\{task}",
                        locked=state in _TASK_BY_POLICY,
                    )
                    entries.append(entry)
    return entries


def startup_entries() -> list[StartupEntry]:
    entries = _run_entries() + _folder_entries() + _store_entries()
    for entry in entries:
        assess(entry)
    # Les entrées suspectes d'abord, puis par nom.
    entries.sort(key=lambda e: (-e.risk, e.name.lower()))
    return entries


def _subkeys(key) -> list[str]:
    names, i = [], 0
    while True:
        try:
            names.append(winreg.EnumKey(key, i))
        except OSError:
            return names
        i += 1


def _value(parent, sub: str, name: str):
    try:
        with winreg.OpenKey(parent, sub, 0, winreg.KEY_READ) as key:
            return winreg.QueryValueEx(key, name)[0]
    except OSError:
        return None


_shlwapi = ctypes.WinDLL("shlwapi")
_shlwapi.SHLoadIndirectString.argtypes = [wintypes.LPCWSTR, wintypes.LPWSTR, wintypes.UINT, ctypes.c_void_p]
_shlwapi.SHLoadIndirectString.restype = ctypes.c_long


def _indirect(source: str) -> str:
    buf = ctypes.create_unicode_buffer(512)
    if _shlwapi.SHLoadIndirectString(source, buf, len(buf), None) == 0:
        return buf.value
    return ""


def _package_display_name(full_name: str | None, family: str) -> str:
    """Nom lisible d'une application du Store (« Spotify » plutôt que SpotifyAB.SpotifyMusic_zpdnekdrzrea0)."""
    if full_name:
        raw = _value(winreg.HKEY_CURRENT_USER, rf"{_APP_REPO}\{full_name}", "DisplayName")
        if isinstance(raw, str) and raw:
            if not raw.startswith("ms-resource:"):
                return raw
            res = raw[len("ms-resource:"):]
            package = full_name.split("_", 1)[0]
            candidates = [res] if res.startswith("//") else [f"//{package}/resources/{res}", f"//{package}/{res}"]
            for candidate in candidates:
                text = _indirect("@{" + full_name + "?ms-resource:" + candidate + "}")
                if text and not text.startswith("ms-resource:"):
                    return text
    # Repli : « SpotifyAB.SpotifyMusic_xxx » -> « Spotify Music »
    short = family.split("_", 1)[0].split(".")[-1]
    return re.sub(r"(?<=[a-z])(?=[A-Z])", " ", short) or family


# ----------------------------------------------------------------------
# Exécutable visé
# ----------------------------------------------------------------------
_EXE_RE = re.compile(r"^(.+?\.(?:exe|com|bat|cmd|scr|pif|vbs|vbe|js|jse|wsf|ps1|hta|lnk|dll))(?=\s|,|$)", re.I)
_HOSTS = {"rundll32.exe", "regsvr32.exe", "wscript.exe", "cscript.exe", "mshta.exe", "cmd.exe",
          "powershell.exe", "pwsh.exe", "conhost.exe"}


def executable_of(command: str) -> str:
    """Chemin du programme lancé par une commande du registre (guillemets, arguments, variables)."""
    cmd = os.path.expandvars(command.strip())
    if not cmd:
        return ""
    if cmd.startswith('"'):
        end = cmd.find('"', 1)
        exe, rest = (cmd[1:end], cmd[end + 1:]) if end > 0 else (cmd[1:], "")
    else:
        m = _EXE_RE.match(cmd)
        exe = m.group(1) if m else cmd.split()[0]
        rest = cmd[len(exe):]
    # rundll32 x.dll,Fonction ou wscript x.vbs : c'est le fichier passé en argument qui compte.
    if os.path.basename(exe).lower() in ("rundll32.exe", "regsvr32.exe", "wscript.exe", "cscript.exe"):
        arg = rest.strip()
        if arg.startswith('"'):
            end = arg.find('"', 1)
            arg = arg[1:end] if end > 0 else arg[1:]
        else:
            m = _EXE_RE.match(arg)
            arg = m.group(1) if m else ""
        if arg:
            return arg
    return exe


def _lnk_string(data: bytes, info: int, offset_field: int, wide: bool) -> str:
    offset = struct.unpack_from("<I", data, info + offset_field)[0]
    if not offset:
        return ""
    start = end = info + offset
    step, zero = (2, b"\x00\x00") if wide else (1, b"\x00")
    while end < len(data) and data[end:end + step] != zero:
        end += step
    return data[start:end].decode("utf-16-le" if wide else "mbcs", "replace")


def lnk_target(path: str) -> str:
    """Cible locale d'un raccourci .lnk (format MS-SHLLINK), ou "" si elle n'est pas lisible."""
    try:
        with open(path, "rb") as f:
            data = f.read(64 * 1024)
        if len(data) < 0x4C or struct.unpack_from("<I", data, 0)[0] != 0x4C:
            return ""
        flags = struct.unpack_from("<I", data, 0x14)[0]
        pos = 0x4C
        if flags & 0x1:  # HasLinkTargetIDList
            pos += 2 + struct.unpack_from("<H", data, pos)[0]
        if not flags & 0x2:  # HasLinkInfo
            return ""
        info = pos
        header_size = struct.unpack_from("<I", data, info + 4)[0]
        # Chemin complet = base + suffixe : Windows coupe le chemin en deux quand un dossier parent est partagé.
        if header_size >= 0x24:
            base, suffix = (_lnk_string(data, info, field, True) for field in (0x1C, 0x20))
            if base:
                return base + suffix
        return _lnk_string(data, info, 0x10, False) + _lnk_string(data, info, 0x18, False)
    except (OSError, struct.error, ValueError):
        return ""


# ----------------------------------------------------------------------
# Détection des entrées suspectes
# ----------------------------------------------------------------------
_SYSTEM_NAMES = {
    "svchost.exe", "winlogon.exe", "csrss.exe", "lsass.exe", "services.exe", "smss.exe", "wininit.exe",
    "explorer.exe", "dwm.exe", "taskmgr.exe", "taskhostw.exe", "conhost.exe", "spoolsv.exe", "rundll32.exe",
    "dllhost.exe", "runtimebroker.exe", "sihost.exe", "ctfmon.exe", "audiodg.exe", "searchhost.exe",
    "taskmanager.exe", "system.exe", "windowsupdate.exe", "msmpeng.exe",
}
_RANDOM_RE = re.compile(r"^(?:[0-9a-f]{8,}|[0-9]{6,})$", re.I)
_SCRIPT_RE = re.compile(r"(-e(nc(odedcommand)?)?\s+[A-Za-z0-9+/=]{20,}|-w(indowstyle)?\s+hidden|iex\b|invoke-expression"
                        r"|downloadstring|downloadfile|frombase64string|https?://)", re.I)


def _norm(path: str) -> str:
    return os.path.normcase(os.path.normpath(os.path.expandvars(path))) if path else ""


def _risky_dirs() -> list[tuple[str, str]]:
    temp = os.environ.get("TEMP", "")
    home = os.path.expanduser("~")
    dirs = [
        (temp, "lancé depuis le dossier temporaire"),
        (os.path.join(os.environ.get("LOCALAPPDATA", ""), "Temp"), "lancé depuis le dossier temporaire"),
        (os.path.join(os.environ.get("SystemRoot", r"C:\Windows"), "Temp"), "lancé depuis le dossier temporaire"),
        (os.path.join(home, "Downloads"), "lancé depuis Téléchargements"),
        (os.path.join(os.environ.get("PUBLIC", r"C:\Users\Public")), "lancé depuis le dossier Public"),
    ]
    return [(_norm(d) + os.sep, why) for d, why in dirs if d]


def assess(entry: StartupEntry) -> StartupEntry:
    """Remplit entry.risks / entry.risk. Heuristiques simples, choisies pour ne presque jamais se tromper."""
    risks: list[str] = []
    danger = False
    if entry.kind != "store":
        target = _norm(entry.target)
        base = os.path.basename(target)
        stem = os.path.splitext(base)[0]
        if target:
            for folder, why in _risky_dirs():
                if target.startswith(folder):
                    risks.append(why.capitalize())
                    danger = True
                    break
            sysdir = _norm(os.environ.get("SystemRoot", r"C:\Windows"))
            if base in _SYSTEM_NAMES and not os.path.dirname(target).startswith(sysdir):
                risks.append(f"Porte le nom d'un programme Windows ({base}) hors du dossier Windows")
                danger = True
            if _RANDOM_RE.match(stem) or _RANDOM_RE.match(os.path.splitext(entry.name)[0]):
                risks.append("Nom aléatoire, typique des logiciels malveillants")
                danger = True
            if os.path.isabs(target) and not os.path.exists(target):
                risks.append("Le programme n'existe plus : entrée orpheline")
        host = os.path.basename(_norm(executable_of(entry.command)))
        if host and not os.path.splitext(host)[1]:
            host += ".exe"  # « powershell -w hidden … »
        if host in _HOSTS and _SCRIPT_RE.search(entry.command):
            risks.append("Script caché ou téléchargé au démarrage")
            danger = True
        elif host in {"mshta.exe", "powershell.exe", "pwsh.exe", "wscript.exe", "cscript.exe"}:
            risks.append("Lance un script au démarrage")
    entry.risks = risks
    entry.risk = RISK_DANGER if danger else (RISK_WARN if risks else RISK_NONE)
    return entry


# ----------------------------------------------------------------------
# Activation
# ----------------------------------------------------------------------
def _filetime_now() -> bytes:
    # FILETIME = intervalles de 100 ns depuis le 01/01/1601
    return int((time.time() + 11644473600) * 10_000_000).to_bytes(8, "little")


def set_startup_enabled(entry: StartupEntry, enabled: bool) -> None:
    """Active ou désactive le lancement au démarrage (effet à la prochaine ouverture de session)."""
    if entry.locked:
        raise PermissionError("Ce réglage est imposé par une stratégie de l'organisation.")
    try:
        if entry.kind == "store":
            with winreg.OpenKey(HKCU, entry.app_key, 0, winreg.KEY_SET_VALUE) as key:
                winreg.SetValueEx(key, "State", 0, winreg.REG_DWORD,
                                  _TASK_ENABLED if enabled else _TASK_DISABLED_BY_USER)
        else:
            data = (b"\x02\x00\x00\x00" + bytes(8)) if enabled else (b"\x03\x00\x00\x00" + _filetime_now())
            with winreg.CreateKeyEx(entry.hive, _APPROVED.format(entry.approved_sub), 0,
                                    winreg.KEY_SET_VALUE | _VIEW) as key:
                winreg.SetValueEx(key, entry.value_name, 0, winreg.REG_BINARY, data)
    except PermissionError as exc:
        raise PermissionError("Entrée « machine » : relance Lympha en administrateur pour la modifier.") from exc
    entry.enabled = enabled


# ----------------------------------------------------------------------
# Surveillance
# ----------------------------------------------------------------------
_k32 = ctypes.WinDLL("kernel32", use_last_error=True)
_adv = ctypes.WinDLL("advapi32", use_last_error=True)
_k32.CreateEventW.restype = wintypes.HANDLE
_k32.CreateEventW.argtypes = [ctypes.c_void_p, wintypes.BOOL, wintypes.BOOL, wintypes.LPCWSTR]
_k32.SetEvent.argtypes = [wintypes.HANDLE]
_k32.CloseHandle.argtypes = [wintypes.HANDLE]
_k32.WaitForMultipleObjects.restype = wintypes.DWORD
_k32.WaitForMultipleObjects.argtypes = [wintypes.DWORD, ctypes.POINTER(wintypes.HANDLE), wintypes.BOOL, wintypes.DWORD]
_k32.FindFirstChangeNotificationW.restype = wintypes.HANDLE
_k32.FindFirstChangeNotificationW.argtypes = [wintypes.LPCWSTR, wintypes.BOOL, wintypes.DWORD]
_k32.FindNextChangeNotification.argtypes = [wintypes.HANDLE]
_k32.FindCloseChangeNotification.argtypes = [wintypes.HANDLE]
_adv.RegNotifyChangeKeyValue.argtypes = [wintypes.HANDLE, wintypes.BOOL, wintypes.DWORD, wintypes.HANDLE, wintypes.BOOL]
_adv.RegNotifyChangeKeyValue.restype = ctypes.c_long

_INVALID = wintypes.HANDLE(-1).value
_REG_FILTER = 0x1 | 0x4  # nom (ajout/suppression) | valeur modifiée
_FS_FILTER = 0x1 | 0x10  # nom de fichier | dernière écriture
_WAIT_TIMEOUT = 0x102

_WATCHED_KEYS = [(hive, path, False) for hive, path, _label, _sub in _RUN_KEYS] + [
    (HKCU, _APPROVED_ROOT, True),
    (HKLM, _APPROVED_ROOT, True),
    (HKCU, _APP_DATA, True),
]


class StartupWatcher:
    """Attend un changement dans les sources du démarrage et appelle ``on_change`` (depuis son propre thread).

    Usage : ``w = StartupWatcher(callback); thread(target=w.run); ...; w.stop()``.
    """

    def __init__(self, on_change: Callable[[], None]):
        self.on_change = on_change
        self._stop = _k32.CreateEventW(None, True, False, None)

    def stop(self) -> None:
        _k32.SetEvent(self._stop)

    def run(self) -> None:
        keys, events, folders = [], [], []
        try:
            for hive, path, subtree in _WATCHED_KEYS:
                try:
                    key = winreg.OpenKey(hive, path, 0, winreg.KEY_NOTIFY | _VIEW)
                except OSError:
                    continue
                event = _k32.CreateEventW(None, False, False, None)
                keys.append((key, subtree, event))
            for _hive, template, _label in _STARTUP_FOLDERS:
                folder = os.path.expandvars(template)
                if os.path.isdir(folder):
                    handle = _k32.FindFirstChangeNotificationW(folder, False, _FS_FILTER)
                    if handle and handle != _INVALID:
                        folders.append(handle)
            for key, subtree, event in keys:
                _adv.RegNotifyChangeKeyValue(key.handle, subtree, _REG_FILTER, event, True)
            handles = [self._stop] + [e for _k, _s, e in keys] + folders
            array = (wintypes.HANDLE * len(handles))(*handles)
            while True:
                index = _k32.WaitForMultipleObjects(len(handles), array, False, 0xFFFFFFFF)
                if index == 0 or index >= len(handles):  # arrêt demandé ou erreur
                    return
                if index <= len(keys):
                    key, subtree, event = keys[index - 1]
                    _adv.RegNotifyChangeKeyValue(key.handle, subtree, _REG_FILTER, event, True)  # se réarme
                else:
                    _k32.FindNextChangeNotification(handles[index])
                try:
                    self.on_change()
                except Exception:  # noqa: BLE001 - la surveillance ne doit jamais s'arrêter sur une erreur d'affichage
                    pass
        finally:
            for key, _subtree, event in keys:
                key.Close()
                _k32.CloseHandle(event)
            for handle in folders:
                _k32.FindCloseChangeNotification(handle)
