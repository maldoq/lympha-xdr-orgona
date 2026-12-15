"""Niveaux de risque et indices communs aux programmes du démarrage et aux processus en cours.

Ce n'est pas un antivirus : on ne regarde que le nom et l'emplacement, jamais le contenu du fichier.
Les règles sont choisies pour ne presque jamais accuser un programme normal.
"""
from __future__ import annotations

import ctypes
import os
import re
from ctypes import wintypes

RISK_NONE, RISK_WARN, RISK_DANGER, RISK_CRITICAL = 0, 1, 2, 3

# Noms réservés à Windows : les trouver ailleurs que dans leur dossier est une imitation.
SYSTEM_NAMES = {
    "svchost.exe", "winlogon.exe", "csrss.exe", "lsass.exe", "services.exe", "smss.exe", "wininit.exe",
    "explorer.exe", "dwm.exe", "taskmgr.exe", "taskhostw.exe", "conhost.exe", "spoolsv.exe", "rundll32.exe",
    "dllhost.exe", "runtimebroker.exe", "sihost.exe", "ctfmon.exe", "audiodg.exe", "searchhost.exe",
    "taskmanager.exe", "system.exe", "windowsupdate.exe", "msmpeng.exe",
}
_RANDOM_RE = re.compile(r"^(?=.*\d)(?:[0-9a-f]{8,}|[0-9]{6,})$", re.I)

_k32 = ctypes.WinDLL("kernel32", use_last_error=True)
_k32.GetLongPathNameW.argtypes = [wintypes.LPCWSTR, wintypes.LPWSTR, wintypes.DWORD]
_k32.GetLongPathNameW.restype = wintypes.DWORD


def norm(path: str) -> str:
    """Chemin comparable : variables résolues, noms courts (GIGABY~1) développés, casse ignorée.

    Le fichier peut ne plus exister : on développe alors le premier dossier parent encore présent.
    """
    if not path:
        return ""
    path = os.path.normpath(os.path.expandvars(path))
    if "~" in path:
        head, tail = path, ""
        while head and os.path.dirname(head) != head:
            buf = ctypes.create_unicode_buffer(32768)
            if _k32.GetLongPathNameW(head, buf, len(buf)):
                path = os.path.join(buf.value, tail) if tail else buf.value
                break
            head, tail = os.path.dirname(head), os.path.join(os.path.basename(head), tail).rstrip("\\")
    return os.path.normcase(path)


def is_random_name(name: str) -> bool:
    return bool(_RANDOM_RE.match(os.path.splitext(name)[0]))


def _env(name: str, default: str) -> str:
    return norm(os.environ.get(name) or default)


def system_dirs() -> tuple[str, ...]:
    """Dossiers où un programme Windows a le droit de se trouver."""
    return tuple(d + os.sep for d in (
        _env("SystemRoot", r"C:\Windows"),
        os.path.join(_env("ProgramData", r"C:\ProgramData"), "microsoft", "windows defender"),
        os.path.join(_env("ProgramFiles", r"C:\Program Files"), "windows defender"),
    ))


def _temp_dirs() -> tuple[str, ...]:
    home = os.path.expanduser("~")
    return tuple({d + os.sep for d in (
        _env("TEMP", os.path.join(home, r"AppData\Local\Temp")),
        norm(os.path.join(home, r"AppData\Local\Temp")),
        os.path.join(_env("SystemRoot", r"C:\Windows"), "temp"),
    )})


def path_risks(path: str, name: str = "", at_startup: bool = False) -> tuple[int, list[str]]:
    """(niveau, raisons) d'après le nom et l'emplacement d'un programme.

    ``at_startup`` : être lancé à chaque démarrage depuis un dossier temporaire est anormal, alors qu'un
    programme d'installation en cours y tourne normalement.
    """
    target = norm(path)
    if not target or not os.path.isabs(target):
        return RISK_NONE, []
    base, folder = os.path.basename(target), os.path.dirname(target)
    home = norm(os.path.expanduser("~"))
    reasons: list[str] = []
    level = RISK_NONE

    in_temp = target.startswith(_temp_dirs())
    if in_temp:
        reasons.append("Lancé depuis le dossier temporaire")
        level = RISK_DANGER if at_startup else RISK_WARN
    elif folder == home:
        reasons.append("Placé à la racine de ton dossier utilisateur, où aucun programme ne s'installe normalement")
        level = RISK_DANGER
    else:
        for where, text in ((os.path.join(home, "downloads"), "Lancé depuis Téléchargements"),
                            (_env("PUBLIC", r"C:\Users\Public"), "Lancé depuis le dossier Public")):
            if target.startswith(where + os.sep):
                reasons.append(text)
                level = RISK_DANGER if at_startup else RISK_WARN

    if is_random_name(base) or (name and is_random_name(name)):
        reasons.append("Nom aléatoire, typique des logiciels malveillants")
        level = RISK_CRITICAL if level else RISK_DANGER
    if base in SYSTEM_NAMES and (in_temp or not target.startswith(system_dirs())):
        reasons.append(f"Porte le nom d'un programme Windows ({base}) sans être dans le dossier de Windows")
        level = RISK_CRITICAL
    return level, reasons
