"""Fonctions utilitaires partagées : chemins Windows, tailles, garde-fous."""
from __future__ import annotations

import ctypes
import os
import re
import sys
import uuid
from ctypes import wintypes
from functools import lru_cache
from typing import Callable, Iterator

FILE_ATTRIBUTE_HIDDEN = 0x2
FILE_ATTRIBUTE_SYSTEM = 0x4
FILE_ATTRIBUTE_REPARSE_POINT = 0x400  # liens symboliques, jonctions, fichiers OneDrive à la demande


class ConfigError(Exception):
    """Erreur dans config/rules.toml."""


def noop(*_args, **_kwargs) -> None:
    pass


Callback = Callable[..., None]


# ----------------------------------------------------------------------
# Dossiers connus Windows (gère la redirection OneDrive, contrairement à ~/Documents)
# ----------------------------------------------------------------------
_KNOWN_FOLDER_IDS = {
    "Desktop": "B4BFCC3A-DB2C-424C-B029-7FE99A87C641",
    "Documents": "FDD39AD0-238F-46AF-ADB4-6C85480369C7",
    "Downloads": "374DE290-123F-4565-9164-39C4925E467B",
    "Pictures": "33E28130-4E1E-4676-835A-98395C3BC3BB",
    "Videos": "18989B1D-99B5-455B-841C-AB7C74E4DDFC",
    "Music": "4BD8D571-6D19-48D3-BE97-422220080E43",
    "Screenshots": "B7BEDE81-DF94-4682-A7D8-57A52620B86F",
}
_FALLBACKS = {"Screenshots": os.path.join("Pictures", "Screenshots")}


class _GUID(ctypes.Structure):
    _fields_ = [
        ("Data1", wintypes.DWORD),
        ("Data2", wintypes.WORD),
        ("Data3", wintypes.WORD),
        ("Data4", ctypes.c_ubyte * 8),
    ]


def _known_folder_path(folder_id: str) -> str | None:
    guid = _GUID()
    ctypes.memmove(ctypes.byref(guid), uuid.UUID(folder_id).bytes_le, ctypes.sizeof(guid))
    out = ctypes.c_wchar_p()
    hr = ctypes.windll.shell32.SHGetKnownFolderPath(ctypes.byref(guid), 0, None, ctypes.byref(out))
    try:
        return out.value if hr == 0 else None
    finally:
        if out:
            ctypes.windll.ole32.CoTaskMemFree(out)


@lru_cache(maxsize=1)
def known_folders() -> dict[str, str]:
    """{"Desktop": "C:\\Users\\...\\Desktop", ...} : utilisables comme {Desktop} dans la config."""
    home = os.path.expanduser("~")
    result = {"Home": home}
    for name, folder_id in _KNOWN_FOLDER_IDS.items():
        path = None
        try:
            path = _known_folder_path(folder_id)
        except (OSError, AttributeError, ValueError):
            pass
        result[name] = path or os.path.join(home, _FALLBACKS.get(name, name))
    return result


_TOKEN = re.compile(r"\{(\w+)\}")


def resolve_path(template: str) -> str:
    """Résout {Documents}, %TEMP%, ~ puis normalise le chemin."""
    folders = known_folders()
    text = _TOKEN.sub(lambda m: folders.get(m.group(1), m.group(0)), template)
    text = os.path.expandvars(os.path.expanduser(text))
    return os.path.normpath(os.path.abspath(text))


def path_key(path: str) -> str:
    """Clé de comparaison de chemins (insensible à la casse sous Windows)."""
    return os.path.normcase(os.path.normpath(os.path.abspath(path)))


# ----------------------------------------------------------------------
# Système de fichiers
# ----------------------------------------------------------------------
def file_attributes(path: str) -> int:
    try:
        return getattr(os.lstat(path), "st_file_attributes", 0)
    except OSError:
        return 0


def is_reparse_point(path: str) -> bool:
    return bool(file_attributes(path) & FILE_ATTRIBUTE_REPARSE_POINT)


def safe_walk(root: str) -> Iterator[tuple[str, list[str], list[str]]]:
    """os.walk qui ne descend JAMAIS dans une jonction ou un lien symbolique.

    Sans ça, une jonction placée dans %TEMP% pourrait faire supprimer des fichiers ailleurs.
    """
    # Lympha.exe s'extrait dans un dossier _MEIxxxx de %TEMP% : il ne doit pas nettoyer ses propres fichiers.
    own = os.path.basename(getattr(sys, "_MEIPASS", "")).lower()
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = [d for d in dirnames
                       if not is_reparse_point(os.path.join(dirpath, d)) and not (own and d.lower() == own)]
        yield dirpath, dirnames, filenames


def unique_path(path: str) -> str:
    """Renvoie ``path`` ou ``nom (1).ext``, ``nom (2).ext``… s'il existe déjà."""
    if not os.path.exists(path):
        return path
    stem, ext = os.path.splitext(path)
    i = 1
    while os.path.exists(f"{stem} ({i}){ext}"):
        i += 1
    return f"{stem} ({i}){ext}"


_INVALID_CHARS = re.compile(r'[<>:"/\\|?*\x00-\x1f]')


def sanitize_name(name: str) -> str:
    cleaned = _INVALID_CHARS.sub("-", name).strip(" .")
    return cleaned or "_"


def is_forbidden_cleanup_root(path: str) -> bool:
    """Refuse de nettoyer une racine de disque, le profil, Windows, Program Files ou un dossier
    utilisateur principal (Bureau, Documents…). Les sous-dossiers restent autorisés."""
    key = path_key(path)
    drive = os.path.splitdrive(key)[0]
    forbidden = {path_key(drive + os.sep)} if drive else set()
    system_root = os.environ.get("SystemRoot", r"C:\Windows")
    for p in (
        system_root,
        os.path.join(system_root, "System32"),
        os.environ.get("ProgramFiles", ""),
        os.environ.get("ProgramFiles(x86)", ""),
        os.environ.get("ProgramData", ""),
    ):
        if p:
            forbidden.add(path_key(p))
    for name, p in known_folders().items():
        if name != "Screenshots":
            forbidden.add(path_key(p))
    return key in forbidden or len(key) <= 3


def format_size(num_bytes: float) -> str:
    size = float(num_bytes)
    for unit in ("o", "Ko", "Mo", "Go"):
        if abs(size) < 1024:
            return f"{size:.0f} {unit}" if unit == "o" else f"{size:.1f} {unit}"
        size /= 1024
    return f"{size:.2f} To"


def is_admin() -> bool:
    try:
        return bool(ctypes.windll.shell32.IsUserAnAdmin())
    except (OSError, AttributeError):
        return False
