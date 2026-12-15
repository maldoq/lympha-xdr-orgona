"""Nettoyage disque : fichiers temporaires, captures d'écran, corbeille.

Attention : ce module libère de l'ESPACE DISQUE, pas de la RAM (voir memory.py pour la RAM).
"""
from __future__ import annotations

import ctypes
import os
import time
from ctypes import wintypes

from .report import Action, Kind
from .utils import (
    Callback,
    is_forbidden_cleanup_root,
    noop,
    path_key,
    resolve_path,
    safe_walk,
)

RECYCLE_BIN_GROUP = "Corbeille Windows"


class _SHQUERYRBINFO(ctypes.Structure):
    _pack_ = 1 if ctypes.sizeof(ctypes.c_void_p) == 4 else 8
    _fields_ = [
        ("cbSize", wintypes.DWORD),
        ("i64Size", ctypes.c_longlong),
        ("i64NumItems", ctypes.c_longlong),
    ]


def recycle_bin_info() -> tuple[int, int]:
    """(taille en octets, nombre d'éléments) de la corbeille, tous disques confondus."""
    info = _SHQUERYRBINFO()
    info.cbSize = ctypes.sizeof(info)
    if ctypes.windll.shell32.SHQueryRecycleBinW(None, ctypes.byref(info)) != 0:
        return 0, 0
    return info.i64Size, info.i64NumItems


def empty_recycle_bin() -> None:
    flags = 0x1 | 0x2 | 0x4  # pas de confirmation, pas de barre de progression, pas de son
    hr = ctypes.windll.shell32.SHEmptyRecycleBinW(None, None, flags) & 0xFFFFFFFF
    if hr != 0 and recycle_bin_info()[1]:
        raise OSError(f"SHEmptyRecycleBin a échoué (code {hr:#010x})")


def _scan(root: str, min_age_days: float, kind: Kind, group: str) -> list[Action]:
    cutoff = time.time() - min_age_days * 86400
    actions = []
    for dirpath, _dirnames, filenames in safe_walk(root):
        for name in filenames:
            path = os.path.join(dirpath, name)
            try:
                st = os.lstat(path)
            except OSError:
                continue
            if st.st_mtime <= cutoff:
                actions.append(Action(kind, path, size=st.st_size, group=group))
    return actions


def plan_cleanup(
    targets: list[dict],
    include_recycle_bin: bool = False,
    progress: Callback = noop,
    log: Callback = noop,
) -> list[Action]:
    """Analyse les cibles de config/rules.toml [[cleaner.target]]. Ne supprime rien."""
    actions: list[Action] = []
    seen: set[str] = set()
    total = len(targets) + 1

    for i, target in enumerate(targets):
        name = target["name"]
        kind = Kind.TRASH if target.get("mode") == "trash" else Kind.DELETE
        min_age = float(target.get("min_age_days", 1))

        for raw in target.get("paths", []):
            root = resolve_path(raw)
            key = path_key(root)
            if key in seen:  # %TEMP% et %TMP% pointent souvent au même endroit
                continue
            seen.add(key)
            if is_forbidden_cleanup_root(root):
                log(f"⛔ Refusé (dossier protégé) : {root}")
                continue
            if not os.path.isdir(root):
                log(f"Introuvable, ignoré : {root}")
                continue
            found = _scan(root, min_age, kind, name)
            actions.extend(found)
            if target.get("prune_empty_dirs"):
                actions.append(Action(Kind.PRUNE_DIRS, root, group=name))
            log(f"{name} : {len(found)} fichier(s) de plus de {min_age:g} j dans {root}")
        progress(int((i + 1) * 100 / total))

    if include_recycle_bin:
        size, count = recycle_bin_info()
        log(f"{RECYCLE_BIN_GROUP} : {count} élément(s)")
        if count:
            actions.append(
                Action(Kind.EMPTY_RECYCLE_BIN, RECYCLE_BIN_GROUP, size=size,
                       group=RECYCLE_BIN_GROUP, extra={"count": count})
            )
    progress(100)
    return actions
