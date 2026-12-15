"""Analyse de la RAM : qui consomme vraiment, qui tourne sans fenêtre, qui se lance au démarrage.

Volontairement, aucune fonction ne « vide » la mémoire de travail (EmptyWorkingSet) :
ça repousse les pages dans le fichier d'échange et ralentit la machine juste après.
Le vrai gain vient de la fermeture des processus inutiles et de leur lancement automatique.
"""
from __future__ import annotations

import ctypes
import os
from ctypes import wintypes
from dataclasses import dataclass, field

import psutil

from .report import Action, Kind
from .utils import Callback, noop


@dataclass
class ProcessGroup:
    name: str
    pids: list[int] = field(default_factory=list)
    private: int = 0        # mémoire privée : ce que le processus occupe vraiment
    working_set: int = 0    # pages actuellement en RAM (inclut le partagé)
    has_window: bool = False
    users: set[str] = field(default_factory=set)
    exe: str = ""
    killable: bool = False
    reason: str = ""        # pourquoi il n'est pas fermable


@dataclass
class MemoryScan:
    groups: list[ProcessGroup]
    startup: list[StartupEntry]


def system_memory() -> dict:
    vm = psutil.virtual_memory()
    sw = psutil.swap_memory()
    return {
        "total": vm.total, "used": vm.total - vm.available, "percent": vm.percent,
        "swap_total": sw.total, "swap_used": sw.used, "swap_percent": sw.percent,
    }


def _pids_with_visible_windows() -> set[int]:
    user32 = ctypes.windll.user32
    pids: set[int] = set()
    proc_type = ctypes.WINFUNCTYPE(wintypes.BOOL, wintypes.HWND, wintypes.LPARAM)

    def callback(hwnd, _lparam):
        if user32.IsWindowVisible(hwnd) and user32.GetWindowTextLengthW(hwnd) > 0:
            pid = wintypes.DWORD()
            user32.GetWindowThreadProcessId(hwnd, ctypes.byref(pid))
            pids.add(pid.value)
        return True

    user32.EnumWindows(proc_type(callback), 0)
    return pids


def process_groups(protected: list[str] | tuple[str, ...] = ()) -> list[ProcessGroup]:
    """Processus regroupés par nom d'exécutable (ex. les 25 « chrome.exe » = 1 ligne)."""
    protected_set = {p.lower() for p in protected}
    me = psutil.Process(os.getpid())
    own = {me.pid} | {c.pid for c in me.children(recursive=True)}
    current_user = me.username()
    windowed = _pids_with_visible_windows()

    groups: dict[str, ProcessGroup] = {}
    for proc in psutil.process_iter(["pid", "name", "exe", "username", "memory_info"], ad_value=None):
        info = proc.info
        pid = info["pid"]
        if pid in own or pid == 0:
            continue
        name = info["name"] or f"pid {pid}"
        group = groups.setdefault(name.lower(), ProcessGroup(name=name))
        group.pids.append(pid)
        mem = info["memory_info"]
        if mem is not None:
            group.private += getattr(mem, "private", 0)
            group.working_set += mem.rss
        group.has_window = group.has_window or pid in windowed
        group.users.add(info["username"] or "SYSTÈME / inaccessible")
        if not group.exe and info["exe"]:
            group.exe = info["exe"]

    for key, group in groups.items():
        if key in protected_set:
            group.reason = "protégé (liste [memory].protected)"
        elif group.users != {current_user}:
            group.reason = "appartient au système ou à un autre utilisateur"
        else:
            group.killable = True
    return sorted(groups.values(), key=lambda g: g.private, reverse=True)


# ----------------------------------------------------------------------
# Programmes lancés au démarrage
#
# Activer/désactiver se fait exactement comme le Gestionnaire des tâches : on ne touche PAS à l'entrée
# elle-même (clé Run, raccourci du dossier Démarrage), on écrit son état dans
# ...\Explorer\StartupApproved\<Run|Run32|StartupFolder>, dans la même ruche que l'entrée.
# Valeur REG_BINARY de 12 octets : 02 00 00 00 + 8 octets à 0 = activé ;
#                                  03 00 00 00 + FILETIME (date de désactivation) = désactivé.
# Les entrées « machine » (HKLM) demandent donc les droits administrateur.
# ----------------------------------------------------------------------
# Le démarrage vit dans core/startup.py ; ré-exporté ici pour les appelants existants.
from .startup import StartupEntry, set_startup_enabled, startup_entries  # noqa: E402,F401


def scan(protected: list[str] | tuple[str, ...] = (), progress: Callback = noop, log: Callback = noop) -> MemoryScan:
    progress(10)
    groups = process_groups(protected)
    progress(70)
    startup = startup_entries()
    progress(100)
    log(f"Mémoire : {sum(len(g.pids) for g in groups)} processus en {len(groups)} groupes, "
        f"{len(startup)} programme(s) au démarrage.")
    return MemoryScan(groups, startup)


def plan_kill(groups: list[ProcessGroup]) -> list[Action]:
    return [
        Action(Kind.KILL, g.name, size=g.private, group="Processus",
               extra={"pids": list(g.pids), "name": g.name})
        for g in groups if g.killable
    ]
