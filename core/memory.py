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
from functools import lru_cache

import psutil

from .process_info import ProcessInfo, describe
from .report import Action, Kind
from .threats import RISK_DANGER, RISK_NONE, file_risks
from .utils import Callback, is_admin, noop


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
    risk: int = RISK_NONE
    risks: list[str] = field(default_factory=list)
    info: ProcessInfo | None = None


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


@lru_cache(maxsize=1)
def _own_pids() -> frozenset[int]:
    """Lympha lui-même. L'exe tourne en deux processus : le lanceur (parent) et l'application."""
    me = psutil.Process(os.getpid())
    pids = {me.pid}
    try:
        parent = me.parent()
        if parent and parent.exe() == me.exe():
            pids.add(parent.pid)
    except psutil.Error:
        pass
    return frozenset(pids)


def process_groups(protected: list[str] | tuple[str, ...] = ()) -> list[ProcessGroup]:
    """Processus regroupés par nom d'exécutable (ex. les 25 « chrome.exe » = 1 ligne).

    Un programme suspect a toujours sa propre ligne : un faux « svchost.exe » ne se cache pas parmi les vrais.
    """
    protected_set = {p.lower() for p in protected}
    me = psutil.Process(os.getpid())
    own = _own_pids()
    children = {c.pid for c in me.children(recursive=True)}
    current_user = me.username()
    windowed = _pids_with_visible_windows()

    groups: dict[tuple[str, str], ProcessGroup] = {}
    for proc in psutil.process_iter(["pid", "name", "exe", "username", "memory_info"], ad_value=None):
        info = proc.info
        pid = info["pid"]
        if pid in own or pid == 0:
            continue
        name = info["name"] or f"pid {pid}"
        exe = info["exe"] or ""
        risk, risks = _path_risks(exe)
        if pid in children and risk < RISK_DANGER:
            continue
        key = (name.lower(), exe.lower() if risk else "")
        group = groups.setdefault(key, ProcessGroup(name=name, risk=risk, risks=risks))
        group.pids.append(pid)
        mem = info["memory_info"]
        if mem is not None:
            group.private += getattr(mem, "private", 0)
            group.working_set += mem.rss
        group.has_window = group.has_window or pid in windowed
        group.users.add(info["username"] or "SYSTÈME / inaccessible")
        if not group.exe and info["exe"]:
            group.exe = info["exe"]

    admin = is_admin()
    for (name, _path), group in groups.items():
        group.info = describe(group.name, group.exe, group.risk)
        if group.risk >= RISK_DANGER:  # imiter un nom protégé ne protège pas
            group.killable = admin or group.users == {current_user}
            group.reason = "" if group.killable else "appartient au système : relance Lympha en administrateur"
        elif name in protected_set:
            group.reason = "protégé (liste [memory].protected)"
        elif group.users != {current_user}:
            group.reason = "appartient au système ou à un autre utilisateur"
        else:
            group.killable = True
    return sorted(groups.values(), key=lambda g: g.private, reverse=True)


@lru_cache(maxsize=4096)
def _path_risks(exe: str) -> tuple[int, list[str]]:
    return file_risks(exe)


def running_threats() -> list[ProcessGroup]:
    """Version légère de process_groups : seulement les programmes suspects en cours d'exécution."""
    own = _own_pids()
    found: dict[str, ProcessGroup] = {}
    for proc in psutil.process_iter(["pid", "name", "exe"], ad_value=None):
        exe = proc.info["exe"] or ""
        risk, risks = _path_risks(exe)
        if risk >= RISK_DANGER and proc.info["pid"] not in own:
            group = found.setdefault(exe.lower(), ProcessGroup(proc.info["name"] or exe, exe=exe, risk=risk, risks=risks))
            group.pids.append(proc.info["pid"])
    return list(found.values())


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
               extra={"pids": list(g.pids), "name": g.name, "exe": g.exe if g.risk >= RISK_DANGER else ""})
        for g in groups if g.killable
    ]
