"""Applications fermées (plus aucune fenêtre) dont des processus restent actifs.

Windows ne dit pas si un processus resté ouvert est inutile : Lympha attend un délai, vérifie que le programme ne
travaille plus, puis pose la question. Rien n'est fermé sans réponse de l'utilisateur.

  take_snapshot()  photographie des processus et de leurs fenêtres (Windows)
  Tracker          décide quand poser la question (aucun appel à Windows : testable)
  close()          demande une fermeture normale, puis arrête ce qui reste
"""
from __future__ import annotations

import ctypes
import json
import os
import re
import time
from ctypes import wintypes
from dataclasses import dataclass, field

import psutil

from .config import DATA_DIR
from .memory import _own_pids, _path_risks
from .process_info import AVOID, ProcessInfo, describe
from .threats import RISK_DANGER, norm, system_dirs
from .utils import Callback, noop

DELAY = 15           # secondes sans fenêtre avant de poser la question
QUIET = 8            # durée minimale de calme mesurée
MIN_OPEN = 3         # une fenêtre plus brève est un écran de lancement ou une notification
MIN_MEMORY = 20 * 1024 * 1024
MAX_CPU = 0.05       # part d'un cœur
MAX_IO = 100 * 1024  # octets par seconde, disque et réseau confondus

# Programmes qui en font tourner d'autres : leurs processus n'appartiennent pas à une seule application.
SHARED = {"python.exe", "pythonw.exe", "py.exe", "node.exe", "java.exe", "javaw.exe", "dotnet.exe", "cmd.exe",
          "powershell.exe", "pwsh.exe", "windowsterminal.exe", "openconsole.exe", "conhost.exe", "wsl.exe", "bash.exe",
          "wscript.exe", "cscript.exe", "mshta.exe", "electron.exe", "msedgewebview2.exe", "lympha.exe"}
WEBVIEW = "msedgewebview2.exe"


@dataclass(frozen=True)
class Proc:
    pid: int
    parent: int
    exe: str               # chemin complet
    created: float = 0.0
    window: bool = False   # une fenêtre visible, quelle qu'elle soit
    main: bool = False     # une vraie fenêtre d'application


@dataclass
class Leftover:
    key: str
    name: str
    exe: str
    processes: list[Proc]
    memory: int = 0
    info: ProcessInfo | None = None


# ----------------------------------------------------------------------
# Windows
# ----------------------------------------------------------------------
_user = ctypes.WinDLL("user32", use_last_error=True)
_kernel = ctypes.WinDLL("kernel32", use_last_error=True)
_dwm = ctypes.WinDLL("dwmapi")
_ENUM = ctypes.WINFUNCTYPE(wintypes.BOOL, wintypes.HWND, wintypes.LPARAM)
_user.EnumWindows.argtypes = [_ENUM, wintypes.LPARAM]
for _function in ("IsWindowVisible", "IsIconic", "GetWindowTextLengthW"):
    getattr(_user, _function).argtypes = [wintypes.HWND]
_user.GetWindow.argtypes = [wintypes.HWND, wintypes.UINT]
_user.GetWindow.restype = wintypes.HWND
_user.GetWindowLongW.argtypes = [wintypes.HWND, ctypes.c_int]
_user.GetWindowRect.argtypes = [wintypes.HWND, ctypes.POINTER(wintypes.RECT)]
_user.GetWindowThreadProcessId.argtypes = [wintypes.HWND, ctypes.POINTER(wintypes.DWORD)]
_user.SendMessageTimeoutW.argtypes = [wintypes.HWND, wintypes.UINT, wintypes.WPARAM, wintypes.LPARAM, wintypes.UINT,
                                      wintypes.UINT, ctypes.POINTER(ctypes.c_size_t)]
_user.SendMessageTimeoutW.restype = ctypes.c_ssize_t
_dwm.DwmGetWindowAttribute.argtypes = [wintypes.HWND, wintypes.DWORD, ctypes.c_void_p, wintypes.DWORD]
_kernel.OpenProcess.argtypes = [wintypes.DWORD, wintypes.BOOL, wintypes.DWORD]
_kernel.OpenProcess.restype = wintypes.HANDLE
_kernel.CloseHandle.argtypes = [wintypes.HANDLE]
_kernel.ProcessIdToSessionId.argtypes = [wintypes.DWORD, ctypes.POINTER(wintypes.DWORD)]
_kernel.CreateToolhelp32Snapshot.argtypes = [wintypes.DWORD, wintypes.DWORD]
_kernel.CreateToolhelp32Snapshot.restype = wintypes.HANDLE


class _Entry(ctypes.Structure):  # PROCESSENTRY32W
    _fields_ = [("dwSize", wintypes.DWORD), ("cntUsage", wintypes.DWORD), ("th32ProcessID", wintypes.DWORD),
                ("th32DefaultHeapID", ctypes.c_size_t), ("th32ModuleID", wintypes.DWORD),
                ("cntThreads", wintypes.DWORD), ("th32ParentProcessID", wintypes.DWORD),
                ("pcPriClassBase", wintypes.LONG), ("dwFlags", wintypes.DWORD), ("szExeFile", wintypes.WCHAR * 260)]


_kernel.Process32FirstW.argtypes = [wintypes.HANDLE, ctypes.POINTER(_Entry)]
_kernel.Process32NextW.argtypes = [wintypes.HANDLE, ctypes.POINTER(_Entry)]
_GWL_EXSTYLE, _TOOLWINDOW, _GW_OWNER, _CLOAKED = -20, 0x80, 4, 14
_PROCESS_TERMINATE = 0x0001
_QUERYENDSESSION, _ENDSESSION, _CLOSEAPP, _ABORTIFHUNG = 0x0011, 0x0016, 0x1, 0x2


def _enum_windows(visit) -> None:
    def callback(hwnd, _param):
        visit(hwnd)
        return True
    _user.EnumWindows(_ENUM(callback), 0)


def _window_pid(hwnd) -> int:
    pid = wintypes.DWORD()
    _user.GetWindowThreadProcessId(hwnd, ctypes.byref(pid))
    return pid.value


def windows() -> tuple[set[int], set[int]]:
    """(PID avec une fenêtre visible, PID avec une vraie fenêtre d'application). Une fenêtre réduite compte."""
    visible, real = set(), set()

    def visit(hwnd):
        if not _user.IsWindowVisible(hwnd):
            return
        rect = wintypes.RECT()
        _user.GetWindowRect(hwnd, ctypes.byref(rect))
        large = bool(_user.IsIconic(hwnd)) or (rect.right - rect.left > 120 and rect.bottom - rect.top > 100)
        titled = _user.GetWindowTextLengthW(hwnd) > 0
        if not (titled or large):
            return
        pid = _window_pid(hwnd)
        visible.add(pid)
        if not (titled and large) or pid in real or _user.GetWindow(hwnd, _GW_OWNER):
            return
        cloaked = wintypes.DWORD()
        _dwm.DwmGetWindowAttribute(hwnd, _CLOAKED, ctypes.byref(cloaked), ctypes.sizeof(cloaked))
        if not cloaked.value and not _user.GetWindowLongW(hwnd, _GWL_EXSTYLE) & _TOOLWINDOW:
            real.add(pid)

    _enum_windows(visit)
    return visible, real


def _process_tree() -> list[tuple[int, int, str]]:
    """(PID, parent, nom) de chaque processus. Bien plus rapide que de les interroger un par un."""
    handle = _kernel.CreateToolhelp32Snapshot(0x2, 0)
    if handle in (None, wintypes.HANDLE(-1).value):
        return []
    try:
        entry, found = _Entry(), []
        entry.dwSize = ctypes.sizeof(entry)
        more = _kernel.Process32FirstW(handle, ctypes.byref(entry))
        while more:
            found.append((entry.th32ProcessID, entry.th32ParentProcessID, entry.szExeFile))
            more = _kernel.Process32NextW(handle, ctypes.byref(entry))
        return found
    finally:
        _kernel.CloseHandle(handle)


def _session(pid: int) -> int:
    value = wintypes.DWORD()
    return value.value if _kernel.ProcessIdToSessionId(pid, ctypes.byref(value)) else -1


def _details(pid: int, session: int) -> tuple[str, float]:
    if pid and _session(pid) == session:
        try:
            process = psutil.Process(pid)
            return process.exe(), process.create_time()
        except (psutil.Error, OSError):
            pass
    return "", 0.0


def take_snapshot(cache: dict | None = None) -> list[Proc]:
    """Processus de la session Windows en cours (les services tournent dans une autre).

    ``cache`` : gardé d'un appel à l'autre, il évite de relire le chemin de programmes qui n'ont pas changé.
    """
    cache = {} if cache is None else cache
    visible, real = windows()
    session, tree = _session(os.getpid()), _process_tree()
    for gone in cache.keys() - set(tree):
        del cache[gone]
    result = []
    for item in tree:
        pid, parent, _name = item
        if item not in cache:
            cache[item] = _details(pid, session)
        exe, created = cache[item]
        if exe:
            result.append(Proc(pid, parent, exe, created, pid in visible, pid in real))
    return result


def usage(pids) -> dict[int, tuple[float, int]]:
    """PID -> (secondes de processeur, octets lus et écrits sur disque et réseau) depuis son lancement."""
    result = {}
    for pid in pids:
        try:
            process = psutil.Process(pid)
            cpu, io = process.cpu_times(), process.io_counters()
            result[pid] = cpu.user + cpu.system, io.read_bytes + io.write_bytes + io.other_bytes
        except (psutil.Error, OSError):
            pass
    return result


def _can_close(pid: int) -> bool:
    handle = _kernel.OpenProcess(_PROCESS_TERMINATE, False, pid)
    if handle:
        _kernel.CloseHandle(handle)
    return bool(handle)


def private_memory(pids) -> int:
    total = 0
    for pid in pids:
        try:
            total += getattr(psutil.Process(pid).memory_info(), "private", 0)
        except (psutil.Error, OSError):
            pass
    return total


# ----------------------------------------------------------------------
# À quelle application appartient un processus ?
# ----------------------------------------------------------------------
def app_key(exe: str) -> str:
    """Identité stable d'une application : son chemin, sans le numéro de version que les mises à jour changent."""
    path = re.sub(r"\\(app-|v)?\d+(\.\d+)+[^\\]*(?=\\)", r"\\*", norm(exe))
    return re.sub(r"_\d+(\.\d+)+_", "_*_", path)


def app_name(exe: str) -> str:
    """« Discord » plutôt que Discord.exe."""
    stem = os.path.splitext(os.path.basename(exe))[0]
    return stem[:1].upper() + stem[1:]


def _folder(exe: str) -> str:
    """Dossier propre à l'application, ou "" si c'est un dossier où se côtoient des programmes sans rapport."""
    folder = os.path.dirname(norm(exe))
    home = norm(os.path.expanduser("~"))
    shared = {home, *(os.path.join(home, d) for d in ("desktop", "downloads", "documents"))}
    return "" if len(folder) <= 3 or folder in shared else folder + os.sep


def _same_app(parent: Proc, child: Proc) -> bool:
    if norm(parent.exe) == norm(child.exe):
        return True
    folder = _folder(parent.exe)
    return bool(folder) and norm(child.exe).startswith(folder)


def eligible(exe: str, protected=()) -> bool:
    """Faux pour ce que Lympha ne propose jamais de fermer : Windows, protégés, partagés, suspects (autre alerte)."""
    path = norm(exe)
    name = os.path.basename(path)
    return not (not name or name in SHARED or name in protected or path.startswith(system_dirs())
                or _path_risks(exe)[0] >= RISK_DANGER or describe(name, exe).advice == AVOID)


class _Tree:
    def __init__(self, snapshot: list[Proc], own=frozenset(), protected=()):
        self.procs = {p.pid: p for p in snapshot if p.pid not in own}
        self.protected = protected
        self.children: dict[int, list[Proc]] = {}
        for p in self.procs.values():
            if self._parent(p):
                self.children.setdefault(p.parent, []).append(p)

    def _parent(self, p: Proc) -> Proc | None:
        parent = self.procs.get(p.parent)
        # Un PID peut être réutilisé : un vrai parent est plus ancien que son enfant.
        return parent if parent and parent.pid != p.pid and parent.created <= p.created else None

    def root(self, p: Proc) -> Proc:
        """Remonte au programme principal (ex. la fenêtre de Steam appartient à un de ses sous-programmes)."""
        seen = {p.pid}
        while ((parent := self._parent(p)) and parent.pid not in seen and _same_app(parent, p)
               and eligible(parent.exe, self.protected)):
            seen.add(parent.pid)
            p = parent
        return p

    def _descendants(self, p: Proc) -> list[Proc]:
        found, todo, seen = [], [p], {p.pid}
        while todo:
            for child in self.children.get(todo.pop().pid, ()):
                if child.pid not in seen:
                    seen.add(child.pid)
                    found.append(child)
                    todo.append(child)
        return found

    def members(self, key: str) -> tuple[list[Proc], bool]:
        """(processus de l'application, une fenêtre est-elle encore ouverte ?).

        Un programme étranger lancé par l'application n'en fait pas partie, mais sa fenêtre suffit à ne rien proposer :
        un jeu lancé depuis son magasin a encore besoin de lui.
        """
        members: dict[int, Proc] = {}
        opened = False
        for p in [p for p in self.procs.values() if app_key(p.exe) == key]:
            members[p.pid] = p
            opened |= p.window
            for child in self._descendants(p):
                opened |= child.window
                if _same_app(p, child) or os.path.basename(norm(child.exe)) == WEBVIEW:
                    members[child.pid] = child
        return list(members.values()), opened


# ----------------------------------------------------------------------
# Quand poser la question ?
# ----------------------------------------------------------------------
@dataclass
class _State:
    exe: str
    since: float                 # première fenêtre vue
    opened: bool = False         # restée ouverte assez longtemps
    closed: float | None = None
    samples: list[tuple[float, dict]] = field(default_factory=list)


class Tracker:
    """Reçoit une photographie toutes les quelques secondes ; renvoie les applications à signaler, une seule fois par
    fermeture. Une application déjà sans fenêtre quand Lympha démarre n'est jamais signalée."""

    def __init__(self, protected=(), ignored=frozenset(), own=frozenset(), measure=usage):
        self.protected = {p.lower() for p in protected}
        self.ignored = set(ignored)
        self.own = own
        self.measure = measure
        self._states: dict[str, _State] = {}

    def update(self, now: float, snapshot: list[Proc]) -> list[tuple[str, str, list[Proc]]]:
        tree = _Tree(snapshot, self.own, self.protected)
        for p in tree.procs.values():
            if p.main and eligible(p.exe, self.protected):
                root = tree.root(p)
                key = app_key(root.exe)
                if key not in self._states and key not in self.ignored:
                    self._states[key] = _State(root.exe, now)
        ready = []
        for key, state in list(self._states.items()):
            members, opened = tree.members(key)
            if not members or key in self.ignored:
                del self._states[key]
            elif opened:
                state.opened |= now - state.since >= MIN_OPEN
                state.closed, state.samples = None, []
            elif not state.opened:
                del self._states[key]
            else:
                if state.closed is None:
                    state.closed = now
                state.samples.append((now, self.measure([p.pid for p in members])))
                if now - state.closed >= DELAY and self._quiet(state):
                    del self._states[key]  # une seule question ; la suite attend une nouvelle fenêtre
                    ready.append((key, state.exe, members))
        return ready

    @staticmethod
    def _quiet(state: _State) -> bool:
        """Processeur, disque et réseau presque au repos pendant les dernières secondes."""
        now, last = state.samples[-1]
        older = [s for s in state.samples if now - s[0] >= QUIET]
        if not older:
            return False
        then, first = older[-1]
        state.samples = [s for s in state.samples if s[0] >= then]
        common = last.keys() & first.keys()
        if not common:
            return False
        span = now - then
        cpu = sum(last[p][0] - first[p][0] for p in common) / span
        io = sum(last[p][1] - first[p][1] for p in common) / span
        return cpu <= MAX_CPU and io <= MAX_IO


class Monitor:
    """Tracker branché sur Windows. ``poll`` s'appelle toutes les 3 secondes environ, hors du thread graphique."""

    def __init__(self, protected=(), ignored=frozenset()):
        self.tracker = Tracker(protected, ignored, _own_pids())
        self._cache: dict = {}

    def poll(self) -> list[Leftover]:
        found = []
        for key, exe, members in self.tracker.update(time.monotonic(), take_snapshot(self._cache)):
            members = [p for p in members if _can_close(p.pid)]
            size = private_memory(p.pid for p in members)
            if members and size >= MIN_MEMORY:
                found.append(Leftover(key, app_name(exe), exe, members, size, describe(os.path.basename(exe), exe)))
        return found


# ----------------------------------------------------------------------
# Fermeture
# ----------------------------------------------------------------------
class Refused(Exception):
    """L'application n'a pas été fermée ; le message est affichable tel quel."""


def _alive(processes: list[Proc]) -> list[psutil.Process]:
    """Les mêmes processus que sur la photographie : un PID peut avoir changé de programme."""
    alive = []
    for p in processes:
        try:
            process = psutil.Process(p.pid)
            if abs(process.create_time() - p.created) < 0.01 and norm(process.exe()) == norm(p.exe):
                alive.append(process)
        except (psutil.Error, OSError):
            pass
    return alive


def _ask_to_close(pids: set[int]) -> bool:
    """Prévient l'application comme Windows à l'arrêt du PC : elle enregistre, ou refuse. False si elle refuse."""
    handles = []
    _enum_windows(lambda hwnd: handles.append(hwnd) if _window_pid(hwnd) in pids else None)
    accepted, answer = [], ctypes.c_size_t()

    def send(hwnd, message, value, timeout) -> int:
        answer.value = 1
        return _user.SendMessageTimeoutW(hwnd, message, value, _CLOSEAPP, _ABORTIFHUNG, timeout, ctypes.byref(answer))

    for hwnd in handles:
        refused = send(hwnd, _QUERYENDSESSION, 0, 3000) and not answer.value
        accepted.append(hwnd)
        if refused:
            for done in accepted:  # la demande est annulée pour tout le monde
                send(done, _ENDSESSION, 0, 1000)
            return False
    for hwnd in accepted:
        send(hwnd, _ENDSESSION, 1, 5000)
    return True


def close(item: Leftover, progress: Callback = noop, log: Callback = noop) -> int:
    """Ferme l'application et renvoie la mémoire libérée. Ne fait rien si elle a été rouverte entre-temps."""
    members, opened = _Tree(take_snapshot(), _own_pids()).members(item.key)
    if opened:
        raise Refused(f"{item.name} a été rouvert : rien n'a été fermé.")
    processes = _alive([p for p in members if _can_close(p.pid)])  # la liste a pu changer depuis la question
    if not processes:
        return 0
    size = private_memory(p.pid for p in processes)
    if not _ask_to_close({p.pid for p in processes}):
        raise Refused(f"{item.name} a demandé à rester ouvert : il a peut-être un travail à enregistrer. Rouvre-le.")
    _gone, alive = psutil.wait_procs(processes, timeout=5)
    for process in alive:
        try:
            process.kill()
        except psutil.Error:
            pass
    _gone, alive = psutil.wait_procs(alive, timeout=3)
    if alive:
        raise Refused(f"{item.name} n'a pas pu être fermé entièrement.")
    return size


# ----------------------------------------------------------------------
# Historique et choix
# ----------------------------------------------------------------------
class History:
    """Ce qui a été demandé et répondu, par application (arriere-plan.json dans le dossier de données)."""

    def __init__(self, path=None):
        self.path = path or DATA_DIR / "arriere-plan.json"
        try:
            data = json.loads(self.path.read_text(encoding="utf-8"))
            self.apps = {k: v for k, v in data.items() if isinstance(v, dict)}
        except (OSError, ValueError, AttributeError):
            self.apps = {}

    def ignored(self) -> set[str]:
        return {k for k, v in self.apps.items() if v.get("ignored")}

    def record(self, key: str, name: str, answer: str, freed: int = 0) -> None:
        """``answer`` : closed, kept ou missed (pas de réponse)."""
        app = self.apps.setdefault(key, {})
        app["name"], app["last"] = name, time.time()
        app[answer] = app.get(answer, 0) + 1
        app["freed"] = app.get("freed", 0) + freed
        self._save()

    def set_ignored(self, key: str, name: str, ignored: bool) -> None:
        self.apps.setdefault(key, {"last": time.time()}).update(name=name, ignored=ignored)
        self._save()

    def _save(self) -> None:
        try:
            self.path.parent.mkdir(parents=True, exist_ok=True)
            part = self.path.with_suffix(".part")
            part.write_text(json.dumps(self.apps, ensure_ascii=False, indent=1), encoding="utf-8")
            os.replace(part, self.path)
        except OSError:
            pass  # le choix reste valable jusqu'à la fermeture de Lympha
