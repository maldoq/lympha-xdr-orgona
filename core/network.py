"""Programmes qui parlent à Internet ou qui occupent le processeur sans se montrer, et blocage par le pare-feu Windows.

Lympha lit la liste des connexions tenue par Windows : ni leur contenu, ni les noms de sites. Rien n'est envoyé, aucune
adresse n'est recherchée en ligne. Limites : une connexion de moins de quelques secondes peut passer entre deux lectures,
et le trafic UDP (dont une partie de celui des navigateurs) n'indique pas sa destination.
"""
from __future__ import annotations

import ctypes
import hashlib
import ipaddress
import json
import os
import sys
import threading
import time
import winreg
from ctypes import wintypes
from dataclasses import dataclass, field

import psutil

from . import leftovers, signature
from .config import DATA_DIR
from .persistence import elevated
from .threats import RISK_CRITICAL, RISK_DANGER, RISK_NONE, file_risks, installed_dirs, norm, system_dirs

WINDOWS, SIGNED, INSTALLED, UNSIGNED, UNKNOWN = "windows", "signed", "installed", "unsigned", "unknown"
NETWORK, CPU = "network", "cpu"

# Ports habituels des serveurs de minage. Les ports aussi courants dans les jeux (7777, 9999…) sont laissés de côté.
MINING_PORTS = {3333, 3334, 3357, 4444, 5555, 5556, 10128, 10343, 13333, 14433, 14444, 20128, 33333, 45560, 45700}
# Outils de Windows qui n'ont presque jamais de raison d'aller sur Internet, mais que les malwares détournent.
_HIJACKED = {"mshta.exe", "wscript.exe", "cscript.exe", "regsvr32.exe", "certutil.exe", "installutil.exe", "msbuild.exe"}
_SHELLS = {"powershell.exe", "pwsh.exe", "cmd.exe"}
_USUAL_PORTS = {21, 22, 25, 53, 80, 110, 143, 443, 465, 587, 853, 993, 995, 1433, 3306, 3389, 5432, 5985, 5986, 8080, 8443}

CPU_SHARE = 0.15     # part du processeur entier, avec au moins un cœur complet
CPU_TIME = 600       # secondes sans relâche
CPU_EVERY = 15       # secondes entre deux mesures
RECENT = 300         # un programme reste affiché 5 minutes après sa dernière connexion


@dataclass
class Program:
    path: str
    name: str
    origin: str = UNKNOWN
    level: int = RISK_NONE
    risks: list[str] = field(default_factory=list)


@dataclass
class Notice:
    kind: str
    level: int
    title: str
    details: list[str]
    path: str
    key: str
    quiet: bool = False  # la page Mémoire a déjà donné l'alerte : on complète seulement l'historique


def is_public(address: str) -> bool:
    try:
        ip = ipaddress.ip_address(address.partition("%")[0])
    except ValueError:
        return False
    return (getattr(ip, "ipv4_mapped", None) or ip).is_global


def identify(path: str, name: str = "") -> Program:
    """D'où vient ce programme ? Lit sa signature : à éviter dans l'interface."""
    program = Program(path, name or os.path.basename(path))
    target = norm(path)
    if not target or not os.path.isabs(target):
        return program
    program.level, program.risks = file_risks(path)
    signed = signature.check(path)
    windows = norm(os.environ.get("SystemRoot", r"C:\Windows")) + os.sep
    in_temp = target.startswith(os.path.join(windows, "temp") + os.sep)
    if target.startswith(windows) and not in_temp and signed != signature.UNSIGNED:
        program.origin = WINDOWS
    elif signed == signature.SIGNED:
        program.origin = SIGNED
    elif target.startswith(installed_dirs()):
        program.origin = INSTALLED
    elif signed == signature.UNSIGNED:
        program.origin = UNSIGNED
    return program


def judge(program: Program, remotes: set[tuple[str, int]]) -> tuple[int, list[str]]:
    """(niveau, raisons) d'après les adresses publiques contactées. ``RISK_NONE`` : rien d'anormal."""
    base = os.path.basename(norm(program.path)) or program.name.lower()
    if not remotes:
        return RISK_NONE, []
    ports = {port for _ip, port in remotes}
    if ports & MINING_PORTS and program.origin not in (SIGNED, INSTALLED):
        port = min(ports & MINING_PORTS)
        return (RISK_CRITICAL if program.level >= RISK_DANGER else RISK_DANGER,
                [f"Contacte un serveur sur le port {port}, souvent utilisé pour miner de la cryptomonnaie", *program.risks])
    if program.origin == WINDOWS and base in _HIJACKED:
        return RISK_DANGER, ["Cet outil de Windows ne va presque jamais sur Internet, mais des malwares s'en servent pour "
                             "télécharger la suite"]
    if base in _SHELLS and ports - _USUAL_PORTS:
        return RISK_DANGER, [f"Une fenêtre de commandes parle à un serveur sur un port inhabituel ({min(ports - _USUAL_PORTS)})"]
    return RISK_NONE, []


# ----------------------------------------------------------------------
# Pare-feu Windows
# ----------------------------------------------------------------------
_RULES = r"SYSTEM\CurrentControlSet\Services\SharedAccess\Parameters\FirewallPolicy"
_PREFIX, GROUP = "Lympha-", "Lympha"


def _rule(path: str) -> str:
    return _PREFIX + hashlib.sha256(norm(path).encode()).hexdigest()[:20]


def blocked() -> dict[str, str]:
    """{chemin normalisé: chemin} des programmes bloqués par Lympha, lus dans le registre du pare-feu."""
    found = {}
    try:
        with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, _RULES + r"\FirewallRules") as key:
            for i in range(winreg.QueryInfoKey(key)[1]):
                name, value, _type = winreg.EnumValue(key, i)
                if name.startswith(_PREFIX) and name.endswith("-out"):
                    parts = dict(p.partition("=")[::2] for p in str(value).split("|"))
                    if parts.get("Action") == "Block" and parts.get("Active") == "TRUE" and parts.get("App"):
                        found[norm(parts["App"])] = parts["App"]
    except OSError:
        pass
    return found


def firewall_on() -> bool:
    """Faux si le pare-feu de Windows est coupé sur un type de réseau : les blocages y seraient sans effet."""
    for profile in ("StandardProfile", "PublicProfile"):
        try:
            with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, rf"{_RULES}\{profile}") as key:
                if not winreg.QueryValueEx(key, "EnableFirewall")[0]:
                    return False
        except OSError:
            pass
    return True


def can_block(path: str) -> bool:
    """Jamais un programme de Windows (tout le réseau peut en dépendre), ni Lympha."""
    target = norm(path)
    return bool(target and os.path.isabs(target) and not target.startswith(("\\\\", *system_dirs()))
                and target != norm(sys.executable) and _quotable(path))


def _quotable(path: str) -> bool:
    return not any(ord(c) < 32 or c in '"%' for c in path)


def _quote(text: str) -> str:
    """Entre guillemets simples pour PowerShell, qui accepte aussi les guillemets typographiques."""
    if not _quotable(text):
        raise ValueError("Le nom de ce programme contient des caractères interdits.")
    for quote in "'\u2018\u2019\u201a\u201b":
        text = text.replace(quote, quote * 2)
    return f"'{text}'"


def block_script(path: str) -> str:
    if not can_block(path):
        raise ValueError("Lympha ne bloque pas les programmes de Windows : tout le réseau du PC pourrait s'arrêter.")
    rule = _rule(path)
    common = (f"-DisplayName {_quote('Lympha : ' + os.path.basename(path))} -Group '{GROUP}' -Program {_quote(path)} "
              "-Action Block -Profile Any")
    return f"{unblock_script(path)}; " + "; ".join(
        f"New-NetFirewallRule -Name '{rule}-{end}' -Direction {way} {common}" for way, end in (("Outbound", "out"), ("Inbound", "in")))


def unblock_script(path: str) -> str:
    rule = _rule(path)
    return f"Remove-NetFirewallRule -Name '{rule}-out','{rule}-in' -ErrorAction SilentlyContinue"


def _powershell(script: str) -> bool:
    return elevated(r"WindowsPowerShell\v1.0\powershell.exe", ["-NoProfile", "-NonInteractive", "-Command", script])


def block(path: str) -> bool:
    """Windows demande l'accord administrateur. Faux si c'est refusé."""
    return _powershell(block_script(path))


def unblock(path: str) -> bool:
    return _powershell(unblock_script(path))


def unblock_all() -> bool:
    return _powershell(f"Remove-NetFirewallRule -Group '{GROUP}'")


# ----------------------------------------------------------------------
# Suivi
# ----------------------------------------------------------------------
_kernel = ctypes.WinDLL("kernel32")
_kernel.OpenProcess.argtypes = [wintypes.DWORD, wintypes.BOOL, wintypes.DWORD]
_kernel.OpenProcess.restype = wintypes.HANDLE
_kernel.GetProcessTimes.argtypes = [wintypes.HANDLE, *[ctypes.POINTER(ctypes.c_ulonglong)] * 4]
_kernel.CloseHandle.argtypes = [wintypes.HANDLE]


def process_times(pid: int) -> tuple[int, float] | None:
    """(création, secondes de processeur). None si le programme est protégé ou fermé.

    psutil relit alors tout le système (15 ms par programme) : trop lourd pour une surveillance continue.
    """
    handle = _kernel.OpenProcess(0x1000, False, pid)  # PROCESS_QUERY_LIMITED_INFORMATION
    if not handle:
        return None
    try:
        values = [ctypes.c_ulonglong() for _ in range(4)]
        if not _kernel.GetProcessTimes(handle, *map(ctypes.byref, values)):
            return None
        return values[0].value, (values[2].value + values[3].value) / 1e7
    finally:
        _kernel.CloseHandle(handle)


@dataclass
class _Process:
    created: int  # 0 si Windows ne le dit pas
    path: str
    name: str
    cpu: float = 0.0
    at: float = 0.0
    share: float = 0.0
    busy: float = 0.0   # secondes d'activité soutenue
    calm: int = 0


class Monitor:
    """``poll`` est appelé par un seul thread ; ``rows`` peut l'être par l'interface."""

    def __init__(self, path=None, now=time.time, trusted=lambda _path: False):
        self.path = path or DATA_DIR / "reseau.json"
        self.error = ""
        self.trusted = trusted
        self.blocked: dict[str, str] = {}
        self.firewall = True
        self._now = now
        self._lock = threading.Lock()
        self._programs: dict[str, tuple[tuple, Program]] = {}
        self._processes: dict[int, _Process] = {}
        self._seen: dict[str, dict] = {}
        self._next_cpu = 0.0
        try:
            told = json.loads(self.path.read_text(encoding="utf-8"))["told"]
            self._told = {str(k): float(v) for k, v in told.items()}
        except (OSError, ValueError, KeyError, TypeError, AttributeError):
            self._told = {}

    # ------------------------------------------------------------------
    def poll(self) -> list[Notice]:
        now, notices = self._now(), []
        remotes, counts, listening = self._read()
        tree = leftovers.process_tree()
        alive = {pid for pid, _parent, _name in tree}
        with self._lock:
            for pid in set(self._processes) - alive:
                del self._processes[pid]
        names = {pid: name for pid, _parent, name in tree}
        active: dict[str, dict] = {}
        for pid in {*remotes, *listening}:
            process = self._process(pid, names.get(pid, ""))
            if not process:
                continue
            key = norm(process.path) or process.name.lower()
            entry = active.setdefault(key, {"process": process, "remotes": set(), "count": 0, "listening": False})
            entry["remotes"] |= remotes.get(pid, set())
            entry["count"] += counts.get(pid, 0)
            entry["listening"] |= pid in listening
        for key, entry in active.items():
            if not entry["remotes"]:
                continue
            program = self._program(entry["process"].path, entry["process"].name)
            with self._lock:
                row = self._seen.setdefault(key, {"key": key, "remotes": {}, "level": RISK_NONE, "reasons": []})
                row.update(program=program, last=now, count=entry["count"], listening=entry["listening"])
                for remote in entry["remotes"]:
                    row["remotes"][remote] = now
                for old in sorted(row["remotes"], key=row["remotes"].get)[:-50]:
                    del row["remotes"][old]
            if program.path and self._ignored(program.path):
                row["level"], row["reasons"] = RISK_NONE, []
                continue
            level, reasons = judge(program, entry["remotes"])
            quiet = not level and program.level >= RISK_DANGER
            if quiet:
                level, reasons = program.level, program.risks
            row["level"], row["reasons"] = max(level, row["level"]), reasons or row["reasons"]
            if level:
                where = sorted(f"{ip}, port {port}" for ip, port in entry["remotes"])[:5]
                title = f"Programme suspect sur Internet : {program.name}" if quiet else f"Connexion suspecte : {program.name}"
                notices += self._tell(NETWORK, level, title, [*reasons, *(f"Adresse : {w}" for w in where)], program, quiet)
        with self._lock:
            for key, row in list(self._seen.items()):
                if key not in active or not active[key]["remotes"]:
                    row["count"] = 0
                    if now - row["last"] > RECENT:
                        del self._seen[key]
        if now >= self._next_cpu:
            self._next_cpu = now + CPU_EVERY
            self.blocked, self.firewall = blocked(), firewall_on()
            notices += self._poll_cpu(tree, now)
        if notices:
            self._save()
        return notices

    def rows(self) -> list[dict]:
        """Programmes vus sur Internet depuis 5 minutes, et ceux que Lympha bloque."""
        with self._lock:
            busy: dict[str, float] = {}
            for process in self._processes.values():
                key = norm(process.path) or process.name.lower()
                busy[key] = busy.get(key, 0) + process.share
            rows = [{**r, "remotes": sorted(r["remotes"].items(), key=lambda i: -i[1]), "blocked": k in self.blocked,
                     "share": busy.get(k)} for k, r in self._seen.items()]
            for key, path in self.blocked.items():
                if key not in self._seen:
                    known = self._programs.get(path)
                    program = known[1] if known else Program(path, os.path.basename(path))
                    rows.append({"key": key, "program": program, "remotes": [], "level": RISK_NONE, "reasons": [], "last": 0,
                                 "count": 0, "listening": False, "blocked": True, "share": None})
        return rows

    # ------------------------------------------------------------------
    @staticmethod
    def _read() -> tuple[dict[int, set], dict[int, int], set[int]]:
        """({pid: adresses publiques}, {pid: nombre de connexions}, pid qui acceptent des connexions d'autres machines)."""
        remotes, counts, listening = {}, {}, set()
        for c in psutil.net_connections("tcp"):
            if not c.pid:
                continue
            if c.status == psutil.CONN_LISTEN:
                if not c.laddr.ip.startswith("127.") and c.laddr.ip != "::1":
                    listening.add(c.pid)
            elif c.raddr and c.status in (psutil.CONN_ESTABLISHED, psutil.CONN_SYN_SENT) and is_public(c.raddr.ip):
                remotes.setdefault(c.pid, set()).add((c.raddr.ip, c.raddr.port))
                counts[c.pid] = counts.get(c.pid, 0) + 1
        return remotes, counts, listening

    def _process(self, pid: int, name: str) -> _Process | None:
        """Windows réutilise les numéros : la date de création confirme que c'est le même programme."""
        times = process_times(pid)
        created = times[0] if times else 0
        known = self._processes.get(pid)
        if known and known.created == created and name in ("", known.name):
            return known
        try:
            path = psutil.Process(pid).exe()
        except psutil.NoSuchProcess:
            return None
        except (psutil.Error, OSError):
            path = ""
        found = _Process(created, path, name or os.path.basename(path) or f"PID {pid}")
        with self._lock:
            self._processes[pid] = found
        return found

    def _program(self, path: str, name: str) -> Program:
        try:
            info = os.stat(path)
            stamp = info.st_mtime_ns, info.st_size
        except (OSError, ValueError):
            stamp = ()
        known = self._programs.get(path or name)
        if known and known[0] == stamp:
            return known[1]
        program = identify(path, name)
        self._programs[path or name] = stamp, program
        return program

    def _ignored(self, path: str) -> bool:
        return norm(path) == norm(sys.executable) or self.trusted(path)

    # ------------------------------------------------------------------
    def _poll_cpu(self, tree: list[tuple[int, int, str]], now: float) -> list[Notice]:
        """Programme sans signature ni fenêtre qui occupe le processeur sans relâche, comme un mineur."""
        parents = {pid: (parent, name.lower()) for pid, parent, name in tree}
        shown = None
        safe = (*system_dirs(), *installed_dirs())
        notices = []
        for pid, _parent, name in tree:
            if pid in (0, 4) or pid == os.getpid():
                continue
            process = self._process(pid, name)
            if not process or not process.path or norm(process.path).startswith(safe):
                continue
            times = process_times(pid)
            if times:
                used = times[1]
            else:  # programme protégé ou lancé par un autre compte
                try:
                    spent = psutil.Process(pid).cpu_times()
                except psutil.Error:
                    continue
                used = spent.user + spent.system
            elapsed = now - process.at
            measured = process.at and 0 < elapsed <= CPU_EVERY * 4  # sinon : première mesure, ou PC sorti de veille
            process.share = max(0.0, used - process.cpu) / elapsed / (os.cpu_count() or 1) if measured else 0.0
            process.cpu, process.at = used, now
            if not measured:
                process.busy = 0.0
                continue
            if process.share < max(CPU_SHARE, 0.95 / (os.cpu_count() or 1)):
                process.calm += 1
                if process.calm > 1:
                    process.busy = 0.0
                continue
            process.calm = 0
            process.busy += elapsed
            if process.busy < CPU_TIME or self._ignored(process.path):
                continue
            program = self._program(process.path, process.name)
            if program.origin != UNSIGNED:
                continue
            shown = leftovers.windows()[0] if shown is None else shown
            if self._has_window(pid, parents, shown):
                continue
            notices += self._tell(
                CPU, max(RISK_DANGER, program.level), f"Utilise le processeur sans relâche : {program.name}",
                [f"Occupe {process.share:.0%} du processeur depuis plus de {round(process.busy / 60)} minutes, sans fenêtre visible",
                 "Aucune signature valide : impossible de savoir qui l'a créé",
                 *(r for r in program.risks if "signature" not in r)], program)
        return notices

    @staticmethod
    def _has_window(pid: int, parents: dict[int, tuple[int, str]], shown: set[int]) -> bool:
        """Lui, ou le programme qui l'a lancé (terminal, éditeur…). L'Explorateur ne compte pas : il lance tout."""
        done = set()
        while pid in parents and pid not in done:
            done.add(pid)
            parent, name = parents[pid]
            if name == "explorer.exe":
                return False
            if pid in shown:
                return True
            pid = parent
        return False

    def _tell(self, kind: str, level: int, title: str, details: list[str], program: Program, quiet: bool = False) -> list[Notice]:
        """Une seule fois par programme et par motif, tant que son fichier ne change pas."""
        stamp = self._programs.get(program.path or program.name, ((), None))[0]
        motive = f"{kind}{'-discret' if quiet else ''}"
        key = f"{motive}:{norm(program.path) or program.name.lower()}:{'-'.join(map(str, stamp))}"
        if key in self._told:
            return []
        self._told[key] = self._now()
        return [Notice(kind, level, title, details, program.path, key, quiet)]

    def _save(self) -> None:
        for old in sorted(self._told, key=self._told.get)[:-500]:
            del self._told[old]
        try:
            self.path.parent.mkdir(parents=True, exist_ok=True)
            part = self.path.with_suffix(".part")
            part.write_text(json.dumps({"told": self._told}, ensure_ascii=False, indent=1), encoding="utf-8")
            os.replace(part, self.path)
        except OSError:
            pass
