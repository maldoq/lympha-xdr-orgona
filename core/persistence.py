"""Tâches planifiées et services : les autres moyens de se relancer tout seul, absents du Gestionnaire des tâches.

Lecture seule, sans droits administrateur. Windows cache alors quelques tâches du système.
"""
from __future__ import annotations

import ctypes
import os
import re
import subprocess
import winreg
import xml.etree.ElementTree as ET
from dataclasses import dataclass, field

from .startup import _HOSTS, _SCRIPT_RE, executable_of
from .threats import RISK_CRITICAL, RISK_DANGER, RISK_NONE, file_risks, norm, system_dirs

TASK, SERVICE = "task", "service"
_SYSTEM32 = os.path.join(os.environ.get("SystemRoot", r"C:\Windows"), "System32")
_NS = "{http://schemas.microsoft.com/windows/2004/02/mit/task}"
_BLOCK_RE = re.compile(r"<!--\s*(\\[^\r\n]*?)\s*-->\s*(<Task\b.*?</Task>)", re.S)
_PATH_RE = re.compile(r"""[a-z]:\\[^"'<>|*?,;]+?\.(?:exe|dll|bat|cmd|ps1|vbs|vbe|js|jse|wsf|hta|scr)\b""", re.I)
_SERVICES = r"SYSTEM\CurrentControlSet\Services"


@dataclass
class Item:
    kind: str            # task | service
    ref: str             # chemin de la tâche ou nom du service
    name: str            # nom affiché
    command: str
    target: str = ""     # programme réellement lancé
    account: str = ""
    author: str = ""
    enabled: bool = True
    risk: int = RISK_NONE
    risks: list[str] = field(default_factory=list)

    @property
    def key(self) -> str:
        return f"{self.kind}:{self.ref.lower()}"

    @property
    def from_windows(self) -> bool:
        target = norm(self.target)
        return not target or target.startswith(system_dirs())


# ----------------------------------------------------------------------
# Tâches planifiées
# ----------------------------------------------------------------------
def parse_tasks(text: str) -> list[Item]:
    items = []
    for path, xml in _BLOCK_RE.findall(text):
        try:
            root = ET.fromstring(xml)
        except ET.ParseError:
            continue

        def get(tag: str, parent=root) -> str:
            found = parent.find(f".//{_NS}{tag}")
            return (found.text or "").strip() if found is not None else ""

        enabled = get("Enabled", root.find(f"{_NS}Settings") if root.find(f"{_NS}Settings") is not None else root)
        commands = []
        for action in root.iter(f"{_NS}Exec"):
            program, arguments = get("Command", action).strip('"'), get("Arguments", action)
            if program:
                commands.append(f'"{program}" {arguments}'.strip())
        item = Item(TASK, path, path.rpartition("\\")[2], "\n".join(commands), account=get("UserId") or get("GroupId"),
                    author=get("Author"), enabled=enabled.lower() != "false")
        item.target = _resolve(executable_of(commands[0])) if commands else ""
        items.append(item)
    return items


def tasks() -> list[Item]:
    """Toutes les tâches visibles. Lève OSError si Windows ne répond pas."""
    try:
        result = subprocess.run([os.path.join(_SYSTEM32, "schtasks.exe"), "/query", "/xml", "ONE"], capture_output=True,
                                timeout=60, creationflags=subprocess.CREATE_NO_WINDOW, stdin=subprocess.DEVNULL)
    except subprocess.TimeoutExpired as exc:
        raise OSError("le Planificateur de tâches ne répond pas") from exc
    items = parse_tasks(result.stdout.decode("oem", "replace"))
    if not items:
        raise OSError("le Planificateur de tâches n'a rien renvoyé")
    return items


# ----------------------------------------------------------------------
# Services et pilotes
# ----------------------------------------------------------------------
def _resolve(path: str) -> str:
    """Chemin complet : \\??\\, \\SystemRoot\\ et chemins relatifs au dossier de Windows."""
    path = os.path.expandvars(path.strip().strip('"')).removeprefix("\\??\\")
    if path.lower().startswith("\\systemroot\\"):
        path = os.path.join(os.path.dirname(_SYSTEM32), path[12:])
    elif path.lower().startswith("system32\\"):
        path = os.path.join(os.path.dirname(_SYSTEM32), path)
    elif path and "\\" not in path:
        found = os.path.join(_SYSTEM32, path if os.path.splitext(path)[1] else path + ".exe")
        path = found if os.path.exists(found) else path
    return path


def _read(key, name: str, default=""):
    try:
        return winreg.QueryValueEx(key, name)[0]
    except OSError:
        return default


def services() -> list[Item]:
    items = []
    access = winreg.KEY_READ | winreg.KEY_WOW64_64KEY
    with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, _SERVICES, 0, access) as root:
        for i in range(winreg.QueryInfoKey(root)[0]):
            try:
                name = winreg.EnumKey(root, i)
                key = winreg.OpenKey(root, name, 0, access)
            except OSError:
                continue
            with key:
                kind, image = _read(key, "Type", 0), str(_read(key, "ImagePath"))
                # 0x80 : copie d'un service propre à une session, dont le nom change à chaque connexion.
                if not isinstance(kind, int) or not kind & 0x33 or kind & 0x80 or not image:
                    continue
                label = str(_read(key, "DisplayName"))
                dll = str(_read(key, "ServiceDll"))
                try:
                    with winreg.OpenKey(key, "Parameters", 0, access) as parameters:
                        dll = str(_read(parameters, "ServiceDll")) or dll
                except OSError:
                    pass
                target = _resolve(dll or (image if kind & 0x3 else executable_of(image)))
                items.append(Item(SERVICE, name, label if label and not label.startswith("@") else name,
                                  image + (f"\n{dll}" if dll else ""), target, str(_read(key, "ObjectName")),
                                  enabled=_read(key, "Start", 3) != 4))
    return items


# ----------------------------------------------------------------------
# Jugement
# ----------------------------------------------------------------------
def assess(item: Item) -> Item:
    level, risks = RISK_NONE, []

    def add(found: tuple[int, list[str]]) -> None:
        nonlocal level
        level = max(level, found[0])
        risks.extend(r for r in found[1] if r not in risks)

    add(file_risks(item.target, at_startup=True))
    for command in item.command.splitlines():
        host = os.path.basename(norm(_resolve(executable_of(command))))
        if host and not os.path.splitext(host)[1]:
            host += ".exe"
        if item.kind == TASK:
            add(file_risks(_resolve(executable_of(command)), at_startup=True))
        if host in _HOSTS:
            for path in _PATH_RE.findall(os.path.expandvars(command)):
                add(file_risks(path, at_startup=True))
            if _SCRIPT_RE.search(command):
                # Beaucoup d'outils cachent leur fenêtre : seul, ce n'est pas une preuve.
                strong = re.search(r"-e(nc|\s|c\s)|iex\b|invoke-expression|download|frombase64|https?://", command, re.I)
                add((RISK_DANGER if strong else RISK_NONE, ["Lance un script caché ou téléchargé"] if strong else []))
    if item.kind == TASK and _looks_like_windows(item) and level >= RISK_DANGER:
        risks.insert(0, "Se fait passer pour une tâche de Microsoft")
        level = RISK_CRITICAL
    item.risk, item.risks = level, risks
    return item


def _looks_like_windows(item: Item) -> bool:
    return item.ref.lower().startswith("\\microsoft\\") or bool(re.search(r"microsoft|windows", item.name, re.I))


# ----------------------------------------------------------------------
# Désactivation (réversible : rien n'est supprimé)
# ----------------------------------------------------------------------
def elevated(program: str, arguments: list[str]) -> bool:
    """Lance un programme de Windows en administrateur : c'est Windows qui demande l'accord. Faux si refusé."""
    path = os.path.join(_SYSTEM32, program)
    return ctypes.windll.shell32.ShellExecuteW(None, "runas", path, subprocess.list2cmdline(arguments), _SYSTEM32, 0) > 32


def disable(kind: str, ref: str) -> bool:
    if kind == TASK:
        return elevated("schtasks.exe", ["/change", "/tn", ref, "/disable"])
    return elevated("sc.exe", ["config", ref, "start=", "disabled"])
