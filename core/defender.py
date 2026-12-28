"""Lecture du journal de Microsoft Defender : exclusions ajoutées, protection coupée, virus détectés.

Un malware commence souvent par aveugler l'antivirus. Sans droits administrateur, Windows cache la liste des exclusions,
mais son journal, lisible par tous, garde chaque changement.
"""
from __future__ import annotations

import ctypes
import xml.etree.ElementTree as ET
from ctypes import wintypes
from dataclasses import dataclass, field
from datetime import datetime, timezone

CHANNEL = "Microsoft-Windows-Windows Defender/Operational"
DETECTED, HANDLED, FAILED, ENABLED, DISABLED, CHANGED = 1116, 1117, (1118, 1119), 5000, (5001, 5010, 5012), 5007
_IDS = (DETECTED, HANDLED, *FAILED, ENABLED, *DISABLED, CHANGED)
GOOD, OFF, POOR = "good", "off", "poor"

_evt = ctypes.WinDLL("wevtapi", use_last_error=True)
_evt.EvtQuery.argtypes = [wintypes.HANDLE, wintypes.LPCWSTR, wintypes.LPCWSTR, wintypes.DWORD]
_evt.EvtQuery.restype = wintypes.HANDLE
_evt.EvtNext.argtypes = [wintypes.HANDLE, wintypes.DWORD, ctypes.POINTER(wintypes.HANDLE), wintypes.DWORD,
                         wintypes.DWORD, ctypes.POINTER(wintypes.DWORD)]
_evt.EvtRender.argtypes = [wintypes.HANDLE, wintypes.HANDLE, wintypes.DWORD, wintypes.DWORD, ctypes.c_void_p,
                           ctypes.POINTER(wintypes.DWORD), ctypes.POINTER(wintypes.DWORD)]
_evt.EvtClose.argtypes = [wintypes.HANDLE]
_RENDER_XML, _NEWEST_FIRST = 1, 0x200 | 0x1
_NS = "{http://schemas.microsoft.com/win/2004/08/events/event}"


@dataclass
class Event:
    record: int
    id: int
    time: float
    data: dict[str, str] = field(default_factory=dict)


def _parse(xml: str) -> Event | None:
    try:
        root = ET.fromstring(xml)
        system = root.find(f"{_NS}System")
        stamp = system.find(f"{_NS}TimeCreated").get("SystemTime")[:19]
        time = datetime.strptime(stamp, "%Y-%m-%dT%H:%M:%S").replace(tzinfo=timezone.utc).timestamp()
        data = {d.get("Name") or "": (d.text or "").strip() for d in root.iter(f"{_NS}Data")}
        return Event(int(system.find(f"{_NS}EventRecordID").text), int(system.find(f"{_NS}EventID").text), time, data)
    except (ET.ParseError, AttributeError, TypeError, ValueError):
        return None


def query(channel: str, where: str, limit: int) -> list[Event]:
    """Événements du plus récent au plus ancien. Lève OSError si le journal n'est pas lisible."""
    results = _evt.EvtQuery(None, channel, f"*[System[{where}]]", _NEWEST_FIRST)
    if not results:
        raise ctypes.WinError(ctypes.get_last_error())
    events, handle, count = [], wintypes.HANDLE(), wintypes.DWORD()
    try:
        while len(events) < limit and _evt.EvtNext(results, 1, ctypes.byref(handle), 2000, 0, ctypes.byref(count)):
            try:
                used, properties = wintypes.DWORD(), wintypes.DWORD()
                _evt.EvtRender(None, handle, _RENDER_XML, 0, None, ctypes.byref(used), ctypes.byref(properties))
                buffer = ctypes.create_unicode_buffer(used.value // 2 + 1)
                if _evt.EvtRender(None, handle, _RENDER_XML, used.value, buffer, ctypes.byref(used),
                                  ctypes.byref(properties)):
                    event = _parse(buffer.value)
                    if event:
                        events.append(event)
            finally:
                _evt.EvtClose(handle)
    finally:
        _evt.EvtClose(results)
    return events


def last_record() -> int:
    """Numéro du dernier événement, 0 si le journal est vide."""
    found = query(CHANNEL, "EventRecordID > 0", 1)
    return found[0].record if found else 0


def read(after: int = 0, days: int | None = None, limit: int = 3000) -> list[Event]:
    """Événements utiles postérieurs à ``after``, du plus ancien au plus récent."""
    where = f"({' or '.join(f'EventID={i}' for i in _IDS)}) and EventRecordID > {int(after)}"
    if days:
        where += f" and TimeCreated[timediff(@SystemTime) <= {days * 86_400_000}]"
    return query(CHANNEL, where, limit)[::-1]


# ----------------------------------------------------------------------
_EXCLUSION = "\\windows defender\\exclusions\\"
_SWITCHES = {"disablerealtimemonitoring": "la protection en temps réel", "disablebehaviormonitoring":
             "la surveillance du comportement", "disableioavprotection": "l'analyse des téléchargements",
             "disablescriptscanning": "l'analyse des scripts", "disableantispyware": "l'antivirus entier"}
_KINDS = {"paths": "Dossier ou fichier", "extensions": "Type de fichier", "processes": "Programme",
          "ipaddresses": "Adresse réseau"}


def exclusion(value: str) -> tuple[str, str] | None:
    """(type, élément ignoré) si cette valeur du journal est une exclusion."""
    start = value.lower().find(_EXCLUSION)
    if start < 0:
        return None
    kind, _, item = value[start + len(_EXCLUSION):].rpartition(" = ")[0].partition("\\")
    return (kind.lower(), item) if item else None


def describe_exclusion(kind: str, item: str) -> str:
    return f"{_KINDS.get(kind, kind)} : {item}"


def switched_off(event: Event) -> str:
    """Protection coupée par ce changement de réglage, ou ""."""
    name, _, value = event.data.get("New Value", "").rpartition(" = ")
    return _SWITCHES.get(name.rpartition("\\")[2].lower(), "") if value.strip().lower() == "0x1" else ""


def is_broad(kind: str, item: str) -> bool:
    """Exclusion qui rend Defender presque aveugle : aucun logiciel sérieux n'en a besoin."""
    item = item.strip().lower().rstrip("\\*")
    if kind == "extensions":
        return item.lstrip(".") in {"exe", "dll", "bat", "cmd", "ps1", "vbs", "js", "scr", "sys", "msi"}
    if kind == "processes":
        name = item.rpartition("\\")[2].removesuffix(".exe")
        return name in {"powershell", "pwsh", "cmd", "explorer", "svchost", "rundll32", "regsvr32", "mshta", "wscript",
                        "cscript", "conhost", "msbuild"}
    if kind == "paths":
        parts = [p for p in item.split("\\") if p]
        return (len(parts) <= 1 or item in {"c:\\windows", "c:\\windows\\system32", "c:\\windows\\temp", "c:\\programdata",
                                            "c:\\program files", "c:\\program files (x86)", "c:\\users"}
                or (parts[1] == "users" and len(parts) <= 3)
                or item.endswith(("\\appdata", "\\appdata\\local", "\\appdata\\roaming", "\\appdata\\local\\temp")))
    return False


# ----------------------------------------------------------------------
def health() -> str:
    """État de l'antivirus selon le Centre de sécurité de Windows (Defender ou un autre) : GOOD, OFF, POOR ou ""."""
    value = ctypes.c_int(-1)
    try:
        code = ctypes.WinDLL("wscapi").WscGetSecurityProviderHealth(4, ctypes.byref(value))
    except (OSError, AttributeError):
        return ""
    return {0: GOOD, 1: OFF, 2: POOR, 3: OFF}.get(value.value, "") if code == 0 else ""
