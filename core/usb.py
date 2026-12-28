"""Périphériques USB : qui est branché, historique, verrou des clés USB et blocage d'un appareil.

Lire ne demande aucun droit. Bloquer ou autoriser passe par Windows, qui demande l'accord administrateur.

Le verrou a deux barrières : les deux pilotes de stockage USB de Windows sont désactivés, et l'installation d'un nouveau
stockage USB est interdite (sinon, installer une clé jamais vue remettrait le pilote en marche). Une clé branchée est
alors vue, mais aucun lecteur n'apparaît. Il reste actif sans Lympha. Souris, claviers, webcams et téléphones ne sont pas concernés.
"""
from __future__ import annotations

import ctypes
import json
import os
import re
import threading
import time
import uuid
import winreg
from ctypes import wintypes
from dataclasses import dataclass, field

from .config import DATA_DIR
from .persistence import elevated
from .threats import RISK_DANGER, RISK_NONE, RISK_WARN

STORAGE, KEYBOARD, PHONE, NETWORK, MOUSE, CAMERA, AUDIO, BLUETOOTH, HUB, OTHER = (
    "storage", "keyboard", "phone", "network", "mouse", "camera", "audio", "bluetooth", "hub", "other")
KIND_TEXT = {STORAGE: "Clé ou disque", KEYBOARD: "Clavier", PHONE: "Téléphone ou appareil photo", NETWORK: "Carte réseau",
             MOUSE: "Souris", CAMERA: "Caméra", AUDIO: "Audio", BLUETOOTH: "Bluetooth", HUB: "Multiprise USB", OTHER: "Autre"}
ACTIVE, LOCKED, BLOCKED, TROUBLE, ABSENT = "active", "locked", "blocked", "trouble", "absent"
BLOCKED_MODES = {PHONE}  # appareils qui changent d'identité selon leur mode

# Un téléphone change de modèle (PID) selon son mode : fichiers, partage de connexion, débogage…
_PHONES = {"VID_04E8": "Samsung", "VID_18D1": "Google", "VID_2717": "Xiaomi", "VID_12D1": "Huawei", "VID_2A70": "OnePlus",
           "VID_22B8": "Motorola", "VID_22D9": "Oppo", "VID_2D95": "Vivo", "VID_0FCE": "Sony", "VID_05AC": "Apple"}
_MODE_RE = re.compile(r"mtp|ptp|adb|cdc|rndis|android|composite|.*\bmodem\b.*|.*(mtp|adb|cdc|rndis|composite|android)\b.*", re.I)

_SERVICES = r"SYSTEM\CurrentControlSet\Services"
_DRIVERS = ("USBSTOR", "UASPStor")
_POLICY = r"SOFTWARE\Policies\Microsoft\Windows\DeviceInstall\Restrictions"
_RULE = "1082"  # nom de la règle de Lympha dans la liste, pour ne toucher à aucune autre
_DISABLED_BY_USER, _NOT_INSTALLED, _DISABLED_DRIVER = 22, 28, 32  # codes de problème de Windows
_DRIVER_NAMES = {d.lower() for d in _DRIVERS}

# ----------------------------------------------------------------------
# Lecture (cfgmgr32)
# ----------------------------------------------------------------------
_cm = ctypes.WinDLL("cfgmgr32")
_dev = wintypes.DWORD
for _name, _args in {
    "CM_Get_Device_ID_List_SizeW": [ctypes.POINTER(wintypes.ULONG), wintypes.LPCWSTR, wintypes.ULONG],
    "CM_Get_Device_ID_ListW": [wintypes.LPCWSTR, ctypes.c_void_p, wintypes.ULONG, wintypes.ULONG],
    "CM_Locate_DevNodeW": [ctypes.POINTER(_dev), wintypes.LPCWSTR, wintypes.ULONG],
    "CM_Get_DevNode_Status": [ctypes.POINTER(wintypes.ULONG), ctypes.POINTER(wintypes.ULONG), _dev, wintypes.ULONG],
    "CM_Get_DevNode_PropertyW": [_dev, ctypes.c_void_p, ctypes.POINTER(wintypes.ULONG), ctypes.c_void_p,
                                 ctypes.POINTER(wintypes.ULONG), wintypes.ULONG],
    "CM_Get_Child": [ctypes.POINTER(_dev), _dev, wintypes.ULONG],
    "CM_Get_Sibling": [ctypes.POINTER(_dev), _dev, wintypes.ULONG],
    "CM_Get_Device_IDW": [_dev, ctypes.c_void_p, wintypes.ULONG, wintypes.ULONG],
}.items():
    getattr(_cm, _name).argtypes = _args
_PRESENT_USB = 0x1 | 0x100  # CM_GETIDLIST_FILTER_ENUMERATOR | PRESENT


def _key(guid: str, pid: int) -> bytes:
    return uuid.UUID(guid).bytes_le + pid.to_bytes(4, "little")


_DEVICE = "a45c254e-df1c-4efd-8020-67d146a850e0"
_DESC, _COMPATIBLE, _SERVICE, _CLASS, _FRIENDLY = (_key(_DEVICE, n) for n in (2, 4, 6, 9, 14))
_BUS_NAME = _key("540b947e-8b40-45bc-a8a2-6a0b894cbda2", 4)  # nom donné par l'appareil lui-même


def _property(node: int, key: bytes) -> list[str]:
    kind, size = wintypes.ULONG(), wintypes.ULONG(0)
    _cm.CM_Get_DevNode_PropertyW(node, key, ctypes.byref(kind), None, ctypes.byref(size), 0)
    if not size.value:
        return []
    buffer = ctypes.create_string_buffer(size.value)
    if _cm.CM_Get_DevNode_PropertyW(node, key, ctypes.byref(kind), buffer, ctypes.byref(size), 0):
        return []
    return [t for t in buffer.raw[:size.value].decode("utf-16-le", "replace").split("\0") if t]


@dataclass
class Node:
    id: str
    problem: int = 0
    service: str = ""
    cls: str = ""
    compatible: list[str] = field(default_factory=list)
    names: list[str] = field(default_factory=list)


@dataclass
class Device:
    id: str
    nodes: list[Node]

    @property
    def key(self) -> str:
        """Identité : marque, modèle et numéro de série. Sans numéro, Windows en invente un qui dépend de la prise."""
        _bus, model, serial = (self.id.upper().split("\\") + ["", ""])[:3]
        return model if serial[1:2] == "&" else _with_serial(model, serial)

    @property
    def has_serial(self) -> bool:
        return "\\" in self.key

    @property
    def kinds(self) -> set[str]:
        found = set()
        for n in self.nodes:
            compatible, cls = " ".join(n.compatible).upper(), n.cls.lower()
            if "USB\\CLASS_08" in compatible or n.service.lower() in _DRIVER_NAMES:
                found.add(STORAGE)
            if cls == "keyboard" or "USB\\CLASS_03&SUBCLASS_01&PROT_01" in compatible:
                found.add(KEYBOARD)
            if cls == "wpd" and not n.id.upper().startswith("SWD\\") or "MS_COMP_MTP" in compatible \
                    or "USB\\CLASS_06" in compatible:
                found.add(PHONE)
            for name, kind in (("net", NETWORK), ("mouse", MOUSE), ("camera", CAMERA), ("image", CAMERA), ("media", AUDIO),
                               ("audioendpoint", AUDIO), ("bluetooth", BLUETOOTH)):
                if cls == name:
                    found.add(kind)
            if "USB\\CLASS_09" in compatible or "hub" in n.service.lower():
                found.add(HUB)
        if not found and self._brand:
            return {PHONE}
        return found or {OTHER}

    @property
    def _brand(self) -> str:
        """Marque de téléphone, si ce modèle porte un nom de mode et non un vrai nom."""
        brand = _PHONES.get(self.id.upper()[4:12], "")
        return brand if brand and any(_MODE_RE.fullmatch(t.strip()) for t in self.nodes[0].names if t) else ""

    @property
    def storage(self) -> list[Node]:
        return [n for n in self.nodes if "USB\\CLASS_08" in " ".join(n.compatible).upper()
                or n.service.lower() in _DRIVER_NAMES]

    @property
    def state(self) -> str:
        if self.nodes[0].problem == _DISABLED_BY_USER:
            return BLOCKED
        problems = {n.problem for n in (self.storage or self.nodes[:1])}
        if _DISABLED_DRIVER in problems or self.storage and _NOT_INSTALLED in problems:
            return LOCKED
        if _DISABLED_BY_USER in problems:
            return BLOCKED
        return TROUBLE if problems - {0} else ACTIVE

    @property
    def name(self) -> str:
        """Le nom vient de l'appareil : il est nettoyé, et n'est jamais une preuve de ce qu'il est."""
        disks = [n.names[1] for n in self.nodes if n.cls.lower() == "diskdrive" and n.names[1]]
        bus, friendly, desc = (self.nodes[0].names + ["", "", ""])[:3]
        if self._brand:
            phones = [n.names[1] for n in self.nodes if n.cls.lower() == "wpd" and n.names[1]]
            return clean(next((p for p in phones if not _MODE_RE.fullmatch(p.strip())), f"Téléphone {self._brand}"))
        text = next((t for t in (*disks, bus, friendly, desc) if t.strip()), "Appareil USB")
        return clean(text)


def _with_serial(model: str, serial: str) -> str:
    vendor = model[:8]
    return f"{vendor if vendor in _PHONES else model}\\{serial}"


def clean(text: str) -> str:
    return re.sub(r"\s+", " ", "".join(c if c.isprintable() else " " for c in text)).strip()[:80] or "Appareil USB"


def _node(handle: int) -> Node:
    buffer = ctypes.create_unicode_buffer(512)
    _cm.CM_Get_Device_IDW(handle, buffer, len(buffer), 0)
    status, problem = wintypes.ULONG(), wintypes.ULONG()
    if _cm.CM_Get_DevNode_Status(ctypes.byref(status), ctypes.byref(problem), handle, 0) or not status.value & 0x400:
        problem.value = 0  # DN_HAS_PROBLEM absent
    one = lambda key: (_property(handle, key) or [""])[0]  # noqa: E731
    return Node(buffer.value, problem.value, one(_SERVICE), one(_CLASS), _property(handle, _COMPATIBLE),
                [one(_BUS_NAME), one(_FRIENDLY), one(_DESC)])


_ROOT_RE = re.compile(r"USB\\VID_[0-9A-F]{4}&PID_[0-9A-F]{4}\\", re.I)


def _is_root(device_id: str) -> bool:
    """Un appareil entier, et non l'une de ses fonctions (« &MI_00 », « &ADB », « &Modem »…) ou un contrôleur du PC."""
    return bool(_ROOT_RE.match(device_id))


def _collect(handle: int, nodes: list[Node], depth: int = 0) -> None:
    nodes.append(_node(handle))
    child = _dev()
    # Derrière une puce Bluetooth se trouvent les appareils sans fil : ils ne sont pas branchés en USB.
    found = depth < 8 and nodes[-1].cls.lower() != "bluetooth" and _cm.CM_Get_Child(ctypes.byref(child), handle, 0) == 0
    while found and len(nodes) < 200:
        buffer = ctypes.create_unicode_buffer(512)
        _cm.CM_Get_Device_IDW(child.value, buffer, len(buffer), 0)
        if not _is_root(buffer.value):  # branché derrière une multiprise : c'est un autre appareil
            _collect(child.value, nodes, depth + 1)
        following = _dev()
        found = _cm.CM_Get_Sibling(ctypes.byref(following), child.value, 0) == 0
        child = following


def devices() -> list[Device]:
    """Appareils USB branchés, y compris ceux intégrés au PC. Lève OSError si Windows ne répond pas."""
    size = wintypes.ULONG()
    if _cm.CM_Get_Device_ID_List_SizeW(ctypes.byref(size), "USB", _PRESENT_USB):
        raise OSError("Windows ne donne pas la liste des appareils USB")
    buffer = ctypes.create_unicode_buffer(size.value + 256)
    if _cm.CM_Get_Device_ID_ListW("USB", buffer, len(buffer), _PRESENT_USB):
        raise OSError("la liste des appareils USB vient de changer")
    found = []
    for device_id in filter(_is_root, buffer[:].split("\0")):
        handle = _dev()
        if _cm.CM_Locate_DevNodeW(ctypes.byref(handle), device_id, 0) == 0:
            nodes: list[Node] = []
            _collect(handle.value, nodes)
            found.append(Device(device_id, nodes))
    return found


_CLASSES = {KEYBOARD: "{4d36e96b-e325-11ce-bfc1-08002be10318}", MOUSE: "{4d36e96f-e325-11ce-bfc1-08002be10318}"}


def others_present(kind: str, device: Device) -> bool:
    """Reste-t-il un autre clavier (ou une autre souris, un pavé tactile) si on bloque cet appareil ?"""
    size = wintypes.ULONG()
    flags = 0x200 | 0x100  # CM_GETIDLIST_FILTER_CLASS | PRESENT
    if _cm.CM_Get_Device_ID_List_SizeW(ctypes.byref(size), _CLASSES[kind], flags):
        return False
    buffer = ctypes.create_unicode_buffer(size.value + 256)
    if _cm.CM_Get_Device_ID_ListW(_CLASSES[kind], buffer, len(buffer), flags):
        return False
    mine = {n.id.upper() for n in device.nodes}
    return any(i.upper() not in mine for i in buffer[:].split("\0") if i)


def is_locked() -> bool:
    """Vrai si aucun des pilotes de stockage USB présents ne peut démarrer."""
    starts = []
    for driver in _DRIVERS:
        try:
            with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, rf"{_SERVICES}\{driver}", 0,
                                winreg.KEY_READ | winreg.KEY_WOW64_64KEY) as key:
                starts.append(winreg.QueryValueEx(key, "Start")[0])
        except OSError:
            continue
    return bool(starts) and all(s == 4 for s in starts)


# ----------------------------------------------------------------------
# Changements (Windows demande l'accord administrateur)
# ----------------------------------------------------------------------
_ID_RE = re.compile(r"USB\\VID_[0-9A-F]{4}&PID_[0-9A-F]{4}[0-9A-Z&_.]*\\[0-9A-Za-z&_.\-{}#+ ]{1,200}", re.I)


def lock_script(on: bool) -> str:
    names = ",".join(f"'{d}'" for d in _DRIVERS)
    drivers = (f"foreach($d in {names}){{$p='HKLM:\\{_SERVICES}\\'+$d; if(Test-Path $p)"
               f"{{Set-ItemProperty -LiteralPath $p -Name Start -Value {4 if on else 3} -Type DWord}}}}")
    reg, rules = '& "$env:SystemRoot\\System32\\reg.exe"', rf"HKLM\{_POLICY}"
    if on:
        return (f"{reg} add '{rules}\\DenyDeviceIDs' /v {_RULE} /t REG_SZ /d 'USB\\Class_08' /f; "
                f"{reg} add '{rules}' /v DenyDeviceIDs /t REG_DWORD /d 1 /f; {drivers}")
    # La règle générale n'est retirée que si la liste est vide : elle peut servir à une autre règle que la nôtre.
    return (f"{reg} delete '{rules}\\DenyDeviceIDs' /v {_RULE} /f; $k=Get-Item 'HKLM:\\{_POLICY}\\DenyDeviceIDs' "
            f"-ErrorAction SilentlyContinue; if($k -and $k.ValueCount -eq 0)"
            f"{{{reg} delete '{rules}' /v DenyDeviceIDs /f}}; {drivers}")


def _pnputil(action: str, device_id: str) -> str:
    # Le numéro de série est choisi par l'appareil : tout caractère inattendu est refusé, rien n'est « corrigé ».
    if not _ID_RE.fullmatch(device_id):
        raise ValueError("L'identifiant de cet appareil contient des caractères inhabituels : Lympha refuse de l'utiliser.")
    return f"& \"$env:SystemRoot\\System32\\pnputil.exe\" /{action}-device '{device_id}'"


def allow_script(device: Device, locked: bool) -> str:
    """Autorise cet appareil : le verrou est levé quelques secondes, puis toujours remis."""
    steps, wait = [], 3
    if device.nodes[0].problem == _DISABLED_BY_USER:
        steps.append(_pnputil("enable", device.id))
    for node in device.storage:
        if node.problem == _DISABLED_BY_USER and node.id != device.id:
            steps.append(_pnputil("enable", node.id))
        elif node.problem == _DISABLED_DRIVER:
            steps.append(_pnputil("restart", node.id))
        elif node.problem == _NOT_INSTALLED:  # clé jamais vue : Windows doit la redécouvrir et installer son pilote
            steps += [_pnputil("remove", node.id), '& "$env:SystemRoot\\System32\\pnputil.exe" /scan-devices']
            wait = 12
    if not locked:
        return "; ".join(steps)
    return f"try{{{lock_script(False)}; {'; '.join([*steps, f'Start-Sleep -Seconds {wait}'])}}}finally{{{lock_script(True)}}}"


def _powershell(script: str) -> bool:
    return bool(script) and elevated(r"WindowsPowerShell\v1.0\powershell.exe",
                                     ["-NoProfile", "-NonInteractive", "-Command", script])


def unlock() -> bool:
    return _powershell(lock_script(False))


# ----------------------------------------------------------------------
# Suivi
# ----------------------------------------------------------------------
@dataclass
class Notice:
    level: int
    title: str
    text: str
    details: list[str]
    key: str = ""
    alert: bool = False  # à garder dans « À traiter »


class Monitor:
    """Compare les lectures successives. Au tout premier lancement, les appareils déjà branchés sont admis en silence."""

    SETTLE = 3  # secondes : Windows met un instant à découvrir toutes les fonctions d'un appareil

    def __init__(self, path=None, now=time.time, read=None, locked=None):
        self.path = path or DATA_DIR / "usb.json"
        self._now, self._read, self._is_locked = now, read or devices, locked or is_locked
        self._lock = threading.RLock()
        self.present: dict[str, Device] = {}
        self._since: dict[str, float] = {}
        self._settled: dict[str, set[str]] = {}
        self._allowed: set[str] = set()     # clés acceptées malgré le verrou, jusqu'à leur débranchement
        self._reported: set[str] = set()
        self._returned: set[str] = set()
        self._requested: bool | None = None
        self._lifted_until = 0.0            # Lympha lève le verrou un instant pour laisser passer une clé
        self._started = False
        self.locked = False
        self.error = ""
        try:
            data = json.loads(self.path.read_text(encoding="utf-8"))
            self.known = {}
            for key, entry in data["devices"].items():
                if isinstance(entry, dict):
                    self._admit(key, entry)
            self._saved_lock = data.get("lock") if isinstance(data.get("lock"), bool) else None
            self._first = False
        except (OSError, ValueError, KeyError, TypeError, AttributeError):
            self.known, self._saved_lock, self._first = {}, None, True

    def _admit(self, key: str, entry: dict) -> None:
        """Reprend un appareil enregistré ; les différents modes d'un même téléphone sont réunis."""
        model, _, serial = key.partition("\\")
        if not _ROOT_RE.match(f"USB\\{model}\\") and model not in _PHONES:
            return  # fonction d'un appareil, notée à tort par une version d'essai
        key = _with_serial(model, serial) if serial else key
        same = self.known.get(key)
        if same:
            entry = {**same, **entry, "first": min(same["first"], entry["first"]), "last": max(same["last"], entry["last"]),
                     "count": max(same["count"], entry["count"]), "kinds": sorted({*same["kinds"], *entry["kinds"]})}
        self.known[key] = entry

    # ------------------------------------------------------------------
    def poll(self) -> list[Notice]:
        try:
            current, locked = {d.id: d for d in self._read()}, self._is_locked()
        except OSError as exc:
            self.error = str(exc)
            return []
        with self._lock:
            self.error = ""
            now, notices = self._now(), []
            notices += self._follow_lock(locked, current)
            for device_id in set(self.present) - set(current):
                self._leave(device_id, now)
            self.present = current
            if now >= self._lifted_until:  # pendant une autorisation, Windows redécouvre l'appareil
                self._allowed &= {d.key for d in current.values()}
            for device in current.values():
                notices += self._follow(device, now)
            self._started = True
            if self._first:
                self._first = False
                self._save()
            return notices

    def _follow_lock(self, locked: bool, current: dict[str, Device]) -> list[Notice]:
        before = self._saved_lock
        if before and not locked and self._now() < self._lifted_until:
            return []
        self.locked = locked
        if before == locked:
            return []
        self._saved_lock = locked
        asked, self._requested = self._requested == locked, None
        if locked:  # les clés déjà branchées ne sont pas coupées : ce n'est pas une anomalie
            self._allowed |= {d.key for d in current.values() if d.state == ACTIVE and STORAGE in d.kinds}
        self._save()
        if locked or before is None or asked:
            return []
        return [Notice(RISK_DANGER, "Le verrou USB a été retiré", "Ce n'est pas Lympha qui l'a enlevé.",
                       ["Les clés USB fonctionnent de nouveau sur ce PC.",
                        "L'installation d'un appareil ou une grosse mise à jour de Windows peut aussi en être la cause.",
                        "Remets-le dans Paramètres › Protection."], "lock", True)]

    def _leave(self, device_id: str, now: float) -> None:
        device = self.present[device_id]
        self._since.pop(device_id, None)
        self._settled.pop(device_id, None)
        self._returned.discard(device_id)
        self._reported.discard(device.key)
        if device.key in self.known:
            self.known[device.key]["last"] = now
            self._save()

    def _follow(self, device: Device, now: float) -> list[Notice]:
        fresh = device.id not in self._since
        self._since.setdefault(device.id, now)
        # Présent dès l'ouverture de Lympha : Windows connaît déjà toutes ses fonctions.
        if self._started and now - self._since[device.id] < self.SETTLE:
            return []
        known = self.known.get(device.key)
        state, kinds = device.state, device.kinds
        if known and (state == BLOCKED or kinds == {OTHER}):  # un appareil coupé ne montre plus ses fonctions
            kinds = set(known.get("kinds", ())) or kinds
        arrived = device.id not in self._settled
        new_kinds = kinds - set(known.get("kinds", ())) if known else kinds
        self._settled[device.id] = kinds
        if arrived or new_kinds:
            self._remember(device, kinds, now, count=arrived and (self._started or not known))
        returned = False
        if now >= self._lifted_until:  # pas pendant une autorisation demandée par l'utilisateur
            entry = self.known[device.key]
            if state == BLOCKED and not entry.get("blocked"):
                entry["blocked"] = True
                self._save()
            elif state == ACTIVE and entry.get("blocked") and device.id not in self._returned:
                self._returned.add(device.id)
                returned = True
        if self._first:
            return []
        notices = []
        if returned:
            notices.append(Notice(
                RISK_DANGER, f"Un appareil bloqué marche de nouveau : {device.name}", "Clique ici pour le bloquer encore.",
                ["Il a pu changer de mode, être branché sur une autre prise ou être réactivé en dehors de Lympha."],
                f"returned:{device.key}", True))
        if KEYBOARD in new_kinds:
            notices.append(Notice(
                RISK_DANGER, f"Nouveau clavier USB : {device.name}",
                "Si tu n'as pas branché de clavier, de souris ou de récepteur sans fil, débranche-le tout de suite.",
                ["Une clé piégée peut se faire passer pour un clavier et taper des commandes.",
                 "Beaucoup de souris et de récepteurs sans fil se déclarent aussi comme clavier.",
                 f"Type : {describe(kinds)}"], f"keyboard:{device.key}", True))
        elif returned:
            pass  # déjà signalé
        elif arrived and device.key in self._allowed:
            pass  # vient d'être autorisée : Windows l'a seulement redécouverte
        elif arrived and STORAGE in kinds and (self._started or not known):
            text = {LOCKED: "Bloqué par le verrou USB. Clique ici pour décider.",
                    BLOCKED: "Bloqué : tu avais interdit cet appareil."}.get(state, "Accès autorisé. Clique ici pour le gérer.")
            title = f"{'Clé ou disque USB branché' if known else 'Nouvelle clé ou nouveau disque USB'} : {device.name}"
            notices.append(Notice(RISK_NONE if known else RISK_WARN, title, text, [text], device.key))
        elif arrived and not known:
            kinds_text = describe(kinds)
            notices.append(Notice(RISK_WARN if kinds & {PHONE, NETWORK} else RISK_NONE,
                                  f"Nouvel appareil USB : {device.name}", f"Type : {kinds_text}.", [f"Type : {kinds_text}"],
                                  device.key))
        if (self.locked and not fresh and STORAGE in kinds and device.state == ACTIVE and device.key not in self._allowed
                and device.key not in self._reported):
            self._reported.add(device.key)
            notices.append(Notice(
                RISK_DANGER, f"Le verrou n'a pas bloqué : {device.name}", "Ses fichiers sont accessibles. Clique ici pour décider.",
                ["Windows laisse passer une clé quand une autre, déjà autorisée, est encore branchée."],
                f"leak:{device.key}", True))
        return notices

    def _remember(self, device: Device, kinds: set[str], now: float, count: bool) -> None:
        entry = self.known.setdefault(device.key, {"first": now, "count": 0, "kinds": []})
        if device.state != BLOCKED or "name" not in entry:
            entry["name"] = device.name
        entry.update(last=now, kinds=sorted((set(entry["kinds"]) | kinds) - ({OTHER} if kinds != {OTHER}
                                                                                                else set())))
        entry["count"] += int(count)
        self._save()

    # ------------------------------------------------------------------
    def rows(self) -> list[dict]:
        """Tous les appareils connus, branchés ou non."""
        with self._lock:
            here = {d.key: d for d in self.present.values()}
            return [{**entry, "key": key, "device": here.get(key), "state": here[key].state if key in here else ABSENT}
                    for key, entry in self.known.items()]

    def forget_absent(self) -> None:
        with self._lock:
            here = {d.key for d in self.present.values()}
            self.known = {k: v for k, v in self.known.items() if k in here}
            self._save()

    def _save(self) -> None:
        try:
            self.path.parent.mkdir(parents=True, exist_ok=True)
            part = self.path.with_suffix(".part")
            part.write_text(json.dumps({"devices": self.known, "lock": self._saved_lock}, ensure_ascii=False, indent=1),
                            encoding="utf-8")
            os.replace(part, self.path)
        except OSError:
            pass  # l'historique reste valable jusqu'à la fermeture de Lympha

    # ------------------------------------------------------------------
    def set_lock(self, on: bool) -> bool:
        """Faux si l'accord administrateur est refusé."""
        with self._lock:
            self._requested = on
        if _powershell(lock_script(on)):
            return True
        with self._lock:
            self._requested = None
        return False

    def allow(self, device: Device) -> bool:
        script = allow_script(device, self.locked)
        with self._lock:
            self._allowed.add(device.key)
            self._lifted_until = float("inf")  # tant que Windows attend la réponse
        accepted = _powershell(script)
        with self._lock:
            self._lifted_until = self._now() + 60 if accepted else 0.0
            if accepted:
                self.known.get(device.key, {}).pop("blocked", None)
                self._save()
            else:
                self._allowed.discard(device.key)
        return accepted

    def block(self, device: Device) -> bool:
        if _powershell(_pnputil("disable", device.id)):
            with self._lock:
                self._allowed.discard(device.key)
            return True
        return False


def describe(kinds) -> str:
    return ", ".join(KIND_TEXT[k] for k in KIND_TEXT if k in kinds)
