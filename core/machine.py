"""Fiche d'identité de la machine : matériel et système, rangés par compartiment. Lecture seule.

Sources : psutil et le registre pour l'immédiat, une seule session PowerShell/CIM pour le reste (≈ 5 à 10 s).
Chaque information est facultative : une source refusée ou absente n'empêche jamais d'afficher les autres.
Les champs ``private`` (numéro de série, adresses, noms) identifient la machine : ils sont exclus du rapport copié.
"""
from __future__ import annotations

import ctypes
import getpass
import json
import os
import platform
import re
import socket
import subprocess
import tempfile
import time
import winreg
from dataclasses import dataclass, field
from datetime import datetime

import psutil

from .utils import Callback, format_size, noop

HARDWARE, SYSTEM = "Matériel", "Système"
_POWERSHELL = os.path.join(os.environ.get("SystemRoot", r"C:\Windows"),
                           r"System32\WindowsPowerShell\v1.0\powershell.exe")
_TIMEOUT = 60


@dataclass
class Field:
    label: str
    value: str
    tone: str | None = None        # success | warn | danger : affiché en badge
    percent: float | None = None   # affiche une barre de remplissage
    private: bool = False


@dataclass
class Group:
    fields: list[Field]
    title: str = ""


@dataclass
class Section:
    key: str
    title: str
    family: str
    groups: list[Group] = field(default_factory=list)


# ----------------------------------------------------------------------
# Collecte CIM
# ----------------------------------------------------------------------
# Les caractères non ASCII sont échappés en \uXXXX : le résultat ne dépend pas de la page de codes de la console.
_SCRIPT = r"""
$ErrorActionPreference = 'Stop'; $ProgressPreference = 'SilentlyContinue'
$r = @{}
function Add-Info($name, [scriptblock]$query) { try { $r[$name] = @(& $query) } catch { $r[$name] = @() } }
function Format-Day($d) { if ($d) { $d.ToString('yyyy-MM-dd') } }
Add-Info 'computer' { Get-CimInstance Win32_ComputerSystem | select Manufacturer,Model,PCSystemType,HypervisorPresent,PartOfDomain,Domain,Workgroup }
Add-Info 'os' { Get-CimInstance Win32_OperatingSystem | select Caption,OSArchitecture,@{n='Installed';e={Format-Day $_.InstallDate}} }
Add-Info 'cpu' { Get-CimInstance Win32_Processor | select Name,Manufacturer,NumberOfCores,NumberOfLogicalProcessors,MaxClockSpeed,L2CacheSize,L3CacheSize,VirtualizationFirmwareEnabled }
Add-Info 'ram' { Get-CimInstance Win32_PhysicalMemory | select DeviceLocator,Capacity,ConfiguredClockSpeed,SMBIOSMemoryType,Manufacturer,PartNumber }
Add-Info 'slots' { Get-CimInstance Win32_PhysicalMemoryArray | select MemoryDevices,MaxCapacityEx }
Add-Info 'gpu' { Get-CimInstance Win32_VideoController | select Name,DriverVersion,@{n='DriverDay';e={Format-Day $_.DriverDate}} }
Add-Info 'disk' { Get-CimInstance -Namespace root/Microsoft/Windows/Storage MSFT_PhysicalDisk | select FriendlyName,MediaType,BusType,Size,HealthStatus,FirmwareVersion }
Add-Info 'board' { Get-CimInstance Win32_BaseBoard | select Manufacturer,Product }
Add-Info 'bios' { Get-CimInstance Win32_BIOS | select Manufacturer,SMBIOSBIOSVersion,SerialNumber,@{n='Day';e={Format-Day $_.ReleaseDate}} }
Add-Info 'net' { Get-CimInstance Win32_NetworkAdapter -Filter 'PhysicalAdapter=TRUE' | select Name,NetConnectionID,NetConnectionStatus,PNPDeviceID,InterfaceIndex }
Add-Info 'ip' { Get-CimInstance Win32_NetworkAdapterConfiguration -Filter 'IPEnabled=TRUE' | select InterfaceIndex,DHCPEnabled,DefaultIPGateway,DNSServerSearchOrder }
Add-Info 'battery' { Get-CimInstance -Namespace root/wmi BatteryFullChargedCapacity | select FullChargedCapacity }
Add-Info 'sound' { Get-CimInstance Win32_SoundDevice | select Name }
Add-Info 'antivirus' { Get-CimInstance -Namespace root/SecurityCenter2 AntiVirusProduct | select displayName,productState }
Add-Info 'guard' { Get-CimInstance -Namespace root/Microsoft/Windows/DeviceGuard Win32_DeviceGuard | select VirtualizationBasedSecurityStatus,SecurityServicesRunning }
Add-Info 'bitlocker' { [pscustomobject]@{ State = (New-Object -ComObject Shell.Application).NameSpace($env:SystemDrive).Self.ExtendedProperty('System.Volume.BitLockerProtection') } }
$json = $r | ConvertTo-Json -Depth 4 -Compress
[regex]::Replace($json, '[^\x00-\x7F]', { param($m) '\u{0:x4}' -f [int][char]$m.Value })
"""


class MachineReader:
    """Une lecture annulable : ``cancel()`` arrête PowerShell pour ne pas retarder la fermeture de Lympha."""

    def __init__(self):
        self._proc: subprocess.Popen | None = None
        self._cancelled = False

    def cancel(self) -> None:
        self._cancelled = True
        proc = self._proc
        if proc and proc.poll() is None:
            proc.kill()

    def _run(self, args: list[str], timeout: int) -> str:
        if self._cancelled:
            return ""
        self._proc = subprocess.Popen(args, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                                      stderr=subprocess.DEVNULL, creationflags=subprocess.CREATE_NO_WINDOW)
        if self._cancelled:
            self._proc.kill()
        try:
            out, _ = self._proc.communicate(timeout=timeout)
        except subprocess.TimeoutExpired:
            self._proc.kill()
            self._proc.communicate()
            return ""
        return out.decode("utf-8", "replace")

    def _cim(self, log: Callback) -> dict:
        try:
            out = self._run([_POWERSHELL, "-NoProfile", "-NonInteractive", "-Command", _SCRIPT], _TIMEOUT)
            return json.loads(out)
        except (OSError, ValueError) as exc:
            if not self._cancelled:
                log(f"⚠ Machine : Windows n'a pas fourni le détail du matériel ({exc}). Fiche partielle.")
            return {}

    def _battery_design(self) -> int | None:
        """Capacité d'origine (mWh), lue dans le rapport de batterie de Windows."""
        fd, path = tempfile.mkstemp(suffix=".xml", prefix="lympha-")
        os.close(fd)
        try:
            exe = os.path.join(os.environ.get("SystemRoot", r"C:\Windows"), r"System32\powercfg.exe")
            self._run([exe, "/batteryreport", "/xml", "/output", path], 20)
            with open(path, encoding="utf-8", errors="replace") as f:
                m = re.search(r"<DesignCapacity>(\d+)</DesignCapacity>", f.read())
            return int(m.group(1)) if m else None
        except OSError:
            return None
        finally:
            try:
                os.remove(path)
            except OSError:
                pass

    def read(self, progress: Callback = noop, log: Callback = noop) -> list[Section]:
        data = self._cim(log)
        builders = (_machine, _cpu, _ram, _gpu, _storage, None, _sound, _windows, _network, _security)
        sections = []
        for build in builders:
            try:
                section = build(data) if build else _battery(data, self._battery_design)
            except Exception as exc:  # noqa: BLE001 - un compartiment illisible ne doit pas masquer les autres
                name = build.__name__.strip("_") if build else "batterie"
                log(f"⚠ Machine : compartiment « {name} » illisible : {exc}")
                continue
            if section:
                for group in section.groups:
                    group.fields = [f for f in group.fields if f.value]
                section.groups = [g for g in section.groups if g.fields]
                if section.groups:
                    sections.append(section)
        return sections


# ----------------------------------------------------------------------
# Mise en forme
# ----------------------------------------------------------------------
_PLACEHOLDERS = {"", "to be filled by o.e.m.", "default string", "not applicable", "system serial number", "none",
                 "unknown", "0"}


def _text(value) -> str:
    text = re.sub(r"\s+", " ", str(value if value is not None else "")).strip()
    return "" if text.lower() in _PLACEHOLDERS else text


def _first(data: dict, name: str) -> dict:
    rows = data.get(name) or []
    return rows[0] if rows and isinstance(rows[0], dict) else {}


def _rows(data: dict, name: str) -> list[dict]:
    return [r for r in data.get(name) or [] if isinstance(r, dict)]


def _list(value) -> list:
    return value if isinstance(value, list) else [] if value is None else [value]


def _day(iso: str | None) -> str:
    try:
        return datetime.strptime(iso or "", "%Y-%m-%d").strftime("%d/%m/%Y")
    except ValueError:
        return ""


def _join(*parts, sep: str = " ") -> str:
    return sep.join(p for p in (_text(x) for x in parts) if p)


def _reg(path: str, name: str, hive=winreg.HKEY_LOCAL_MACHINE):
    try:
        with winreg.OpenKey(hive, path, 0, winreg.KEY_READ | winreg.KEY_WOW64_64KEY) as key:
            return winreg.QueryValueEx(key, name)[0]
    except OSError:
        return None


def uptime() -> str:
    minutes = int((time.time() - psutil.boot_time()) // 60)
    days, hours, minutes = minutes // 1440, minutes // 60 % 24, minutes % 60
    return f"{days} j {hours} h" if days else f"{hours} h {minutes:02d}"


# ---- Matériel ---------------------------------------------------------
_PC_TYPES = {1: "Ordinateur de bureau", 2: "Ordinateur portable", 3: "Station de travail", 4: "Serveur",
             5: "Serveur", 7: "Serveur", 8: "Tablette"}


def _machine(data: dict) -> Section:
    pc, board, bios = _first(data, "computer"), _first(data, "board"), _first(data, "bios")
    return Section("machine", "Ordinateur", HARDWARE, [Group([
        Field("Constructeur", _text(pc.get("Manufacturer"))),
        Field("Modèle", _text(pc.get("Model"))),
        Field("Type", _PC_TYPES.get(pc.get("PCSystemType"), "")),
        Field("Numéro de série", _text(bios.get("SerialNumber")), private=True),
        Field("Carte mère", _join(board.get("Manufacturer"), board.get("Product"))),
        Field("BIOS", _join(bios.get("Manufacturer"), bios.get("SMBIOSBIOSVersion"))),
        Field("Date du BIOS", _day(bios.get("Day"))),
    ])])


def _cpu(data: dict) -> Section:
    cpu = _first(data, "cpu")
    name = _text(cpu.get("Name")) or _text(_reg(r"HARDWARE\DESCRIPTION\System\CentralProcessor\0",
                                                "ProcessorNameString"))
    mhz = cpu.get("MaxClockSpeed") or 0
    # Quand un hyperviseur tourne déjà, Windows répond « False » alors que la virtualisation est bien active.
    virt = cpu.get("VirtualizationFirmwareEnabled") or _first(data, "computer").get("HypervisorPresent")
    return Section("cpu", "Processeur", HARDWARE, [Group([
        Field("Modèle", name),
        Field("Cœurs", f"{cpu.get('NumberOfCores') or psutil.cpu_count(logical=False) or '?'} cœurs · "
                       f"{cpu.get('NumberOfLogicalProcessors') or psutil.cpu_count()} threads"),
        Field("Fréquence de base", f"{mhz / 1000:.1f} GHz" if mhz else ""),
        Field("Cache L2", format_size(cpu["L2CacheSize"] * 1024) if cpu.get("L2CacheSize") else ""),
        Field("Cache L3", format_size(cpu["L3CacheSize"] * 1024) if cpu.get("L3CacheSize") else ""),
        Field("Virtualisation", ("Activée" if virt else "Désactivée") if cpu else ""),
    ])])


_RAM_TYPES = {20: "DDR", 21: "DDR2", 24: "DDR3", 26: "DDR4", 27: "LPDDR", 28: "LPDDR2", 29: "LPDDR3",
              30: "LPDDR4", 34: "DDR5", 35: "LPDDR5"}


def _ram(data: dict) -> Section:
    modules, slots = _rows(data, "ram"), _first(data, "slots")
    installed = sum(int(m.get("Capacity") or 0) for m in modules)
    main = [
        Field("Installée", format_size(installed) if installed else ""),
        Field("Utilisable par Windows", format_size(psutil.virtual_memory().total)),
        Field("Emplacements", f"{len(modules)} occupé(s) sur {slots['MemoryDevices']}"
              if slots.get("MemoryDevices") and modules else ""),
        Field("Maximum pris en charge", format_size(slots["MaxCapacityEx"] * 1024) if slots.get("MaxCapacityEx") else ""),
    ]
    groups = [Group(main)]
    for i, m in enumerate(modules, start=1):
        speed = f"{m['ConfiguredClockSpeed']} MT/s" if m.get("ConfiguredClockSpeed") else ""
        groups.append(Group([
            Field("Type", _join(format_size(int(m.get("Capacity") or 0)), _RAM_TYPES.get(m.get("SMBIOSMemoryType")),
                                speed, sep=" · ")),
            Field("Fabricant", _join(m.get("Manufacturer"), m.get("PartNumber"))),
        ], f"Barrette {i}"))
    return Section("ram", "Mémoire vive", HARDWARE, groups)


_DISPLAY_CLASS = r"SYSTEM\CurrentControlSet\Control\Class\{4d36e968-e325-11ce-bfc1-08002be10318}"


def _video_memory() -> dict[str, int]:
    """Mémoire dédiée par carte. Win32_VideoController plafonne à 4 Go : le registre a la vraie valeur."""
    sizes = {}
    for i in range(16):
        path = rf"{_DISPLAY_CLASS}\{i:04d}"
        name, size = _reg(path, "DriverDesc"), _reg(path, "HardwareInformation.qwMemorySize")
        if name and isinstance(size, int):
            sizes[name] = size
    return sizes


def _gpu(data: dict) -> Section:
    memory = _video_memory()
    groups = []
    for g in _rows(data, "gpu"):
        name = _text(g.get("Name"))
        size = memory.get(name)
        groups.append(Group([
            Field("Mémoire", f"{format_size(size)} dédiés" if size else "Partagée avec la RAM"),
            Field("Pilote", _text(g.get("DriverVersion"))),
            Field("Date du pilote", _day(g.get("DriverDay"))),
        ], name))
    return Section("gpu", "Cartes graphiques", HARDWARE, groups)


_MEDIA = {3: "Disque dur", 4: "SSD", 5: "Mémoire persistante"}
_BUS = {3: "ATA", 7: "USB", 8: "RAID", 10: "SAS", 11: "SATA", 12: "Carte SD", 13: "MMC", 17: "NVMe"}
_HEALTH = {0: ("Sain", "success"), 1: ("À surveiller", "warn"), 2: ("Défaillant", "danger")}


def _storage(data: dict) -> Section:
    groups = []
    for d in _rows(data, "disk"):
        health, tone = _HEALTH.get(d.get("HealthStatus"), ("", None))
        groups.append(Group([
            Field("Type", _join(_MEDIA.get(d.get("MediaType")), _BUS.get(d.get("BusType")))),
            Field("Capacité", format_size(int(d.get("Size") or 0))),
            Field("État", health, tone),
            Field("Micrologiciel", _text(d.get("FirmwareVersion"))),
        ], _text(d.get("FriendlyName")) or "Disque"))
    volumes = []
    for part in psutil.disk_partitions(all=False):
        if "cdrom" in part.opts:
            continue
        try:
            usage = psutil.disk_usage(part.mountpoint)
        except OSError:
            continue
        volumes.append(Field(f"{part.device.rstrip(os.sep)} ({part.fstype})",
                             f"{format_size(usage.free)} libres sur {format_size(usage.total)}", percent=usage.percent))
    if volumes:
        groups.append(Group(volumes, "Volumes"))
    return Section("storage", "Stockage", HARDWARE, groups)


def _battery(data: dict, read_design) -> Section | None:
    battery = psutil.sensors_battery()
    if battery is None:
        return None
    full = _first(data, "battery").get("FullChargedCapacity")
    design = read_design()
    fields = [
        Field("Charge", f"{battery.percent:.0f} %"),
        Field("Alimentation", "Sur secteur" if battery.power_plugged else "Sur batterie"),
        Field("Capacité d'origine", f"{design / 1000:.1f} Wh" if design else ""),
        Field("Capacité actuelle", f"{full / 1000:.1f} Wh" if full else ""),
    ]
    if full and design:
        health = min(100, full * 100 / design)
        tone = "success" if health >= 80 else "warn" if health >= 50 else "danger"
        fields.append(Field("Santé", f"{health:.0f} % de l'origine", tone))
    return Section("battery", "Batterie", HARDWARE, [Group(fields)])


def _sound(data: dict) -> Section:
    names = list(dict.fromkeys(_text(s.get("Name")) for s in _rows(data, "sound")))
    return Section("sound", "Audio", HARDWARE, [Group([Field(f"Périphérique {i}", n) for i, n in enumerate(names, 1)])])


# ---- Système ----------------------------------------------------------
def _windows(data: dict) -> Section:
    nt = r"SOFTWARE\Microsoft\Windows NT\CurrentVersion"
    osinfo, pc = _first(data, "os"), _first(data, "computer")
    build, ubr = _text(_reg(nt, "CurrentBuild")), _reg(nt, "UBR")
    locale = _reg(r"Control Panel\International", "LocaleName", winreg.HKEY_CURRENT_USER)
    domain = pc.get("PartOfDomain")
    return Section("windows", "Windows", SYSTEM, [Group([
        Field("Édition", _text(osinfo.get("Caption")).replace("Microsoft ", "") or f"Windows {platform.release()}"),
        Field("Version", _text(_reg(nt, "DisplayVersion"))),
        Field("Build", f"{build}.{ubr}" if ubr is not None else build),
        Field("Architecture", _text(osinfo.get("OSArchitecture")) or platform.machine()),
        Field("Installé le", _day(osinfo.get("Installed"))),
        Field("Démarré le", datetime.fromtimestamp(psutil.boot_time()).strftime("%d/%m/%Y à %H:%M")),
        Field("Langue et région", _text(locale)),
        Field("Nom du PC", socket.gethostname(), private=True),
        Field("Utilisateur", getpass.getuser(), private=True),
        Field("Domaine" if domain else "Groupe de travail",
              _text(pc.get("Domain") if domain else pc.get("Workgroup")), private=True),
    ])])


def _network(data: dict) -> Section:
    addresses, stats = psutil.net_if_addrs(), psutil.net_if_stats()
    configs = {c.get("InterfaceIndex"): c for c in _rows(data, "ip")}
    real, virtual = [], []
    for card in _rows(data, "net"):
        alias = card.get("NetConnectionID") or ""
        stat = stats.get(alias)
        up = bool(stat and stat.isup)
        is_real = str(card.get("PNPDeviceID") or "").upper().startswith(("PCI\\", "USB\\"))
        if not is_real and not up:
            continue  # carte virtuelle inactive (VPN fermé…) : du bruit
        conf = configs.get(card.get("InterfaceIndex"), {})
        ipv4 = [a.address for a in addresses.get(alias, []) if a.family == socket.AF_INET]
        ipv6 = [a.address.split("%")[0] for a in addresses.get(alias, []) if a.family == socket.AF_INET6]
        mac = [a.address for a in addresses.get(alias, []) if a.family == psutil.AF_LINK]
        fields = [Field("État", "Connectée" if up else "Déconnectée", "success" if up else None)]
        if is_real:
            fields.append(Field("Carte", _text(card.get("Name"))))
        if up:
            speed = stat.speed
            fields += [
                Field("Débit du lien", (f"{speed / 1000:g} Gbit/s" if speed >= 1000
                                        else f"{speed} Mbit/s") if speed and is_real else ""),
                Field("IPv4", ", ".join(ipv4), private=True),
            ]
            if is_real:
                fields += [
                    Field("IPv6", ", ".join(ipv6), private=True),
                    Field("Passerelle", ", ".join(map(str, _list(conf.get("DefaultIPGateway")))), private=True),
                    Field("DNS", ", ".join(map(str, _list(conf.get("DNSServerSearchOrder")))), private=True),
                ]
        if is_real:
            fields.append(Field("Adresse MAC", ", ".join(mac), private=True))
        (real if is_real else virtual).append((not up, Group(fields, alias if is_real else f"{alias} (virtuelle)")))
    ordered = sorted(real, key=lambda x: x[0]) + virtual
    return Section("network", "Réseau", SYSTEM, [g for _down, g in ordered])


class _TpmInfo(ctypes.Structure):
    _fields_ = [("structVersion", ctypes.c_uint32), ("tpmVersion", ctypes.c_uint32),
                ("tpmInterfaceType", ctypes.c_uint32), ("tpmImpRevision", ctypes.c_uint32)]


def _tpm() -> Field:
    """Par tbs.dll : la classe Win32_Tpm exige les droits administrateur."""
    try:
        info = _TpmInfo()
        code = ctypes.WinDLL("tbs.dll").Tbsi_GetDeviceInfo(ctypes.sizeof(info), ctypes.byref(info)) & 0xFFFFFFFF
    except (OSError, AttributeError):
        return Field("Puce TPM", "")
    if code == 0x8028400F:  # TBS_E_TPM_NOT_FOUND
        return Field("Puce TPM", "Absente ou désactivée", "warn")
    if code:
        return Field("Puce TPM", "Non déterminé")
    return Field("Puce TPM", {1: "Version 1.2", 2: "Version 2.0"}.get(info.tpmVersion, "Présente"),
                 "success" if info.tpmVersion == 2 else "warn")


_BITLOCKER = {1: ("Activé", "success"), 2: ("Désactivé", "warn"), 3: ("Chiffrement en cours", "warn"),
              4: ("Déchiffrement en cours", "warn"), 5: ("Suspendu", "warn"), 6: ("Activé (verrouillé)", "success")}


def _on_off(label: str, value, on: str = "Activé", off: str = "Désactivé") -> Field:
    if value is None:
        return Field(label, "Non déterminé")
    return Field(label, on if value else off, "success" if value else "warn")


def _security(data: dict) -> Section:
    fields = []
    for av in _rows(data, "antivirus"):
        state = int(av.get("productState") or 0)
        active, outdated = (state >> 12) & 0xF == 1, bool(state & 0x10)
        text = "Actif" + (", signatures périmées" if outdated else ", à jour") if active else "Inactif"
        fields.append(Field(_text(av.get("displayName")), text, "success" if active and not outdated else "warn"))
    policy = r"SYSTEM\CurrentControlSet\Services\SharedAccess\Parameters\FirewallPolicy"
    states = {name: _reg(rf"{policy}\{sub}", "EnableFirewall")
              for name, sub in (("domaine", "DomainProfile"), ("privé", "StandardProfile"), ("public", "PublicProfile"))}
    off = [name for name, value in states.items() if value == 0]
    if any(value is None for value in states.values()) and not off:
        fields.append(Field("Pare-feu Windows", "Non déterminé"))
    else:
        fields.append(Field("Pare-feu Windows", f"Désactivé ({', '.join(off)})" if off else "Activé",
                            "danger" if off else "success"))
    fields.append(_on_off("Contrôle de compte (UAC)",
                          _reg(r"SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System", "EnableLUA")))
    fields.append(_on_off("Démarrage sécurisé",
                          _reg(r"SYSTEM\CurrentControlSet\Control\SecureBoot\State", "UEFISecureBootEnabled")))
    fields.append(_tpm())
    guard = _first(data, "guard")
    fields.append(_on_off("Intégrité de la mémoire",
                          2 in _list(guard.get("SecurityServicesRunning")) if guard else None, "Activée", "Désactivée"))
    text, tone = _BITLOCKER.get(_first(data, "bitlocker").get("State"), ("Non déterminé", None))
    fields.append(Field("Chiffrement du disque système", text, tone))
    return Section("security", "Sécurité", SYSTEM, [Group(fields)])


# ----------------------------------------------------------------------
def to_text(sections: list[Section]) -> str:
    """Rapport à coller dans un message. Les champs privés en sont toujours exclus."""
    lines = [f"Fiche machine Lympha · {datetime.now():%d/%m/%Y %H:%M}"]
    for section in sections:
        lines += ["", f"== {section.title} =="]
        for group in section.groups:
            shown = [f for f in group.fields if not f.private]
            if group.title and shown:
                # Le nom d'une connexion est choisi par l'utilisateur ou contient un identifiant (ZeroTier…).
                title = re.sub(r"\s*\[[0-9a-f]{8,}\]", "", group.title)
                lines.append(f"[{title}]")
            lines += [f"{f.label} : {f.value}" for f in shown]
    return "\n".join(lines)
