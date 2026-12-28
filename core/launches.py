"""Lancements de programmes enregistrés par Sysmon, composant de Windows 11 créé par Microsoft et désactivé par défaut.

Sysmon note chaque lancement au moment où il se produit ; il n'alerte pas et ne bloque rien. Lympha l'active avec l'accord
de l'utilisateur, lit son journal et cherche les enchaînements typiques d'une attaque. Une commande peut contenir un mot de
passe : le journal n'est ouvert qu'aux administrateurs et au compte qui a activé Sysmon.
"""
from __future__ import annotations

import base64
import ctypes
import functools
import hashlib
import json
import os
import re
import threading
import time
import winreg
from collections import deque
from ctypes import wintypes
from dataclasses import dataclass, field
from pathlib import Path

from .config import DATA_DIR
from .defender import Event, query
from .network import process_times
from .persistence import elevated
from .threats import RISK_CRITICAL, RISK_DANGER, RISK_NONE, file_risks, installed_dirs, norm, system_dirs

LAUNCH, SHIELD = "launch", "sysmon"
CHANNEL = "Microsoft-Windows-Sysmon/Operational"
MISSING, OFF, ON, FOREIGN, LOCKED = "missing", "off", "on", "foreign", "locked"
CREATED, THREAD, ACCESS, WMI, TAMPERED = 1, 8, 10, (19, 20, 21), 25
_IDS = (CREATED, THREAD, ACCESS, *WMI, TAMPERED)
KEEP, LOG_SIZE = 500, 64 * 2**20
_WINDOWS = os.environ.get("SystemRoot", r"C:\Windows")
_STATUS_KEY, _STATUS = r"SOFTWARE\Lympha", "Sysmon"

# Accès à la mémoire de lsass, qui garde les mots de passe de Windows : droits demandés par les outils de vol connus.
_LSASS_RIGHTS = ("0x1010", "0x1410", "0x1438", "0x143a", "0x1fffff")
_UNUSED = ("FileCreateTime", "NetworkConnect", "ProcessTerminate", "DriverLoad", "ImageLoad", "RawAccessRead", "FileCreate",
           "RegistryEvent", "FileCreateStreamHash", "PipeEvent", "DnsQuery", "FileDelete", "ClipboardChange",
           "FileDeleteDetected")


def config_xml() -> str:
    """Réglage de Sysmon : les lancements et quelques gestes rares. Ni sites visités, ni fichiers ouverts, ni presse-papiers."""
    lsass = os.path.join(_WINDOWS, "System32", "lsass.exe")
    access = "".join(f'<Rule groupRelation="and"><TargetImage condition="is">{lsass}</TargetImage>'
                     f'<GrantedAccess condition="is">{right}</GrantedAccess></Rule>' for right in _LSASS_RIGHTS)
    groups = ['<ProcessCreate onmatch="exclude"/>',
              f'<CreateRemoteThread onmatch="include"><TargetImage condition="is">{lsass}</TargetImage></CreateRemoteThread>',
              f'<ProcessAccess onmatch="include">{access}</ProcessAccess>',
              '<WmiEvent onmatch="exclude"/>', '<ProcessTampering onmatch="exclude"/>',
              *(f'<{name} onmatch="include"/>' for name in _UNUSED)]
    return ('<Sysmon schemaversion="4.90"><HashAlgorithms>SHA256</HashAlgorithms><CheckRevocation>False</CheckRevocation>'
            "<EventFiltering>" + "".join(f'<RuleGroup name="" groupRelation="or">{g}</RuleGroup>' for g in groups)
            + "</EventFiltering></Sysmon>")


# ----------------------------------------------------------------------
# État et activation
# ----------------------------------------------------------------------
def _value(path: str, name: str) -> object:
    try:
        with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, path) as key:
            return winreg.QueryValueEx(key, name)[0]
    except OSError:
        return None


@functools.cache
def _offered() -> bool:
    """Windows propose-t-il Sysmon ? Le dossier contient des milliers de fichiers : lu une seule fois."""
    return any(Path(_WINDOWS, "servicing", "Packages").glob("Microsoft-*-Sysmon-Package~*.mum"))


def state() -> str:
    for service in ("Sysmon", "Sysmon64"):
        image = _value(rf"SYSTEM\CurrentControlSet\Services\{service}", "ImagePath")
        if image:
            image = os.path.expandvars(str(image)).strip('"').lower()
            built_in = os.path.join(_WINDOWS, "System32", "sysmon.exe").lower()
            if not image.startswith(built_in) and not image.startswith(r"\systemroot\system32\sysmon.exe"):
                return FOREIGN
            try:
                query(CHANNEL, "EventRecordID > 0", 1)
            except OSError:
                return LOCKED  # actif, mais Lympha n'a pas (ou plus) le droit de lire son journal
            return ON
    return OFF if _offered() else MISSING


def last_result(since: float = 0) -> str:
    """Étape atteinte par la dernière demande : « ok », « off », « redemarrer », « erreur : … » ou un nom d'étape."""
    when, _, text = str(_value(_STATUS_KEY, _STATUS) or "").partition("|")
    return text if when.isdigit() and int(when) >= int(since) else ""


def user_sid() -> str:
    """Identifiant du compte qui utilise Lympha (l'administrateur qui donne son accord peut être un autre compte)."""
    advapi, kernel = ctypes.WinDLL("advapi32", use_last_error=True), ctypes.WinDLL("kernel32", use_last_error=True)
    kernel.GetCurrentProcess.restype = wintypes.HANDLE
    kernel.CloseHandle.argtypes = [wintypes.HANDLE]
    kernel.LocalFree.argtypes = [ctypes.c_void_p]
    advapi.OpenProcessToken.argtypes = [wintypes.HANDLE, wintypes.DWORD, ctypes.POINTER(wintypes.HANDLE)]
    advapi.GetTokenInformation.argtypes = [wintypes.HANDLE, ctypes.c_int, ctypes.c_void_p, wintypes.DWORD,
                                           ctypes.POINTER(wintypes.DWORD)]
    advapi.ConvertSidToStringSidW.argtypes = [ctypes.c_void_p, ctypes.POINTER(ctypes.c_void_p)]
    token, size, text = wintypes.HANDLE(), wintypes.DWORD(), ctypes.c_void_p()
    if not advapi.OpenProcessToken(kernel.GetCurrentProcess(), 0x8, ctypes.byref(token)):
        raise ctypes.WinError(ctypes.get_last_error())
    try:
        buffer = ctypes.create_string_buffer(256)
        if not advapi.GetTokenInformation(token, 1, buffer, len(buffer), ctypes.byref(size)):  # TokenUser
            raise ctypes.WinError(ctypes.get_last_error())
        if not advapi.ConvertSidToStringSidW(ctypes.c_void_p.from_buffer(buffer).value, ctypes.byref(text)):
            raise ctypes.WinError(ctypes.get_last_error())
        try:
            return ctypes.wstring_at(text.value)
        finally:
            kernel.LocalFree(text)
    finally:
        kernel.CloseHandle(token)


def _script(body: str) -> str:
    """Chaque étape est notée dans une clé que seul un administrateur peut écrire : l'interface y suit l'avancement."""
    return ("$ErrorActionPreference='Stop';$ProgressPreference='SilentlyContinue';$k='HKLM:\\" + _STATUS_KEY + "';"
            "if(-not(Test-Path $k)){New-Item $k -Force|Out-Null};"
            "function Note($t){Set-ItemProperty $k " + _STATUS + " (''+[DateTimeOffset]::UtcNow.ToUnixTimeSeconds()+'|'+$t)};"
            "function Run($a){$p=Start-Process $exe -ArgumentList $a -PassThru -WindowStyle Hidden;$null=$p.Handle;"
            "if(-not $p.WaitForExit(90000)){$p.Kill();throw 'Sysmon ne repond pas'};"
            "if($p.ExitCode){throw ('Sysmon a renvoye le code '+$p.ExitCode)}};"
            "$exe=Join-Path $env:SystemRoot 'System32\\sysmon.exe';$d=$null;"
            "try{" + body + "}catch{Note ('erreur : '+$_.Exception.Message)}"
            "finally{if($d -and (Test-Path $d)){Remove-Item $d -Recurse -Force}}")


def enable_script(sid: str) -> str:
    if not re.fullmatch(r"S-1-[0-9-]{3,180}", sid):
        raise ValueError("Compte Windows non reconnu.")
    config = config_xml().replace('"', "''")  # en clair : un antivirus se méfie d'un texte caché dans une commande
    return _script(
        "Note 'composant';"
        "$r=Enable-WindowsOptionalFeature -Online -FeatureName Sysmon -All -NoRestart -WarningAction SilentlyContinue;"
        "if(-not(Test-Path $exe)){if($r.RestartNeeded){Note 'redemarrer';return};throw 'sysmon.exe est introuvable'};"
        "Note 'reglage';"
        # Dossier créé par l'administrateur : un programme ordinaire ne peut pas remplacer le réglage entre-temps.
        "$d=Join-Path $env:SystemRoot ('Temp\\lympha-'+[guid]::NewGuid());New-Item -ItemType Directory $d|Out-Null;"
        f"$f=Join-Path $d 'sysmon.xml';[IO.File]::WriteAllText($f,'{config}');"
        "$way='-i';if(Get-Service sysmon* -ErrorAction SilentlyContinue){$way='-c'};Run @($way,$f);"
        "Note 'journal';"
        f"$l=New-Object System.Diagnostics.Eventing.Reader.EventLogConfiguration '{CHANNEL}';"
        f"if(-not $l.SecurityDescriptor.Contains(';;;{sid})')){{"
        f"$l.SecurityDescriptor=([regex]'D:[^(]*').Replace($l.SecurityDescriptor,'$0(A;;0x1;;;{sid})',1)}};"
        f"$l.MaximumSizeInBytes={LOG_SIZE};$l.IsEnabled=$true;$l.SaveChanges();Note 'ok'")


def disable_script() -> str:
    return _script(
        "Note 'arret';if((Test-Path $exe) -and (Get-Service sysmon* -ErrorAction SilentlyContinue)){Run @('-u','force')};"
        "$r=Disable-WindowsOptionalFeature -Online -FeatureName Sysmon -NoRestart -WarningAction SilentlyContinue;Note 'off'")


def _powershell(script: str) -> bool:
    return elevated(r"WindowsPowerShell\v1.0\powershell.exe", ["-NoProfile", "-NonInteractive", "-Command", script])


def disable() -> bool:
    return _powershell(disable_script())


# ----------------------------------------------------------------------
# Jugement
# ----------------------------------------------------------------------
_READERS = {"winword.exe", "excel.exe", "powerpnt.exe", "outlook.exe", "onenote.exe", "msaccess.exe", "mspub.exe",
            "acrord32.exe", "acrobat.exe", "eqnedt32.exe", "foxitpdfreader.exe"}
_POWERSHELL = {"powershell.exe", "pwsh.exe"}
_SCRIPTS = {"wscript.exe", "cscript.exe", "mshta.exe"}
_TOOLS = _POWERSHELL | _SCRIPTS | {"cmd.exe", "rundll32.exe", "regsvr32.exe", "certutil.exe", "bitsadmin.exe"}
_ORIGINALS = _TOOLS - {"cmd.exe"}  # un renommage de ces outils sert à échapper aux antivirus

_ENCODED = re.compile(r"\s[-/]e(?:c|nc|nco|ncod|ncode|ncoded\w*)?\s+[\"']?([A-Za-z0-9+/=]{16,})", re.I)
_EXECUTE = re.compile(r"\biex\b|invoke-expression|\[(?:system\.)?reflection\.assembly\]::load|frombase64string", re.I)
_DOWNLOAD = re.compile(r"downloadstring|downloadfile|downloaddata|invoke-webrequest|\biwr\b|invoke-restmethod|\birm\b|"
                       r"net\.webclient|start-bitstransfer|\bcurl\b", re.I)
_BLIND = re.compile(r"(?:add|set)-mppreference\b.*-(?:exclusion\w+|disable\w+)", re.I | re.S)
_BACKUPS = (("vssadmin.exe", r"delete\s+shadows|resize\s+shadowstorage"), ("wmic.exe", r"shadowcopy.*delete"),
            ("wbadmin.exe", r"delete\s+(?:catalog|systemstatebackup|backup)"), ("bcdedit.exe", r"recoveryenabled\s+no"),
            ("powershell.exe", r"win32_shadowcopy.*(?:delete|remove-)"))
_TEMPORARY = re.compile(r"\\(?:temp|downloads|public)\\[^\"']*\.(?:js|jse|vbs|vbe|wsf|hta)\b", re.I)


def _base(path: str) -> str:
    return path.replace("/", "\\").rpartition("\\")[2].lower()


def decoded(command: str) -> str:
    """Commande PowerShell avec sa partie cachée en base64 rendue lisible."""
    found = _ENCODED.search(command)
    if not found:
        return command
    try:
        text = base64.b64decode(found[1] + "=" * (-len(found[1]) % 4)).decode("utf-16-le")
    except (ValueError, UnicodeDecodeError):
        return command
    return f"{command}\n{text}"


def judge(data: dict[str, str]) -> tuple[int, list[str], str]:
    """(niveau, raisons, règle) pour un lancement, d'après l'outil, sa commande et celui qui l'a lancé."""
    image, parent, command = _base(data.get("Image", "")), _base(data.get("ParentImage", "")), data.get("CommandLine", "")
    if parent in _READERS and image in _TOOLS:
        return RISK_CRITICAL, [f"Un document ouvert dans {parent} a lancé {image} : c'est le signe classique d'un document piégé"], "document"
    for tool, pattern in _BACKUPS:
        if image == tool and re.search(pattern, command, re.I | re.S):
            return RISK_CRITICAL, ["Efface ou bloque les sauvegardes de Windows, comme le font les rançongiciels"], "sauvegardes"
    if image in _POWERSHELL:
        text = decoded(command)
        if _BLIND.search(text):
            return RISK_CRITICAL, ["Demande à Microsoft Defender d'ignorer des fichiers ou de couper une protection"], "defender"
        if _EXECUTE.search(text) and _DOWNLOAD.search(text):
            hidden = ["La commande était cachée"] if text != command else []
            return RISK_DANGER, ["Télécharge un script sur Internet et l'exécute aussitôt", *hidden], "telechargement"
    if image == "wevtutil.exe" and re.search(r"\s(?:cl|clear-log)\s", command, re.I):
        return RISK_DANGER, ["Efface un journal de Windows, souvent pour cacher des traces"], "journal"
    if (image == "certutil.exe" and re.search(r"[-/](?:urlcache|decode)\b", command, re.I)
            or image == "mshta.exe" and re.search(r"https?:|javascript:|vbscript:", command, re.I)
            or image == "regsvr32.exe" and re.search(r"/i:\s*\"?https?:", command, re.I)
            or image == "rundll32.exe" and re.search(r"javascript:|\burl\.dll\b.*https?:", command, re.I)
            or image == "bitsadmin.exe" and "/transfer" in command.lower()):
        return RISK_DANGER, ["Cet outil de Windows est détourné pour télécharger ou cacher un programme"], "detournement"
    if image in _SCRIPTS and _TEMPORARY.search(command):
        return RISK_DANGER, ["Exécute un script placé dans Téléchargements ou un dossier temporaire"], "script"
    original = data.get("OriginalFileName", "").lower()
    if original in _ORIGINALS and image and image != original:
        return RISK_DANGER, [f"C'est {original}, un outil de Windows, caché sous un autre nom"], "renomme"
    return RISK_NONE, [], ""


@dataclass
class Notice:
    kind: str
    level: int
    title: str
    details: list[str]
    path: str
    key: str
    record: int = 0
    quiet: bool = False  # la page Mémoire donne déjà l'alerte : on complète seulement l'historique


@dataclass
class Launch:
    record: int
    time: float
    path: str
    parent: str
    command: str
    user: str
    parent_command: str = ""
    level: int = RISK_NONE
    reasons: list[str] = field(default_factory=list)

    @property
    def name(self) -> str:
        return self.path.rpartition("\\")[2] or "?"


class Monitor:
    """``poll`` est appelé par un seul thread ; ``rows`` et les demandes, par l'interface."""

    def __init__(self, path=None, now=time.time, trusted=lambda _path: False):
        self.path = path or DATA_DIR / "lancements.json"
        self.state, self.error = "", ""
        self.trusted = trusted
        self._now, self._lock = now, threading.Lock()
        self._launches: deque[Launch] = deque(maxlen=KEEP)
        self._loaded = False
        self._requested_until = 0.0
        try:
            data = json.loads(self.path.read_text(encoding="utf-8"))
            self._record = data["record"] if isinstance(data["record"], int) else None
            self._active, self._told = bool(data["active"]), {str(k): float(v) for k, v in data["told"].items()}
        except (OSError, ValueError, KeyError, TypeError, AttributeError):
            self._record, self._active, self._told = None, False, {}
        self._saved = self._content()

    # ------------------------------------------------------------------
    def poll(self) -> list[Notice]:
        self.state = state()
        asked = self._now() < self._requested_until
        found: list[Notice] = []
        if self.state in (OFF, MISSING):
            if self._active and not asked:
                self._active = False
                found.append(Notice(SHIELD, RISK_DANGER, "L'enregistrement des lancements a été coupé", [
                    "Ce n'est pas une demande de Lympha. Un programme administrateur a retiré Sysmon."], "", f"{SHIELD}:off"))
            if not self._active:
                self._record = None
        elif self.state == ON:
            self._active = True
            found = self._read()
        self._save()
        return found

    def _read(self) -> list[Notice]:
        newest = query(CHANNEL, "EventRecordID > 0", 1)
        last = newest[0].record if newest else 0
        ids = " or ".join(f"EventID={i}" for i in _IDS)
        if not self._loaded:  # remplit la liste à l'ouverture, sans juger de nouveau ce qui l'a déjà été
            self._loaded = True
            recent = query(CHANNEL, f"EventID={CREATED} and EventRecordID <= {self._record or last}", KEEP)[::-1]
            with self._lock:
                self._launches.extend(self._launch(e, *judge(e.data)[:2]) for e in recent)
        if self._record is None:
            self._record = last
            return []
        found = []
        if last < self._record:
            found.append(Notice(SHIELD, RISK_DANGER, "Le journal des lancements a été effacé",
                                ["Les lancements précédents ont disparu de Windows."], "", f"{SHIELD}:cleared:{int(self._now())}"))
            self._record = 0
        if last > self._record:
            for event in query(CHANNEL, f"({ids}) and EventRecordID > {self._record}", 5000)[::-1]:
                found += self._digest(event)
            self._record = last
        return found

    @staticmethod
    def _launch(event: Event, level: int, reasons: list[str]) -> Launch:
        d = event.data
        return Launch(event.record, event.time, d.get("Image", ""), d.get("ParentImage", ""), d.get("CommandLine", ""),
                      d.get("User", ""), d.get("ParentCommandLine", ""), level, reasons)

    def _digest(self, event: Event) -> list[Notice]:
        d = event.data
        if event.id != CREATED:
            return self._digest_other(event)
        level, reasons, rule = judge(d)
        path, quiet = d.get("Image", ""), False
        if not level:
            level, reasons = file_risks(path)
            if level < RISK_DANGER or self.trusted(path):
                level, reasons = RISK_NONE, []
            else:
                rule = "programme"
                # Encore actif : la page Mémoire le signale elle-même, avec ses propres actions.
                quiet = process_times(int(d.get("ProcessId") or 0)) is not None
        launch = self._launch(event, level, reasons)
        with self._lock:
            self._launches.append(launch)
        if not level:
            return []
        title = (f"Programme suspect lancé : {launch.name}" if rule == "programme" else
                 f"Lancement suspect : {launch.name}" + (f", par {_base(launch.parent)}" if launch.parent else ""))
        details = [*reasons, *([f"Lancé par : {launch.parent}"] if launch.parent else []),
                   f"Commande : {decoded(launch.command)[:600]}"]
        mark = "" if rule == "programme" else hashlib.sha256(launch.command.encode("utf-8", "replace")).hexdigest()[:16]
        # Le programme à mettre de côté : jamais l'outil de Windows détourné, qui reste sain.
        return self._tell(Notice(LAUNCH, level, title, details, path, f"{rule}:{norm(path)}:{_base(launch.parent)}:{mark}",
                                 event.record, quiet))

    def _digest_other(self, event: Event) -> list[Notice]:
        d = event.data
        if event.id in WMI:
            target = " ".join(d.get(k, "") for k in ("Destination", "Consumer", "Query", "Name"))
            if d.get("Operation", "").lower() == "deleted" or "SCM Event Log" in target:
                return []
            script = re.search(r"\.(?:exe|ps1|vbs|js|bat)\b|powershell|cmd|activescript", target + d.get("Type", ""), re.I)
            if not script:
                return []
            return self._tell(Notice(LAUNCH, RISK_DANGER, "Un lancement automatique caché a été créé (WMI)", [
                "Ce mécanisme discret relance un programme sans passer par le démarrage ni les tâches planifiées",
                target.strip()[:600]], "", f"wmi:{hashlib.sha256(target.encode()).hexdigest()[:16]}", event.record))
        source = d.get("SourceImage") or d.get("Image", "")
        if self.trusted(source) or norm(source).startswith((*system_dirs(), *installed_dirs())):
            return []  # antivirus, débogueurs et navigateurs installés font la même chose normalement
        if event.id == TAMPERED:
            level, _reasons = file_risks(source)
            if level < RISK_DANGER:
                return []  # beaucoup d'applications normales déclenchent cet événement
            text = "Remplace son propre contenu en mémoire, ou celui d'un autre programme, pour se cacher"
        else:
            text = "Lit la mémoire de Windows où se trouvent les mots de passe (lsass)"
        return self._tell(Notice(LAUNCH, RISK_CRITICAL, f"Comportement suspect : {_base(source)}", [text], source,
                                 f"{event.id}:{norm(source)}", event.record))

    def _tell(self, item: Notice) -> list[Notice]:
        """Une seule fois par programme, par motif et par commande."""
        if item.key in self._told:
            return []
        self._told[item.key] = self._now()
        for old in sorted(self._told, key=self._told.get)[:-500]:
            del self._told[old]
        return [item]

    def _content(self) -> str:
        return json.dumps({"record": self._record, "active": self._active, "told": self._told}, ensure_ascii=False, indent=1)

    def _save(self) -> None:
        text = self._content()
        if text == self._saved:
            return
        self._saved = text
        try:
            self.path.parent.mkdir(parents=True, exist_ok=True)
            part = self.path.with_suffix(".part")
            part.write_text(text, encoding="utf-8")
            os.replace(part, self.path)
        except OSError:
            pass

    # ------------------------------------------------------------------
    def rows(self) -> list[Launch]:
        """Derniers lancements, du plus récent au plus ancien."""
        with self._lock:
            return list(self._launches)[::-1]

    def set_active(self, on: bool) -> bool:
        """Windows demande l'accord administrateur. Faux si c'est refusé."""
        script = enable_script(user_sid()) if on else disable_script()
        previous, self._requested_until = self._requested_until, float("inf")
        accepted = _powershell(script)
        self._requested_until = self._now() + 600 if accepted else previous
        if accepted and not on:
            self._active = False
        return accepted
