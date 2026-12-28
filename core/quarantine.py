"""Retire un programme suspect : entrée de démarrage supprimée, processus arrêté, fichier mis de côté.

Rien n'est détruit. Chaque retrait crée un dossier ``quarantine/<date>`` qui contient un manifeste
(de quoi tout remettre) et les fichiers, renommés pour ne plus pouvoir être lancés.
Le manifeste est écrit AVANT chaque modification : une coupure ne fait donc jamais perdre l'original.
"""
from __future__ import annotations

import json
import os
import shutil
import stat
import sys
import winreg
from dataclasses import dataclass, field
from datetime import datetime
from pathlib import Path

import psutil

from . import startup
from .config import JOURNAL_DIR
from .startup import StartupEntry
from .threats import RISK_DANGER, RISK_WARN, file_risks, norm, system_dirs
from .utils import Callback, is_reparse_point, noop

QUARANTINE_DIR = JOURNAL_DIR.parent / "quarantine"
MANIFEST = "manifest.json"
_VIEW = winreg.KEY_WOW64_64KEY
_HIVES = {"HKCU": winreg.HKEY_CURRENT_USER, "HKLM": winreg.HKEY_LOCAL_MACHINE}
RECOGNISED: set[str] = set()  # fichiers dont l'empreinte est celle d'un malware connu (core/reputation.py)
_ADMIN = "droits administrateur nécessaires : relance Lympha en administrateur"


@dataclass
class Result:
    entries: int = 0
    files: int = 0
    stopped: int = 0
    errors: list[str] = field(default_factory=list)


def removable(entry: StartupEntry) -> bool:
    """Seules les entrées signalées se suppriment ; les autres se désactivent."""
    return entry.risk >= RISK_WARN and entry.kind in ("run", "folder") and not entry.locked


def can_isolate(path: str) -> bool:
    """Le fichier lui-même peut-il être mis de côté ? Jamais un fichier de Windows ou d'un programme installé."""
    target = norm(path)
    if not target or not os.path.isabs(target) or target.startswith("\\\\") or target == norm(sys.executable):
        return False
    installed = [norm(os.environ.get(v, "")) for v in ("ProgramFiles", "ProgramFiles(x86)", "ProgramW6432")]
    in_windows = target.startswith(system_dirs()) and not target.startswith(
        os.path.join(norm(os.environ.get("SystemRoot", r"C:\Windows")), "temp") + os.sep)
    if in_windows or any(p and target.startswith(p + os.sep) for p in installed):
        return False
    return (os.path.isfile(path) and not is_reparse_point(path)
            and (target in RECOGNISED or file_risks(path, at_startup=True)[0] >= RISK_DANGER))


# ----------------------------------------------------------------------
class _Batch:
    def __init__(self):
        stamp = datetime.now().strftime("%Y%m%d-%H%M%S-%f")
        self.folder = QUARANTINE_DIR / stamp
        self.folder.mkdir(parents=True)
        self.items: list[dict] = []

    def add(self, item: dict) -> dict:
        self.items.append(item)
        self.save()
        return item

    def save(self) -> None:
        _write(self.folder, self.items)

    def drop(self, item: dict) -> None:
        self.items.remove(item)
        self.save()

    def close(self) -> None:
        if not self.items:
            shutil.rmtree(self.folder, ignore_errors=True)


def _write(folder: Path, items: list[dict]) -> None:
    tmp = folder / (MANIFEST + ".tmp")
    tmp.write_text(json.dumps(items, ensure_ascii=False, indent=1), encoding="utf-8")
    os.replace(tmp, folder / MANIFEST)


def _remove_run(entry: StartupEntry, batch: _Batch) -> None:
    access = winreg.KEY_READ | winreg.KEY_SET_VALUE | _VIEW
    with winreg.OpenKey(entry.hive, entry.run_path, 0, access) as key:
        value, kind = winreg.QueryValueEx(key, entry.value_name)
        if str(value) != entry.command:
            raise OSError("l'entrée a changé entre-temps : rafraîchis la liste")
        item = batch.add({"type": "run", "hive": "HKLM" if entry.machine_wide else "HKCU", "path": entry.run_path,
                          "name": entry.value_name, "value": value, "kind": kind, "approved": entry.approved_sub})
        try:
            winreg.DeleteValue(key, entry.value_name)
        except OSError:
            batch.drop(item)
            raise


def _isolate_file(path: str, batch: _Batch) -> dict:
    # Nom neutre : ni l'extension ni le nom d'origine ne permettent plus de le lancer.
    item = batch.add({"type": "file", "from": path, "stored": f"{len(batch.items)}.quarantine"})
    target = batch.folder / item["stored"]
    try:
        try:
            shutil.move(path, target)
        except PermissionError:
            os.chmod(path, stat.S_IWRITE)
            shutil.move(path, target)
    except OSError:
        if target.exists() and os.path.exists(path):  # copie faite mais original verrouillé
            target.unlink()
        if not target.exists():
            batch.drop(item)
        raise
    return item


def _stop(path: str) -> int:
    """Arrête les processus lancés depuis ce fichier précis (jamais d'après le nom seul)."""
    wanted, procs = norm(path), []
    for proc in psutil.process_iter(["pid", "exe"], ad_value=None):
        if proc.info["exe"] and proc.info["pid"] != os.getpid() and norm(proc.info["exe"]) == wanted:
            try:
                proc.kill()
                procs.append(proc)
            except psutil.NoSuchProcess:
                pass
    psutil.wait_procs(procs, timeout=5)
    return len(procs)


def remove(entries: list[StartupEntry], files: list[str] = (), progress: Callback = noop,
           log: Callback = noop) -> Result:
    """Supprime ces entrées du démarrage et met de côté leurs fichiers (et ``files``). Réversible : ``restore_last``."""
    result, batch = Result(), _Batch()
    paths: dict[str, str] = {}
    for path in files:
        paths.setdefault(norm(path), path)
    total = max(1, len(entries) + len(files))
    try:
        for i, entry in enumerate(entries):
            try:
                if not removable(entry):
                    raise OSError("seules les entrées signalées peuvent être supprimées")
                if entry.kind == "run":
                    _remove_run(entry, batch)
                else:
                    item = _isolate_file(entry.command, batch)
                    item.update(type="shortcut", approved=entry.approved_sub, name=entry.value_name,
                                hive="HKLM" if entry.machine_wide else "HKCU")
                    batch.save()
                result.entries += 1
                log(f"Démarrage : « {entry.name} » supprimé ({entry.location}) → {entry.command}")
                if entry.risk >= RISK_DANGER:
                    paths.setdefault(norm(entry.target), entry.target)
            except PermissionError:
                result.errors.append(f"{entry.name} : {_ADMIN}")
            except OSError as exc:
                result.errors.append(f"{entry.name} : {exc}")
            progress(int((i + 1) * 80 / total))
        for path in paths.values():
            path = os.path.expandvars(path)
            if not can_isolate(path):
                continue
            try:
                stopped = _stop(path)
                result.stopped += stopped
                _isolate_file(path, batch)
                result.files += 1
                log(f"Quarantaine : {path}" + (f" ({stopped} processus arrêté(s))" if stopped else ""))
            except (PermissionError, psutil.AccessDenied):
                result.errors.append(f"{path} : fichier verrouillé ou {_ADMIN}")
            except OSError as exc:
                result.errors.append(f"{path} : {exc}")
    finally:
        batch.close()
    for error in result.errors:
        log(f"⚠ Quarantaine : {error}")
    progress(100)
    return result


# ----------------------------------------------------------------------
def batches() -> list[Path]:
    """Retraits encore annulables, du plus ancien au plus récent."""
    if not QUARANTINE_DIR.is_dir():
        return []
    return sorted(m.parent for m in QUARANTINE_DIR.glob(f"*/{MANIFEST}"))


def last_batch() -> list[dict]:
    found = batches()
    return json.loads((found[-1] / MANIFEST).read_text(encoding="utf-8")) if found else []


def restore_last(progress: Callback = noop, log: Callback = noop) -> Result:
    """Remet le dernier retrait. Les entrées reviennent DÉSACTIVÉES : rien ne se relance sans un choix."""
    result, found = Result(), batches()
    if not found:
        return result
    folder = found[-1]
    items = json.loads((folder / MANIFEST).read_text(encoding="utf-8"))
    for item in list(reversed(items)):
        label = item.get("name") or item.get("from", "")
        try:
            if item["type"] in ("run", "shortcut"):
                _disable(item)  # avant la remise en place, pour ne laisser aucun instant « activé »
            if item["type"] == "run":
                _restore_run(item)
                result.entries += 1
            else:
                _restore_file(folder / item["stored"], item["from"])
                if item["type"] == "shortcut":
                    result.entries += 1
                else:
                    result.files += 1
            items.remove(item)
            _write(folder, items)
            log(f"Restauré : {label}")
        except PermissionError:
            result.errors.append(f"{label} : {_ADMIN}")
        except OSError as exc:
            result.errors.append(f"{label} : {exc}")
    if not items:
        shutil.rmtree(folder, ignore_errors=True)
    for error in result.errors:
        log(f"⚠ Restauration : {error}")
    progress(100)
    return result


def _disable(item: dict) -> None:
    entry = StartupEntry(item["name"], "", "", True, _HIVES[item["hive"]], item["approved"], item["name"])
    startup.set_startup_enabled(entry, False)


def _restore_run(item: dict) -> None:
    access = winreg.KEY_READ | winreg.KEY_SET_VALUE | _VIEW
    with winreg.CreateKeyEx(_HIVES[item["hive"]], item["path"], 0, access) as key:
        try:
            winreg.QueryValueEx(key, item["name"])
        except FileNotFoundError:
            winreg.SetValueEx(key, item["name"], 0, item["kind"], item["value"])
        else:
            raise OSError("une entrée du même nom existe déjà")


def _restore_file(stored: Path, original: str) -> None:
    if os.path.lexists(original):
        raise OSError("un fichier du même nom existe déjà")
    os.makedirs(os.path.dirname(original), exist_ok=True)
    shutil.move(stored, original)
