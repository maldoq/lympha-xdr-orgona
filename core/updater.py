"""Mises à jour : recherche sur GitHub, vérification de la signature, remplacement de l'exe, retour arrière.

Confiance : GitHub n'est qu'un moyen de transport. Chaque version contient trois fichiers :
  Lympha.exe, update.json (version, taille, SHA-256) et update.json.sig (signature Ed25519 de update.json).
Rien n'est exécuté tant que la signature, la version, la taille et l'empreinte ne sont pas toutes correctes.

Remplacement : un exe PyInstaller relit son propre fichier pendant qu'il tourne, il ne peut donc pas se remplacer
lui-même. C'est la nouvelle version, lancée depuis Lympha.new.exe, qui s'installe à la place de l'ancienne ;
elle remet l'ancienne si la version installée ne démarre pas.
"""
from __future__ import annotations

import base64
import ctypes
import hashlib
import http.client
import json
import os
import re
import shutil
import subprocess
import sys
import time
import urllib.error
import urllib.request
import uuid
from dataclasses import dataclass
from pathlib import Path

import psutil

from . import update_config
from .config import DATA_DIR, FROZEN
from .utils import Callback, noop
from .version import TAG, VERSION

EXE_NAME, MANIFEST_NAME, SIGNATURE_NAME = "Lympha.exe", "update.json", "update.json.sig"
INSTALL_DIR = Path(os.environ.get("LOCALAPPDATA", Path.home())) / "Programs" / "Lympha"
STATE_DIR = DATA_DIR / "update"
MAX_EXE_SIZE = 300 * 1024 * 1024
MAX_TEXT_SIZE = 2 * 1024 * 1024
START_TIMEOUT = 90  # secondes laissées à la nouvelle version pour démarrer


class UpdateError(Exception):
    """Mise à jour impossible ou refusée ; le message est affichable tel quel."""


# ----------------------------------------------------------------------
# Versions
# ----------------------------------------------------------------------
_TAG_RE = re.compile(r"^v?(\d+)\.(\d+)\.(\d+)(?:-beta(?:\.(\d+))?)?$")


def parse_version(tag: str) -> tuple[int, int, int, int, int] | None:
    """Clé de comparaison : 0.10.0-beta < 0.10.0-beta.2 < 0.10.0 < 0.10.1-beta. None si l'étiquette est inconnue."""
    m = _TAG_RE.match(tag)
    if not m:
        return None
    stable = "-beta" not in tag
    return int(m[1]), int(m[2]), int(m[3]), int(stable), int(m[4] or 0)


def is_beta(tag: str) -> bool:
    return "-beta" in tag


@dataclass(frozen=True)
class Update:
    tag: str
    notes: str
    size: int
    sha256: str
    url: str

    @property
    def label(self) -> str:
        return self.tag.lstrip("v").replace("-", " ")


# ----------------------------------------------------------------------
# Recherche
# ----------------------------------------------------------------------
def configured() -> bool:
    return bool(update_config.PUBLIC_KEYS)


def _open(url: str, accept: str = "application/octet-stream"):
    if not url.startswith("https://"):
        raise UpdateError("Adresse de mise à jour non sécurisée, refusée.")
    request = urllib.request.Request(url, headers={"User-Agent": f"Lympha/{VERSION}", "Accept": accept})
    try:
        return urllib.request.urlopen(request, timeout=20)
    except urllib.error.HTTPError as exc:
        if exc.code in (403, 429):
            raise UpdateError("GitHub limite les demandes pour l'instant. Réessaie dans une heure.") from exc
        raise UpdateError(f"GitHub a répondu par une erreur ({exc.code}).") from exc
    except OSError as exc:
        raise UpdateError("GitHub est injoignable. Vérifie ta connexion.") from exc


def _fetch(url: str, accept: str = "application/octet-stream") -> bytes:
    try:
        with _open(url, accept) as response:
            data = response.read(MAX_TEXT_SIZE + 1)
    except (OSError, http.client.HTTPException) as exc:
        raise UpdateError("La connexion à GitHub a été interrompue.") from exc
    if len(data) > MAX_TEXT_SIZE:
        raise UpdateError("Réponse anormalement longue, refusée.")
    return data


def verify_signature(data: bytes, signature_b64: bytes, keys: tuple[str, ...] | None = None) -> bool:
    from cryptography.exceptions import InvalidSignature
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

    try:
        signature = base64.b64decode(signature_b64.strip(), validate=True)
    except ValueError:
        return False
    for key in update_config.PUBLIC_KEYS if keys is None else keys:
        try:
            Ed25519PublicKey.from_public_bytes(base64.b64decode(key)).verify(signature, data)
            return True
        except (InvalidSignature, ValueError):
            continue
    return False


def read_manifest(raw: bytes, signature: bytes, tag: str) -> dict:
    """Contrôle update.json. La version y est signée : un ancien exe ne peut pas être republié sous un nouveau tag."""
    if not verify_signature(raw, signature):
        raise UpdateError(f"La version {tag} n'est pas signée par l'éditeur de Lympha. Elle a été refusée.")
    try:
        manifest = json.loads(raw)
        size, sha256 = manifest["size"], manifest["sha256"]
        valid = (manifest["tag"] == tag and manifest["file"] == EXE_NAME and isinstance(size, int)
                 and 0 < size <= MAX_EXE_SIZE and re.fullmatch(r"[0-9a-f]{64}", sha256))
    except (ValueError, KeyError, TypeError) as exc:
        raise UpdateError(f"Le descriptif de la version {tag} est illisible.") from exc
    if not valid:
        raise UpdateError(f"Le descriptif signé ne correspond pas à la version {tag}. Elle a été refusée.")
    return manifest


def check(progress: Callback = noop, log: Callback = noop) -> Update | None:
    """Version la plus récente disponible, ou None si Lympha est à jour. Rien n'est téléchargé ni installé."""
    if not configured():
        raise UpdateError("Cette version de Lympha n'a pas de clé de signature : les mises à jour sont désactivées.")
    try:
        releases = json.loads(_fetch(update_config.API_URL, "application/vnd.github+json"))
        candidates = []
        for release in releases:
            tag = release["tag_name"]
            key = parse_version(tag)
            if release["draft"] or key is None or key <= parse_version(TAG):
                continue
            if is_beta(tag) and not is_beta(TAG):
                continue  # une version stable ne propose jamais une bêta
            assets = {a["name"]: a["browser_download_url"] for a in release["assets"]}
            if {EXE_NAME, MANIFEST_NAME, SIGNATURE_NAME} <= assets.keys():
                candidates.append((key, tag, release.get("body") or "", assets))
    except (ValueError, KeyError, TypeError) as exc:
        raise UpdateError("La réponse de GitHub est illisible.") from exc
    if not candidates:
        return None
    _key, tag, notes, assets = max(candidates, key=lambda c: c[0])
    manifest = read_manifest(_fetch(assets[MANIFEST_NAME]), _fetch(assets[SIGNATURE_NAME]), tag)
    return Update(tag, notes.strip(), manifest["size"], manifest["sha256"], assets[EXE_NAME])


# ----------------------------------------------------------------------
# Téléchargement
# ----------------------------------------------------------------------
def current_exe() -> Path:
    return Path(sys.executable).resolve()


def _sibling(exe: Path, kind: str) -> Path:
    return exe.with_name(f"{exe.stem}.{kind}.exe")


def _sha256(path: Path) -> str:
    with open(path, "rb") as f:
        return hashlib.file_digest(f, "sha256").hexdigest()


def download(update: Update, exe: Path | None = None, progress: Callback = noop, log: Callback = noop) -> Path:
    """Télécharge à côté de l'exe actuel et vérifie taille + empreinte. Le fichier est effacé au moindre écart."""
    target = _sibling(exe or current_exe(), "new")
    digest, received = hashlib.sha256(), 0
    try:
        with _open(update.url) as response, open(target, "wb") as f:
            while chunk := response.read(256 * 1024):
                received += len(chunk)
                if received > update.size:
                    break
                digest.update(chunk)
                f.write(chunk)
                progress(int(received * 100 / update.size))
        if received != update.size or digest.hexdigest() != update.sha256:
            raise UpdateError("Le fichier téléchargé ne correspond pas à la version signée. Il a été supprimé.")
    except PermissionError as exc:
        raise UpdateError(f"Impossible d'écrire dans {target.parent}. Installe Lympha sur ce PC, puis réessaie.") from exc
    except (OSError, http.client.HTTPException) as exc:
        target.unlink(missing_ok=True)
        raise UpdateError("Le téléchargement a été interrompu. Réessaie.") from exc
    except UpdateError:
        target.unlink(missing_ok=True)
        raise
    log(f"Mise à jour {update.label} téléchargée et vérifiée.")
    return target


# ----------------------------------------------------------------------
# Remplacement
# ----------------------------------------------------------------------
def _spawn(exe: Path, *args: str) -> subprocess.Popen:
    # La nouvelle instance doit s'extraire elle-même, pas réutiliser le dossier temporaire de celle-ci.
    env = dict(os.environ, PYINSTALLER_RESET_ENVIRONMENT="1")
    return subprocess.Popen([str(exe), *args], env=env, cwd=str(exe.parent), close_fds=True)


def _marker(token: str, step: str) -> Path:
    return STATE_DIR / f"{token}.{step}"


def mark(token: str, step: str) -> None:
    if re.fullmatch(r"[0-9a-f]{32}", token):
        STATE_DIR.mkdir(parents=True, exist_ok=True)
        _marker(token, step).touch()


def _wait_for(token: str, step: str, process: subprocess.Popen, timeout: float) -> bool:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if _marker(token, step).exists():
            return True
        if process.poll() is not None:
            return _marker(token, step).exists()
        time.sleep(0.2)
    return False


def _kill(process: subprocess.Popen) -> None:
    try:
        tree = psutil.Process(process.pid).children(recursive=True)
    except psutil.Error:
        tree = []
    for p in tree:
        try:
            p.kill()
        except psutil.Error:
            pass
    if process.poll() is None:
        process.kill()
    process.wait(10)
    psutil.wait_procs(tree, timeout=10)


def start_install(update: Update, new_exe: Path, progress: Callback = noop, log: Callback = noop) -> None:
    """Lance la nouvelle version en mode installation. Au retour, l'appelant doit fermer Lympha."""
    if _sha256(new_exe) != update.sha256:  # le fichier a pu changer depuis le téléchargement
        new_exe.unlink(missing_ok=True)
        raise UpdateError("Le fichier téléchargé a été modifié. Il a été supprimé.")
    token = uuid.uuid4().hex
    process = _spawn(new_exe, "--apply-update", str(current_exe()), str(os.getpid()), token)
    if not _wait_for(token, "ready", process, START_TIMEOUT):
        _kill(process)
        new_exe.unlink(missing_ok=True)
        raise UpdateError("La nouvelle version ne démarre pas sur ce PC. Rien n'a été changé.")
    log("Nouvelle version prête : Lympha redémarre.")


def _retry(action, timeout: float = 20) -> None:
    """Un antivirus ou l'ancienne instance peut tenir le fichier quelques secondes."""
    deadline = time.monotonic() + timeout
    while True:
        try:
            return action()
        except OSError:
            if time.monotonic() > deadline:
                raise
            time.sleep(0.3)


def apply_update(target: Path, parent_pid: int, token: str) -> int:
    """Exécuté par Lympha.new.exe : prend la place de ``target``, vérifie qu'elle démarre, sinon revient en arrière."""
    mark(token, "ready")
    try:
        psutil.Process(parent_pid).wait(60)
    except psutil.NoSuchProcess:
        pass
    except psutil.TimeoutExpired:
        return _alert("Lympha n'a pas pu se fermer. La mise à jour est annulée, ta version n'a pas changé.")

    old = _sibling(target, "old")
    moved = False
    try:
        _retry(lambda: old.unlink(missing_ok=True))
        _retry(lambda: os.rename(target, old))
        moved = True
        _retry(lambda: shutil.copyfile(sys.executable, target))
        process = _spawn(target, "--updated", token)
        if _wait_for(token, "healthy", process, START_TIMEOUT):
            return 0
        _kill(process)
        reason = "La nouvelle version n'a pas démarré correctement."
    except OSError as exc:
        reason = f"Le remplacement a échoué ({exc.strerror or exc})."
    try:
        if moved:
            _retry(lambda: os.replace(old, target))
        _spawn(target)
    except OSError:
        return _alert(f"{reason} L'ancienne version est conservée ici :\n{old if old.exists() else target}")
    return _alert(f"{reason} L'ancienne version a été remise en place.")


def _alert(message: str) -> int:
    ctypes.windll.user32.MessageBoxW(None, message, "Mise à jour de Lympha", 0x30)
    return 1


def cleanup() -> None:
    """Au démarrage : efface les restes d'une mise à jour. La version précédente (.old) est gardée en secours."""
    if not FROZEN:
        return
    exe = current_exe()
    if exe.stem.endswith(".new"):
        return
    try:
        _sibling(exe, "new").unlink(missing_ok=True)
    except OSError:
        pass  # l'installateur se termine encore : ce sera pour le prochain démarrage
    if STATE_DIR.is_dir():
        for marker in STATE_DIR.iterdir():
            try:
                if time.time() - marker.stat().st_mtime > 3600:
                    marker.unlink()
            except OSError:
                pass


# ----------------------------------------------------------------------
# Installation sur ce PC
# ----------------------------------------------------------------------
def is_installed() -> bool:
    return FROZEN and os.path.normcase(current_exe()) == os.path.normcase((INSTALL_DIR / EXE_NAME).resolve())


_SHORTCUTS = r"""
$ErrorActionPreference = 'Stop'; $shell = New-Object -ComObject WScript.Shell
foreach ($folder in 'Desktop', 'Programs') {
  $link = $shell.CreateShortcut((Join-Path ([Environment]::GetFolderPath($folder)) 'Lympha.lnk'))
  $link.TargetPath = $env:LYMPHA_TARGET; $link.Arguments = ''; $link.WorkingDirectory = Split-Path $env:LYMPHA_TARGET
  $link.IconLocation = "$env:LYMPHA_TARGET,0"; $link.Save()
}
"""


def install(progress: Callback = noop, log: Callback = noop) -> Path:
    """Copie l'exe en cours à son emplacement fixe et pointe les raccourcis (Bureau, menu Démarrer) dessus."""
    if not FROZEN:
        raise UpdateError("L'installation n'est possible que depuis Lympha.exe.")
    target = INSTALL_DIR / EXE_NAME
    part = INSTALL_DIR / "Lympha.part"
    try:
        INSTALL_DIR.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(sys.executable, part)
        os.replace(part, target)
    except OSError as exc:
        raise UpdateError("Impossible de copier Lympha. Ferme les autres fenêtres de Lympha, puis réessaie.") from exc
    powershell = os.path.join(os.environ.get("SystemRoot", r"C:\Windows"),
                              r"System32\WindowsPowerShell\v1.0\powershell.exe")
    try:
        done = subprocess.run([powershell, "-NoProfile", "-NonInteractive", "-Command", _SHORTCUTS],
                              env=dict(os.environ, LYMPHA_TARGET=str(target)), stdin=subprocess.DEVNULL,
                              stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=60,
                              creationflags=subprocess.CREATE_NO_WINDOW).returncode == 0
    except (OSError, subprocess.TimeoutExpired):
        done = False
    log(f"Lympha installé dans {INSTALL_DIR}" + ("" if done else " (⚠ raccourcis non créés)"))
    return target
