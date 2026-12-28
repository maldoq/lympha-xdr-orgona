"""Fichier déjà connu comme malware ? Compare son empreinte (SHA-256) au Malware Hash Registry de Team Cymru.

La recherche passe par le DNS de Windows : ni compte, ni clé. Seule l'empreinte sort du PC, jamais le fichier ni son nom, mais
elle n'est pas chiffrée. « Inconnu » ne veut jamais dire « sain » : un octet changé suffit à donner une autre empreinte.
https://hash.cymru.com/docs_dns
"""
from __future__ import annotations

import ctypes
import hashlib
import json
import os
import queue
import re
import threading
import time
from ctypes import wintypes
from dataclasses import asdict, dataclass
from pathlib import Path

from . import quarantine
from .config import DATA_DIR
from .threats import RISK_CRITICAL, RISK_DANGER, RISK_NONE, norm, system_dirs

KNOWN, UNKNOWN, ERROR = "known", "unknown", "error"
ZONE = "hash.cymru.com"
SURE = 30                # % d'antivirus à partir duquel le doute n'est plus raisonnable
KEEP = 200
AUTO_SIZE = 300 * 2**20  # vérification automatique : pas de lecture interminable
_FRESH = {KNOWN: 30 * 86400, UNKNOWN: 86400}
_PAUSE = 1.0             # secondes entre deux recherches : le service écarte ceux qui abusent
# Fichier de test inoffensif, connu de tous les antivirus : prouve que la base répond vraiment sur ce réseau.
_EICAR = "275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f"
_NOT_FOUND = 9003        # DNS_ERROR_RCODE_NAME_ERROR
_TXT = 16
_CLOUD = 0x1000 | 0x40000 | 0x400000  # fichier resté dans le cloud : le lire le téléchargerait


# ----------------------------------------------------------------------
# DNS
# ----------------------------------------------------------------------
class _Txt(ctypes.Structure):
    _fields_ = [("count", wintypes.DWORD), ("strings", wintypes.LPWSTR * 1)]


class _Record(ctypes.Structure):
    pass


_Record._fields_ = [("next", ctypes.POINTER(_Record)), ("name", wintypes.LPWSTR), ("type", wintypes.WORD),
                    ("length", wintypes.WORD), ("flags", wintypes.DWORD), ("ttl", wintypes.DWORD),
                    ("reserved", wintypes.DWORD), ("txt", _Txt)]


def _dns_txt(name: str) -> list[str] | None:
    """Textes publiés sous ce nom, None si le nom n'existe pas. OSError si le réseau ne répond pas."""
    api = ctypes.WinDLL("dnsapi")
    api.DnsQuery_W.argtypes = [wintypes.LPCWSTR, wintypes.WORD, wintypes.DWORD, ctypes.c_void_p,
                               ctypes.POINTER(ctypes.POINTER(_Record)), ctypes.c_void_p]
    api.DnsFree.argtypes = [ctypes.c_void_p, ctypes.c_int]
    api.DnsFree.restype = None
    first = ctypes.POINTER(_Record)()
    code = api.DnsQuery_W(name, _TXT, 0x1000, None, ctypes.byref(first), None)  # nom complet : aucun suffixe ajouté
    try:
        if code == _NOT_FOUND:
            return None
        if code:
            raise OSError(f"la base ne répond pas (code {code})")
        found, record = [], first
        while record:
            item = record.contents
            if item.type == _TXT and item.txt.count:
                found.append(item.txt.strings[0] or "")
            record = item.next
        return found
    finally:
        if first:
            api.DnsFree(first, 1)


def _ask(digest: str) -> tuple[int, int] | None:
    """(% d'antivirus, date de dernière observation) ou None si l'empreinte est absente."""
    if not re.fullmatch(r"[0-9a-f]{64}", digest):
        raise ValueError("Empreinte invalide.")
    texts = _dns_txt(f"{digest[:32]}.{digest[32:]}.{ZONE}")
    if texts is None:
        return None
    for text in texts:
        found = re.fullmatch(r"(\d{9,11}) (\d{1,3})", text.strip())
        if found and int(found[2]) <= 100:
            return int(found[2]), int(found[1])
    raise OSError("réponse inattendue de la base")


# ----------------------------------------------------------------------
@dataclass
class Check:
    path: str
    status: str
    time: float
    sha256: str = ""
    rate: int = 0
    last_seen: int = 0
    size: int = 0
    mtime: float = 0.0
    error: str = ""

    @property
    def level(self) -> int:
        if self.status != KNOWN:
            return RISK_NONE
        return RISK_CRITICAL if self.rate >= SURE else RISK_DANGER

    @property
    def text(self) -> str:
        if self.status == KNOWN:
            return f"Reconnu comme dangereux par {self.rate} % des antivirus"
        if self.status == UNKNOWN:
            return "Inconnu de la base : cela ne prouve pas qu'il est sain"
        return f"Vérification impossible : {self.error}"


def sha256(path: str, stop: threading.Event | None = None) -> str:
    digest = hashlib.sha256()
    with open(path, "rb") as f:
        while block := f.read(2**20):
            if stop is not None and stop.is_set():
                raise InterruptedError("arrêt de Lympha")
            digest.update(block)
    return digest.hexdigest()


def is_local_file(path: str) -> bool:
    """Un vrai fichier de ce PC : ni commande, ni partage réseau, ni fichier resté dans le cloud."""
    if not re.match(r"[a-z]:\\", path, re.I):
        return False
    try:
        info = os.stat(path)
    except (OSError, ValueError):
        return False
    return os.path.isfile(path) and not info.st_file_attributes & _CLOUD


def worth_checking(path: str) -> bool:
    """Vérification automatique : inutile pour un outil de Windows, même détourné, car son fichier est sain."""
    try:
        return is_local_file(path) and not norm(path).startswith(system_dirs()) and os.path.getsize(path) <= AUTO_SIZE
    except OSError:
        return False


class Checker:
    """File d'attente traitée par un seul thread. ``done(check)`` est appelé depuis ce thread."""

    def __init__(self, done=lambda _check: None, path=None, now=time.time, pause=_PAUSE):
        self.path = path or DATA_DIR / "empreintes.json"
        self._done, self._now, self._pause = done, now, pause
        self._lock, self._stop = threading.Lock(), threading.Event()
        self._queue: queue.Queue[str | None] = queue.Queue()
        self._waiting: set[str] = set()
        self._thread: threading.Thread | None = None
        self._last_query, self._proved = 0.0, 0.0
        try:
            self._checks = [Check(**c) for c in json.loads(self.path.read_text(encoding="utf-8"))][-KEEP:]
        except (OSError, ValueError, TypeError):
            self._checks = []
        for check in self._checks:
            self._allow_quarantine(check)

    # ------------------------------------------------------------------
    def rows(self) -> list[Check]:
        """Du plus récent au plus ancien."""
        with self._lock:
            return self._checks[::-1]

    def find(self, path: str) -> Check | None:
        """Dernier résultat pour ce fichier, s'il n'a pas changé depuis."""
        wanted = norm(path)
        with self._lock:
            check = next((c for c in reversed(self._checks) if norm(c.path) == wanted), None)
        return check if check and self._unchanged(check) else None

    def waiting(self) -> int:
        with self._lock:
            return len(self._waiting)

    def is_waiting(self, path: str) -> bool:
        with self._lock:
            return norm(path) in self._waiting

    def submit(self, path: str) -> bool:
        with self._lock:
            if norm(path) in self._waiting or self._stop.is_set():
                return False
            self._waiting.add(norm(path))
            if self._thread is None:
                # daemon : une recherche DNS bloquée ne doit pas empêcher Lympha de se fermer.
                self._thread = threading.Thread(target=self._run, name="empreintes", daemon=True)
                self._thread.start()
        self._queue.put(path)
        return True

    def forget(self) -> None:
        with self._lock:
            self._checks.clear()
        self._save()

    def shutdown(self) -> None:
        self._stop.set()
        self._queue.put(None)
        if self._thread is not None:
            self._thread.join(2)

    # ------------------------------------------------------------------
    def _run(self) -> None:
        while (path := self._queue.get()) is not None and not self._stop.is_set():
            check = self.check(path)
            with self._lock:
                self._waiting.discard(norm(path))
            if self._stop.is_set():
                return
            self._done(check)

    def check(self, path: str) -> Check:
        check = Check(path, ERROR, self._now())
        try:
            info = os.stat(path)
            check.size, check.mtime = info.st_size, info.st_mtime
            check.sha256 = sha256(path, self._stop)
        except OSError as exc:
            blocked = getattr(exc, "winerror", None) in (225, 226)  # ERROR_VIRUS_INFECTED, ERROR_VIRUS_DELETED
            check.error = ("Defender a bloqué ce fichier, il le considère comme un virus" if blocked else
                           "le fichier n'existe plus" if isinstance(exc, FileNotFoundError) else
                           "Windows refuse la lecture du fichier")
        else:
            try:
                check.status, check.rate, check.last_seen = self._lookup(check.sha256)
            except OSError as exc:
                check.error = str(exc)
        with self._lock:
            self._checks = [c for c in self._checks if norm(c.path) != norm(path)][-KEEP + 1:] + [check]
        self._allow_quarantine(check)
        self._save()
        return check

    def _lookup(self, digest: str) -> tuple[str, int, int]:
        with self._lock:
            same = next((c for c in reversed(self._checks) if c.sha256 == digest and c.status in _FRESH
                         and 0 <= self._now() - c.time < _FRESH[c.status]), None)
        if same:
            return same.status, same.rate, same.last_seen
        found = self._query(digest)
        if found:
            return KNOWN, *found
        # Certains réseaux répondent « inconnu » à tout : on ne le croit que si la base reconnaît le fichier de test.
        if not self._proved or self._now() - self._proved > 3600:
            if not self._query(_EICAR):
                raise OSError("ce réseau bloque l'accès à la base")
            self._proved = self._now()
        return UNKNOWN, 0, 0

    def _query(self, digest: str) -> tuple[int, int] | None:
        self._stop.wait(max(0.0, self._pause - (time.monotonic() - self._last_query)))
        self._last_query = time.monotonic()
        return _ask(digest)

    @staticmethod
    def _unchanged(check: Check) -> bool:
        try:
            info = os.stat(check.path)
        except (OSError, ValueError):
            return False
        return (info.st_size, info.st_mtime) == (check.size, check.mtime)

    def _allow_quarantine(self, check: Check) -> None:
        """Un malware reconnu peut être mis de côté même si son nom et son dossier semblent normaux."""
        if check.status == KNOWN and self._unchanged(check):
            quarantine.RECOGNISED.add(norm(check.path))
        else:
            quarantine.RECOGNISED.discard(norm(check.path))

    def _save(self) -> None:
        with self._lock:
            text = json.dumps([asdict(c) for c in self._checks], ensure_ascii=False, indent=1)
        try:
            self.path.parent.mkdir(parents=True, exist_ok=True)
            part = Path(self.path).with_suffix(".part")
            part.write_text(text, encoding="utf-8")
            os.replace(part, self.path)
        except OSError:
            pass
