"""Une seule fenêtre Lympha par copie : relancer le raccourci réveille celle qui attend près de l'horloge.

Deux signaux Windows nommés (« afficher », « quitter »), propres au fichier lancé et au dossier de données. Ils sont
limités à la session de l'utilisateur et ne transportent aucune donnée.
"""
from __future__ import annotations

import ctypes
import hashlib
import sys
from ctypes import wintypes
from pathlib import Path

from .config import DATA_DIR, FROZEN, PROJECT_ROOT
from .threats import norm

SHOW, QUIT = "show", "quit"
_EVENT_MODIFY_STATE, _ALREADY_EXISTS = 0x2, 183
_kernel = ctypes.WinDLL("kernel32", use_last_error=True)
_kernel.CreateEventW.argtypes = [ctypes.c_void_p, wintypes.BOOL, wintypes.BOOL, wintypes.LPCWSTR]
_kernel.CreateEventW.restype = wintypes.HANDLE
_kernel.OpenEventW.argtypes = [wintypes.DWORD, wintypes.BOOL, wintypes.LPCWSTR]
_kernel.OpenEventW.restype = wintypes.HANDLE
_kernel.SetEvent.argtypes = [wintypes.HANDLE]
_kernel.CloseHandle.argtypes = [wintypes.HANDLE]
_kernel.WaitForSingleObject.argtypes = [wintypes.HANDLE, wintypes.DWORD]


def program() -> Path:
    return Path(sys.executable) if FROZEN else PROJECT_ROOT / "main.py"


def _name(signal: str, path: Path | None = None) -> str:
    identity = f"{norm(str(path or program()))}|{norm(str(DATA_DIR))}"
    return f"Local\\Lympha-{hashlib.sha256(identity.encode()).hexdigest()[:24]}-{signal}"


def send(signal: str, path: Path | None = None) -> bool:
    """Prévient l'instance ouverte de ``path`` (par défaut, celle du même programme). False s'il n'y en a pas."""
    handle = _kernel.OpenEventW(_EVENT_MODIFY_STATE, False, _name(signal, path))
    if not handle:
        return False
    try:
        if signal == SHOW:
            ctypes.windll.user32.AllowSetForegroundWindow(-1)  # sinon Windows la ferait seulement clignoter
        return bool(_kernel.SetEvent(handle))
    finally:
        _kernel.CloseHandle(handle)


class Instance:
    """Signaux écoutés par l'instance ouverte."""

    def __init__(self):
        self.handles: dict[str, int] = {}

    def acquire(self) -> bool:
        """False si une autre instance les écoute déjà."""
        for signal in (SHOW, QUIT):
            handle = _kernel.CreateEventW(None, False, False, _name(signal))
            exists = ctypes.get_last_error() == _ALREADY_EXISTS
            if handle:
                self.handles[signal] = handle
            if handle and exists:
                self.release()
                return False
        return True

    def received(self, signal: str) -> bool:
        """Le signal est-il arrivé depuis le dernier appel ? Ne bloque pas."""
        handle = self.handles.get(signal)
        return bool(handle) and _kernel.WaitForSingleObject(handle, 0) == 0

    def release(self) -> None:
        for handle in self.handles.values():
            _kernel.CloseHandle(handle)
        self.handles.clear()
