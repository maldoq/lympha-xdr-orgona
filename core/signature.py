"""Signature numérique (Authenticode) d'un programme, vérifiée par Windows. Rien n'est envoyé ni téléchargé."""
from __future__ import annotations

import ctypes
import os
from ctypes import wintypes

SIGNED, UNSIGNED, UNKNOWN = "signed", "unsigned", "unknown"


class _GUID(ctypes.Structure):
    _fields_ = [("a", wintypes.DWORD), ("b", wintypes.WORD), ("c", wintypes.WORD), ("d", ctypes.c_ubyte * 8)]


class _File(ctypes.Structure):  # WINTRUST_FILE_INFO
    _fields_ = [("size", wintypes.DWORD), ("path", wintypes.LPCWSTR), ("file", wintypes.HANDLE),
                ("subject", ctypes.c_void_p)]


class _Data(ctypes.Structure):  # WINTRUST_DATA
    _fields_ = [("size", wintypes.DWORD), ("policy", ctypes.c_void_p), ("sip", ctypes.c_void_p),
                ("ui", wintypes.DWORD), ("revocation", wintypes.DWORD), ("choice", wintypes.DWORD),
                ("file", ctypes.POINTER(_File)), ("action", wintypes.DWORD), ("state", wintypes.HANDLE),
                ("url", wintypes.LPCWSTR), ("flags", wintypes.DWORD), ("context", wintypes.DWORD),
                ("settings", ctypes.c_void_p)]


_trust = ctypes.WinDLL("wintrust")
_trust.WinVerifyTrust.argtypes = [wintypes.HWND, ctypes.POINTER(_GUID), ctypes.POINTER(_Data)]
_trust.WinVerifyTrust.restype = ctypes.c_long
_VERIFY = _GUID(0x00AAC56B, 0xCD44, 0x11D0, (ctypes.c_ubyte * 8)(0x8C, 0xC2, 0x00, 0xC0, 0x4F, 0xC2, 0x95, 0xEE))
_NO_UI, _CHOICE_FILE, _OPEN, _CLOSE, _CACHE_ONLY = 2, 1, 1, 2, 0x1000
# Pas de signature, format sans signature possible, contenu modifié, éditeur interdit ou inconnu, certificat périmé.
_BAD = {0x800B0100, 0x800B0003, 0x80096010, 0x800B0111, 0x800B0109, 0x800B010A, 0x800B0004, 0x800B0101, 0x800B010C}

_cache: dict[str, tuple[tuple[int, int], str]] = {}


def check(path: str) -> str:
    """SIGNED, UNSIGNED (absente, cassée ou d'un éditeur non reconnu) ou UNKNOWN (illisible).

    Le résultat est gardé tant que le fichier ne change pas.
    """
    try:
        info = os.stat(path)
    except OSError:
        return UNKNOWN
    stamp = info.st_mtime_ns, info.st_size
    known = _cache.get(path)
    if known and known[0] == stamp:
        return known[1]
    result = _verify(path)
    if result != UNKNOWN:
        _cache[path] = stamp, result
    return result


def _verify(path: str) -> str:
    file = _File(ctypes.sizeof(_File), path, None, None)
    data = _Data(size=ctypes.sizeof(_Data), ui=_NO_UI, choice=_CHOICE_FILE, file=ctypes.pointer(file), action=_OPEN,
                 flags=_CACHE_ONLY)
    code = _trust.WinVerifyTrust(None, ctypes.byref(_VERIFY), ctypes.byref(data)) & 0xFFFFFFFF
    data.action = _CLOSE
    _trust.WinVerifyTrust(None, ctypes.byref(_VERIFY), ctypes.byref(data))
    if code == 0:
        return SIGNED
    return UNSIGNED if code in _BAD else UNKNOWN
