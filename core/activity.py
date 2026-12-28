"""Activité : ce que Lympha a fait à la demande de l'utilisateur (nettoyages, rangements, fermetures, démarrage).

Conservée dans activite.json, sur ce PC seulement. Les alertes gardent leur propre historique (core.security).
"""
from __future__ import annotations

import json
import os
import time
from dataclasses import asdict, dataclass
from datetime import datetime

from .config import DATA_DIR, JOURNAL_DIR

CLEAN, TIDY, UNDO, CLOSE, STARTUP, QUARANTINE = "clean", "tidy", "undo", "close", "startup", "quarantine"
KINDS = {CLEAN, TIDY, UNDO, CLOSE, STARTUP, QUARANTINE}
LIMIT = 500


@dataclass(frozen=True)
class Entry:
    time: float
    kind: str
    title: str
    detail: str = ""
    ref: str = ""  # rangement : nom du journal qui permet de l'annuler


def plural(count: int, word: str, participle: str = "") -> str:
    """« 1 fichier rangé », « 7 fichiers rangés »."""
    s = "s" if count > 1 else ""
    return f"{count} {word}{s}" + (f" {participle}{s}" if participle else "")


def undoable() -> str:
    """Nom du journal du dernier rangement encore annulable, vide s'il n'y en a pas."""
    return max((p.name for p in JOURNAL_DIR.glob("*.json")), default="") if JOURNAL_DIR.is_dir() else ""


def _past_tidies() -> list[Entry]:
    """Rangements faits avant l'arrivée de cette page, d'après leurs journaux d'annulation."""
    found = []
    if not JOURNAL_DIR.is_dir():
        return found
    for path in JOURNAL_DIR.iterdir():
        if path.suffix not in (".json", ".undone"):
            continue
        try:
            when = datetime.strptime(path.stem, "%Y%m%d-%H%M%S-%f").timestamp()
            count = len(json.loads(path.read_text(encoding="utf-8")))
        except (OSError, ValueError, TypeError):
            continue
        found.append(Entry(when, TIDY, plural(count, "fichier", "rangé"),
                           "Annulé depuis" if path.suffix == ".undone" else "", path.stem + ".json"))
    return found


class Activity:
    def __init__(self, path=None):
        self.path = path or DATA_DIR / "activite.json"
        try:
            data = json.loads(self.path.read_text(encoding="utf-8"))
            self._entries = [Entry(float(e["time"]), str(e["kind"]), str(e["title"]), str(e.get("detail", "")), str(e.get("ref", "")))
                             for e in data if e["kind"] in KINDS]
        except FileNotFoundError:
            self._entries = _past_tidies()
        except (OSError, ValueError, KeyError, TypeError, AttributeError):
            self._entries = []

    def entries(self) -> list[Entry]:
        """Du plus récent au plus ancien."""
        return sorted(self._entries, key=lambda e: -e.time)

    def add(self, kind: str, title: str, detail: str = "", ref: str = "") -> None:
        self._entries = [*self.entries()[:LIMIT - 1], Entry(time.time(), kind, title, detail, ref)]
        try:
            self.path.parent.mkdir(parents=True, exist_ok=True)
            part = self.path.with_suffix(".part")
            part.write_text(json.dumps([asdict(e) for e in self.entries()], ensure_ascii=False, indent=1), encoding="utf-8")
            os.replace(part, self.path)
        except OSError:
            pass  # reste visible jusqu'à la fermeture de Lympha
