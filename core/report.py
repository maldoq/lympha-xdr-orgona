"""Actions planifiées et rapport d'exécution, communs à tous les modules."""
from __future__ import annotations

import time
from dataclasses import dataclass, field
from enum import Enum

from .utils import format_size


class Kind(str, Enum):
    DELETE = "delete"                        # suppression définitive d'un fichier
    TRASH = "trash"                          # envoi à la corbeille (récupérable)
    MOVE = "move"                            # déplacement (rangement)
    PRUNE_DIRS = "prune_dirs"                # suppression des dossiers vides sous une racine
    EMPTY_RECYCLE_BIN = "empty_recycle_bin"  # vidage de la corbeille (définitif)
    KILL = "kill"                            # fermeture d'un groupe de processus
    UNMATCHED = "unmatched"                  # fichier non classé : affiché, jamais exécuté


DISK_FREEING = {Kind.DELETE, Kind.EMPTY_RECYCLE_BIN}
IRREVERSIBLE = {Kind.DELETE, Kind.EMPTY_RECYCLE_BIN, Kind.KILL}


@dataclass
class Action:
    kind: Kind
    source: str
    target: str | None = None
    size: int = 0
    group: str = ""          # cible de nettoyage, source de rangement…
    reason: str = ""         # règle appliquée, motif…
    extra: dict = field(default_factory=dict)
    status: str = "pending"  # pending | done | skipped | error
    message: str = ""

    def describe(self) -> str:
        match self.kind:
            case Kind.MOVE:
                return f"Déplacé : {self.source} → {self.target}"
            case Kind.TRASH:
                return f"Mis à la corbeille : {self.source}"
            case Kind.DELETE:
                return f"Supprimé : {self.source}"
            case Kind.PRUNE_DIRS:
                return f"Dossiers vides supprimés dans {self.source} : {self.extra.get('removed', 0)}"
            case Kind.EMPTY_RECYCLE_BIN:
                return f"Corbeille vidée ({format_size(self.size)})"
            case Kind.KILL:
                return f"Processus fermé : {self.source} ({len(self.extra.get('pids', []))} instance(s))"
        return f"{self.kind.value} : {self.source}"


@dataclass
class Report:
    title: str
    actions: list[Action] = field(default_factory=list)
    notes: list[str] = field(default_factory=list)
    started: float = field(default_factory=time.time)
    finished: float | None = None
    journal: str = ""  # rangement : nom du journal qui permet de l'annuler

    def count(self, status: str) -> int:
        return sum(1 for a in self.actions if a.status == status)

    def _sum(self, kinds: set[Kind]) -> int:
        return sum(a.size for a in self.actions if a.status == "done" and a.kind in kinds)

    @property
    def disk_freed(self) -> int:
        return self._sum(DISK_FREEING)

    @property
    def trashed(self) -> int:
        return self._sum({Kind.TRASH})

    @property
    def ram_freed(self) -> int:
        return self._sum({Kind.KILL})

    @property
    def errors(self) -> list[Action]:
        return [a for a in self.actions if a.status == "error"]

    def summary(self) -> str:
        duration = (self.finished or time.time()) - self.started
        lines = [f"=== {self.title} : terminé en {duration:.1f} s ==="]
        lines += self.notes
        if self.actions:
            lines.append(
                f"Réussies : {self.count('done')} · Ignorées : {self.count('skipped')} "
                f"(verrouillées, introuvables…) · Erreurs : {self.count('error')}"
            )
        if self.disk_freed:
            lines.append(f"Espace disque libéré : {format_size(self.disk_freed)}")
        if self.trashed:
            lines.append(f"Envoyé à la corbeille (libéré seulement quand elle est vidée) : {format_size(self.trashed)}")
        if self.ram_freed:
            lines.append(f"RAM libérée (estimation) : {format_size(self.ram_freed)}")
        return "\n".join(lines)
