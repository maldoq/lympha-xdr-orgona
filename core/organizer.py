"""Rangement de fichiers piloté par les règles de config/rules.toml.

Une règle correspond si TOUTES ses conditions sont vraies (sources, extensions, pattern, keywords).
Les règles sont testées dans l'ordre : la première qui correspond gagne.
Un fichier qui ne correspond à aucune règle n'est JAMAIS déplacé : il est signalé « non classé ».
"""
from __future__ import annotations

import os
import re
import time
import unicodedata
from dataclasses import dataclass, field
from datetime import datetime
from fnmatch import fnmatch

from .report import Action, Kind
from .utils import (
    FILE_ATTRIBUTE_HIDDEN,
    FILE_ATTRIBUTE_SYSTEM,
    Callback,
    ConfigError,
    known_folders,
    noop,
    path_key,
    resolve_path,
    sanitize_name,
)


def words_of(text: str) -> list[str]:
    """Mots d'un nom, sans accents, majuscules, séparateurs ni « s » final : « Réseaux_TP3 » -> reseaux, tp, 3."""
    plain = "".join(c for c in unicodedata.normalize("NFKD", text) if not unicodedata.combining(c)).casefold()
    words = re.findall(r"[^\W\d_]+|\d+", plain)
    return [w[:-1] if len(w) > 3 and w.endswith("s") else w for w in words]


def _joined(text: str) -> str:
    return f" {' '.join(words_of(text))} "


@dataclass(frozen=True)
class Rule:
    name: str
    destination: str
    pattern: re.Pattern | None = None
    extensions: frozenset[str] = frozenset()
    sources: frozenset[str] = frozenset()
    rename: str | None = None
    keywords: tuple[str, ...] = ()  # un seul suffit ; mots entiers, déjà passés par _joined
    # Tables de correspondance par variable : {"cours": {"secucloud": "Sécurité du cloud"}, ...}
    # (clés en minuscules). Une valeur absente de la table est gardée telle quelle.
    maps: dict = field(default_factory=dict, hash=False, compare=False)

    def match(self, source_name: str, stem: str, ext: str) -> dict[str, str] | None:
        """Renvoie les variables capturées (après correspondances), un dict vide, ou None si pas de match."""
        if self.sources and source_name not in self.sources:
            return None
        if self.extensions and ext not in self.extensions:
            return None
        if self.keywords:
            name = _joined(stem)
            if not any(k in name for k in self.keywords):
                return None
        if self.pattern is None:
            return {}
        m = self.pattern.match(stem)
        if not m:
            return None
        groups = {k: sanitize_name(v) for k, v in m.groupdict().items() if v is not None}
        for var, table in self.maps.items():
            if var in groups:
                groups[var] = table.get(groups[var].lower(), groups[var])
        return groups


def parse_rules(raw_rules: list[dict]) -> list[Rule]:
    rules = []
    for i, raw in enumerate(raw_rules, start=1):
        name = raw.get("name", f"règle n°{i}")
        if "destination" not in raw:
            raise ConfigError(f"Règle « {name} » : champ « destination » manquant.")
        pattern = None
        if raw.get("pattern"):
            try:
                pattern = re.compile(raw["pattern"])
            except re.error as exc:
                raise ConfigError(f"Règle « {name} » : regex invalide ({exc}).") from exc
        keywords = tuple(_joined(str(k)) for k in raw.get("keywords", []))
        if any(not k.strip() for k in keywords):
            raise ConfigError(f"Règle « {name} » : un mot-clé doit contenir au moins une lettre ou un chiffre.")
        if pattern is None and not raw.get("extensions") and not keywords:
            raise ConfigError(f"Règle « {name} » : il faut au moins « pattern », « keywords » ou « extensions ».")
        maps = {}
        for var, table in raw.get("map", {}).items():
            if not isinstance(table, dict):
                raise ConfigError(f"Règle « {name} » : map.{var} doit être une table « code = \"dossier\" ».")
            if pattern is None or var not in pattern.groupindex:
                raise ConfigError(f"Règle « {name} » : map.{var} ne correspond à aucun groupe (?P<{var}>…) du pattern.")
            maps[var] = {str(k).lower(): str(v) for k, v in table.items()}
        if not raw.get("enabled", True):
            continue  # règle mise en pause : vérifiée, mais pas appliquée
        rules.append(Rule(
            name=name,
            destination=raw["destination"],
            pattern=pattern,
            extensions=frozenset(e.lower().lstrip(".") for e in raw.get("extensions", [])),
            sources=frozenset(raw.get("sources", [])),
            rename=raw.get("rename"),
            keywords=keywords,
            maps=maps,
        ))
    return rules


def _plan_file(rules: list[Rule], source_name: str, path: str, st: os.stat_result, log: Callback) -> Action | None:
    filename = os.path.basename(path)
    stem, dot_ext = os.path.splitext(filename)
    ext = dot_ext.lstrip(".").lower()

    for rule in rules:
        groups = rule.match(source_name, stem, ext)
        if groups is None:
            continue
        mtime = datetime.fromtimestamp(st.st_mtime)
        values = {
            **known_folders(),
            "nom": sanitize_name(stem), "ext": ext,
            "annee": f"{mtime:%Y}", "mois": f"{mtime:%m}",
            **groups,
        }
        try:
            dest_dir = resolve_path(rule.destination.format_map(values))
            new_stem = sanitize_name(rule.rename.format_map(values)) if rule.rename else stem
        except (KeyError, ValueError, IndexError) as exc:
            log(f"⚠ Règle « {rule.name} » : variable inconnue {exc}, ignorée pour {filename}")
            continue
        target = os.path.join(dest_dir, new_stem + dot_ext)
        if path_key(target) == path_key(path):
            return None  # déjà à sa place
        return Action(Kind.MOVE, path, target, size=st.st_size, group=source_name, reason=rule.name)

    return Action(Kind.UNMATCHED, path, size=st.st_size, group=source_name, reason="non classé")


def plan_organize(
    config: dict,
    source_names: list[str] | None = None,
    progress: Callback = noop,
    log: Callback = noop,
) -> list[Action]:
    """Analyse les sources (non récursif) et renvoie les déplacements prévus. Ne déplace rien."""
    org = config.get("organizer", {})
    rules = parse_rules(org.get("rule", []))
    ignore = [p.lower() for p in org.get("ignore", [])]
    min_age = float(org.get("min_age_minutes", 2)) * 60
    sources = [s for s in org.get("source", []) if source_names is None or s["name"] in source_names]
    now = time.time()
    actions: list[Action] = []

    for i, source in enumerate(sources):
        root = resolve_path(source["path"])
        if not os.path.isdir(root):
            log(f"Source introuvable, ignorée : {root}")
            continue
        count = 0
        with os.scandir(root) as it:
            entries = [e for e in it if e.is_file(follow_symlinks=False)]
        for entry in entries:
            if any(fnmatch(entry.name.lower(), pat) for pat in ignore):
                continue
            try:
                st = entry.stat(follow_symlinks=False)
            except OSError:
                continue
            if getattr(st, "st_file_attributes", 0) & (FILE_ATTRIBUTE_HIDDEN | FILE_ATTRIBUTE_SYSTEM):
                continue
            if min_age > 0 and now - st.st_mtime < min_age:  # probablement encore en cours de téléchargement/écriture
                continue
            action = _plan_file(rules, source["name"], entry.path, st, log)
            if action:
                actions.append(action)
                count += 1
        log(f"{source['name']} : {count} fichier(s) analysé(s) dans {root}")
        progress(int((i + 1) * 100 / max(len(sources), 1)))

    progress(100)
    return actions
