"""Chargement et validation de config/rules.toml."""
from __future__ import annotations

import os
import shutil
import sys
import tomllib
from pathlib import Path

from .utils import ConfigError

PROJECT_ROOT = Path(__file__).resolve().parent.parent
FROZEN = getattr(sys, "frozen", False)  # vrai dans Lympha.exe
DEFAULT_CONFIG = PROJECT_ROOT / "config" / "rules.toml"
_LOCAL = Path(os.environ.get("LOCALAPPDATA", Path.home()))
DATA_DIR = Path(os.environ.get("LYMPHA_DATA") or os.environ.get("OBJECTIF1_DATA") or _LOCAL / "Lympha")
JOURNAL_DIR = DATA_DIR / "journal"
# L'exe s'extrait dans un dossier temporaire effacé à la fermeture : les règles modifiables vivent donc à part.
# En développement, config/rules.local.toml (hors de git) permet de garder ses règles personnelles pour soi.
LOCAL_CONFIG = DEFAULT_CONFIG.with_name("rules.local.toml")

# Ancien nom du projet : on récupère le journal d'annulation existant.
if not DATA_DIR.exists() and (_LOCAL / "objectif1").is_dir():
    try:
        (_LOCAL / "objectif1").rename(DATA_DIR)
    except OSError:
        pass


def writable_config_path() -> Path:
    """Fichier modifié par l'interface : en développement, jamais les règles d'origine suivies par git."""
    return DATA_DIR / "rules.toml" if FROZEN else LOCAL_CONFIG


def config_path() -> Path:
    path = writable_config_path()
    return path if FROZEN or path.exists() else DEFAULT_CONFIG


def empty_config() -> dict:
    return {
        "cleaner": {"target": [], "recycle_bin": {"enabled": False}},
        "memory": {"protected": []},
        "organizer": {"source": [], "rule": [], "ignore": []},
    }


def ensure_config() -> None:
    """Dépose les règles d'origine au premier lancement de l'exe, sans jamais écraser celles de l'utilisateur."""
    path = config_path()
    if path.exists():
        return
    try:
        path.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(DEFAULT_CONFIG, path)
    except OSError as exc:
        raise ConfigError(f"Impossible de créer {path} : {exc}") from exc


def load_config(path: Path | None = None) -> dict:
    path = path or config_path()
    if FROZEN and path == config_path():
        ensure_config()
    try:
        with open(path, "rb") as f:
            data = tomllib.load(f)
    except FileNotFoundError as exc:
        raise ConfigError(f"Fichier de configuration introuvable : {path}") from exc
    except tomllib.TOMLDecodeError as exc:
        raise ConfigError(f"Erreur de syntaxe dans {path.name} : {exc}") from exc

    config = empty_config()
    for section, defaults in config.items():
        defaults.update(data.get(section, {}))

    for i, target in enumerate(config["cleaner"]["target"], start=1):
        if "name" not in target or "paths" not in target:
            raise ConfigError(f"[[cleaner.target]] n°{i} : « name » et « paths » sont obligatoires.")
        if target.get("mode", "delete") not in ("delete", "trash"):
            raise ConfigError(f"Cible « {target['name']} » : mode doit être « delete » ou « trash ».")
    for i, source in enumerate(config["organizer"]["source"], start=1):
        if "name" not in source or "path" not in source:
            raise ConfigError(f"[[organizer.source]] n°{i} : « name » et « path » sont obligatoires.")

    from .organizer import parse_rules  # validation des regex dès le chargement
    parse_rules(config["organizer"]["rule"])
    return config
