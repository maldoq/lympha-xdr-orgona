"""Modification des règles de rangement depuis l'interface : traduction en clair, vérification, enregistrement.

Seule la partie [organizer] du fichier est réécrite. Le reste (nettoyage, mémoire, commentaires) est gardé tel quel,
et le fichier précédent est copié dans DATA_DIR/sauvegardes avant chaque enregistrement.
"""
from __future__ import annotations

import copy
import os
import re
import shutil
import string
import time
import tomllib
from datetime import datetime
from fnmatch import fnmatch
from pathlib import Path
from types import SimpleNamespace

from .config import DATA_DIR, DEFAULT_CONFIG, config_path, load_config, writable_config_path
from .organizer import _plan_file, parse_rules, words_of
from .report import Action
from .utils import ConfigError, is_reparse_point, known_folders, noop, path_key, resolve_path

BACKUP_DIR = DATA_DIR / "sauvegardes"
KEEP_BACKUPS = 10

KINDS = {
    "Images": ("jpg", "jpeg", "png", "gif", "bmp", "tiff", "webp", "heic", "svg"),
    "Vidéos": ("mp4", "mkv", "avi", "mov", "flv", "wmv", "webm"),
    "Musique": ("mp3", "wav", "flac", "m4a", "ogg"),
    "Documents": ("pdf", "doc", "docx", "odt", "xls", "xlsx", "ods", "csv", "ppt", "pptx", "pptm", "txt", "md"),
    "Installateurs": ("exe", "msi", "msix", "appx"),
    "Archives": ("zip", "rar", "7z", "tar", "gz", "iso"),
}
FOLDER_LABELS = {
    "Desktop": "Bureau", "Documents": "Documents", "Downloads": "Téléchargements", "Pictures": "Images",
    "Videos": "Vidéos", "Music": "Musique", "Screenshots": "Captures d'écran", "Home": "Dossier personnel",
}
VAR_LABELS = {
    "annee": "année", "mois": "mois", "nom": "nom du fichier", "ext": "type", "ecole": "école", "cycle": "cycle",
    "an": "niveau", "semestre": "n°", "cours": "cours", "type": "type de document", "org": "organisation",
    "personne": "personne", "categorie": "catégorie", "titre": "titre",
}
FILE_VARS = {"nom", "ext", "annee", "mois"}
ANY, WORDS, START, CONTAINS, END, CUSTOM = "any", "words", "start", "contains", "end", "custom"


# ----------------------------------------------------------------------
# Condition sur le nom : « commence par… » <-> expression régulière
# ----------------------------------------------------------------------
def build_pattern(mode: str, words: list[str]) -> str:
    body = "(?:" + "|".join(re.escape(w) for w in words) + ")"
    return {START: f"(?i)^{body}", CONTAINS: f"(?i).*{body}", END: f"(?i).*{body}$"}[mode]


def read_pattern(pattern: str | None) -> tuple[str, list[str]]:
    """Retrouve la condition simple d'origine, ou (CUSTOM, []) si l'expression a été écrite à la main."""
    if not pattern:
        return ANY, []
    m = re.fullmatch(r"\(\?i\)(\^|\.\*)\(\?:(.+)\)(\$?)", pattern)
    if m:
        words = [re.sub(r"\\(.)", r"\1", w) for w in re.findall(r"(?:\\.|[^|\\])+", m.group(2))]
        mode = START if m.group(1) == "^" else END if m.group(3) else CONTAINS
        if build_pattern(mode, words) == pattern and not any("," in w for w in words):
            return mode, words
    return CUSTOM, []


def read_condition(rule: dict) -> tuple[str, list[str]]:
    """Condition sur le nom telle que l'interface la présente."""
    if rule.get("keywords"):
        return (CUSTOM, []) if rule.get("pattern") else (WORDS, list(rule["keywords"]))
    return read_pattern(rule.get("pattern"))


def split_words(text: str) -> list[str]:
    return list(dict.fromkeys(w.strip() for w in text.split(",") if w.strip()))


def split_extensions(text: str) -> list[str]:
    parts = (p.rsplit(".", 1)[-1].strip("*").lower() for p in re.split(r"[\s,;]+", text))
    return list(dict.fromkeys(p for p in parts if p))


# ----------------------------------------------------------------------
# Destination : dossier fixe + sous-dossiers variables
# ----------------------------------------------------------------------
def variables(template: str) -> set[str]:
    try:
        return {field for _t, field, _s, _c in string.Formatter().parse(template) if field is not None}
    except ValueError as exc:
        raise ConfigError("Le dossier de destination contient une accolade mal placée.") from exc


def split_destination(destination: str) -> tuple[str, str]:
    """« {Pictures}\\{annee} » -> (« {Pictures} », « {annee} »)."""
    parts = destination.replace("/", "\\").split("\\")
    folders = set(known_folders())
    for i, part in enumerate(parts):
        if variables(part) - folders:
            return "\\".join(parts[:i]), "\\".join(parts[i:])
    return destination, ""


def join_destination(folder: str, tail: str) -> str:
    return folder.rstrip("\\") + "\\" + tail if tail else folder


def to_template(path: str, escape: bool = True) -> str:
    """C:\\Users\\moi\\Documents\\x -> {Documents}\\x : la règle reste valable si Windows déplace le dossier."""
    path = os.path.normpath(path)
    key = path_key(path)
    best = max((item for item in known_folders().items()
                if key == path_key(item[1]) or key.startswith(path_key(item[1]).rstrip(os.sep) + os.sep)),
               key=lambda item: len(item[1]), default=None)
    rest = path[len(os.path.normpath(best[1])):] if best else path
    if escape:
        rest = rest.replace("{", "{{").replace("}", "}}")
    return f"{{{best[0]}}}{rest}" if best else rest


def folder_path(folder: str) -> str:
    """Chemin réel du dossier fixe d'une destination."""
    return resolve_path(folder.format_map(known_folders()))


def friendly_path(template: str) -> str:
    """« {Documents}\\School\\{ecole} » -> « Documents › School › [école] »."""
    def name(match):
        key = match.group(1)
        return FOLDER_LABELS.get(key) or f"[{VAR_LABELS.get(key, key)}]"

    text = re.sub(r"(?<!\{)\{(\w+)\}(?!\})", name, template).replace("{{", "{").replace("}}", "}")
    return " › ".join(p for p in text.replace("/", "\\").split("\\") if p)


def is_system_folder(path: str) -> bool:
    """Dossiers de Windows et des programmes : y déplacer des fichiers pourrait casser le PC."""
    key = path_key(path).rstrip(os.sep)
    env = os.environ.get
    if key == path_key(env("SystemDrive", "C:") + os.sep).rstrip(os.sep):
        return True
    roots = [env("SystemRoot"), env("ProgramFiles"), env("ProgramFiles(x86)"), env("ProgramData"),
             env("APPDATA"), env("LOCALAPPDATA")]
    return any(key == path_key(r) or key.startswith(path_key(r) + os.sep) for r in roots if r)


# ----------------------------------------------------------------------
# Règles en clair
# ----------------------------------------------------------------------
_SIMPLE_GROUP = r"\(\?P<(\w+)>(?:\\.|[^()\\])*\)"


def describe_pattern(pattern: str) -> str:
    """« ^PRO_(?P<org>[^_]+)_(?P<titre>.+)$ » -> « PRO_[organisation]_[titre] », ou "" si c'est trop complexe."""
    text = re.sub(_SIMPLE_GROUP, "\0", pattern.removeprefix("^").removesuffix("$"))
    if re.search(r"[\\^$.|?*+()\[\]{}]", text):
        return ""
    names = iter(re.findall(_SIMPLE_GROUP, pattern))
    return re.sub("\0", lambda _m: (lambda v: f"[{VAR_LABELS.get(v, v)}]")(next(names)), text)


def describe(rule: dict) -> str:
    """Phrase courte : quels fichiers, depuis où."""
    parts = []
    extensions = [e.lower().lstrip(".") for e in rule.get("extensions", [])]
    if extensions:
        kind = next((k for k, group in KINDS.items() if set(group) == set(extensions)), None)
        shown = ", ".join("." + e for e in extensions[:5]) + ("…" if len(extensions) > 5 else "")
        parts.append(kind or f"Fichiers {shown}")
    mode, words = read_condition(rule)
    if mode == CUSTOM:
        model = describe_pattern(rule["pattern"])
        parts.append(f"Nom de la forme {model}" if model else "Nom écrit selon un modèle")
    elif mode != ANY:
        verb = {WORDS: "contient le mot", START: "commence par", CONTAINS: "contient", END: "se termine par"}[mode]
        parts.append(f"Le nom {verb} " + " ou ".join(f"« {w} »" for w in words))
    sources = rule.get("sources")
    parts.append("depuis " + ", ".join(sources) if sources else "depuis tous les dossiers analysés")
    return " · ".join(parts)


def _group_body(pattern: str, var: str) -> str | None:
    """Contenu du groupe (?P<var>…) quand il est simple, pour vérifier les codes saisis."""
    m = re.search(rf"\(\?P<{re.escape(var)}>((?:\\.|[^()\\])*)\)", pattern)
    return m.group(1) if m else None


def check_rule(rule: dict) -> None:
    """Lève ConfigError avec un message compréhensible si la règle ne peut pas fonctionner."""
    if not str(rule.get("name", "")).strip():
        raise ConfigError("Donne un nom à la règle.")
    if not rule.get("extensions") and not rule.get("pattern") and not rule.get("keywords"):
        raise ConfigError("Choisis au moins un type de fichier, ou une condition sur le nom.")
    if not rule.get("destination"):
        raise ConfigError("Choisis le dossier où ranger les fichiers.")
    parsed = parse_rules([{**rule, "enabled": True}])[0]
    groups = set(parsed.pattern.groupindex) if parsed.pattern else set()
    unknown = (variables(rule["destination"]) | variables(rule.get("rename") or "")) \
        - groups - FILE_VARS - set(known_folders())
    if unknown:
        names = ", ".join(VAR_LABELS.get(v, v) for v in sorted(unknown))
        raise ConfigError(f"Les sous-dossiers utilisent une information absente du nom du fichier : {names}. "
                          "Choisis d'autres sous-dossiers.")
    folder = split_destination(rule["destination"])[0]
    if not folder or is_system_folder(folder_path(folder)):
        raise ConfigError("Ce dossier est réservé à Windows ou aux programmes : choisis-en un autre.")
    for var, table in rule.get("map", {}).items():
        body, seen = _group_body(rule["pattern"], var), set()
        for code, name in table.items():
            if not code or not name:
                raise ConfigError("Chaque ligne de la table doit avoir un code et un nom de dossier.")
            if code.lower() in seen:
                raise ConfigError(f"Le code « {code} » est présent deux fois.")
            seen.add(code.lower())
            if body is not None and not re.fullmatch(body, code):
                raise ConfigError(f"Le code « {code} » ne peut pas servir ici : le modèle de nom de cette règle "
                                  "ne l'accepte pas (évite les espaces, les accents et « _ »).")
            if re.search(r'[<>:"|?*\x00-\x1f]', name):
                raise ConfigError(f"« {name} » contient un caractère interdit dans un nom de dossier.")


def try_name(organizer: dict, source: dict, filename: str) -> tuple[str, str, str]:
    """Que deviendrait ce fichier ? Renvoie (état, règle, destination), état : move | place | ignored | none."""
    filename = os.path.basename(filename.strip().strip('"'))
    if any(fnmatch(filename.lower(), p.lower()) for p in organizer.get("ignore", [])):
        return "ignored", "", ""
    stat = SimpleNamespace(st_mtime=time.time(), st_size=0)
    path = os.path.join(resolve_path(source["path"]), filename)
    action = _plan_file(parse_rules(organizer.get("rule", [])), source["name"], path, stat, noop)
    if action is None:
        return "place", "", path
    if not action.target:
        return "none", "", ""
    return "move", action.reason, action.target


# ----------------------------------------------------------------------
# « Ranger dans… » : dossiers proposés et mots retenus
# ----------------------------------------------------------------------
_COMMON = set("au aux avec ce ces dans de des du en et for from image img la le les of ou par pour sans sous sur the to un "
              "une via vers copie copy final scan new whatsapp".split())
_SKIPPED_DIRS = {"node_modules", "__pycache__", "venv", "env", "site-packages", "src", "dist", "build", "bin", "obj",
                 "target", "vendor", "public", "assets", "static", "templates", "migrations"}
_PROJECT_MARKS = {".git", ".obsidian", "pyvenv.cfg", "package.json", "pyproject.toml", "requirements.txt", "composer.json", "pom.xml",
                  "pubspec.yaml", "cargo.toml", "docker-compose.yml", "manage.py", "index.html", "artisan"}
_CODE_SUFFIXES = (".sln", ".py", ".js", ".ts", ".php", ".java", ".dart", ".css")
MAX_DEPTH = 6  # Documents › School › école › année › semestre › cours › type


def keyword_candidates(names: list[str], limit: int = 6) -> list[str]:
    """Mots du nom qui ont une chance d'être parlants ; ceux communs à tous les fichiers choisis d'abord."""
    stems = [os.path.splitext(n)[0] for n in names]
    common = set.intersection(*(set(words_of(s)) for s in stems)) if stems else set()
    found: dict[str, str] = {}
    for stem in stems:
        for word in re.findall(r"[^\W_]+", stem):
            key = " ".join(words_of(word))
            if len(word) < 2 or word.isdigit() or word.lower() in _COMMON or (len(word) < 3 and not word.isupper()):
                continue
            found.setdefault(key, word)
    ordered = sorted(found, key=lambda k: not set(k.split()) <= common)
    return [found[k] for k in ordered[:limit]]


def list_folders(organizer: dict, budget: float = 2.0, limit: int = 1500) -> list[str]:
    """Dossiers de rangement existants, du moins profond au plus profond. N'entre pas dans les projets de code."""
    folders = known_folders()
    roots = [folders[n] for n in ("Documents", "Pictures", "Videos", "Music")]
    for rule in organizer.get("rule", []):
        try:
            roots.append(folder_path(split_destination(rule["destination"])[0]))
        except (ConfigError, KeyError, ValueError, IndexError):
            continue
    deadline = time.monotonic() + budget
    queue = [(r, 0) for r in dict.fromkeys(roots) if os.path.isdir(r) and not is_system_folder(r)]
    result, seen = [], set()
    while queue and len(result) < limit and time.monotonic() < deadline:
        path, depth = queue.pop(0)
        if path_key(path) in seen:
            continue
        seen.add(path_key(path))
        try:
            with os.scandir(path) as it:
                entries = list(it)
        except OSError:
            continue
        names = [e.name.lower() for e in entries]
        if depth and (_PROJECT_MARKS & set(names) or sum(n.endswith(_CODE_SUFFIXES) for n in names) > 2):
            continue
        result.append(path)
        if depth == MAX_DEPTH:
            continue
        queue += sorted(((e.path, depth + 1) for e in entries if e.is_dir(follow_symlinks=False) and not e.name.startswith((".", "$"))
                         and e.name.lower() not in _SKIPPED_DIRS and not is_reparse_point(e.path)), key=lambda q: q[0].lower())
    return result


def rank_folders(names: list[str], folders: list[str]) -> list[str]:
    """Dossiers dont le nom partage le plus de mots avec les fichiers d'abord, puis ordre alphabétique."""
    words = {w for n in names for w in words_of(os.path.splitext(n)[0]) if w not in _COMMON and not w.isdigit()}
    return sorted(folders, key=lambda f: (-len(words & set(words_of(os.path.basename(f)))), f.lower()))


def evaluate(organizer: dict, action: Action) -> Action | None:
    """Recalcule la destination d'un fichier déjà analysé ; None s'il est à sa place ou a disparu."""
    try:
        stat = os.stat(action.source)
    except OSError:
        return None
    return _plan_file(parse_rules(organizer.get("rule", [])), action.group, action.source, stat, noop)


def changes(before: dict, after: dict, actions: list[Action]) -> list[Action]:
    """Fichiers dont la destination change entre deux jeux de règles."""
    def target(organizer, action):
        new = evaluate(organizer, action)
        return new.target if new else ""
    return [a for a in actions if target(before, a) != target(after, a)]


def new_rule_index(rules: list[dict]) -> int:
    """Une règle sur le nom passe avant les règles générales par type, mais après les modèles de nom déjà précis."""
    return next((i for i, r in enumerate(rules) if not r.get("pattern") and not r.get("keywords")), len(rules))


def remember(organizer: dict, words: list[str], folder: str, files: list[Action]) -> dict:
    """Nouvelles règles où les fichiers contenant un de ces mots vont dans ``folder``."""
    parse_rules([{"name": "mots", "keywords": words, "destination": folder}])
    destination = to_template(folder)
    normal = [words_of(w) for w in words]
    probe = parse_rules([{"keywords": words, "destination": destination}])[0]
    concerned = [a for a in files if probe.match(a.group, os.path.splitext(os.path.basename(a.source))[0], "") is not None]

    def reached(draft: dict) -> bool:
        results = (evaluate(draft, a) for a in concerned)
        return all(r is None or (r.target and path_key(os.path.dirname(r.target)) == path_key(folder)) for r in results)

    # Le dossier a déjà sa règle par mots : on la complète plutôt que d'en empiler une par fichier.
    draft = copy.deepcopy(organizer)
    for rule in draft.get("rule", []):
        if set(rule) == {"name", "keywords", "destination"} and rule["destination"].lower() == destination.lower():
            rule["keywords"] += [w for w, n in zip(words, normal) if n not in [words_of(k) for k in rule["keywords"]]]
            if reached(draft):
                return draft
            break
    draft = copy.deepcopy(organizer)
    rules = draft.setdefault("rule", [])
    rule = {"name": os.path.basename(folder) or folder, "keywords": list(words), "destination": destination}
    check_rule(rule)
    for index in range(new_rule_index(rules), -1, -1):  # plus haut seulement si une autre règle prend ces fichiers
        rules.insert(index, rule)
        if reached(draft) or index == 0:
            break
        del rules[index]
    return draft


# ----------------------------------------------------------------------
# Écriture du fichier TOML
# ----------------------------------------------------------------------
_NOTE = """\
# Section écrite par Lympha (Paramètres › Règles de rangement) : ce qui est ajouté ici en commentaire sera perdu.
# Règles testées dans l'ordre, la première qui correspond gagne. pattern : expression régulière sur le nom sans
# extension, dont les groupes (?P<x>…) deviennent {x}. keywords : mots entiers, un seul suffit. map.x : table code = "nom de dossier".
# Toujours disponibles : {nom} {ext} {annee} {mois} et les dossiers Windows ({Documents}, {Pictures}…)."""


def _string(value: str) -> str:
    if "\\" in value and "'" not in value and value.isprintable():
        return f"'{value}'"
    escaped = value.replace("\\", "\\\\").replace('"', '\\"')
    return '"' + "".join(c if c.isprintable() else f"\\U{ord(c):08x}" for c in escaped) + '"'


def _value(value) -> str:
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, str):
        return _string(value)
    if isinstance(value, (int, float)):
        return repr(value)
    if isinstance(value, list):
        return "[" + ", ".join(_value(v) for v in value) + "]"
    raise ConfigError(f"Valeur non prise en charge dans la configuration : {value!r}")


def _key(key: str) -> str:
    return key if re.fullmatch(r"[A-Za-z0-9_-]+", key) else _string(key)


def _is_tables(value) -> bool:
    return isinstance(value, list) and bool(value) and all(isinstance(v, dict) for v in value)


def _emit(path: str, table: dict, lines: list[str]) -> None:
    for key, value in table.items():
        if not isinstance(value, dict) and not _is_tables(value):
            lines.append(f"{_key(key)} = {_value(value)}")
    for key, value in table.items():
        child = f"{path}.{_key(key)}"
        if isinstance(value, dict):
            if not value or any(not isinstance(v, dict) for v in value.values()):
                lines.append(f"[{child}]")
            _emit(child, value, lines)
        elif _is_tables(value):
            for entry in value:
                lines += ["", f"[[{child}]]"]
                _emit(child, entry, lines)


_HEADER = re.compile(r"^\s*\[\[?\s*([^\[\]]+?)\s*\]\]?\s*(#.*)?$")


def replace_organizer(text: str, organizer: dict) -> str:
    """Remplace la section [organizer] dans le texte du fichier, sans toucher aux autres sections."""
    kept: list[str] = []
    position = None
    inside = False
    pending: list[str] = []  # commentaires en fin de section : ils présentent peut-être la section suivante
    for line in text.splitlines():
        header = _HEADER.match(line)
        if header:
            now_inside = header.group(1).split(".")[0].strip(" \"'") == "organizer"
            if inside and not now_inside:
                kept += pending
            if now_inside and position is None:
                position = len(kept)
            inside, pending = now_inside, []
        if not inside:
            kept.append(line)
        elif not line.strip() or line.lstrip().startswith("#"):
            pending.append(line)
        else:
            pending = []
    section = ["[organizer]", *_NOTE.splitlines()]
    _emit("organizer", organizer, section)
    if position is None:
        position = len(kept)
        section.insert(0, "")
    return "\n".join([*kept[:position], *section, *kept[position:]]) + "\n"


def default_organizer() -> dict:
    return load_config(DEFAULT_CONFIG)["organizer"]


def _backup(path: Path) -> None:
    BACKUP_DIR.mkdir(parents=True, exist_ok=True)
    shutil.copyfile(path, BACKUP_DIR / f"rules-{datetime.now():%Y-%m-%d_%H-%M-%S-%f}.toml")
    for old in sorted(BACKUP_DIR.glob("rules-*.toml"))[:-KEEP_BACKUPS]:
        old.unlink(missing_ok=True)


def save_organizer(organizer: dict, original: dict) -> None:
    """Enregistre les règles. ``original`` : section lue à l'ouverture, pour ne pas écraser une modification faite
    entre-temps dans le fichier."""
    parse_rules(organizer.get("rule", []))
    source, target = config_path(), writable_config_path()
    if load_config(source)["organizer"] != original:
        raise ConfigError("Le fichier de configuration a été modifié entre-temps. Ferme cette fenêtre, "
                          "clique sur « Recharger la config », puis recommence.")
    raw = source.read_bytes()
    text = raw.decode("utf-8")
    new = replace_organizer(text, organizer)
    expected = {**tomllib.loads(text), "organizer": copy.deepcopy(organizer)}
    try:
        identical = tomllib.loads(new) == expected
    except tomllib.TOMLDecodeError:
        identical = False
    if not identical:
        raise ConfigError("Ce fichier de configuration a une forme que Lympha ne sait pas modifier sans risque. "
                          "Rien n'a été changé : utilise « Ouvrir le fichier ».")
    temporary = target.with_name(target.name + ".tmp")
    try:
        _backup(source)
        temporary.write_bytes(new.replace("\n", "\r\n" if b"\r\n" in raw else "\n").encode("utf-8"))
        os.replace(temporary, target)
    except OSError as exc:
        temporary.unlink(missing_ok=True)
        raise ConfigError(f"Impossible d'enregistrer la configuration : {exc}") from exc
