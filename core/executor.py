"""Exécution des actions validées par l'utilisateur + journal d'annulation des rangements."""
from __future__ import annotations

import json
import os
import shutil
import stat
import time
from datetime import datetime

import psutil
from send2trash import send2trash

from .cleaner import empty_recycle_bin
from .config import JOURNAL_DIR
from .report import Action, Kind, Report
from .utils import Callback, is_reparse_point, noop, safe_walk, unique_path


class Skip(Exception):
    """Action ignorée sans être une erreur (fichier verrouillé, disparu…)."""


def _delete(action: Action, _journal: list) -> None:
    try:
        os.remove(action.source)
    except PermissionError:
        # Fichier en lecture seule : on retire l'attribut et on réessaie une fois.
        try:
            os.chmod(action.source, stat.S_IWRITE)
            os.remove(action.source)
        except PermissionError as exc:
            raise Skip("verrouillé (en cours d'utilisation) ou accès refusé") from exc


def _trash(action: Action, _journal: list) -> None:
    send2trash(action.source)


def _move(action: Action, journal: list) -> None:
    os.makedirs(os.path.dirname(action.target), exist_ok=True)
    final = unique_path(action.target)  # jamais d'écrasement
    shutil.move(action.source, final)
    journal.append({"from": action.source, "to": final})
    action.target = final


def _prune(action: Action, _journal: list) -> None:
    dirs = []
    for dirpath, dirnames, _ in safe_walk(action.source):
        dirs.extend(os.path.join(dirpath, d) for d in dirnames)
    removed = 0
    for d in reversed(dirs):  # enfants avant parents
        if is_reparse_point(d):
            continue
        try:
            os.rmdir(d)
            removed += 1
        except OSError:
            pass
    action.extra["removed"] = removed


def _empty_bin(_action: Action, _journal: list) -> None:
    empty_recycle_bin()


def _kill(action: Action, _journal: list) -> None:
    expected = action.extra["name"].lower()
    procs = []
    for pid in action.extra["pids"]:
        try:
            proc = psutil.Process(pid)
            if proc.name().lower() != expected:  # PID réutilisé par un autre programme entre-temps
                continue
            if action.extra.get("exe") and proc.exe().lower() != action.extra["exe"].lower():
                continue  # programme suspect : ne jamais fermer un vrai programme du même nom
            proc.terminate()
            procs.append(proc)
        except psutil.NoSuchProcess:
            continue
        except psutil.AccessDenied as exc:
            raise PermissionError(f"accès refusé au PID {pid}") from exc
    if not procs:
        raise Skip("déjà fermé")
    _gone, alive = psutil.wait_procs(procs, timeout=3)
    for proc in alive:
        try:
            proc.kill()
        except psutil.Error:
            pass


_HANDLERS = {
    Kind.DELETE: _delete,
    Kind.TRASH: _trash,
    Kind.MOVE: _move,
    Kind.PRUNE_DIRS: _prune,
    Kind.EMPTY_RECYCLE_BIN: _empty_bin,
    Kind.KILL: _kill,
}


def execute(
    actions: list[Action],
    progress: Callback = noop,
    log: Callback = noop,
    title: str = "Exécution",
    journal: bool = False,
) -> Report:
    """Applique les actions une par une ; une erreur n'arrête jamais le reste."""
    todo = [a for a in actions if a.kind in _HANDLERS]
    report = Report(title=title, actions=todo)
    moves: list[dict] = []
    last_pct = -1

    for i, action in enumerate(todo):
        try:
            if action.kind in (Kind.DELETE, Kind.TRASH, Kind.MOVE) and not os.path.lexists(action.source):
                raise Skip("introuvable")
            _HANDLERS[action.kind](action, moves)
            action.status = "done"
            if action.kind is not Kind.DELETE:  # trop nombreux pour être journalisés un par un
                log(action.describe())
        except Skip as exc:
            action.status, action.message = "skipped", str(exc)
        except Exception as exc:  # noqa: BLE001 - on veut continuer quoi qu'il arrive
            action.status, action.message = "error", str(exc)
            log(f"⚠ {action.source} : {exc}")
        pct = int((i + 1) * 100 / len(todo))
        if pct != last_pct:
            progress(pct)
            last_pct = pct

    if journal and moves:
        JOURNAL_DIR.mkdir(parents=True, exist_ok=True)
        path = JOURNAL_DIR / f"{datetime.now():%Y%m%d-%H%M%S-%f}.json"
        path.write_text(json.dumps(moves, ensure_ascii=False, indent=1), encoding="utf-8")
        report.journal = path.name
        report.notes.append(f"Journal d'annulation : {path}")

    report.finished = time.time()
    progress(100)
    return report


def undo_last(progress: Callback = noop, log: Callback = noop) -> Report:
    """Annule le dernier rangement journalisé (remet chaque fichier à son emplacement d'origine)."""
    journals = sorted(JOURNAL_DIR.glob("*.json")) if JOURNAL_DIR.exists() else []
    if not journals:
        report = Report(title="Annulation")
        report.notes.append("Aucun rangement à annuler.")
        report.finished = report.started
        return report

    last = journals[-1]
    entries = json.loads(last.read_text(encoding="utf-8"))
    actions = [Action(Kind.MOVE, e["to"], e["from"], group="Annulation") for e in reversed(entries)]
    report = execute(actions, progress=progress, log=log, title="Annulation du dernier rangement")
    last.rename(last.with_suffix(".undone"))
    return report
