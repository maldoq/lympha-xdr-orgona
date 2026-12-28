"""Historique de sécurité : réunit ce que voient Defender, les tâches, les services et les programmes suspects.

Tout reste dans ``securite.json`` sur ce PC. Lympha prévient ; il ne bloque ni ne supprime rien de lui-même.
"""
from __future__ import annotations

import copy
import json
import os
import re
import threading
import time

from . import defender, persistence
from .config import DATA_DIR
from .threats import RISK_CRITICAL, RISK_DANGER, RISK_NONE, RISK_WARN, norm

EXCLUSION, OFF, VIRUS, TASK, SERVICE, PROGRAM, STARTUP, JOURNAL, USB, NETWORK, CPU, LAUNCH, SYSMON, FILE = (
    "exclusion", "off", "virus", "task", "service", "program", "startup", "journal", "usb", "network",
    "cpu", "launch", "sysmon", "file")
# Alertes qui désignent un programme précis, dont l'empreinte peut être vérifiée.
WITH_PROGRAM = (TASK, SERVICE, PROGRAM, STARTUP, NETWORK, CPU, LAUNCH)
_HANDLED, _FAILED = "Action de Defender : ", "Defender n'a pas réussi à s'en débarrasser"
# Autres actions possibles, comme « Autoriser » : la menace est peut-être encore là.
_DONE = {_HANDLED + a for a in ("Quarantaine", "Supprimer", "Nettoyer", "Quarantine", "Remove", "Clean")}
CHECKED = "Empreinte : "
KEEP = 500           # événements gardés
GROUP = 300          # secondes : des exclusions ajoutées ensemble forment une seule alerte
FRESH = 24 * 3600    # au premier lancement, les événements plus anciens sont classés comme déjà vus

ADVICE = {
    EXCLUSION: "Si tu n'as pas ajouté ces exclusions toi-même, retire-les puis lance une analyse complète avec Microsoft "
               "Defender. Un malware s'en sert pour devenir invisible.",
    OFF: "Si ce n'est pas toi qui as coupé cette protection, réactive-la dans Sécurité Windows puis lance une analyse.",
    VIRUS: "Ouvre Sécurité Windows pour voir ce que Defender en a fait. Si la même alerte revient, un autre programme "
           "recrée le fichier : lance une analyse hors connexion.",
    TASK: "Si tu ne reconnais pas cette tâche, désactive-la. Elle n'est pas supprimée : tu peux la réactiver dans le "
          "Planificateur de tâches.",
    SERVICE: "Si tu ne reconnais pas ce service, désactive-le. Il ne se lancera plus au prochain démarrage et tu peux le "
             "réactiver dans les Services de Windows.",
    PROGRAM: "Si tu ne reconnais pas ce programme, mets-le en quarantaine, puis lance une analyse avec Microsoft Defender.",
    STARTUP: "Ouvre Entretien › Démarrage de Windows pour retirer cette entrée ou lui faire confiance.",
    USB: "Si tu as branché cet appareil toi-même, clique sur « C'est normal ». Sinon, débranche-le.",
    NETWORK: "Si tu ne reconnais pas ce programme, ouvre sa fiche pour lui bloquer Internet, puis lance une analyse avec "
             "Microsoft Defender.",
    CPU: "Un calcul ou un encodage que tu as lancé peut l'expliquer. Sinon, c'est peut-être un mineur de cryptomonnaie : "
         "mets-le en quarantaine, puis lance une analyse avec Microsoft Defender.",
    LAUNCH: "Si tu as lancé cette commande toi-même (cours, installation d'un outil), clique sur « C'est normal ». Sinon, "
            "coupe Internet et lance une analyse complète avec Microsoft Defender.",
    SYSMON: "Si ce n'est pas toi, un programme administrateur cache peut-être ses traces : lance une analyse complète avec "
            "Microsoft Defender.",
    FILE: "Ne l'ouvre pas. Mets-le en quarantaine, puis lance une analyse complète avec Microsoft Defender. S'il a déjà été "
          "lancé, change tes mots de passe importants depuis un autre appareil.",
    JOURNAL: "Un programme administrateur a pu l'effacer pour cacher ses traces. Lance une analyse complète si ce n'est pas toi.",
}


def _norm_exclusion(kind: str, item: str) -> str:
    return f"{kind}|{item.lower()}"


def advice(event: dict) -> str:
    """Conseil pour cette alerte. Un virus déjà traité par Defender ne laisse rien à supprimer : le dire évite de chercher."""
    details = event["details"]
    # Vue plusieurs fois : la dernière détection n'est peut-être pas encore traitée.
    if event["kind"] == VIRUS and event["count"] == 1 and _FAILED not in details and _DONE.intersection(details):
        if re.search(r"\.exe\"?\s", event["path"], re.I):
            return ("Defender a bloqué cette commande : aucun fichier n'est à supprimer. Si elle vient de toi, classe l'alerte. "
                    "Sinon, lance une analyse complète avec Microsoft Defender.")
        return ("Defender s'en est déjà occupé : il ne reste rien à supprimer ici, tu peux classer l'alerte. Si elle revient, "
                "un autre programme recrée le fichier : lance une analyse hors connexion.")
    if event["kind"] == FILE and event["level"] < RISK_CRITICAL:
        return ("Peu d'antivirus le signalent : ce peut être un outil de piratage, un crack ou une erreur. Si tu ne sais pas d'où "
                "il vient, ne l'ouvre pas et mets-le en quarantaine.")
    return ADVICE.get(event["kind"], "")


class Security:
    """Utilisable depuis plusieurs threads : la surveillance lit, l'interface classe."""

    def __init__(self, path=None, now=time.time):
        self.path = path or DATA_DIR / "securite.json"
        self._lock = threading.RLock()
        self._now, self._saved = now, ""
        self.errors: dict[str, str] = {}
        self.health = ""
        self.counts = {persistence.TASK: 0, persistence.SERVICE: 0}
        try:
            data = json.loads(self.path.read_text(encoding="utf-8"))
            self._events = [e for e in data["events"] if isinstance(e, dict) and "id" in e and "time" in e]
            self._record = data["record"] if isinstance(data["record"], int) else None
            self._exclusions = dict(data["exclusions"])
            self._known = {k: dict(v) for k, v in data["known"].items()}
        except (OSError, ValueError, KeyError, TypeError, AttributeError):
            self._events, self._record, self._exclusions, self._known = [], None, {}, {}

    # ------------------------------------------------------------------
    # Lecture
    # ------------------------------------------------------------------
    def events(self) -> list[dict]:
        """Copie, du plus récent au plus ancien."""
        with self._lock:
            return sorted(copy.deepcopy(self._events), key=lambda e: -e["time"])

    def pending(self) -> list[dict]:
        """Alertes que l'utilisateur n'a pas encore classées."""
        return [e for e in self.events() if not e["seen"] and e["level"] >= RISK_DANGER]

    def active_exclusions(self, event: dict) -> list[tuple[str, str]]:
        """Exclusions de cette alerte qui n'ont pas encore été retirées."""
        with self._lock:
            return [(k, i) for k, i in event.get("items", ()) if _norm_exclusion(k, i) in self._exclusions]

    def exclusions(self) -> list[tuple[str, str]]:
        """Exclusions ajoutées d'après le journal et jamais retirées depuis."""
        with self._lock:
            return [(kind, item) for kind, item, _time in self._exclusions.values()]

    # ------------------------------------------------------------------
    # Écriture
    # ------------------------------------------------------------------
    def add(self, kind: str, level: int, title: str, details: list[str] = (), path: str = "", ref: str = "",
            key: str = "", when: float | None = None, seen: bool = False, items: list = ()) -> dict | None:
        """Ajoute un événement. Avec ``key``, une alerte identique encore ouverte est seulement mise à jour."""
        when = self._now() if when is None else when
        with self._lock:
            if key:
                same = next((e for e in self._events if e.get("key") == key and not e["seen"]), None)
                if same:
                    same["count"] = same.get("count", 1) + 1
                    same["time"], same["level"] = max(when, same["time"]), max(level, same["level"])
                    same["details"] = [*same["details"], *(d for d in details if d not in same["details"])][:60]
                    return None
            event = {"id": max((e["id"] for e in self._events), default=0) + 1, "time": when, "kind": kind,
                     "level": level, "title": title, "details": list(details)[:60], "path": path, "ref": ref,
                     "key": key, "items": [list(i) for i in items], "count": 1, "seen": seen or level < RISK_DANGER}
            self._events.append(event)
            if len(self._events) > KEEP:  # les alertes ouvertes partent en dernier
                self._events.sort(key=lambda e: (not e["seen"], e["time"]))
                del self._events[:len(self._events) - KEEP]
            return copy.deepcopy(event)

    def report(self, kind: str, level: int, title: str, details: list[str], path: str) -> None:
        """Programme ou entrée de démarrage repéré par la page Mémoire, qui affiche déjà sa propre alerte."""
        self.add(kind, level, title, details, path, key=f"{kind}:{path.lower()}", seen=True)
        self.save()

    def annotate(self, path: str, text: str) -> None:
        """Note le résultat de la vérification sur les alertes de ce programme, à la place du précédent."""
        with self._lock:
            for event in self._events:
                if event["kind"] in WITH_PROGRAM and event["path"] and norm(event["path"]) == norm(path):
                    event["details"] = [d for d in event["details"] if not d.startswith(CHECKED)] + [CHECKED + text]
        self.save()

    def set_seen(self, ids: set[int]) -> None:
        with self._lock:
            for event in self._events:
                if event["id"] in ids:
                    event["seen"] = True
        self.save()

    def save(self) -> None:
        with self._lock:
            text = json.dumps({"events": self._events, "record": self._record, "exclusions": self._exclusions,
                               "known": self._known}, ensure_ascii=False, indent=1)
            if text == self._saved:
                return
            self._saved = text
            try:
                self.path.parent.mkdir(parents=True, exist_ok=True)
                part = self.path.with_suffix(".part")
                part.write_text(text, encoding="utf-8")
                os.replace(part, self.path)
            except OSError:
                pass  # l'historique reste valable jusqu'à la fermeture de Lympha

    # ------------------------------------------------------------------
    # Surveillance
    # ------------------------------------------------------------------
    def poll(self, full: bool = True) -> list[dict]:
        """Cherche du nouveau et renvoie les alertes à annoncer. ``full`` : lit aussi les tâches et les services."""
        found = self._guard("defender", self._poll_defender)
        if full:
            found += self._guard(persistence.TASK, lambda: self._poll_items(persistence.TASK, persistence.tasks()))
            found += self._guard(persistence.SERVICE,
                                 lambda: self._poll_items(persistence.SERVICE, persistence.services()))
        self.save()
        return [e for e in found if e and not e["seen"]]

    def _guard(self, name: str, read) -> list[dict]:
        try:
            found = read()
        except OSError as exc:
            self.errors[name] = str(exc)
            return []
        self.errors.pop(name, None)
        return found

    def _poll_defender(self) -> list[dict]:
        self.health = defender.health()
        last = defender.last_record()
        with self._lock:
            first, after = self._record is None, self._record or 0
        found = []
        if last < after:
            found.append(self.add(JOURNAL, RISK_DANGER, "Le journal de Microsoft Defender a été effacé",
                                  ["Les événements précédents ont disparu de Windows."]))
            after = 0
        if last > after:
            found += self.digest(defender.read(after, limit=20000), first)
        with self._lock:
            self._record = last
        return found

    def digest(self, events: list[defender.Event], first: bool = False) -> list[dict]:
        """Traduit des événements de Defender (du plus ancien au plus récent) en alertes compréhensibles."""
        found: list[dict | None] = []
        batch: list[tuple[str, str]] = []
        batch_time = 0.0

        def old(when: float) -> bool:
            return first and self._now() - when > FRESH

        def flush() -> None:
            if not batch:
                return
            broad = any(defender.is_broad(*b) for b in batch)
            many = len(batch) > 1
            found.append(self.add(
                EXCLUSION, RISK_CRITICAL if broad or len(batch) >= 5 else RISK_DANGER,
                f"{len(batch)} exclusions ajoutées à Microsoft Defender" if many
                else "Une exclusion a été ajoutée à Microsoft Defender",
                (["Defender ignore maintenant des emplacements où se cachent les malwares"] if broad else [])
                + [defender.describe_exclusion(*b) for b in batch],
                when=batch_time, seen=old(batch_time), items=batch))
            batch.clear()

        for event in events:
            if batch and event.time - batch_time > GROUP:
                flush()
            if event.id == defender.CHANGED:
                new = defender.exclusion(event.data.get("New Value", ""))
                gone = defender.exclusion(event.data.get("Old Value", ""))
                with self._lock:
                    if gone and not new:
                        self._exclusions.pop(_norm_exclusion(*gone), None)
                    elif new and not gone:
                        self._exclusions[_norm_exclusion(*new)] = [*new, event.time]
                if new and not gone:
                    if not batch:
                        batch_time = event.time
                    batch.append(new)
                off = defender.switched_off(event)
                if off and "temps réel" not in off:  # celle-ci a son propre événement
                    found.append(self._off(off, event.time, old(event.time)))
            elif event.id in defender.DISABLED:
                found.append(self._off("la protection en temps réel", event.time, old(event.time)))
            elif event.id == defender.ENABLED:
                self._back_on()
            elif event.id == defender.DETECTED:
                found.append(self._virus(event, old(event.time)))
            elif event.id == defender.HANDLED or event.id in defender.FAILED:
                self._outcome(event)
        flush()
        if first and self._exclusions:
            found.append(self.add(
                EXCLUSION, RISK_DANGER, f"{len(self._exclusions)} exclusion(s) de Microsoft Defender sans doute encore "
                                        "active(s)",
                ["D'après le journal, elles ont été ajoutées et jamais retirées."]
                + [f"{defender.describe_exclusion(k, i)} (le {time.strftime('%d/%m/%Y à %H:%M', time.localtime(t))})"
                   for k, i, t in self._exclusions.values()], items=self.exclusions()))
        self._settle_exclusions()
        # Une alerte classée entre-temps (protection déjà rétablie) n'a plus à être annoncée.
        with self._lock:
            seen = {e["id"] for e in self._events if e["seen"]}
        return [e for e in found if e and e["id"] not in seen]

    def _off(self, what: str, when: float, seen: bool) -> dict | None:
        return self.add(OFF, RISK_DANGER, f"Defender : {what} a été coupée" if what != "l'antivirus entier"
                        else "Defender a été entièrement désactivé", key=f"off:{what}", when=when, seen=seen)

    def _back_on(self) -> None:
        with self._lock:
            for event in self._events:
                if event.get("key") == "off:la protection en temps réel" and not event.get("ended"):
                    event["ended"] = True
                    self._settle(event, "Rétablie depuis.")

    def _virus(self, event: defender.Event, seen: bool) -> dict | None:
        data = event.data
        name = data.get("Threat Name") or "menace inconnue"
        path = data.get("Path", "").split("; ")[0].partition("_")[2] or data.get("Path", "")
        level = RISK_CRITICAL if data.get("Severity ID") in ("4", "5") else RISK_DANGER
        details = [f"Famille : {data['Category Name']}"] if data.get("Category Name") else []
        added = self.add(VIRUS, level, f"Defender a détecté {name}", details, path, key=f"virus:{name}:{path.lower()}",
                         when=event.time, seen=seen)
        with self._lock:
            target = next((e for e in self._events if added and e["id"] == added["id"]
                           or e.get("key") == f"virus:{name}:{path.lower()}" and not e["seen"]), None)
            if target is not None:
                target.setdefault("detections", []).append(data.get("Detection ID", ""))
                target["detections"] = target["detections"][-20:]
        return added

    def _outcome(self, event: defender.Event) -> None:
        wanted = event.data.get("Detection ID")
        with self._lock:
            for item in reversed(self._events):
                if wanted and wanted in item.get("detections", ()):
                    failed = event.id in defender.FAILED
                    text = _FAILED if failed else (
                        f"{_HANDLED}{event.data.get('Action Name') or 'traitée'}")
                    if text not in item["details"]:
                        item["details"].append(text)
                    return

    # ------------------------------------------------------------------
    def _poll_items(self, kind: str, items: list[persistence.Item]) -> list[dict]:
        """Compare avec la lecture précédente. La première fois, seules les entrées suspectes sont signalées."""
        with self._lock:
            before = self._known.get(kind)
        known, found = {}, []
        self.counts[kind] = len(items)
        event_kind = TASK if kind == persistence.TASK else SERVICE
        for item in items:
            # Réactiver une entrée déjà connue compte comme un changement.
            state = f"{item.command}|{item.target}|{int(item.enabled)}"
            known[item.key] = state
            if before is not None and before.get(item.key) == state:
                continue
            persistence.assess(item)
            existed = before is not None and item.key in before
            if item.risk >= RISK_DANGER and item.enabled:
                title = f"{'Tâche planifiée suspecte' if kind == persistence.TASK else 'Service suspect'} : {item.name}"
                found.append(self.add(event_kind, item.risk, title, [*item.risks, *self._facts(item)], item.target,
                                      item.ref, key=item.key))
            elif before is not None and not item.from_windows and item.enabled:
                if kind == persistence.TASK:
                    title = "Tâche planifiée modifiée" if existed else "Nouvelle tâche planifiée"
                else:
                    title = "Service modifié" if existed else "Nouveau service"
                self.add(event_kind, RISK_WARN if item.risk else RISK_NONE, f"{title} : {item.name}",
                         [*item.risks, *self._facts(item)], item.target, item.ref)
        with self._lock:
            self._known[kind] = known
            active = {item.key for item in items if item.enabled}
            for event in self._events:
                key = event.get("key", "")
                if event["kind"] == event_kind and not event["seen"] and key and key not in active:
                    self._settle(event, "Désactivé depuis." if key in known else "N'existe plus.")
        return found

    @staticmethod
    def _settle(event: dict, text: str) -> None:
        """Le problème a disparu : l'alerte se classe d'elle-même."""
        event["seen"] = True
        event["details"] = [*event["details"], text]

    def _settle_exclusions(self) -> None:
        with self._lock:
            for event in self._events:
                items = event.get("items")
                if items and not event["seen"] and not any(_norm_exclusion(*i) in self._exclusions for i in items):
                    self._settle(event, "Retirées depuis." if len(items) > 1 else "Retirée depuis.")

    @staticmethod
    def _facts(item: persistence.Item) -> list[str]:
        facts = [f"Lance : {line}" for line in item.command.splitlines()]
        if item.kind == persistence.TASK:
            facts.insert(0, f"Nom complet : {item.ref}")
        if item.account:
            facts.append(f"Compte : {item.account}")
        return facts


# ----------------------------------------------------------------------
# Réparation
# ----------------------------------------------------------------------
_PARAMETERS = {"paths": "ExclusionPath", "extensions": "ExclusionExtension", "processes": "ExclusionProcess",
               "ipaddresses": "ExclusionIpAddress"}


def removal_script(exclusions: list[tuple[str, str]]) -> str:
    """Commande PowerShell qui retire ces exclusions. Les textes viennent du journal, donc peut-être d'un malware :
    ils sont mis entre guillemets simples, et tout ce qui pourrait en sortir est doublé ou refusé."""
    lines = []
    for kind, item in exclusions:
        if kind not in _PARAMETERS or not item or any(ord(c) < 32 or c == '"' for c in item):
            continue
        for quote in "'\u2018\u2019\u201a\u201b":
            item = item.replace(quote, quote * 2)
        lines.append(f"Remove-MpPreference -{_PARAMETERS[kind]} '{item}'")
    return "; ".join(lines)


def remove_exclusions(exclusions: list[tuple[str, str]]) -> bool:
    """Windows demande l'accord administrateur. Faux si c'est refusé ou s'il n'y a rien à retirer."""
    script = removal_script(exclusions)
    return bool(script) and persistence.elevated(
        r"WindowsPowerShell\v1.0\powershell.exe", ["-NoProfile", "-NonInteractive", "-Command", script])
