"""Partie 1 de l'EDR : rejoue l'attaque du 8 septembre 2026 et vérifie que rien de normal n'est accusé."""
import os
import shutil
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from core import defender, persistence, quarantine, security, signature, threats  # noqa: E402
from core.defender import Event  # noqa: E402
from core.threats import RISK_CRITICAL, RISK_DANGER, RISK_NONE, file_risks  # noqa: E402

KEY = "HKLM\\SOFTWARE\\Microsoft\\Windows Defender\\Exclusions\\"
SIGNED = r"C:\Windows\explorer.exe"
NOW = 1_800_000_000.0


def added(item, time=NOW, record=1):
    return Event(record, defender.CHANGED, time, {"Old Value": "", "New Value": f"{KEY}{item} = 0x0"})


def removed(item, time=NOW):
    return Event(1, defender.CHANGED, time, {"Old Value": f"{KEY}{item} = 0x0", "New Value": ""})


def task_xml(path, command, arguments="", enabled="true"):
    return (f'<Tasks>\r\n<!-- {path} -->\r\n<Task version="1.2" xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task">'
            f"<Principals><Principal><UserId>S-1-5-18</UserId></Principal></Principals><Triggers><LogonTrigger>"
            f"<Enabled>false</Enabled></LogonTrigger></Triggers><Settings><Enabled>{enabled}</Enabled></Settings><Actions>"
            f"<Exec><Command>{command}</Command><Arguments>{arguments}</Arguments></Exec></Actions></Task></Tasks>")


class Folders(unittest.TestCase):
    """Faux ProgramData et Roaming, hors du dossier temporaire habituel du point de vue de Lympha."""

    def setUp(self):
        self.root = Path(tempfile.mkdtemp(dir=Path(__file__).parent))
        self.addCleanup(shutil.rmtree, self.root, True)
        self.data, self.roaming = self.root / "ProgramData", self.root / "Roaming"
        patch = mock.patch.dict(os.environ, {"ProgramData": str(self.data), "APPDATA": str(self.roaming)})
        patch.start()
        self.addCleanup(patch.stop)

    def program(self, relative, signed=False):
        path = self.root / relative
        path.parent.mkdir(parents=True, exist_ok=True)
        if signed:
            shutil.copyfile(SIGNED, path)
        else:
            path.write_bytes(b"MZ" + bytes(200))
        return str(path)


class SignatureTest(Folders):
    def test_signature(self):
        self.assertEqual(signature.check(SIGNED), signature.SIGNED)
        self.assertEqual(signature.check(self.program("a.exe")), signature.UNSIGNED)
        self.assertEqual(signature.check(str(self.root / "absent.exe")), signature.UNKNOWN)

    def test_tampered_then_replaced(self):
        path = self.program("b.exe", signed=True)
        self.assertEqual(signature.check(path), signature.SIGNED)
        with open(path, "r+b") as f:
            f.seek(5000)
            f.write(b"modifie")
        self.assertEqual(signature.check(path), signature.UNSIGNED)

    def test_attack_files(self):
        for name in (r"ProgramData\AdvDefragConsole\AdvDefragConsole.exe", r"ProgramData\svc_EF280FDD.exe",
                     r"Roaming\1uKrW\vRAEIWSgKTCS.exe", r"Roaming\S786r\txkrzbGZWaB9J.exe"):
            path = self.program(name)
            self.assertGreaterEqual(file_risks(path)[0], RISK_DANGER, name)
            self.assertTrue(quarantine.can_isolate(path), name)
        self.assertEqual(file_risks(self.program(r"ProgramData\Windows\Microsoft\RuntimeBrokerA.exe"))[0], RISK_CRITICAL)

    def test_normal_files(self):
        self.assertEqual(file_risks(self.program(r"ProgramData\Editeur\outil.exe", signed=True))[0], RISK_NONE)
        self.assertEqual(file_risks(self.program(r"Roaming\.minecraft\runtime\bin\java.exe"))[0], RISK_NONE)
        self.assertEqual(file_risks(self.program(r"Projets\demo.exe"))[0], RISK_NONE)
        self.assertEqual(threats.imitated_name("servicehub.exe"), "")
        self.assertEqual(threats.imitated_name("winl0gon.exe"), "winlogon.exe")


class TaskTest(Folders):
    def test_parse(self):
        item = persistence.parse_tasks(task_xml("\\Dossier\\Ma tâche", "%windir%\\system32\\cmd.exe", "/c x", "false"))[0]
        self.assertEqual((item.ref, item.name, item.account, item.enabled), ("\\Dossier\\Ma tâche", "Ma tâche", "S-1-5-18", False))
        self.assertEqual(persistence.parse_tasks("ERREUR"), [])

    def judge(self, *args):
        return persistence.assess(persistence.parse_tasks(task_xml(*args))[0])

    def test_fake_microsoft_task(self):
        item = self.judge(r"\Microsoft\Windows\EDP\ScheduledDef", self.program(r"ProgramData\Windows\Microsoft\x.exe"))
        self.assertEqual(item.risk, RISK_CRITICAL)
        self.assertIn("Microsoft", item.risks[0])

    def test_script_and_hidden_argument(self):
        self.assertGreaterEqual(self.judge(r"\a", "powershell.exe", "-w hidden -enc " + "A" * 40).risk, RISK_DANGER)
        script = self.program(r"ProgramData\x.ps1")
        self.assertGreaterEqual(self.judge(r"\b", "powershell", f"-File &quot;{script}&quot;").risk, RISK_DANGER)

    def test_real_pc_lists(self):
        for items in (persistence.tasks(), persistence.services()):
            self.assertGreater(len(items), 20)


class SecurityTest(Folders):
    def setUp(self):
        super().setUp()
        self.file = self.root / "securite.json"
        self.security = security.Security(self.file, now=lambda: NOW)

    def test_attack_becomes_one_alert(self):
        events = [added("Paths\\C:\\ProgramData"), added("Extensions\\.exe", NOW + 1), added("Processes\\powershell", NOW + 130),
                  added("IpAddresses\\94.154.35.25", NOW + 2)]
        found = self.security.digest(events)
        self.assertEqual(len(found), 1)
        self.assertEqual(found[0]["level"], RISK_CRITICAL)
        self.assertEqual(len(self.security.exclusions()), 4)
        # Nettoyage incomplet : l'adresse IP oubliée reste visible.
        self.security.digest([removed("Paths\\C:\\programdata"), removed("Extensions\\.exe"), removed("Processes\\powershell")])
        self.assertEqual(self.security.exclusions(), [("ipaddresses", "94.154.35.25")])
        self.assertEqual(len(self.security.pending()), 1)
        self.security.digest([removed("IpAddresses\\94.154.35.25")])
        self.assertEqual(self.security.pending(), [])

    def test_old_events_are_history_but_active_exclusions_are_not(self):
        found = self.security.digest([added("Paths\\C:\\jeux", NOW - 90 * 86400),
                                      Event(2, 5001, NOW - 80 * 86400), Event(3, 5000, NOW - 79 * 86400)], first=True)
        self.assertEqual([e["title"][:11] for e in found], ["1 exclusion"])
        self.assertEqual(len(self.security.events()), 3)

    def test_protection_off_then_on(self):
        self.assertEqual(len(self.security.digest([Event(1, 5001, NOW)])), 1)
        self.assertEqual(self.security.digest([Event(2, 5001, NOW + 5)]), [])  # même alerte, encore ouverte
        self.security.digest([Event(3, 5000, NOW + 60)])
        self.assertEqual(self.security.pending(), [])
        self.assertEqual(self.security.digest([Event(4, 5001, NOW), Event(5, 5000, NOW + 4)]), [])  # déjà rétablie

    def test_detection(self):
        data = {"Threat Name": "Trojan:Win32/Vidar", "Severity ID": "5", "Path": r"file:_C:\a b\JwC.exe; process:_pid:1",
                "Detection ID": "{1}"}
        found = self.security.digest([Event(1, 1116, NOW, data), Event(2, 1117, NOW, {"Detection ID": "{1}",
                                                                                     "Action Name": "Quarantaine"})])
        self.assertEqual((found[0]["path"], found[0]["level"]), (r"C:\a b\JwC.exe", RISK_CRITICAL))
        self.assertIn("Action de Defender : Quarantaine", self.security.pending()[0]["details"])

    def test_advice_says_when_nothing_is_left_to_delete(self):
        def advice(path, *details, count=1):
            return security.advice({"kind": security.VIRUS, "path": path, "details": list(details), "count": count})

        done, usual = "Action de Defender : Supprimer", security.ADVICE[security.VIRUS]
        self.assertIn("rien à supprimer", advice(r"C:\a b\JwC.exe", done))
        self.assertIn("aucun fichier", advice(r"C:\Program Files\Git\bin\bash.exe --norc -c x", done))
        for text in (advice("a.exe"), advice("a.exe", "Action de Defender : Autoriser"), advice("a.exe", done, count=2),
                     advice("a.exe", done, "Defender n'a pas réussi à s'en débarrasser")):
            self.assertEqual(text, usual)

    def test_checked_file(self):
        self.security.add(security.NETWORK, RISK_DANGER, "a", ["Raison"], r"C:\X\a.exe")
        self.security.add(security.VIRUS, RISK_DANGER, "b", [], r"C:\X\a.exe")
        for text in ("Inconnu", "Reconnu"):  # le nouveau résultat remplace l'ancien
            self.security.annotate(r"c:\x\A.exe", text)
        details = {e["kind"]: e["details"] for e in self.security.events()}
        self.assertEqual((details[security.NETWORK], details[security.VIRUS]), (["Raison", "Empreinte : Reconnu"], []))
        advice = [security.advice({"kind": security.FILE, "level": n, "details": []}) for n in (RISK_DANGER, RISK_CRITICAL)]
        self.assertNotIn("mots de passe", advice[0])
        self.assertIn("mots de passe", advice[1])

    def test_cleared_log(self):
        self.security._record = 500
        with mock.patch.object(defender, "last_record", return_value=3), mock.patch.object(defender, "read", return_value=[]):
            found = self.security.poll(full=False)
        self.assertEqual([e["kind"] for e in found], [security.JOURNAL])

    def test_unreadable_log_is_an_error_not_silence(self):
        with mock.patch.object(defender, "last_record", side_effect=OSError("refusé")):
            self.assertEqual(self.security.poll(full=False), [])
        self.assertIn("defender", self.security.errors)

    def test_new_changed_and_disabled_task(self):
        good = persistence.parse_tasks(task_xml(r"\Maj", r"C:\Program Files\X\maj.exe"))
        bad_path = self.program(r"ProgramData\Microsoft\Network\wd\x.exe")
        bad = lambda on="true": persistence.parse_tasks(task_xml(r"\MicrosoftServiceHost", bad_path, "", on))  # noqa: E731
        poll = lambda items: self.security._poll_items("task", items)  # noqa: E731
        self.assertEqual(poll(good), [])
        self.assertEqual(self.security.events(), [])               # première lecture : rien de normal n'est noté
        self.assertEqual(poll(good + bad())[0]["level"], RISK_CRITICAL)
        self.assertEqual(poll(good + bad()), [])                   # pas de répétition
        poll(good + bad("false"))
        self.assertEqual(self.security.pending(), [])              # désactivée : l'alerte se classe
        self.assertEqual(len(poll(good + bad())), 1)               # réactivée : nouvelle alerte
        poll(persistence.parse_tasks(task_xml(r"\Maj", r"C:\Program Files\X\autre.exe")))
        self.assertTrue(any(e["title"].startswith("Tâche planifiée modifiée") for e in self.security.events()))

    def test_saved_between_sessions(self):
        self.security.digest([added("Paths\\C:\\ProgramData")])
        self.security.save()
        again = security.Security(self.file)
        self.assertEqual(len(again.pending()), 1)
        again.set_seen({again.pending()[0]["id"]})
        self.assertEqual(security.Security(self.file).pending(), [])
        self.file.write_text("{abîmé", encoding="utf-8")
        self.assertEqual(security.Security(self.file).events(), [])

    def test_removal_script_cannot_be_hijacked(self):
        script = security.removal_script([("paths", "C:\\a'; calc; '"), ("paths", "C:\\b\u2019; calc"), ("paths", 'C:\\"x'),
                                          ("paths", "C:\\c\ncalc"), ("autre", "x"), ("ipaddresses", "1.2.3.4")])
        self.assertEqual(script, "Remove-MpPreference -ExclusionPath 'C:\\a''; calc; '''; "
                                 "Remove-MpPreference -ExclusionPath 'C:\\b\u2019\u2019; calc'; "
                                 "Remove-MpPreference -ExclusionIpAddress '1.2.3.4'")


if __name__ == "__main__":
    unittest.main()
