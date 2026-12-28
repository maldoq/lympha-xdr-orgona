"""Empreintes : réponses de la base, mémoire des résultats et droit de mettre en quarantaine. Aucun accès à Internet."""
import hashlib
import shutil
import sys
import tempfile
import threading
import unittest
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from core import quarantine, reputation  # noqa: E402
from core.reputation import ERROR, KNOWN, UNKNOWN, Checker  # noqa: E402
from core.threats import RISK_CRITICAL, RISK_DANGER, RISK_NONE, norm  # noqa: E402


class ReputationTest(unittest.TestCase):
    def setUp(self):
        self.folder = Path(tempfile.mkdtemp()).resolve()
        self.addCleanup(shutil.rmtree, self.folder, True)
        self.addCleanup(quarantine.RECOGNISED.clear)
        self.answers, self.asked, self.now = {reputation._EICAR: ["1798400666 100"]}, [], 1000.0
        patch = mock.patch.object(reputation, "_dns_txt", self.dns)
        patch.start()
        self.addCleanup(patch.stop)
        self.checker = self.open()

    def open(self, done=lambda _c: None):
        return Checker(done, self.folder / "empreintes.json", lambda: self.now, 0)

    def dns(self, name):
        digest = name.removesuffix("." + reputation.ZONE).replace(".", "")
        self.assertTrue(all(len(part) <= 63 for part in name.split(".")))
        self.asked.append(digest)
        answer = self.answers.get(digest)
        if isinstance(answer, OSError):
            raise answer
        return answer

    def file(self, name="a.exe", content=b"bonjour"):
        path = self.folder / name
        path.write_bytes(content)
        return str(path), hashlib.sha256(content).hexdigest()

    def test_known(self):
        path, digest = self.file()
        self.answers[digest] = ["1795895061 97"]
        check = self.checker.check(path)
        self.assertEqual((check.status, check.rate, check.level, check.sha256), (KNOWN, 97, RISK_CRITICAL, digest))
        self.assertIn("97 %", check.text)
        self.assertEqual(self.asked, [digest])  # rien d'autre que l'empreinte ne sort
        self.answers[digest] = ["1795895061 12"]
        self.now += 31 * 86400
        self.assertEqual(self.checker.check(path).level, RISK_DANGER)

    def test_unknown_needs_a_working_base(self):
        path, _ = self.file()
        check = self.checker.check(path)
        self.assertEqual((check.status, check.level), (UNKNOWN, RISK_NONE))
        self.assertIn("ne prouve pas", check.text)
        self.assertIn(reputation._EICAR, self.asked)
        other = self.file("b.exe", b"autre")[0]
        self.checker._proved = 0
        self.answers = {}  # réseau qui répond « inconnu » à tout
        self.assertEqual(self.checker.check(other).status, ERROR)

    def test_bad_answers(self):
        for i, answer in enumerate((["n'importe quoi"], ["1795895061 250"], [], OSError("coupé"))):
            path, digest = self.file(f"{i}.exe", str(i).encode())
            self.answers[digest] = answer
            self.assertEqual(self.checker.check(path).status, ERROR, answer)
        with self.assertRaises(ValueError):
            reputation._ask("../x")
        self.assertIn("n'existe plus", self.checker.check(str(self.folder / "absent.exe")).error)

    def test_results_are_kept(self):
        path, digest = self.file()
        self.checker.check(path)
        count = len(self.asked)
        self.checker = self.open()
        self.assertEqual(self.checker.find(path).status, UNKNOWN)
        self.checker.check(path)
        self.assertEqual(len(self.asked), count)  # réponse encore fraîche
        self.now += 2 * 86400
        self.answers[digest] = ["1795895061 60"]
        self.assertEqual(self.checker.check(path).status, KNOWN)  # découvert depuis
        self.assertEqual(len(self.checker.rows()), 1)
        self.file(content=b"modifie")
        self.assertIsNone(self.checker.find(path))

    def test_quarantine_only_for_recognised_files(self):
        ordinary = mock.patch.object(quarantine, "file_risks", return_value=(RISK_NONE, []))
        ordinary.start()
        self.addCleanup(ordinary.stop)
        path, digest = self.file("ordinaire.txt")
        self.checker.check(path)
        self.assertFalse(quarantine.can_isolate(path))
        self.now += 2 * 86400
        self.answers[digest] = ["1795895061 60"]
        self.checker.check(path)
        self.assertTrue(quarantine.can_isolate(path))
        quarantine.RECOGNISED.clear()
        self.open()
        self.assertTrue(quarantine.can_isolate(path))
        system = r"C:\Windows\System32\cmd.exe"
        quarantine.RECOGNISED.add(norm(system))
        self.assertFalse(quarantine.can_isolate(system))  # jamais un fichier de Windows
        quarantine.RECOGNISED.clear()
        self.file("ordinaire.txt", b"remplace")
        self.open()
        self.assertFalse(quarantine.can_isolate(path))

    def test_what_is_checked_automatically(self):
        path, _ = self.file()
        self.assertTrue(reputation.worth_checking(path))
        for other in (r"C:\Windows\System32\cmd.exe", r"\\serveur\a.exe", "powershell -enc x", "", str(self.folder),
                      r"C:\absent.exe"):
            self.assertFalse(reputation.worth_checking(other), other)

    def test_queue(self):
        done, results = threading.Event(), []
        checker = self.open(lambda c: (results.append(c), done.set()))
        path, _ = self.file()
        self.assertTrue(checker.submit(path))
        self.assertTrue(done.wait(5))
        self.assertEqual((results[0].path, checker.waiting()), (path, 0))
        checker.shutdown()
        self.assertFalse(checker.submit(path))

    def test_dns_structure(self):
        self.assertEqual(reputation._Record.txt.offset, 32)
        self.assertEqual(reputation._Txt.strings.offset, 8)


if __name__ == "__main__":
    unittest.main()
