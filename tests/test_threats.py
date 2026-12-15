"""Détection des programmes suspects, descriptions, quarantaine et restauration."""
import os
import shutil
import subprocess
import sys
import tempfile
import time
import unittest
import winreg
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from core import executor, memory, process_info, quarantine, startup  # noqa: E402
from core.threats import RISK_CRITICAL, RISK_DANGER, RISK_NONE, RISK_WARN, path_risks  # noqa: E402

HOME = os.path.expanduser("~")
TEMP = os.path.join(HOME, r"AppData\Local\Temp")
RUN = r"Software\LymphaTest\Run"


class PathTest(unittest.TestCase):
    def level(self, path, **kw):
        return path_risks(path, **kw)[0]

    def test_real_infection(self):
        self.assertEqual(self.level(TEMP + r"\13369260101\2b5356863f.exe", at_startup=True), RISK_CRITICAL)
        self.assertEqual(self.level(TEMP + r"\13369260101\2b5356863f.exe"), RISK_CRITICAL)
        self.assertEqual(self.level(r"C:\ProgramData\Microsoft\Network\wd\wdhelper\winlogon.exe"), RISK_CRITICAL)
        self.assertEqual(self.level(HOME + r"\taskmanager.exe"), RISK_CRITICAL)
        self.assertEqual(self.level(HOME + r"\gYmsDUJ.exe"), RISK_DANGER)
        self.assertEqual(self.level(r"C:\Windows\Temp\svchost.exe"), RISK_CRITICAL)

    def test_normal_programs(self):
        for path in (r"C:\Windows\System32\svchost.exe", r"C:\Windows\explorer.exe", r"C:\Program Files\Git\cmd\git.exe",
                     r"C:\ProgramData\Microsoft\Windows Defender\Platform\4.18\MsMpEng.exe",
                     HOME + r"\AppData\Local\Programs\Obsidian\Obsidian.exe", "", "svchost.exe"):
            self.assertEqual(self.level(path), RISK_NONE, path)
        self.assertEqual(self.level(TEMP + r"\is-SRM9I.tmp\VirtualBox-7.0-Win.exe"), RISK_WARN)  # installation en cours
        self.assertEqual(self.level(r"C:\Program Files\Feedface\feedface.exe"), RISK_NONE)  # mot sans chiffre


class DescribeTest(unittest.TestCase):
    def test_known_unknown_and_impostor(self):
        self.assertEqual(process_info.describe("SVCHOST.EXE").advice, process_info.AVOID)
        self.assertEqual(process_info.describe("zzz.exe").advice, process_info.UNKNOWN)
        fake = process_info.describe("svchost.exe", risk=RISK_CRITICAL)
        self.assertIn("suspect", fake.what)
        self.assertFalse(fake.known)

    def test_file_details(self):
        title, publisher = process_info.file_details(r"C:\Windows\explorer.exe")
        self.assertTrue(title)
        self.assertIn("Microsoft", publisher)


class QuarantineTest(unittest.TestCase):
    """Utilise une clé de registre et des dossiers de test : le vrai démarrage n'est jamais touché."""

    def setUp(self):
        self.dir = Path(tempfile.mkdtemp(dir=TEMP))
        self.folder = self.dir / "Startup"
        self.folder.mkdir()
        for target, name, value in (
            (startup, "_RUN_KEYS", [(winreg.HKEY_CURRENT_USER, RUN, "Test", "Run")]),
            (startup, "_STARTUP_FOLDERS", [(winreg.HKEY_CURRENT_USER, str(self.folder), "Dossier")]),
            (startup, "_APPROVED", r"Software\LymphaTest\Approved\{}"),
            (quarantine, "QUARANTINE_DIR", self.dir / "q"),
        ):
            patch = mock.patch.object(target, name, value)
            patch.start()
            self.addCleanup(patch.stop)
        self.addCleanup(shutil.rmtree, self.dir, ignore_errors=True)
        self.addCleanup(self._drop_keys)
        self.exe = self.dir / "13369260101" / "2b5356863f.exe"
        self.exe.parent.mkdir()
        shutil.copy(r"C:\Windows\System32\ping.exe", self.exe)

    def _drop_keys(self):
        for key in (RUN, r"Software\LymphaTest\Approved\Run", r"Software\LymphaTest\Approved\StartupFolder",
                    r"Software\LymphaTest\Approved"):
            try:
                winreg.DeleteKey(winreg.HKEY_CURRENT_USER, key)
            except OSError:
                pass

    def add(self, name, value):
        with winreg.CreateKey(winreg.HKEY_CURRENT_USER, RUN) as key:
            winreg.SetValueEx(key, name, 0, winreg.REG_EXPAND_SZ, value)

    def entries(self):
        return {e.name: e for e in startup._run_entries() + startup._folder_entries() if startup.assess(e)}

    def test_remove_and_restore(self):
        self.add("2b5356863f.exe", str(self.exe))
        self.add("Normal", r"C:\Windows\System32\notepad.exe")
        original = self.exe.read_bytes()
        proc = subprocess.Popen([str(self.exe), "-n", "60", "127.0.0.1"], stdout=subprocess.DEVNULL,
                                creationflags=subprocess.CREATE_NO_WINDOW)
        self.addCleanup(lambda: (proc.kill(), proc.wait()))
        time.sleep(0.5)
        self.assertIn(proc.pid, [p for g in memory.running_threats() for p in g.pids])
        entries = self.entries()
        self.assertEqual(entries["2b5356863f.exe"].risk, RISK_CRITICAL)
        result = quarantine.remove(list(entries.values()))
        self.assertEqual((result.entries, result.files, result.stopped), (1, 1, 1), result.errors)
        self.assertEqual(len(result.errors), 1)  # « Normal » est refusé
        self.assertIsNotNone(proc.wait(5))
        self.assertFalse(self.exe.exists())
        self.assertEqual(list(self.entries()), ["Normal"])
        self.assertFalse(list((self.dir / "q").rglob("*.exe")))

        back = quarantine.restore_last()
        self.assertEqual((back.entries, back.files, back.errors), (1, 1, []))
        self.assertEqual(self.exe.read_bytes(), original)
        restored = self.entries()["2b5356863f.exe"]
        self.assertEqual(restored.command, str(self.exe))
        self.assertFalse(restored.enabled)  # revient désactivée
        self.assertEqual(quarantine.batches(), [])

    def test_startup_folder_script(self):
        script = self.folder / "a1b2c3d4e5.vbs"
        script.write_text("x")
        result = quarantine.remove([self.entries()["a1b2c3d4e5"]])
        self.assertEqual(result.entries, 1, result.errors)
        self.assertFalse(script.exists())
        quarantine.restore_last()
        self.assertEqual(script.read_text(), "x")

    def test_changed_entry_is_not_removed(self):
        self.add("2b5356863f.exe", str(self.exe))
        entry = self.entries()["2b5356863f.exe"]
        self.add("2b5356863f.exe", r"C:\autre.exe")
        self.assertEqual(quarantine.remove([entry]).entries, 0)
        self.assertIn("2b5356863f.exe", self.entries())
        self.assertTrue(self.exe.exists())

    def test_restore_never_overwrites(self):
        self.add("2b5356863f.exe", str(self.exe))
        quarantine.remove([self.entries()["2b5356863f.exe"]])
        self.exe.write_bytes(b"autre")
        result = quarantine.restore_last()
        self.assertEqual((result.files, len(result.errors)), (0, 1))
        self.assertEqual(self.exe.read_bytes(), b"autre")
        self.assertEqual(len(quarantine.batches()), 1)  # l'original reste récupérable

    def test_system_files_are_never_isolated(self):
        for path in (r"C:\Windows\System32\cmd.exe", sys.executable, r"C:\Program Files\x\a1b2c3d4e5.exe", r"\\srv\a\b.exe"):
            self.assertFalse(quarantine.can_isolate(path), path)

    def test_impostor_has_its_own_row(self):
        fake = self.dir / "svchost.exe"
        shutil.copy(r"C:\Windows\System32\ping.exe", fake)
        proc = subprocess.Popen([str(fake), "-n", "60", "127.0.0.1"], stdout=subprocess.DEVNULL,
                                creationflags=subprocess.CREATE_NO_WINDOW)
        self.addCleanup(lambda: (proc.kill(), proc.wait()))
        time.sleep(0.5)
        groups = [g for g in memory.process_groups(["svchost.exe"]) if g.name.lower() == "svchost.exe"]
        fakes = [g for g in groups if g.risk]
        self.assertEqual([g.pids for g in fakes], [[proc.pid]])
        self.assertTrue(fakes[0].killable)
        self.assertFalse(any(g.killable for g in groups if not g.risk))
        executor.execute(memory.plan_kill(fakes))
        self.assertIsNotNone(proc.wait(5))


if __name__ == "__main__":
    unittest.main()
