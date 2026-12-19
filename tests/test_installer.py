"""Installation et désinstallation, dans des dossiers et une clé de registre de test."""
import shutil
import sys
import tempfile
import time
import unittest
import winreg
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from core import installer, startup, updater  # noqa: E402
from core.startup import lnk_target  # noqa: E402
from core.version import VERSION_LABEL  # noqa: E402

KEY = r"Software\LymphaTest\Uninstall"


class InstallerTest(unittest.TestCase):
    def setUp(self):
        self.dir = Path(tempfile.mkdtemp()).resolve()
        self.addCleanup(shutil.rmtree, self.dir, ignore_errors=True)
        self.addCleanup(self._drop_key)
        for name in ("Bureau", "Menu", "data"):
            (self.dir / name).mkdir()
        self.source = self.dir / "Téléchargements" / "Lympha (1).exe"
        self.source.parent.mkdir()
        self.source.write_bytes(b"exe" * 1000)
        for target, name, value in (
            (installer, "FROZEN", True), (installer, "INSTALL_DIR", self.dir / "Programs" / "Lympha"),
            (installer, "UNINSTALL_KEY", KEY), (installer, "START_MENU", self.dir / "Menu"),
            (installer, "DATA_DIR", self.dir / "data"), (sys, "executable", str(self.source)),
            (installer, "known_folders", lambda: {"Desktop": str(self.dir / "Bureau")}),
        ):
            patch = mock.patch.object(target, name, value)
            patch.start()
            self.addCleanup(patch.stop)
        self.trash = []
        patch = mock.patch.object(installer, "send2trash", lambda p: (self.trash.append(p), self._remove(Path(p))))
        patch.start()
        self.addCleanup(patch.stop)

    @staticmethod
    def _remove(path):
        shutil.rmtree(path) if path.is_dir() else path.unlink()

    @staticmethod
    def _drop_key():
        try:
            winreg.DeleteKey(winreg.HKEY_CURRENT_USER, KEY)
        except OSError:
            pass

    def test_install_then_uninstall(self):
        self.assertEqual(installer.installed_version(), "")
        self.assertFalse(installer.is_installed())
        exe = installer.install()
        self.assertEqual([p.name for p in exe.parent.iterdir()], ["Lympha.exe"])
        self.assertEqual(installer.installed_version(), VERSION_LABEL)
        self.assertIsNotNone(updater.parse_version(VERSION_LABEL.replace(" ", "-")))
        for link in (self.dir / "Bureau" / "Lympha.lnk", self.dir / "Menu" / "Lympha.lnk"):
            self.assertTrue(Path(lnk_target(str(link))).samefile(exe))
        with winreg.OpenKey(winreg.HKEY_CURRENT_USER, KEY) as key:
            self.assertEqual(winreg.QueryValueEx(key, "UninstallString")[0], f'"{exe}" --uninstall')

        self.assertEqual(installer.uninstall(), [])
        deadline = time.time() + 30
        while exe.parent.exists() and time.time() < deadline:
            time.sleep(0.2)
        self.assertFalse(exe.parent.exists())
        self.assertFalse(list(self.dir.rglob("*.lnk")))
        self.assertEqual(installer.installed_version(), "")
        self.assertTrue((self.dir / "data").exists())  # données gardées par défaut

    def test_autostart(self):
        run = r"Software\LymphaTest\Run"
        runs = [(winreg.HKEY_CURRENT_USER, run, "Test", "LymphaTestRun")]
        self.addCleanup(lambda: winreg.DeleteKey(winreg.HKEY_CURRENT_USER, run))
        with mock.patch.object(installer, "RUN_KEY", run), mock.patch.object(startup, "_RUN_KEYS", runs):
            self.assertFalse(installer.autostart_enabled())
            installer.set_autostart(True)
            self.assertTrue(installer.autostart_enabled())
            entry = next(e for e in startup.startup_entries() if installer.is_autostart(e))
            self.assertTrue(entry.command.endswith('Lympha.exe" --background'))
            installer.set_autostart(False)
            installer.set_autostart(False)  # déjà retiré : sans effet
            self.assertFalse(installer.autostart_enabled())

    def test_without_desktop_shortcut(self):
        installer.install(desktop=False)
        self.assertEqual([p.parent.name for p in self.dir.rglob("*.lnk")], ["Menu"])

    def test_uninstall_keeps_foreign_shortcut_and_files(self):
        exe = installer.install()
        other = exe.parent / "notes.txt"
        other.write_text("x")
        link = self.dir / "Bureau" / "Lympha.lnk"
        link.write_bytes(b"autre chose")
        installer.uninstall(remove_data=True)
        deadline = time.time() + 30
        while exe.exists() and time.time() < deadline:
            time.sleep(0.2)
        time.sleep(1)
        self.assertTrue(other.exists() and link.exists())
        self.assertEqual(self.trash, [str(self.dir / "data")])

    def test_discard_only_the_downloaded_exe(self):
        exe = installer.install()
        document = self.dir / "Téléchargements" / "photo.exe"
        document.write_bytes(b"x")
        for path in (document, exe, Path("Lympha.exe"), self.dir / "absent" / "Lympha.exe"):
            self.assertTrue(installer.discard_download(path))
        self.assertEqual(self.trash, [])
        self.assertTrue(installer.discard_download(self.source))
        self.assertEqual(self.trash, [str(self.source)])


if __name__ == "__main__":
    unittest.main()
