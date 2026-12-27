"""USB : reconnaissance des appareils, verrou, autorisations et commandes envoyées à Windows."""
import re
import shutil
import subprocess
import sys
import tempfile
import unittest
import winreg
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from core import usb  # noqa: E402
from core.threats import RISK_DANGER  # noqa: E402
from core.usb import ACTIVE, BLOCKED, LOCKED, Device, Node  # noqa: E402

STICK = r"USB\VID_0781&PID_5581\4C530001"
OTHER_STICK = r"USB\VID_0951&PID_1666\60A44C41"
BOARD = r"USB\VID_046D&PID_C31C\6&2A1&0&3"
TEST_ROOT = r"Software\LymphaTest\Usb"


def stick(device_id=STICK, problem=0, name="Ultra"):
    return Device(device_id, [Node(device_id, problem, "USBSTOR", "USB", [r"USB\Class_08&SubClass_06&Prot_50", r"USB\Class_08"],
                                   [name, "", ""])])


def board(device_id=BOARD):
    return Device(device_id, [Node(device_id, 0, "HidUsb", "HIDClass", [r"USB\Class_03"], ["Keyboard", "", ""]),
                              Node(r"HID\VID_046D&PID_C31C\7&1", 0, "kbdhid", "Keyboard", [], ["", "", ""])])


class DeviceTest(unittest.TestCase):
    def test_identity(self):
        self.assertEqual(stick().key, r"VID_0781&PID_5581\4C530001")
        self.assertEqual(board().key, "VID_046D&PID_C31C")  # pas de numéro de série : la prise ne compte pas
        self.assertFalse(board().has_serial)

    def test_kinds_and_state(self):
        self.assertEqual(stick().kinds, {usb.STORAGE})
        self.assertEqual(board().kinds, {usb.KEYBOARD})
        trap = Device(STICK, [*stick().nodes, *board().nodes, Node("x", 0, "BTHUSB", "Bluetooth")])
        self.assertLessEqual({usb.STORAGE, usb.KEYBOARD}, trap.kinds)  # ne se cache pas derrière un autre type
        self.assertEqual([stick(problem=p).state for p in (0, 32, 28, 22)], [ACTIVE, LOCKED, LOCKED, BLOCKED])

    def test_phone_modes_are_one_device(self):
        def phone(pid, name):
            return Device(rf"USB\VID_04E8&PID_{pid}\R5CT1", [Node("x", 0, "", "USB", [], [name, "", ""])])
        modes = [phone("6860", "MTP"), phone("6863", "SAMSUNG_Android"), phone("685D", "CDC Abstract Control Model (ACM)")]
        self.assertEqual({(m.key, m.name) for m in modes}, {("VID_04E8\\R5CT1", "Téléphone Samsung")})
        self.assertEqual({k for m in modes for k in m.kinds}, {usb.PHONE})
        disk = Device(r"USB\VID_04E8&PID_61F5\S1", stick(name="PSSD T7").nodes)
        self.assertEqual((disk.name, disk.kinds), ("PSSD T7", {usb.STORAGE}))

    def test_functions_are_not_devices(self):
        self.assertTrue(usb._is_root(STICK))
        for part in (r"USB\VID_04E8&PID_6860&ADB\6&1", r"USB\VID_04E8&PID_6860&MI_00\6&1", r"USB\ROOT_HUB30\4&1"):
            self.assertFalse(usb._is_root(part))

    def test_name_is_cleaned(self):
        self.assertEqual(stick(name="Bon\n\x07 <b>nom</b>" + "x" * 200).name[:17], "Bon <b>nom</b>xxx")
        self.assertEqual(stick(name="\u202e").name, "Appareil USB")

    def test_real_pc(self):
        for device in usb.devices():
            self.assertTrue(device.name)
        self.assertIsInstance(usb.is_locked(), bool)


class ScriptTest(unittest.TestCase):
    def test_strange_serial_is_refused(self):
        for serial in ("a'; calc; '", "a\u2019b", 'a"b', "a\nb", "$(calc)", "a`b", ""):
            with self.assertRaises(ValueError, msg=serial):
                usb.allow_script(stick("USB\\VID_0781&PID_5581\\" + serial, 32), True)

    def test_allow_always_locks_again(self):
        script = usb.allow_script(stick(problem=32), True)
        self.assertTrue(script.startswith("try{"))
        self.assertIn("/restart-device", script)
        self.assertTrue(script.endswith(f"finally{{{usb.lock_script(True)}}}"))
        self.assertIn("/scan-devices", usb.allow_script(stick(problem=28), True))
        self.assertNotIn("Start", usb.allow_script(stick(problem=22), False))

    def run_script(self, script):
        """Le vrai texte, exécuté sur une clé de registre de test."""
        script = script.replace("HKLM", "HKCU").replace(usb._SERVICES, TEST_ROOT + r"\Services").replace(
            usb._POLICY, TEST_ROOT + r"\Policy")
        done = subprocess.run(["powershell.exe", "-NoProfile", "-NonInteractive", "-Command", script], capture_output=True,
                              creationflags=subprocess.CREATE_NO_WINDOW)
        return done

    def value(self, path, name):
        try:
            with winreg.OpenKey(winreg.HKEY_CURRENT_USER, rf"{TEST_ROOT}\{path}") as key:
                return winreg.QueryValueEx(key, name)[0]
        except OSError:
            return None

    def test_lock_scripts_for_real(self):
        def remove(path):
            try:
                with winreg.OpenKey(winreg.HKEY_CURRENT_USER, path, 0, winreg.KEY_ALL_ACCESS) as key:
                    while winreg.QueryInfoKey(key)[0]:
                        remove(path + "\\" + winreg.EnumKey(key, 0))
                winreg.DeleteKey(winreg.HKEY_CURRENT_USER, path)
            except OSError:
                pass
        self.addCleanup(remove, TEST_ROOT)
        with winreg.CreateKey(winreg.HKEY_CURRENT_USER, TEST_ROOT + r"\Services\USBSTOR") as key:
            winreg.SetValueEx(key, "Start", 0, winreg.REG_DWORD, 3)
        self.run_script(usb.lock_script(True))
        self.assertEqual(self.value(r"Services\USBSTOR", "Start"), 4)
        self.assertIsNone(self.value(r"Services\UASPStor", "Start"))  # pilote absent : rien n'est créé
        self.assertEqual(self.value("Policy", "DenyDeviceIDs"), 1)
        self.assertEqual(self.value(r"Policy\DenyDeviceIDs", usb._RULE), r"USB\Class_08")
        # Une règle posée par quelqu'un d'autre survit au retrait du verrou.
        with winreg.CreateKey(winreg.HKEY_CURRENT_USER, TEST_ROOT + r"\Policy\DenyDeviceIDs") as key:
            winreg.SetValueEx(key, "1", 0, winreg.REG_SZ, "AUTRE")
        self.run_script(usb.lock_script(False))
        self.assertEqual((self.value(r"Services\USBSTOR", "Start"), self.value("Policy", "DenyDeviceIDs")), (3, 1))
        with winreg.OpenKey(winreg.HKEY_CURRENT_USER, TEST_ROOT + r"\Policy\DenyDeviceIDs", 0, winreg.KEY_WRITE) as key:
            winreg.DeleteValue(key, "1")
        self.run_script(usb.lock_script(True))
        self.run_script(usb.lock_script(False))
        self.assertIsNone(self.value("Policy", "DenyDeviceIDs"))


class MonitorTest(unittest.TestCase):
    def setUp(self):
        self.folder = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.folder, True)
        self.now, self.plugged, self.locked = 1000.0, [], False
        self.monitor = self.open()

    def open(self):
        return usb.Monitor(self.folder / "usb.json", lambda: self.now, lambda: list(self.plugged), lambda: self.locked)

    def step(self, seconds=2.0, times=3):
        found = []
        for _ in range(times):
            self.now += seconds
            found += self.monitor.poll()
        return found

    def test_first_run_is_silent_then_new_devices_are_told(self):
        self.plugged = [board()]
        self.assertEqual(self.step(), [])
        self.plugged.append(stick())
        found = self.step()
        self.assertEqual(len(found), 1)
        self.assertIn("Nouvelle clé", found[0].title)
        self.assertEqual(self.step(), [])
        self.plugged.pop()
        self.step()
        self.plugged.append(stick())
        self.assertFalse(self.step()[0].title.startswith("Nouvelle"))
        self.assertEqual(self.monitor.known[stick().key]["count"], 2)

    def test_restart_does_not_repeat(self):
        self.plugged = [board(), stick()]
        self.step()
        self.monitor = self.open()
        self.assertEqual(self.step(), [])
        self.plugged.append(stick(OTHER_STICK))
        self.monitor = self.open()  # branchée pendant que Lympha était fermé
        self.assertEqual(len(self.step()), 1)

    def test_new_keyboard_is_an_alert_once(self):
        self.step()
        self.plugged = [board()]
        found = self.step()
        self.assertTrue(found[0].alert and found[0].level == RISK_DANGER)
        self.plugged = [board(BOARD[:-1] + "4")]  # même modèle, autre prise
        self.assertEqual([n for n in self.step() if n.alert], [])

    def test_stick_that_becomes_a_keyboard(self):
        self.step()
        self.plugged = [stick()]
        self.step()
        self.plugged = [Device(STICK, [*stick().nodes, *board().nodes])]
        self.assertIn("clavier", self.step()[0].title)

    def test_lock_removed_by_someone_else(self):
        self.step()
        with mock.patch.object(usb, "_powershell", return_value=True):
            self.monitor.set_lock(True)
            self.locked = True
            self.assertEqual(self.step(), [])
            self.monitor.set_lock(False)
            self.locked = False
            self.assertEqual(self.step(), [])
            self.monitor.set_lock(True)
            self.locked = True
            self.step()
        self.locked = False
        self.assertIn("verrou", self.step()[0].title)

    def test_allow_lifts_the_lock_without_alert(self):
        self.locked, self.plugged = True, []
        self.step()
        self.plugged = [stick(problem=28)]
        self.assertIn("Bloqué", self.step()[0].text)
        with mock.patch.object(usb, "_powershell", return_value=True):
            self.assertTrue(self.monitor.allow(self.plugged[0]))
        self.locked, self.plugged = False, []            # Windows redécouvre la clé
        self.assertEqual(self.step(times=2), [])
        self.plugged = [stick()]
        self.assertEqual(self.step(), [])
        self.locked = True
        self.assertEqual(self.step(), [])
        self.assertTrue(self.monitor.locked)
        self.plugged.append(stick(OTHER_STICK))          # une autre passe grâce au pilote déjà chargé
        self.assertTrue(any("n'a pas bloqué" in n.title for n in self.step()))

    def test_lock_not_put_back(self):
        self.locked, self.plugged = True, [stick(problem=32)]
        self.step()
        with mock.patch.object(usb, "_powershell", return_value=True):
            self.monitor.allow(self.plugged[0])
        self.locked = False
        self.assertEqual(self.step(), [])
        self.assertTrue(any("verrou" in n.title for n in self.step(seconds=40)))

    def test_blocked_device_keeps_its_type_and_coming_back_is_told(self):
        camera = lambda problem=0, port="1": Device(rf"USB\VID_04F2&PID_B729\6&A&0&{port}", [  # noqa: E731
            Node("r", problem, "usbccgp", "USB", [], ["Webcam", "", ""]),
            *([] if problem else [Node("c", 0, "usbvideo", "Camera", [], ["", "", ""])])])
        self.plugged = [camera()]
        self.step()
        self.plugged = [camera(22)]
        self.assertEqual(self.step(), [])
        row = self.monitor.rows()[0]
        self.assertEqual((row["name"], row["kinds"], row["state"]), ("Webcam", ["camera"], BLOCKED))
        self.monitor = self.open()
        self.assertEqual(self.step(), [])
        self.plugged = [camera(port="2")]                # autre prise : Windows ne la bloque plus
        found = self.step()
        self.assertEqual([n.title[:26] for n in found], ["Un appareil bloqué marche "])
        self.plugged = [camera(22)]
        self.step()
        with mock.patch.object(usb, "_powershell", return_value=True):
            self.monitor.allow(self.plugged[0])
        self.step(times=2)
        self.plugged = [camera()]
        self.assertEqual(self.step(seconds=40), [])      # débloquée par l'utilisateur : rien à signaler

    def test_old_file_is_merged(self):
        self.step()
        entry = {"first": 1, "last": 2, "count": 1, "kinds": ["other"], "name": "MTP"}
        self.monitor.known = {r"VID_04E8&PID_6860\R5": entry, r"VID_04E8&PID_6863\R5": {**entry, "last": 9, "kinds": ["phone"]},
                              r"VID_0781&PID_5581\4C": entry}
        self.monitor._save()
        self.assertEqual(sorted(self.open().known), [r"VID_04E8\R5", r"VID_0781&PID_5581\4C"])

    def test_refused_request(self):
        self.locked, self.plugged = True, [stick(problem=32)]
        self.step()
        with mock.patch.object(usb, "_powershell", return_value=False):
            self.assertFalse(self.monitor.allow(self.plugged[0]))
        self.locked = False
        self.assertTrue(self.step())  # le retrait ne vient donc pas de Lympha


if __name__ == "__main__":
    unittest.main()
