"""Applications fermées qui restent actives : quand demander, quoi fermer. Aucun vrai programme n'est touché."""
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from core import instance, leftovers  # noqa: E402
from core.leftovers import Leftover, Proc, Refused, Tracker  # noqa: E402

CHAT = r"C:\Apps\Chat\app-1.2.3\Chat.exe"
KEY = leftovers.app_key(CHAT)


def app(window=True, exe=CHAT, pid=10):
    """Une application : un processus principal et deux enfants."""
    return [Proc(pid, 1, exe, 1, window, window), Proc(pid + 1, pid, exe, 2), Proc(pid + 2, pid, exe, 3)]


class TrackerTest(unittest.TestCase):
    def setUp(self):
        self.load = {}  # PID -> (processeur, octets) par seconde
        self.now = 0

    def tracker(self, **options):
        return Tracker(measure=lambda pids: {p: tuple(v * self.now for v in self.load.get(p, (0, 0))) for p in pids},
                       **options)

    def play(self, tracker, snapshot, seconds):
        found = []
        for _ in range(0, seconds, 3):
            found += tracker.update(self.now, snapshot)
            self.now += 3
        return found

    def test_asks_once_per_closing(self):
        t = self.tracker()
        self.assertEqual(self.play(t, app(), 30), [])
        self.assertEqual(self.play(t, app(False), 15), [])          # délai
        found = self.play(t, app(False), 60)
        self.assertEqual([(k, len(m)) for k, _e, m in found], [(KEY, 3)])
        self.play(t, app(), 9)
        self.assertEqual(len(self.play(t, app(False), 30)), 1)       # rouverte puis refermée

    def test_never_open_or_too_brief(self):
        t = self.tracker()
        self.assertEqual(self.play(t, app(False), 60), [])
        self.play(t, app(), 3)
        self.assertEqual(self.play(t, app(False), 60), [])

    def test_waits_while_working(self):
        for load in ((0.5, 0), (0, 5_000_000)):
            with self.subTest(load=load):
                t = self.tracker()
                self.play(t, app(), 9)
                self.load = {11: load}
                self.assertEqual(self.play(t, app(False), 90), [])
                self.load = {}
                base = self.now
                t.measure = lambda pids, b=base: {p: (0.0, 0) for p in pids}
                t._states[KEY].samples.clear()
                self.assertEqual(len(self.play(t, app(False), 15)), 1)

    def test_reopened_or_gone_before_delay(self):
        t = self.tracker()
        self.play(t, app(), 9)
        self.play(t, app(False), 12)
        self.assertEqual(self.play(t, app(), 30), [])
        self.assertEqual(self.play(t, [], 30), [])

    def test_ignored_protected_and_shared(self):
        for options, exe in (({"ignored": {KEY}}, CHAT), ({"protected": ["Chat.exe"]}, CHAT),
                             ({}, r"C:\Python311\python.exe"), ({}, r"C:\Windows\System32\notepad.exe")):
            with self.subTest(exe=exe, **options):
                t = self.tracker(**options)
                self.play(t, app(exe=exe), 9)
                self.assertEqual(self.play(t, app(False, exe=exe), 60), [])

    def test_window_of_a_child_belongs_to_the_main_program(self):
        steam, helper = r"C:\Apps\Steam\steam.exe", r"C:\Apps\Steam\bin\helper.exe"
        game = r"D:\Games\Doom\doom.exe"
        def procs(window, playing=False):
            result = [Proc(1, 0, r"C:\Windows\explorer.exe", 0, True, True), Proc(5, 1, steam, 1),
                      Proc(6, 5, helper, 2, window, window)]
            return result + [Proc(7, 5, game, 3, playing, playing)]
        t = self.tracker()
        self.play(t, procs(True), 9)
        self.assertEqual(self.play(t, procs(False, playing=True), 60), [])  # le jeu a besoin de son magasin
        found = self.play(t, procs(False), 30)
        self.assertEqual([(e, sorted(p.pid for p in m)) for _k, e, m in found if e != game], [(steam, [5, 6])])  # jamais le jeu

    def test_reused_parent_pid(self):
        snapshot = [Proc(5, 1, CHAT, 100, True, True), Proc(6, 5, r"C:\Apps\Chat\app-1.2.3\tool.exe", 50)]
        members, _opened = leftovers._Tree(snapshot).members(KEY)
        self.assertEqual([p.pid for p in members], [5])  # plus ancien que son « parent »

    def test_key_survives_updates(self):
        self.assertEqual(KEY, leftovers.app_key(CHAT.replace("1.2.3", "1.3.0")))
        store = r"C:\Program Files\WindowsApps\Music_{}_x64__abc\Music.exe"
        self.assertEqual(leftovers.app_key(store.format("1.2.3.0")), leftovers.app_key(store.format("1.2.4.0")))
        self.assertNotEqual(KEY, leftovers.app_key(r"C:\Apps\Other\Chat.exe"))


class CloseTest(unittest.TestCase):
    def test_nothing_is_closed_if_reopened(self):
        item = Leftover(KEY, "Chat", CHAT, app(False))
        with mock.patch.object(leftovers, "take_snapshot", return_value=app(True)), \
                mock.patch.object(leftovers, "_ask_to_close") as ask:
            with self.assertRaises(Refused):
                leftovers.close(item)
            ask.assert_not_called()

    def test_reused_pid_is_not_closed(self):
        me = leftovers.psutil.Process()
        self.assertEqual(leftovers._alive([Proc(me.pid, 0, CHAT, me.create_time())]), [])
        self.assertEqual(leftovers._alive([Proc(me.pid, 0, me.exe(), 1.0)]), [])

    def test_refusal_stops_everything(self):
        process = mock.Mock(pid=10)
        with mock.patch.object(leftovers, "take_snapshot", return_value=app(False)), \
                mock.patch.object(leftovers, "_can_close", return_value=True), \
                mock.patch.object(leftovers, "_alive", return_value=[process]), \
                mock.patch.object(leftovers, "private_memory", return_value=1), \
                mock.patch.object(leftovers, "_ask_to_close", return_value=False):
            with self.assertRaises(Refused):
                leftovers.close(Leftover(KEY, "Chat", CHAT, app(False)))
        process.kill.assert_not_called()


class HistoryTest(unittest.TestCase):
    def test_round_trip_and_damaged_file(self):
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "h.json"
            history = leftovers.History(path)
            history.record(KEY, "Chat", "closed", 100)
            history.record(KEY, "Chat", "closed", 50)
            history.set_ignored(KEY, "Chat", True)
            again = leftovers.History(path)
            self.assertEqual((again.apps[KEY]["closed"], again.apps[KEY]["freed"]), (2, 150))
            self.assertEqual(again.ignored(), {KEY})
            path.write_text("[cassé", encoding="utf-8")
            self.assertEqual(leftovers.History(path).apps, {})


class InstanceTest(unittest.TestCase):
    def test_single_instance(self):
        with mock.patch.object(instance, "program", return_value=Path(r"C:\Test\LymphaTest.exe")):
            self.assertFalse(instance.send(instance.QUIT))
            first, second = instance.Instance(), instance.Instance()
            self.addCleanup(first.release)
            self.assertTrue(first.acquire())
            self.assertFalse(second.acquire())
            self.assertFalse(first.received(instance.QUIT))
            self.assertTrue(instance.send(instance.QUIT))
            self.assertFalse(first.received(instance.SHOW))
            self.assertTrue(first.received(instance.QUIT))
            self.assertFalse(first.received(instance.QUIT))
            first.release()
            self.assertTrue(second.acquire())
            second.release()


if __name__ == "__main__":
    unittest.main()
