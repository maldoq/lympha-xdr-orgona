"""Réseau : origine des programmes, connexions suspectes, processeur occupé et règles de pare-feu."""
import os
import shutil
import sys
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
import psutil  # noqa: E402

from core import network  # noqa: E402
from core.network import CPU, INSTALLED, NETWORK, SIGNED, UNSIGNED, WINDOWS, Program  # noqa: E402
from core.threats import RISK_CRITICAL, RISK_DANGER, RISK_NONE  # noqa: E402

SYSTEM = os.path.join(os.environ["SystemRoot"], "System32")
POOL, SITE = ("8.8.8.8", 3333), ("8.8.8.8", 443)


CREATED, REAL_TIMES = psutil.Process().create_time(), network.process_times


class JudgeTest(unittest.TestCase):
    def level(self, origin, *remotes, path=r"D:\outils\truc.exe", risk=RISK_NONE):
        return network.judge(Program(path, os.path.basename(path), origin, risk), set(remotes))[0]

    def test_public_addresses(self):
        for ip, public in (("8.8.8.8", True), ("192.168.1.10", False), ("127.0.0.1", False), ("fe80::1%12", False),
                           ("::ffff:10.0.0.1", False), ("::ffff:8.8.8.8", True), ("2001:4860:4860::8888", True), ("", False)):
            self.assertEqual(network.is_public(ip), public, ip)

    def test_mining_port(self):
        self.assertEqual(self.level(UNSIGNED, POOL), RISK_DANGER)
        self.assertEqual(self.level(UNSIGNED, POOL, risk=RISK_DANGER), RISK_CRITICAL)
        self.assertEqual(self.level(WINDOWS, POOL, path=SYSTEM + r"\svchost.exe"), RISK_DANGER)
        for origin in (SIGNED, INSTALLED):
            self.assertEqual(self.level(origin, POOL), RISK_NONE)

    def test_ordinary_traffic_is_ignored(self):
        self.assertEqual(self.level(UNSIGNED, SITE), RISK_NONE)
        self.assertEqual(self.level(WINDOWS, SITE, path=SYSTEM + r"\svchost.exe"), RISK_NONE)
        self.assertEqual(self.level(WINDOWS, SITE, path=SYSTEM + r"\WindowsPowerShell\v1.0\powershell.exe"), RISK_NONE)

    def test_hijacked_windows_tools(self):
        self.assertEqual(self.level(WINDOWS, SITE, path=SYSTEM + r"\mshta.exe"), RISK_DANGER)
        self.assertEqual(self.level(WINDOWS, ("8.8.8.8", 9001), path=SYSTEM + r"\cmd.exe"), RISK_DANGER)

    def test_real_origin(self):
        self.assertEqual(network.identify(SYSTEM + r"\svchost.exe").origin, WINDOWS)
        self.assertEqual(network.identify("").origin, network.UNKNOWN)


class FirewallTest(unittest.TestCase):
    def test_windows_and_lympha_are_never_blocked(self):
        for path in (SYSTEM + r"\svchost.exe", sys.executable, "", "truc.exe", r"\\serveur\truc.exe", "C:\\a%b%.exe"):
            self.assertFalse(network.can_block(path), path)
            with self.assertRaises(ValueError):
                network.block_script(path)

    def test_name_cannot_escape_the_quotes(self):
        for quote in "'\u2018\u2019\u201a\u201b":
            script = network.block_script(rf"D:\a{quote}; calc; {quote}.exe")
            self.assertIn(rf"-Program 'D:\a{quote * 2}; calc; {quote * 2}.exe'", script)
        with self.assertRaises(ValueError):
            network.block_script("D:\\a\n.exe")

    def test_rules_are_read_back(self):
        path = r"D:\outils\truc.exe"
        rule = network._rule(path)
        self.assertIn(f"'{rule}-out'", network.block_script(path))
        self.assertIn(f"'{rule}-out'", network.unblock_script(path.upper()))
        values = [(f"{rule}-out", rf"v2.33|Action=Block|Active=TRUE|Dir=Out|App={path}|Name=x|", 1),
                  (f"{network._rule('b')}-out", r"v2.33|Action=Block|Active=FALSE|Dir=Out|App=D:\b.exe|", 1),
                  ("Autre-out", r"v2.33|Action=Block|Active=TRUE|Dir=Out|App=D:\c.exe|", 1)]
        with mock.patch.object(network, "winreg", mock.MagicMock()) as reg:
            reg.QueryInfoKey.return_value = 0, len(values), 0
            reg.EnumValue.side_effect = lambda _key, i: values[i]
            self.assertEqual(list(network.blocked().values()), [path])


class MonitorTest(unittest.TestCase):
    def setUp(self):
        self.folder = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.folder, True)
        self.born = 1
        self.now, self.cpu, self.windows, self.links = 1000.0, 0.0, set(), []
        self.exe, self.origin, self.risk = str(self.folder / "truc.exe"), UNSIGNED, RISK_NONE
        Path(self.exe).write_bytes(b"x")
        self.tree = [(50, 1, "explorer.exe"), (60, 50, "terminal.exe"), (100, 50, "truc.exe")]
        process = lambda pid: SimpleNamespace(  # noqa: E731
            exe=lambda: self.exe if pid == 100 else SYSTEM + r"\autre.exe")
        for target, name, value in (
                (network.psutil, "net_connections", lambda _kind: self.links),
                (network.psutil, "Process", process),
                (network, "process_times", lambda pid: (self.born, self.cpu)),
                (network.leftovers, "process_tree", lambda: self.tree),
                (network.leftovers, "windows", lambda: (self.windows, set())),
                (network, "identify", lambda path, name="": Program(path, name, self.origin, self.risk, ["Raison"] if self.risk else [])),
                (network, "blocked", dict), (network.os, "cpu_count", lambda: 4)):
            patch = mock.patch.object(target, name, value)
            patch.start()
            self.addCleanup(patch.stop)
        self.monitor = self.open()

    def open(self, **more):
        return network.Monitor(self.folder / "reseau.json", lambda: self.now, **more)

    def link(self, ip, port, status="ESTABLISHED"):
        return SimpleNamespace(pid=100, status=status, laddr=SimpleNamespace(ip="0.0.0.0", port=1),
                               raddr=SimpleNamespace(ip=ip, port=port) if ip else ())

    def run_for(self, seconds, load):
        found = []
        for _ in range(int(seconds / network.CPU_EVERY)):
            self.now += network.CPU_EVERY
            self.cpu += network.CPU_EVERY * 4 * load
            found += self.monitor.poll()
        return found

    def test_miner_is_told_once_even_after_restart(self):
        self.links = [self.link(*POOL), self.link("192.168.1.5", 3333)]
        found = self.monitor.poll()
        self.assertEqual([(n.kind, n.level, n.quiet) for n in found], [(NETWORK, RISK_DANGER, False)])
        self.assertIn("8.8.8.8, port 3333", " ".join(found[0].details))
        self.assertEqual(self.monitor.poll(), [])
        self.monitor = self.open()
        self.assertEqual(self.monitor.poll(), [])
        os.utime(self.exe, (5, 5))  # fichier remplacé
        self.assertEqual(len(self.monitor.poll()), 1)

    def test_local_network_is_ignored(self):
        self.links = [self.link("192.168.1.5", 3333), self.link("", 0, "LISTEN")]
        self.assertEqual((self.monitor.poll(), self.monitor.rows()), ([], []))

    def test_risky_program_only_completes_the_history(self):
        self.risk, self.links = RISK_DANGER, [self.link(*SITE)]
        self.assertTrue(self.monitor.poll()[0].quiet)
        self.links = [self.link(*POOL)]
        self.assertFalse(self.monitor.poll()[0].quiet)  # motif nouveau et plus grave

    def test_trusted_program(self):
        self.monitor, self.links = self.open(trusted=lambda _p: True), [self.link(*POOL)]
        self.assertEqual(self.monitor.poll(), [])
        self.assertEqual(len(self.monitor.rows()), 1)

    def test_rows_expire(self):
        self.links = [self.link(*SITE)]
        self.monitor.poll()
        self.links = []
        self.monitor.poll()
        self.assertEqual(self.monitor.rows()[0]["count"], 0)
        self.now += network.RECENT + 1
        self.monitor.poll()
        self.assertEqual(self.monitor.rows(), [])

    def test_one_core_is_not_enough_below_the_threshold(self):
        self.assertEqual(self.run_for(900, .2), [])  # 4 cœurs : 20 % ne font pas un cœur complet

    def test_hidden_cpu_use(self):
        self.assertEqual(self.run_for(540, .5), [])
        found = self.run_for(120, .5)
        self.assertEqual([n.kind for n in found], [CPU])
        self.assertEqual(self.run_for(900, .5), [])

    def test_cpu_with_pause_window_or_signature(self):
        self.assertEqual(self.run_for(500, .5) + self.run_for(60, .01) + self.run_for(500, .5), [])
        self.windows = {100}
        self.assertEqual(self.run_for(900, .5), [])
        self.windows, self.tree = {50, 60}, [*self.tree[:2], (100, 60, "truc.exe")]  # lancé depuis un terminal
        self.assertEqual(self.run_for(900, .5), [])
        self.tree = [*self.tree[:2], (100, 50, "truc.exe")]  # lancé par l'Explorateur, dont le bureau est visible
        self.assertEqual(len(self.run_for(60, .5)), 1)
        self.monitor, self.origin = network.Monitor(self.folder / "autre.json", lambda: self.now), SIGNED
        self.assertEqual(self.run_for(900, .5), [])

    def test_reused_number_starts_again(self):
        self.run_for(500, .5)
        self.born = 2
        self.assertEqual(self.run_for(500, .5), [])

    def test_real_process_times(self):
        born, used = REAL_TIMES(os.getpid())
        self.assertAlmostEqual(born / 1e7 - 11644473600, CREATED, delta=1)
        self.assertGreater(used, 0)

    def test_sleep_does_not_count(self):
        self.run_for(300, .5)
        self.now += 3600
        self.cpu += 1
        self.assertEqual(self.monitor.poll(), [])
        self.assertEqual(self.run_for(500, .5), [])


if __name__ == "__main__":
    unittest.main()
