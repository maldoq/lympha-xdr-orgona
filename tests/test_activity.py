"""Page Activité : mémoire des actions et reprise des anciens rangements."""
import json
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from core import activity, executor  # noqa: E402
from core.report import Action, Kind  # noqa: E402


class ActivityTest(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.dir = Path(folder.name)
        self.file, self.journals = self.dir / "activite.json", self.dir / "journal"
        for module in (activity, executor):
            patcher = mock.patch.object(module, "JOURNAL_DIR", self.journals)
            patcher.start()
            self.addCleanup(patcher.stop)

    def test_remembers_newest_first(self):
        log = activity.Activity(self.file)
        with mock.patch("time.time", side_effect=[1.0, 2.0]):
            log.add(activity.CLEAN, "1 Go libéré")
            log.add(activity.CLOSE, "2 programmes fermés", "Détail")
        self.assertEqual([e.title for e in activity.Activity(self.file).entries()], ["2 programmes fermés", "1 Go libéré"])

    def test_keeps_a_limit(self):
        log = activity.Activity(self.file)
        with mock.patch.object(activity, "LIMIT", 3), mock.patch("time.time", side_effect=range(5)):
            for i in range(5):
                log.add(activity.CLEAN, str(i))
        self.assertEqual([e.title for e in log.entries()], ["4", "3", "2"])

    def test_damaged_file_is_ignored(self):
        for content in ("{", "[1]", '{"a": 1}', '[{"kind": "clean"}]', "null"):
            self.file.write_text(content, encoding="utf-8")
            self.assertEqual(activity.Activity(self.file).entries(), [], content)

    def test_tidy_then_undo(self):
        source, target = self.dir / "a.txt", self.dir / "Cours" / "a.txt"
        source.write_text("x", encoding="utf-8")
        report = executor.execute([Action(Kind.MOVE, str(source), str(target))], title="Rangement", journal=True)
        self.assertTrue(report.journal)
        self.assertEqual(activity.undoable(), report.journal)
        self.assertEqual([(e.title, e.ref) for e in activity.Activity(self.file).entries()], [("1 fichier rangé", report.journal)])
        executor.undo_last()
        self.assertTrue(source.exists())
        self.assertEqual(activity.undoable(), "")
        self.assertEqual(activity.Activity(self.file).entries()[0].detail, "Annulé depuis")

    def test_unreadable_journal_is_skipped(self):
        self.journals.mkdir()
        (self.journals / "notes.json").write_text("[]", encoding="utf-8")
        (self.journals / "20261228-101500-000001.json").write_text("{", encoding="utf-8")
        (self.journals / "20261228-101500-000002.json").write_text(json.dumps([{}, {}]), encoding="utf-8")
        self.assertEqual([e.title for e in activity.Activity(self.file).entries()], ["2 fichiers rangés"])


if __name__ == "__main__":
    unittest.main()
