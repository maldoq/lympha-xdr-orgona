"""Notes de version : toujours à jour et bien formées."""
import re
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from core import updater  # noqa: E402
from core.changelog import KINDS, RELEASES  # noqa: E402
from core.version import VERSION  # noqa: E402


class ChangelogTest(unittest.TestCase):
    def test_current_version_has_notes(self):
        self.assertEqual(RELEASES[0].version, VERSION)

    def test_order(self):
        keys = [updater.parse_version(f"v{r.version}") for r in RELEASES]
        self.assertNotIn(None, keys)
        self.assertEqual(keys, sorted(set(keys), reverse=True))
        self.assertEqual([r.published for r in RELEASES], sorted((r.published for r in RELEASES), reverse=True))

    def test_content(self):
        for release in RELEASES:
            self.assertRegex(release.date, re.compile(r"^\d\d/\d\d/\d{4}$"))
            self.assertTrue(release.sections)
            for name, changes in release.sections:
                self.assertTrue(name and changes, release.version)
                for kind, text in changes:
                    self.assertIn(kind, KINDS)
                    self.assertTrue(text.endswith("."), text)


if __name__ == "__main__":
    unittest.main()
