"""Reprise des préférences après un changement de nom."""
import sys
import unittest
from pathlib import Path
from unittest import mock

from PySide6.QtCore import QCoreApplication, QSettings

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from gui import app  # noqa: E402

NEW, OLD, OLDEST = ("LymphaTest", "Nouveau"), ("LymphaTest", "Ancien"), ("LymphaTest", "Origine")


class SettingsTest(unittest.TestCase):
    def setUp(self):
        previous = QCoreApplication.organizationName(), QCoreApplication.applicationName()
        QCoreApplication.setOrganizationName(NEW[0])
        QCoreApplication.setApplicationName(NEW[1])
        self.addCleanup(QCoreApplication.setOrganizationName, previous[0])
        self.addCleanup(QCoreApplication.setApplicationName, previous[1])
        for names in (NEW, OLD, OLDEST):
            QSettings(*names).clear()
            self.addCleanup(QSettings(*names).clear)
        patch = mock.patch.object(app, "OLD_SETTINGS", (OLD, OLDEST))
        patch.start()
        self.addCleanup(patch.stop)

    def test_most_recent_settings_are_copied_once(self):
        QSettings(*OLDEST).setValue("theme", "light")
        old = QSettings(*OLD)
        values = {"theme": "dark", "update/auto": "false", "cleaner/age_hours/Captures d'écran": "24",
                  "threats/trusted": ["a|1", "b|2"]}
        for key, value in values.items():
            old.setValue(key, value)
        old.sync()
        app._migrate_settings()
        self.assertEqual({k: QSettings().value(k) for k in values}, values)
        self.assertEqual(len(QSettings(*OLD).allKeys()), len(values))  # original conservé

        QSettings().setValue("theme", "light")
        app._migrate_settings()
        self.assertEqual(QSettings().value("theme"), "light")  # jamais réécrit ensuite


if __name__ == "__main__":
    unittest.main()
