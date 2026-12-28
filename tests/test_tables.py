"""Tableaux qui s'actualisent : la position de lecture ne doit pas bouger."""
import os
import sys
import unittest
from pathlib import Path

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
from PySide6.QtWidgets import QApplication

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from gui.common import Item, keep_position, make_table  # noqa: E402


class KeepPositionTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.app = QApplication.instance() or QApplication([])

    def setUp(self):
        self.table = make_table(["Nom"])
        self.table.resize(300, 300)
        self.table.show()
        self.fill(60)
        self.app.processEvents()

    def tearDown(self):
        self.table.close()

    def fill(self, count, selected=None):
        t = self.table
        t.setSortingEnabled(False)
        t.setRowCount(0)
        t.setRowCount(count)
        for i in range(count):
            t.setItem(i, 0, Item(f"{i:03}"))
        t.setSortingEnabled(True)
        if selected is not None:
            t.selectRow(selected)

    def test_scrolling_away_from_the_selected_row(self):
        bar = self.table.verticalScrollBar()
        self.table.selectRow(0)
        bar.setValue(900)
        for count in (60, 58, 61):
            with keep_position(self.table):
                self.fill(count, selected=0)
            self.app.processEvents()
            self.assertEqual(bar.value(), 900)

    def test_shorter_list_and_error(self):
        bar = self.table.verticalScrollBar()
        bar.setValue(bar.maximum())
        with keep_position(self.table):
            self.fill(20)
        self.assertEqual(bar.value(), bar.maximum())
        with self.assertRaises(ValueError), keep_position(self.table):
            raise ValueError
        self.assertTrue(self.table.updatesEnabled())


if __name__ == "__main__":
    unittest.main()
