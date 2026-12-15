"""Lecture de la cible des raccourcis .lnk du dossier Démarrage."""
import struct
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from core.startup import lnk_target  # noqa: E402


def make_lnk(base: str, suffix: str, wide: bool) -> bytes:
    header = struct.pack("<I", 0x4C) + bytes(16) + struct.pack("<I", 0x2) + bytes(0x4C - 24)
    size = 0x24 if wide else 0x1C
    ansi = [s.encode("mbcs", "replace") + b"\0" for s in (base, suffix)]
    uni = [s.encode("utf-16-le") + b"\0\0" for s in (base, suffix)] if wide else []
    offsets, pos = [], size
    for part in ansi + uni:
        offsets.append(pos)
        pos += len(part)
    info = struct.pack("<7I", pos, size, 1, 0, offsets[0], 0, offsets[1])
    if wide:
        info += struct.pack("<2I", offsets[2], offsets[3])
    return header + info + b"".join(ansi + uni)


class LnkTest(unittest.TestCase):
    def test_base_and_suffix_are_joined(self):
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "a.lnk"
            for wide in (False, True):
                for base, suffix in (("C:\\Users\\", "x\\Temp\\a.exe"), ("C:\\Apps\\a.exe", "")):
                    path.write_bytes(make_lnk(base, suffix, wide))
                    self.assertEqual(lnk_target(str(path)), base + suffix)

    def test_garbage(self):
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "a.lnk"
            path.write_bytes(b"MZ" * 100)
            self.assertEqual(lnk_target(str(path)), "")


if __name__ == "__main__":
    unittest.main()
