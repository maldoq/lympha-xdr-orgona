"""Tests du moteur de mise à jour : python -m unittest discover tests"""
import io
import json
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

ROOT = Path(__file__).resolve().parent.parent
sys.path[:0] = [str(ROOT), str(ROOT / "tools")]
import release as release_tool  # noqa: E402
from core import update_config, updater  # noqa: E402

KEY, OTHER = Ed25519PrivateKey.generate(), Ed25519PrivateKey.generate()


class UpdaterTest(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.dir = Path(tmp.name)
        self.web, self.releases = {}, []
        for p in (mock.patch.object(update_config, "PUBLIC_KEYS", (release_tool.public_key_b64(KEY),)),
                  mock.patch.object(updater, "TAG", "v0.10.0-beta"),
                  mock.patch.object(updater, "_open", lambda url, accept="": io.BytesIO(
                      json.dumps(self.releases).encode() if url == update_config.API_URL else self.web[url]))):
            p.start()
            self.addCleanup(p.stop)

    def add(self, tag, key=KEY, signed_tag=None, content=b"exe" * 1000, draft=False):
        exe = self.dir / updater.EXE_NAME
        exe.write_bytes(content)
        files = [exe, *release_tool.sign_release(exe, signed_tag or tag, key)]
        for f in files:
            self.web[f"https://x/{tag}/{f.name}"] = f.read_bytes()
        self.releases.append({"tag_name": tag, "draft": draft, "body": "notes", "assets": [
            {"name": f.name, "browser_download_url": f"https://x/{tag}/{f.name}"} for f in files]})

    def test_version_order(self):
        tags = ["v0.9.1-beta", "v0.10.0-beta", "v0.10.0-beta.2", "v0.10.0", "v0.10.1-beta", "v1.0.0"]
        self.assertEqual(tags, sorted(reversed(tags), key=updater.parse_version))
        self.assertIsNone(updater.parse_version("nightly"))

    def test_picks_newest_and_downloads(self):
        self.add("v0.10.1-beta"), self.add("v0.11.0-beta"), self.add("v0.9.0-beta"), self.add("v0.12.0-beta", draft=True)
        update = updater.check()
        self.assertEqual(update.tag, "v0.11.0-beta")
        path = updater.download(update, self.dir / "App.exe")
        self.assertEqual(path.read_bytes(), b"exe" * 1000)

    def test_up_to_date(self):
        self.add("v0.10.0-beta"), self.add("v0.9.1-beta")
        self.assertIsNone(updater.check())

    def test_stable_ignores_beta(self):
        self.add("v1.1.0-beta")
        with mock.patch.object(updater, "TAG", "v1.0.0"):
            self.assertIsNone(updater.check())

    def test_refuses_wrong_key(self):
        self.add("v0.11.0-beta", key=OTHER)
        self.assertRaisesRegex(updater.UpdateError, "pas signée", updater.check)

    def test_refuses_old_version_under_new_tag(self):
        self.add("v0.11.0-beta", signed_tag="v0.9.0-beta")
        self.assertRaisesRegex(updater.UpdateError, "ne correspond pas", updater.check)

    def test_refuses_edited_manifest(self):
        self.add("v0.11.0-beta")
        self.web["https://x/v0.11.0-beta/update.json"] += b" "
        self.assertRaisesRegex(updater.UpdateError, "pas signée", updater.check)

    def test_refuses_and_deletes_modified_exe(self):
        self.add("v0.11.0-beta")
        update = updater.check()
        for bad in (b"bad" * 1000, b"exe" * 1001, b"exe" * 10):
            self.web[update.url] = bad
            with self.assertRaisesRegex(updater.UpdateError, "ne correspond pas"):
                updater.download(update, self.dir / "App.exe")
            self.assertFalse((self.dir / "App.new.exe").exists())

    def test_disabled_without_key(self):
        with mock.patch.object(update_config, "PUBLIC_KEYS", ()):
            self.assertRaisesRegex(updater.UpdateError, "désactivées", updater.check)


class SecurityTest(unittest.TestCase):
    def test_https_only(self):
        self.assertRaisesRegex(updater.UpdateError, "non sécurisée", updater._open, "http://example.com/x")


if __name__ == "__main__":
    unittest.main()
