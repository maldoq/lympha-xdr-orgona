"""Règles de rangement modifiées depuis l'interface : traduction, vérification et enregistrement."""
import copy
import os
import re
import shutil
import sys
import tempfile
import time
import tomllib
import unittest
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from core import rules_editor as editor  # noqa: E402
from core.config import DEFAULT_CONFIG, load_config  # noqa: E402
from core.organizer import parse_rules, plan_organize, words_of  # noqa: E402
from core.utils import ConfigError, known_folders  # noqa: E402


class TranslationTest(unittest.TestCase):
    def test_pattern_round_trip(self):
        for mode, words, yes, no in (
            (editor.START, ["facture", "reçu"], "Facture-12", "ma facture"),
            (editor.CONTAINS, ["a+b", "c|d", "x\\y", "(1)"], "zz C|D zz", "cd"),
            (editor.END, ["_v2"], "plan_V2", "plan_v2 bis"),
        ):
            pattern = editor.build_pattern(mode, words)
            self.assertEqual(editor.read_pattern(pattern), (mode, words))
            self.assertTrue(re.match(pattern, yes))
            self.assertFalse(re.match(pattern, no))
        for pattern in (r"^PRO_(?P<org>[^_]+)_", r"(?i)^(?:a|b(c))", r"(?i)^(?:a.b)"):
            self.assertEqual(editor.read_pattern(pattern), (editor.CUSTOM, []))
        self.assertEqual(editor.read_pattern(None), (editor.ANY, []))

    def test_describe_pattern(self):
        self.assertEqual(editor.describe_pattern(r"^PRO_(?P<org>[^_]+)_(?P<titre>.+)$"), "PRO_[organisation]_[titre]")
        self.assertEqual(editor.describe_pattern(r"^\d+(?P<titre>.+)$"), "")

    def test_extensions(self):
        self.assertEqual(editor.split_extensions("*.PDF, docx;.txt  tar.gz pdf"), ["pdf", "docx", "txt", "gz"])

    def test_destination(self):
        for rule in load_config(DEFAULT_CONFIG)["organizer"]["rule"]:
            folder, tail = editor.split_destination(rule["destination"])
            self.assertEqual(editor.join_destination(folder, tail), rule["destination"])
            editor.check_rule(rule)
        self.assertEqual(editor.split_destination("{Pictures}\\{annee}"), ("{Pictures}", "{annee}"))
        path = known_folders()["Documents"] + "\\Dossier {1}"
        self.assertEqual(editor.to_template(path), "{Documents}\\Dossier {{1}}")
        self.assertEqual(editor.folder_path(editor.to_template(path)), path)
        self.assertEqual(editor.to_template(known_folders()["Documents"] + "-bis")[:6], "{Home}")

    def test_bad_rules_are_refused(self):
        good = {"name": "x", "extensions": ["pdf"], "destination": "{Documents}\\x"}
        editor.check_rule(good)
        model = {**good, "pattern": "^(?P<code>[A-Z]+)_", "destination": "{Documents}\\{code}"}
        for rule in ({**good, "name": " "}, {**good, "extensions": []}, {**good, "destination": ""},
                     {**good, "destination": "C:\\Windows\\Temp"}, {**good, "destination": "C:\\"},
                     {**good, "destination": "{Documents}\\{cours}"}, {**model, "map": {"code": {"a b": "x"}}},
                     {**model, "map": {"code": {"AB": "x?"}}}, {**model, "map": {"code": {"AB": "x", "ab": "y"}}}):
            with self.assertRaises(ConfigError, msg=rule):
                editor.check_rule(rule)

    def test_try_name_and_paused_rule(self):
        organizer = load_config(DEFAULT_CONFIG)["organizer"]
        downloads = organizer["source"][1]
        state, rule, target = editor.try_name(organizer, downloads, "photo.JPG")
        self.assertEqual((state, rule), ("move", "Images"))
        self.assertTrue(target.startswith(known_folders()["Pictures"]))
        self.assertEqual(editor.try_name(organizer, downloads, "a.tmp")[0], "ignored")
        self.assertEqual(editor.try_name(organizer, downloads, "a.xyz")[0], "none")
        self.assertEqual(editor.try_name(organizer, organizer["source"][2], "PRO.pdf")[0], "none")
        next(r for r in organizer["rule"] if r["name"] == "Images")["enabled"] = False
        self.assertEqual(editor.try_name(organizer, downloads, "photo.jpg")[0], "none")


class SaveTest(unittest.TestCase):
    def setUp(self):
        self.dir = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.dir, ignore_errors=True)
        self.path = self.dir / "rules.toml"
        shutil.copyfile(DEFAULT_CONFIG, self.path)
        for name, value in (("config_path", lambda: self.path), ("writable_config_path", lambda: self.path),
                            ("BACKUP_DIR", self.dir / "sauvegardes")):
            patch = mock.patch.object(editor, name, value)
            patch.start()
            self.addCleanup(patch.stop)

    def test_save_changes_only_the_organizer(self):
        before = self.path.read_bytes()
        original = load_config(self.path)["organizer"]
        draft = copy.deepcopy(original)
        draft["rule"].insert(0, {"name": 'Été "2026"\n', "pattern": editor.build_pattern("start", ["l'été\\"]),
                                 "destination": "{Documents}\\é", "enabled": False})
        draft["rule"][2]["map"]["cours"]["C++ é"] = "Programmation"
        draft["rule"][3]["map"]["org"] = {}
        editor.save_organizer(draft, original)
        after = load_config(self.path)
        self.assertEqual(after["organizer"], draft)
        self.assertEqual(after["cleaner"], tomllib.loads(before.decode())["cleaner"])
        marker = before.index(b"[organizer]")
        self.assertEqual(self.path.read_bytes()[:marker], before[:marker])
        self.assertEqual([p.read_bytes() for p in (self.dir / "sauvegardes").iterdir()], [before])

        text = self.path.read_text("utf-8")  # enregistrer deux fois n'empile rien
        editor.save_organizer(draft, draft)
        self.assertEqual(self.path.read_text("utf-8"), text)

    def test_sections_after_the_organizer_are_kept(self):
        text = "# tête\n[organizer]\nignore = []\n\n[[organizer.rule]]\nname = 'a'\n# note mémoire\n[memory]\nprotected = ['x']\n"
        new = editor.replace_organizer(text, {"ignore": ["b"]})
        self.assertIn("# note mémoire\n[memory]\nprotected = ['x']\n", new)
        self.assertEqual(tomllib.loads(new), {"organizer": {"ignore": ["b"]}, "memory": {"protected": ["x"]}})
        self.assertEqual(tomllib.loads(editor.replace_organizer("[memory]\n", {"ignore": []})),
                         {"memory": {}, "organizer": {"ignore": []}})

    def test_refuses_to_overwrite_an_external_change(self):
        original = load_config(self.path)["organizer"]
        self.path.write_text(self.path.read_text("utf-8").replace("min_age_minutes = 2", "min_age_minutes = 5"), "utf-8")
        before = self.path.read_bytes()
        with self.assertRaises(ConfigError):
            editor.save_organizer({**original, "ignore": []}, original)
        self.assertEqual(self.path.read_bytes(), before)

    def test_unusual_file_is_left_untouched(self):
        self.path.write_text("organizer.ignore = ['a']\n[memory]\nprotected = []\n", "utf-8")
        before = self.path.read_bytes()
        original = load_config(self.path)["organizer"]
        with self.assertRaises(ConfigError):
            editor.save_organizer({**original, "ignore": ["b"]}, original)
        self.assertEqual(self.path.read_bytes(), before)
        self.assertFalse((self.dir / "sauvegardes").exists())


class KeywordTest(unittest.TestCase):
    def setUp(self):
        self.dir = Path(tempfile.mkdtemp()).resolve()
        self.addCleanup(shutil.rmtree, self.dir, ignore_errors=True)
        # %TEMP% est sous AppData, refusé comme destination dans l'interface : on lève ce garde-fou pour le test.
        patch = mock.patch.object(editor, "is_system_folder", lambda _p: False)
        patch.start()
        self.addCleanup(patch.stop)
        self.inbox, self.ai, self.bde = (self.dir / n for n in ("entree", "Agents IA", "BDE"))
        for folder in (self.inbox, self.ai, self.bde):
            folder.mkdir()
        for name in ("Cahier_TP_Agents_IA_n8n.pdf", "agent-ia-suite.pdf", "evaluation_bde.pdf", "https.pdf",
                     "UNIV_M1S1_SecuCloud_TP_Agents.pdf"):
            (self.inbox / name).write_text("x")
        default = load_config(DEFAULT_CONFIG)["organizer"]
        self.organizer = {"ignore": [], "min_age_minutes": 0, "source": [{"name": "E", "path": str(self.inbox)}],
                          "rule": [default["rule"][1],
                                   {"name": "PDF", "extensions": ["pdf"], "destination": str(self.dir / "pdf")}]}

    def plan(self, organizer):
        return {Path(a.source).name: a for a in plan_organize({"organizer": organizer})}

    def test_words(self):
        self.assertEqual(words_of("Réseaux_TP3 n8n-Été"), ["reseaux"[:-1] + "x", "tp", "3", "n", "8", "n", "ete"])
        rule = parse_rules([{"keywords": ["tp", "agents IA"], "destination": "x"}])[0]
        for name, expected in (("Cahier_TP3", True), ("AGENT ia", True), ("http", False), ("agents de ia", False)):
            self.assertEqual(rule.match("", name, "") is not None, expected, name)
        with self.assertRaises(ConfigError):
            parse_rules([{"keywords": ["--"], "destination": "x"}])

    def test_no_delay_keeps_a_file_created_just_now(self):
        """L'horloge de Python retarde de quelques millisecondes sur la date des fichiers."""
        soon = time.time() + 5
        os.utime(self.inbox / "https.pdf", (soon, soon))
        self.assertIn("https.pdf", self.plan(self.organizer))
        self.assertNotIn("https.pdf", self.plan({**self.organizer, "min_age_minutes": 1}))

    def test_remember(self):
        plan = self.plan(self.organizer)
        chosen = [plan["Cahier_TP_Agents_IA_n8n.pdf"]]
        new = editor.remember(self.organizer, ["Agents IA"], str(self.ai), chosen)
        self.assertEqual([r["name"] for r in new["rule"]], ["Cours", "Agents IA", "PDF"])
        after = {n: Path(a.target).parent.name for n, a in self.plan(new).items()}
        self.assertEqual(after, {"Cahier_TP_Agents_IA_n8n.pdf": "Agents IA", "agent-ia-suite.pdf": "Agents IA",
                                 "evaluation_bde.pdf": "pdf", "https.pdf": "pdf",
                                 "UNIV_M1S1_SecuCloud_TP_Agents.pdf": "TP"})
        others = [a for a in plan.values() if a not in chosen]
        self.assertEqual([Path(a.source).name for a in editor.changes(self.organizer, new, others)],
                         ["agent-ia-suite.pdf"])
        # même dossier : la règle est complétée, sans doublon
        more = editor.remember(new, ["n8n", "agent ia"], str(self.ai), chosen)
        self.assertEqual([r.get("keywords") for r in more["rule"]], [None, ["Agents IA", "n8n"], None])
        # autre dossier pour un fichier déjà pris par une règle : la nouvelle passe devant
        moved = editor.remember(more, ["cahier"], str(self.bde), chosen)
        self.assertEqual(Path(self.plan(moved)["Cahier_TP_Agents_IA_n8n.pdf"].target).parent.name, "BDE")
        self.assertEqual(self.organizer["rule"][1]["name"], "PDF")  # les règles de départ ne sont pas modifiées

    def test_candidates_and_folders(self):
        self.assertEqual(editor.keyword_candidates(["Cahier_TP_de_Agents_2026 (1).pdf"]), ["Cahier", "TP", "Agents"])
        self.assertEqual(editor.keyword_candidates(["a_bde_x1.pdf", "note bde.pdf"])[0], "bde")
        (self.dir / "projet" / ".git").mkdir(parents=True)
        (self.dir / "BDE" / "Budget").mkdir()
        with mock.patch.object(editor, "known_folders", lambda: dict.fromkeys(
                ("Documents", "Pictures", "Videos", "Music", "Home"), str(self.dir))):
            folders = editor.list_folders({"rule": []})
        names = [Path(f).name for f in folders]
        self.assertIn("Budget", names)
        self.assertNotIn("projet", names)
        self.assertEqual(Path(editor.rank_folders(["evaluation_bde.pdf"], folders)[0]).name, "BDE")


if __name__ == "__main__":
    unittest.main()
