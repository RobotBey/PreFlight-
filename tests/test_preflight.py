"""python -m unittest discover tests"""
import os
import subprocess
import sys
import tempfile
import unittest
from unittest import mock
import zipfile

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "skills", "preflight", "scripts"))
import preflight  # noqa: E402


class PreflightTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory()
        cls.demo = os.path.join(cls.tmp.name, "demo")
        subprocess.run([sys.executable, os.path.join(ROOT, "demo", "demo_olustur.py"), cls.demo], check=True, capture_output=True)
        cls.findings, _ = preflight.scan(cls.demo)

    @classmethod
    def tearDownClass(cls):
        cls.tmp.cleanup()

    def titles(self):
        return " | ".join(f["title"] for f in self.findings)

    def test_demo_problems_are_found(self):
        for expected in ("Anthropic", "AWS", "Hassas dosya yayın klasöründe", "XSS", "SQL", "Kabuk", "Zayıf özet", "CSP", "root", "Hata ayıklama"):
            self.assertIn(expected, self.titles())
        self.assertEqual(preflight.score(self.findings)[1], "F")

    def test_clean_project(self):
        with tempfile.TemporaryDirectory() as folder:
            with open(os.path.join(folder, "a.js"), "w", encoding="utf-8") as handle:
                handle.write('el.autocomplete = "current-password";\nel.innerHTML = "";\nconst k = process.env.API_KEY;\n')
            self.assertEqual(preflight.scan(folder)[0], [])

    def test_clean_package_and_zip_scan(self):
        target = os.path.join(self.tmp.name, "temiz.zip")
        preflight.package(self.demo, target, self.findings)
        with zipfile.ZipFile(target) as archive:
            self.assertNotIn("public/.env", archive.namelist())
            self.assertNotIn("public/app.js", archive.namelist())
        self.assertNotIn("Gizli bilgi", {f["category"] for f in preflight.scan(target)[0]})

    def test_history_output_is_parsed(self):
        log = "commit abc123\n+++ b/eski.py\n+KEY = \"" + "AK" + "IA" + "Q" * 16 + "\"\n"
        done = subprocess.CompletedProcess([], 0, stdout=log)
        with mock.patch.object(preflight.shutil, "which", return_value="git"), mock.patch.object(preflight.subprocess, "run", return_value=done):
            found = preflight.scan_history(".")
        self.assertEqual([(f["file"], f["category"]) for f in found], [("eski.py", "Git geçmişi")])

    def test_report_has_no_secret_values(self):
        total, grade = preflight.score(self.findings)
        page = preflight.report_html(self.findings, total, grade, 6, "demo")
        self.assertNotIn("z" * 32, page)
        self.assertNotIn("Q" * 16, page)


if __name__ == "__main__":
    unittest.main()
