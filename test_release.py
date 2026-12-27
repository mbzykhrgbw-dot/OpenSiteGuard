import subprocess
import sys
import unittest
from pathlib import Path
from html_report import render

ROOT = Path(__file__).resolve().parent

class ReleaseTests(unittest.TestCase):
    def test_version(self):
        result = subprocess.run([sys.executable, str(ROOT / 'opensiteguard.py'), '--version'], capture_output=True, text=True, check=True)
        self.assertEqual(result.stdout.strip(), 'OpenSiteGuard 1.2.0')
    def test_report_version(self):
        self.assertIn('v1.2.0', render([]))
    def test_release_documents(self):
        for name in ('LICENSE', 'README.md', 'SECURITY.md', 'CONTRIBUTING.md', 'CHANGELOG.md', 'CODE_OF_CONDUCT.md', 'RELEASING.md', '.gitignore'):
            self.assertTrue((ROOT / name).stat().st_size)
    def test_license(self):
        self.assertIn('Permission is hereby granted, free of charge', (ROOT / 'LICENSE').read_text())
