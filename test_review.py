import unittest
import tempfile
from pathlib import Path
from unittest.mock import patch
from opensiteguard import scan, scan_url, origin
from dependency_checks import inventory
from html_report import render, SCRIPT
import hashlib, base64

class ReviewTests(unittest.TestCase):
    def test_boolean_rel(self):
        self.assertEqual(scan_url('https://example.test', True, fetcher=lambda u:'<link rel href="/x">')['requests'],1)
    def test_bad_urls(self):
        for url in ('https://example.test/\nabc','https://example.test/\\abc',' https://example.test'):
            with self.assertRaises(ValueError): origin(url)
    def test_duplicate_assets(self):
        r=scan_url('https://example.test',True,fetcher=lambda u:'<script src="/a.js"></script>'*1000)
        self.assertEqual(r['requests'],2)
    def test_oversized(self):
        with tempfile.TemporaryDirectory() as d:
            p=Path(d); (p/'big.js').write_bytes(b'x'*5_000_001)
            with self.assertRaises(ValueError): scan(p)
    def test_excluded_directory(self):
        with tempfile.TemporaryDirectory() as d:
            p=Path(d); (p/'node_modules').mkdir(); (p/'node_modules'/'x.map').touch()
            self.assertEqual(scan(p),[])
    def test_symlink_directory(self):
        with tempfile.TemporaryDirectory() as d, tempfile.TemporaryDirectory() as outside:
            p=Path(d); (Path(outside)/'x.map').touch(); (p/'link').symlink_to(outside,target_is_directory=True)
            self.assertEqual(scan(p),[])
    def test_uppercase_map(self):
        with tempfile.TemporaryDirectory() as d:
            p=Path(d); (p/'x.MAP').touch(); self.assertEqual(len(scan(p)),1)
    def test_manifest_size(self):
        with tempfile.TemporaryDirectory() as d:
            p=Path(d); (p/'requirements.txt').write_bytes(b'x'*5_000_001)
            self.assertTrue(inventory(p)[1])
    def test_script_hash(self):
        page=render([]); digest=base64.b64encode(hashlib.sha256(SCRIPT.encode()).digest()).decode()
        self.assertIn('script-src \'sha256-'+digest, page)
        self.assertNotIn("script-src 'unsafe-inline'",page)
    def test_missing_root(self):
        with tempfile.TemporaryDirectory() as d:
            with self.assertRaises(ValueError): scan(Path(d)/'missing')
