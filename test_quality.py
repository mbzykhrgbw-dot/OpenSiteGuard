import io
import tempfile
import unittest
from pathlib import Path
from threading import Event
from opensiteguard import scan, scan_url
from dependency_checks import inventory, audit, query_osv

class QualityTests(unittest.TestCase):
    def test_redact_paths(self):
        with tempfile.TemporaryDirectory() as d:
            (Path(d)/'private-name.js').write_text('//# sourceMappingURL=x')
            result = scan(Path(d), redact_paths=True)
            self.assertEqual(len(result), 1)
            self.assertNotIn('private-name', str(result))
    def test_line_numbers(self):
        with tempfile.TemporaryDirectory() as d:
            (Path(d)/'a.js').write_bytes(b'hello\r\n//# sourceMappingURL=x\r')
            self.assertEqual(scan(Path(d))[0]['line'], 2)
    def test_invalid_budget(self):
        with self.assertRaises(ValueError): scan(Path('.'), max_bytes=-1)
    def test_invalid_body(self):
        self.assertTrue(scan_url('https://example.test', True, fetcher=lambda u: None)['errors'])
    def test_missing_inventory(self):
        with tempfile.TemporaryDirectory() as d:
            with self.assertRaises(ValueError): inventory(Path(d)/'missing')
    def test_cancel_empty_inventory(self):
        e = Event(); e.set()
        with tempfile.TemporaryDirectory() as d:
            with self.assertRaises(ValueError): audit(Path(d), cancel=e)
    def test_invalid_advisory(self):
        with self.assertRaises(ValueError): query_osv({'ecosystem':'PyPI','name':'demo','version':'1'}, lambda *a,**k:io.BytesIO(b'{"vulns":[null]}'))
    def test_invalid_page(self):
        with self.assertRaises(ValueError): query_osv({'ecosystem':'PyPI','name':'demo','version':'1'}, lambda *a,**k:io.BytesIO(b'{"next_page_token":"x"}'))
