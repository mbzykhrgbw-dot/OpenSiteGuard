import tempfile
import unittest
from pathlib import Path
from opensiteguard import scan

class ScanTests(unittest.TestCase):
    def test_clean(self):
        with tempfile.TemporaryDirectory() as d:
            p = Path(d)
            (p/'index.html').write_text('<h1>Hello</h1>')
            self.assertEqual(scan(p), [])
    def test_credential_redacted(self):
        with tempfile.TemporaryDirectory() as d:
            p = Path(d)
            (p/'app.js').write_text('api_key = "fake-test-secret-123"')
            result = scan(p)
            self.assertEqual(result[0]['rule'], 'possible-credential')
            self.assertNotIn('fake-test-secret', str(result))
    def test_map(self):
        with tempfile.TemporaryDirectory() as d:
            p = Path(d)
            (p/'app.js.map').write_text('{}')
            self.assertEqual(len(scan(p)), 1)
    def test_env(self):
        with tempfile.TemporaryDirectory() as d:
            p = Path(d)
            (p/'.env').write_text('SECRET=example')
            self.assertEqual(len(scan(p)), 1)
    def test_reference(self):
        with tempfile.TemporaryDirectory() as d:
            p = Path(d)
            (p/'app.js').write_text('//# sourceMappingURL=app.js.map')
            self.assertEqual(scan(p)[0]['rule'], 'source-map-reference')
