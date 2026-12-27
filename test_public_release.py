import tempfile
import threading
import unittest
from pathlib import Path
from opensiteguard import origin, scan_url
from ci_scan import run

class PublicReleaseTests(unittest.TestCase):
    def test_empty_userinfo(self):
        for url in ('https://@example.test', 'https://:@example.test'):
            with self.assertRaises(ValueError): origin(url)
    def test_invalid_deadline(self):
        with self.assertRaises(ValueError): scan_url('https://example.test', True, max_seconds=-1)
    def test_cancelled(self):
        event = threading.Event(); event.set()
        report = scan_url('https://example.test', True, cancel=event)
        self.assertTrue(report['errors'])
        self.assertEqual(report['requests'], 0)
    def test_ci_redaction(self):
        with tempfile.TemporaryDirectory() as d:
            root = Path(d)/'site'; root.mkdir()
            (root/'private.js').write_text('//# sourceMappingURL=x')
            out = Path(d)/'report'
            self.assertEqual(run(root,out,redact_paths=True),1)
            self.assertNotIn('private.js',(out/'exposures.json').read_text())
