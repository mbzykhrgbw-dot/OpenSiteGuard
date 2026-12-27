import io
import tempfile
import unittest
from pathlib import Path
from threading import Event
from dependency_checks import audit, query_osv
from opensiteguard import scan, scan_url
from http_checks import check_headers

class SecurityPatchTests(unittest.TestCase):
    def test_bad_osv(self):
        for raw in (b'{"error":"bad"}', b'{"vulns":null}', b'{"next_page_token":42}'):
            with self.assertRaises(ValueError):
                query_osv({'ecosystem':'PyPI','name':'demo','version':'1'},lambda *a,**k:io.BytesIO(raw))
    def test_empty_osv_valid(self):
        self.assertEqual(query_osv({'ecosystem':'PyPI','name':'demo','version':'1'},lambda *a,**k:io.BytesIO(b'{}')),[])
    def test_empty_inventory(self):
        with tempfile.TemporaryDirectory() as d:
            self.assertFalse(audit(Path(d),True)['complete'])
    def test_private_url(self):
        r=scan_url('https://example.test/private-id?secret=hidden',True,fetcher=lambda u:'//# sourceMappingURL=x')
        self.assertNotIn('private-id',str(r)); self.assertNotIn('hidden',str(r))
    def test_file_budget(self):
        with tempfile.TemporaryDirectory() as d:
            (Path(d)/'a.js').touch()
            with self.assertRaises(ValueError): scan(Path(d),max_files=1)
    def test_byte_budget(self):
        with tempfile.TemporaryDirectory() as d:
            (Path(d)/'a.js').write_text('abc')
            with self.assertRaises(ValueError): scan(Path(d),max_bytes=2)
    def test_cancel(self):
        e=Event(); e.set()
        with tempfile.TemporaryDirectory() as d:
            with self.assertRaises(ValueError): scan(Path(d),cancel=e)
        self.assertTrue(scan_url('https://example.test',True,cancel=e)['truncated'])
    def test_headers(self):
        r=check_headers('https://example.test',{'Content-Security-Policy':"script-src *; frame-ancestors *",'Referrer-Policy':'nonsense'})
        self.assertTrue({'csp-permissive','framing-protection-missing','referrer-policy-review'} <= {x['rule'] for x in r})
    def test_deadline(self):
        self.assertTrue(scan_url('https://example.test',True,max_seconds=0)['truncated'])
    def test_action_pins(self):
        import re
        for path in ('.github/workflows/tests.yml','examples/security-scan.yml'):
            for ref in re.findall(r'uses: actions/[^@]+@(\S+)',Path(path).read_text()):
                self.assertRegex(ref,r'^[0-9a-f]{40}$')
