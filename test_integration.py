import io
import tempfile
import threading
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from opensiteguard import scan_url, origin
from dependency_checks import query_osv
from desktop import run_scan

class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args): pass
    def do_GET(self):
        if self.path == '/redirect':
            self.send_response(302); self.send_header('Location','/asset.js'); self.end_headers(); return
        self.send_response(200); self.end_headers()
        self.wfile.write(b'<script src="/asset.js"></script>' if self.path == '/' else b'//# sourceMappingURL=private.map')

class IntegrationTests(unittest.TestCase):
    def setUp(self):
        self.server = ThreadingHTTPServer(('127.0.0.1',0),Handler)
        self.thread = threading.Thread(target=self.server.serve_forever,daemon=True); self.thread.start()
        self.url = f'http://127.0.0.1:{self.server.server_port}'
    def tearDown(self):
        self.server.shutdown(); self.server.server_close(); self.thread.join()
    def test_real_http(self):
        report = scan_url(self.url+'/',True)
        self.assertEqual(report['requests'],2); self.assertTrue(report['headers_checked']); self.assertTrue(report['findings']); self.assertFalse(report['errors'])
    def test_real_redirect(self):
        report = scan_url(self.url+'/redirect',True)
        self.assertEqual(report['requests'],1); self.assertTrue(report['errors'])
    def test_port_zero(self):
        with self.assertRaises(ValueError): origin('http://localhost:0')
    def test_repeated_osv_token(self):
        with self.assertRaisesRegex(ValueError,'Repeated'):
            query_osv({'ecosystem':'PyPI','name':'demo','version':'1'},lambda *a,**k:io.BytesIO(b'{"vulns":[],"next_page_token":"repeat"}'))
    def test_desktop_redaction(self):
        with tempfile.TemporaryDirectory() as d:
            (Path(d)/'private.js').write_text('//# sourceMappingURL=x')
            self.assertNotIn('private.js',str(run_scan('Local files',d,redact_paths=True)))
