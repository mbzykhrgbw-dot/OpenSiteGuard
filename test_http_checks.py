import unittest
from http_checks import check_headers
from opensiteguard import scan_url, FetchResult

class HeaderTests(unittest.TestCase):
    def rules(self, headers, url='https://example.test'):
        return {x['rule'] for x in check_headers(url, headers)}
    def test_empty(self):
        self.assertIn('csp-missing', self.rules({}))
        self.assertIn('hsts-missing-or-invalid', self.rules({}))
    def test_secure(self):
        self.assertEqual(self.rules({'Content-Security-Policy': "default-src 'self'; frame-ancestors 'none'", 'Strict-Transport-Security':'max-age=31536000', 'X-Content-Type-Options':'nosniff', 'Referrer-Policy':'no-referrer', 'Permissions-Policy':'camera=()'}), set())
    def test_http(self):
        self.assertIn('http-without-tls', self.rules({}, 'http://example.test'))
    def test_hsts_invalid(self):
        for v in ('max-age=0','max-age=abc','max-age=-1','max-age=1; max-age=2'):
            self.assertIn('hsts-missing-or-invalid', self.rules({'Strict-Transport-Security':v}))
    def test_report_only(self):
        self.assertIn('csp-missing', self.rules({'Content-Security-Policy-Report-Only':"default-src 'self'"}))
    def test_frame(self):
        self.assertNotIn('framing-protection-missing', self.rules({'X-Frame-Options':'sameorigin'}))
        self.assertIn('framing-protection-missing', self.rules({'X-Frame-Options':'ALLOWALL'}))
    def test_disclosure(self):
        self.assertNotIn('secret-version', str(check_headers('https://example.test', {'Server':'secret-version'})))
    def test_integration(self):
        r = scan_url('https://example.test', True, fetcher=lambda u: FetchResult('<script src="/a.js"></script>', {}))
        self.assertTrue(r['headers_checked'])
        self.assertEqual(r['requests'], 2)
        self.assertEqual(len(r['header_findings']), len(check_headers('https://example.test', {})))
    def test_unavailable(self):
        self.assertFalse(scan_url('https://example.test', True, fetcher=lambda u: '')['headers_checked'])
