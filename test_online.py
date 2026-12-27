import unittest
from opensiteguard import scan_url, origin

class OnlineTests(unittest.TestCase):
    def test_authorization(self):
        with self.assertRaises(ValueError):
            scan_url('https://example.test')
    def test_scope_and_redaction(self):
        calls = []
        def fetch(url):
            calls.append(url)
            return '<script src="/app.js?token=hidden"></script><script src="https://other.test/x.js"></script>' if len(calls)==1 else 'password = "fake-secret-12345"'
        r = scan_url('https://example.test', True, fetcher=fetch)
        self.assertEqual(len(calls), 2)
        self.assertEqual(len(r['findings']), 1)
        self.assertNotIn('hidden', str(r))
        self.assertNotIn('fake-secret', str(r))
    def test_limit(self):
        r = scan_url('https://example.test', True, 1, lambda u: '<script src="/a.js"></script>')
        self.assertTrue(r['truncated'])
    def test_error(self):
        def fail(u): raise OSError('secret')
        r = scan_url('https://example.test', True, fetcher=fail)
        self.assertEqual(len(r['errors']), 1)
        self.assertNotIn('secret', str(r))
    def test_invalid_url(self):
        for u in ['file:///tmp/x', 'https://user:pass@example.test']:
            with self.assertRaises(ValueError): origin(u)
    def test_css_and_duplicate(self):
        r = scan_url('https://example.test', True, fetcher=lambda u: '<link rel="stylesheet" href="/a.css"><link rel="stylesheet" href="/a.css">')
        self.assertEqual(r['requests'], 2)
