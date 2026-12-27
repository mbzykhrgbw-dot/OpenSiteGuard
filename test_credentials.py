import unittest
import tempfile
from pathlib import Path
from credential_checks import detect
from opensiteguard import scan, scan_url

class CredentialTests(unittest.TestCase):
    def test_github(self): self.assertEqual(detect('ghp_'+'aB'*18), ['github-token'])
    def test_github_fine_grained(self): self.assertIn('github-token', detect('github_pat_'+'aB_'*25))
    def test_stripe(self):
        for prefix in ('sk_live_', 'rk_test_'):
            self.assertIn('stripe-secret', detect(prefix+'aB'*12))
        self.assertEqual(detect('pk_live_'+'aB'*12), [])
    def test_aws(self): self.assertEqual(detect('AKIA'+'AB12'*4), ['aws-access-key-id'])
    def test_google(self): self.assertIn('google-api-key', detect('AIza'+'a'*35))
    def test_openai(self): self.assertIn('openai-possible-key', detect('sk-proj-'+'aB'*20))
    def test_slack(self): self.assertIn('slack-token', detect('xoxb-'+'12-ab-'*4+'xyz'))
    def test_jwt(self): self.assertIn('jwt-token', detect('eyJabc.abc123.signature'))
    def test_database(self): self.assertIn('database-credentials', detect('postgresql://user:dummy@localhost/db'))
    def test_private_key(self): self.assertIn('possible-private-key', detect('-----BEGIN ENCRYPTED PRIVATE KEY-----'))
    def test_placeholders(self):
        for value in ('your_api_key_here','${SECRET_VALUE}','process.env.API_KEY','aaaaaaaaaaaaaa'):
            self.assertEqual(detect('api_key = "'+value+'"'), [])
    def test_json(self): self.assertIn('possible-credential', detect('{"password": "synthetic-secret-123"}'))
    def test_dedup(self): self.assertEqual(detect('api_key="ghp_'+'aB'*18+'"'), ['github-token'])
    def test_env(self):
        with tempfile.TemporaryDirectory() as d:
            p=Path(d); (p/'.env').write_text('PASSWORD=synthetic-secret-123')
            r=scan(p); self.assertIn('possible-credential', str(r)); self.assertNotIn('synthetic-secret',str(r))
    def test_online_redaction(self):
        token='ghp_'+'aB'*18
        r=scan_url('https://example.test',True,fetcher=lambda u:token)
        self.assertIn('github-token',str(r)); self.assertNotIn(token,str(r))
    def test_multiple(self): self.assertEqual(set(detect('AKIA'+'AB12'*4+' ghp_'+'aB'*18)), {'aws-access-key-id','github-token'})
    def test_short(self): self.assertEqual(detect('ghp_short'), [])
