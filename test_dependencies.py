import io
import json
import tempfile
import unittest
from pathlib import Path
from dependency_checks import inventory, audit, query_osv

class DependencyTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
    def write(self, name, data):
        (self.root/name).write_text(data)
    def test_pins(self):
        self.write('requirements.txt','Foo_Bar==1.2\nfoo-bar==1.2\n')
        p,i = inventory(self.root)
        self.assertEqual(len(p),1)
        self.assertEqual(p[0]['name'],'foo-bar')
        self.assertFalse(i)
    def test_unpinned(self):
        self.write('requirements.txt','foo>=1\n-r other.txt\n')
        self.assertEqual(len(inventory(self.root)[1]),2)
    def test_npm(self):
        self.write('package.json',json.dumps({'dependencies':{'@scope/pkg':'1.2.3','other':'^2.0'}}))
        p,i=inventory(self.root)
        self.assertEqual(p[0]['name'],'@scope/pkg')
        self.assertEqual(len(i),1)
    def test_lock(self):
        self.write('package-lock.json',json.dumps({'lockfileVersion':3,'packages':{'':{},'node_modules/a':{'version':'1.0'},'node_modules/a/node_modules/b':{'version':'2.0'}}}))
        self.assertEqual(len(inventory(self.root)[0]),2)
    def test_bad_json(self):
        self.write('package.json','{')
        self.assertTrue(inventory(self.root)[1])
    def test_offline(self):
        self.write('requirements.txt','foo==1.0')
        r=audit(self.root,query=lambda p:self.fail('network'))
        self.assertEqual(r['packages'][0]['status'],'not_checked')
        self.assertFalse(r['complete'])
    def test_vulnerable(self):
        self.write('requirements.txt','foo==1.0')
        r=audit(self.root,True,query=lambda p:['TEST-1'])
        self.assertTrue(r['complete'])
        self.assertEqual(r['packages'][0]['status'],'vulnerable')
    def test_error(self):
        self.write('requirements.txt','foo==1.0')
        def fail(p): raise OSError()
        self.assertFalse(audit(self.root,True,query=fail)['complete'])
    def test_limit(self):
        self.write('requirements.txt','foo==1.0\nbar==2.0')
        r=audit(self.root,True,1,query=lambda p:[])
        self.assertFalse(r['complete'])
        self.assertEqual(r['packages'][1]['status'],'not_checked')
    def test_payload_and_pagination(self):
        calls=[]
        def fake(req,timeout):
            calls.append(json.loads(req.data))
            return io.BytesIO(json.dumps({'vulns':[{'id':'TEST-1'}], **({'next_page_token':'next'} if len(calls)==1 else {})}).encode())
        self.assertEqual(query_osv({'ecosystem':'PyPI','name':'foo','version':'1.0','sources':['private']},fake),['TEST-1'])
        self.assertEqual(calls[0],{'package':{'ecosystem':'PyPI','name':'foo'},'version':'1.0'})
        self.assertEqual(calls[1]['page_token'],'next')
    def test_invalid_response(self):
        with self.assertRaises(ValueError):
            query_osv({'ecosystem':'PyPI','name':'foo','version':'1'},lambda *a,**k:io.BytesIO(b'[]'))
