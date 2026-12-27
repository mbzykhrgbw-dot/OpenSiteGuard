import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch
from ci_scan import run

class CITests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)/'site'
        self.root.mkdir()
        self.out = Path(self.tmp.name)/'reports'
    def test_clean(self):
        self.assertEqual(run(self.root,self.out),0)
        self.assertEqual(len(list(self.out.iterdir())),5)
    def test_finding(self):
        (self.root/'app.js').write_text('//# sourceMappingURL=app.js.map')
        self.assertEqual(run(self.root,self.out),1)
    def test_incomplete(self):
        (self.root/'requirements.txt').write_text('requests>=2')
        self.assertEqual(run(self.root,self.out),2)
    def test_inside(self):
        with self.assertRaises(ValueError): run(self.root,self.root/'reports')
    def test_existing(self):
        self.out.mkdir()
        with self.assertRaises(FileExistsError): run(self.root,self.out)
    def test_offline_summary(self):
        run(self.root,self.out)
        self.assertFalse(json.loads((self.out/'summary.json').read_text())['dependency_check_complete'])
    @patch('ci_scan.audit', return_value={'packages':[{'status':'vulnerable','ecosystem':'npm','name':'demo','version':'1','advisory_ids':['CVE-TEST']}], 'issues':[], 'complete':True})
    def test_vulnerable(self, audit):
        self.assertEqual(run(self.root,self.out,True),1)
    @patch('ci_scan.audit', return_value={'packages':[], 'issues':[], 'complete':False})
    def test_online_incomplete(self, audit):
        self.assertEqual(run(self.root,self.out,True),2)
