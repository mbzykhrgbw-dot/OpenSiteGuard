import unittest
import tempfile
import subprocess
import sys
import json
from pathlib import Path
from html_report import render, rows

class ReportTests(unittest.TestCase):
    def test_empty(self):
        self.assertIn('No entries recorded', render([]))
    def test_escape(self):
        page = render([{'file':'<img src=x onerror=alert(1)>','rule':'</script><script>alert(1)</script>'}])
        self.assertNotIn('<img src=x', page)
        self.assertNotIn('<script>alert(1)', page)
        self.assertIn('&lt;img', page)
    def test_local(self):
        self.assertEqual(rows([{'file':'a.js','line':3,'rule':'github-token'}])[0][1:4], ('high','github-token','a.js:3'))
    def test_source(self):
        self.assertEqual(rows([{'file':'a.map','rule':'source-map-reference'}])[0][0], 'Exposure')
    def test_headers(self):
        self.assertIn('Fix header', render({'header_findings':[{'rule':'csp','severity':'medium','recommendation':'Fix header'}]}))
    def test_coverage(self):
        self.assertEqual(len(rows({'truncated':True,'headers_checked':False,'errors':[{'url':'x','error':'failed'}]})),3)
    def test_dependencies(self):
        report={'packages':[{'ecosystem':'npm','name':'demo','version':'1','status':'vulnerable','advisory_ids':['CVE-TEST']}], 'complete':True}
        self.assertEqual(rows(report)[0][1],'unknown')
        self.assertIn('CVE-TEST',render(report))
    def test_offline(self):
        self.assertIn('audit incomplete or offline',render({'packages':[],'complete':False}))
    def test_controls(self):
        page=render([])
        for marker in ('id="search"','id="severity"','id="category"','row.hidden=!show','default-src \'none\''):
            self.assertIn(marker,page)
    def test_cli(self):
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp); target=root/'report.html'; script=Path(__file__).with_name('opensiteguard.py')
            args=[sys.executable,str(script),tmp,'--html',str(target)]
            run=subprocess.run(args,capture_output=True,text=True)
            self.assertEqual(run.returncode,0,run.stderr)
            self.assertEqual(json.loads(run.stdout),[])
            self.assertIn('OpenSiteGuard',target.read_text())
            before=target.read_bytes()
            self.assertEqual(subprocess.run(args,capture_output=True).returncode,2)
            self.assertEqual(target.read_bytes(),before)
