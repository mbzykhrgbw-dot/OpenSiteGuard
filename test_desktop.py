import unittest
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch
from desktop import run_scan, export_report

class DesktopTests(unittest.TestCase):
    def test_local(self):
        with TemporaryDirectory() as d:
            self.assertEqual(run_scan('Local files',d),[])
    def test_full(self):
        with TemporaryDirectory() as d:
            self.assertIn('findings',run_scan('Full local scan',d))
    def test_dependencies(self):
        with TemporaryDirectory() as d:
            self.assertFalse(run_scan('Dependencies',d)['online'])
    def test_authorization(self):
        with self.assertRaises(ValueError): run_scan('Website','https://example.com')
    def test_forwarding(self):
        with patch('desktop.scan_url') as mock:
            run_scan('Website','https://example.com',True,False,4)
            mock.assert_called_once_with('https://example.com',True,4,cancel=None)
    def test_invalid(self):
        with self.assertRaises(ValueError): run_scan('Local files','')
    def test_exports(self):
        with TemporaryDirectory() as d:
            for kind in ('HTML','JSON'):
                p=Path(d)/kind; export_report([],p,kind); self.assertTrue(p.stat().st_size)
                with self.assertRaises(FileExistsError): export_report([],p,kind)
    def test_invalid_format(self):
        with self.assertRaises(ValueError): export_report([], 'unused', 'XML')
