"""Contract tests for the 1.2 public interfaces. All inputs are synthetic."""
from dataclasses import FrozenInstanceError
import io
import json
from pathlib import Path
import subprocess
import sys
import tempfile
from threading import Event
import unittest
from unittest.mock import patch

from opensiteguard import (Settings, Code, ScanError, load_settings, analyze, scan,
                           FetchResult, line_rules, render)
from opensiteguard.config import MAX_CONFIG_BYTES
from opensiteguard.models import SCHEMA
from opensiteguard.dependencies import query_osv, inventory
from examples.private_marker import marker
from benchmark.score import score
from benchmark.adapter import observe

ROOT = Path(__file__).resolve().parent


class Fixture(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.folder = Path(temp.name)
        self.site = self.folder / "site"
        self.site.mkdir()
        self.config = self.folder / "opensiteguard.json"
        self.js = self.site / "private.js"

    def cli(self, *args):
        return subprocess.run([sys.executable, "-m", "opensiteguard", *map(str, args)],
                              cwd=ROOT, capture_output=True, text=True)


class Configuration(Fixture):
    def test_explicit_config(self):
        settings = load_settings(ROOT / "examples/opensiteguard.json")
        self.assertEqual(settings, Settings(redact_paths=True))
        self.assertFalse(load_settings().redact_paths)

    def test_immutable(self):
        with self.assertRaises(FrozenInstanceError):
            load_settings().redact_paths = True

    def test_duplicate_key(self):
        self.config.write_text('{"schema":1,"redact_paths":true,"redact_paths":false}')
        with self.assertRaises(ScanError):
            load_settings(self.config)

    def test_untrusted_settings(self):
        for item in ({"osv": True}, {"authorized": True}, {"plugins": ["p"]},
                     {"max_files": True}, {"max_bytes": -1}, {"max_seconds": float("inf")},
                     {"max_seconds": float("nan")}, {"max_packages": 501}, {"max_requests": 31},
                     {"max_files": 10001}, {"max_bytes": 100000001}, {"schema": True},
                     {"schema": 1.0}, {"schema": 2}, {"redact_paths": 1}):
            with self.subTest(item=item), self.assertRaises(ScanError):
                self.config.write_text(json.dumps({"schema": 1, **item}))
                load_settings(self.config)

    def test_malformed(self):
        for raw in (b"{", b"[]", b"{}", b"\xff", b"[" * 1500 + b"]" * 1500,
                    b'{"schema": 1}' + b' ' * MAX_CONFIG_BYTES):
            self.config.write_bytes(raw)
            with self.assertRaisesRegex(ScanError, "Invalid configuration"):
                load_settings(self.config)

    def test_link_config(self):
        self.config.write_text('{"schema":1}')
        link = self.folder / "link"
        link.symlink_to(self.config)
        with self.assertRaises(ScanError):
            load_settings(link)

    def test_no_config_discovery(self):
        (self.site / "opensiteguard.json").write_text('{"osv":true,"max_files":0}')
        with patch("socket.socket", side_effect=AssertionError):
            self.assertEqual(analyze(self.site).outcome, "PASS")

    def test_no_network_by_default(self):
        (self.site / "requirements.txt").write_text("private==1.0")
        with patch("socket.socket", side_effect=AssertionError):
            result = analyze(self.site, mode="dependencies")
            self.assertEqual([c.outcome for c in result.checks], ["PASS", "NOT APPLICABLE"])
            self.assertNotIn("private", str(result.to_dict()))


class Model(Fixture):
    def test_empty_coverage(self):
        result = analyze(self.site)
        self.assertEqual((result.outcome, result.exit_code), ("NOT APPLICABLE", 0))

    def test_clean(self):
        self.js.write_text("console.log(1)")
        result = analyze(self.site)
        self.assertEqual((result.outcome, result.checks[0].inspected), ("PASS", 1))

    def test_legacy_projection(self):
        self.js.write_text("safe\n//# sourceMappingURL=hidden.map")
        result = analyze(self.site)
        self.assertEqual(result.exit_code, 1)
        self.assertEqual([f.legacy() for f in result.findings], scan(self.site))
        self.assertEqual(result.findings[0].evidence.line, 2)
        self.assertEqual(result.to_dict()["schema"], SCHEMA)
        self.assertNotIn("hidden.map", str(result))

    def test_redacted_plugin(self):
        self.js.write_text("OSG_SYNTHETIC_INTERNAL_42")
        result = analyze(self.site, settings=Settings(redact_paths=True), extra_detectors=(marker,))
        self.assertEqual(result.findings[0].rule, "demo.private-marker")
        self.assertEqual(result.findings[0].confidence, "Confirmed")
        for value in ("OSG_SYNTHETIC_INTERNAL_42", self.js.name):
            self.assertNotIn(value, str(result.to_dict()) + render(result))
        self.assertEqual(analyze(self.site).outcome, "PASS")

    def test_invalid_metadata(self):
        from opensiteguard import Rule
        with self.assertRaises(ValueError):
            Rule("invalid id", "Check", "high", "Confirmed", "Review.")

    def test_legacy_and_structured_match(self):
        self.js.write_text('password="synthetic-fake-123"')
        normal = self.cli(self.site)
        extended = self.cli(self.site, "--format", "structured")
        self.assertEqual(normal.returncode, extended.returncode)
        self.assertEqual(json.loads(normal.stdout)[0]["rule"],
                         json.loads(extended.stdout)["findings"][0]["rule"])

    def test_repeated_specific_values(self):
        text = ('api_key = "ghp_' + 'aB' * 18 + '"; ') * 2000
        self.assertEqual(line_rules(text), ["github-token"])
        self.assertEqual(line_rules(text + 'password="demo-synthetic-123"'),
                         ["github-token", "possible-credential"])

    def test_reproducibility(self):
        for name in ("b", "a"):
            path = self.site / name
            path.mkdir()
            (path / "private.map").touch()
        self.assertEqual(analyze(self.site).to_dict(), analyze(self.site).to_dict())
        self.assertEqual([f.evidence.location for f in analyze(self.site).findings],
                         ["a/private.map", "b/private.map"])

    def test_same_rule_after_line_shift(self):
        self.js.write_text("//# sourceMappingURL=s.map")
        first = analyze(self.site).findings[0]
        self.js.write_text("\n//# sourceMappingURL=s.map")
        second = analyze(self.site).findings[0]
        self.assertEqual((first.rule, first.rule_version), (second.rule, second.rule_version))
        self.assertNotEqual(first.evidence.line, second.evidence.line)

    def test_partial_never_passes(self):
        self.js.write_text("abc")
        data = analyze(self.site, settings=Settings(max_bytes=2))
        self.assertEqual((data.outcome, data.exit_code), ("INCOMPLETE", 2))
        self.assertEqual(data.checks[0].errors, (Code.LIMIT,))

    def test_bad_target_redacted(self):
        result = analyze(self.site / "confidential")
        self.assertEqual(result.checks[0].errors, (Code.TARGET,))
        self.assertNotIn("confidential", render(result))

    def test_cancel(self):
        event = Event()
        event.set()
        for mode in ("local", "dependencies", "web"):
            target = "https://example.test" if mode == "web" else self.site
            result = analyze(target, mode=mode, cancel=event, authorized=True,
                             fetcher=lambda _: self.fail("unexpected call"))
            self.assertEqual(result.checks[0].errors, (Code.CANCEL,))

    def test_disabled_web(self):
        result = analyze("https://example.test", mode="web", fetcher=lambda _: self.fail())
        self.assertEqual(result.checks[0].errors, (Code.AUTH,))

    def test_truncation_with_findings(self):
        raw = FetchResult('<script src="/a.js"></script>\n//# sourceMappingURL=secret', {})
        result = analyze("https://example.test/secret?x=secret", mode="web", authorized=True,
                         settings=Settings(max_requests=1), fetcher=lambda _: raw)
        self.assertTrue(result.findings)
        self.assertEqual(result.exit_code, 2)
        self.assertNotIn("secret", json.dumps(result.to_dict()))

    def test_web_failure(self):
        def fail(_):
            raise OSError("private-data")
        result = analyze("https://example.test", mode="web", authorized=True, fetcher=fail)
        self.assertEqual(result.checks[0].errors, (Code.NETWORK,))
        self.assertNotIn("private-data", render(result))

    def test_web_headers(self):
        response = FetchResult("", {"Server": "private-server"})
        result = analyze("https://example.test", mode="web", authorized=True,
                         fetcher=lambda _: response)
        self.assertEqual([c.outcome for c in result.checks], ["PASS", "FAIL"])
        self.assertNotIn("private-server", render(result))

    def test_malformed_manifest(self):
        for obj in ('{"dependencies":{},"dependencies":{}}', "[" * 1500 + "]" * 1500):
            (self.site / "package.json").write_text(obj)
            result = analyze(self.site, mode="dependencies")
            self.assertEqual(result.checks[0].errors, (Code.MANIFEST,))

    def test_empty_inventory_osv(self):
        result = analyze(self.site, mode="dependencies", online=True, query=lambda _: self.fail())
        self.assertEqual(result.exit_code, 2)

    def test_partial_osv(self):
        (self.site / "requirements.txt").write_text("private==1.0\nother==2")
        result = analyze(self.site, mode="dependencies", online=True,
                         settings=Settings(max_packages=1), query=lambda _: ["TEST-42"])
        self.assertEqual(result.exit_code, 2)
        self.assertEqual(result.findings[0].rule, "TEST-42")
        self.assertNotIn("private", render(result))

    def test_duplicate_osv_response(self):
        with self.assertRaises(ValueError):
            query_osv({"ecosystem": "npm", "name": "a", "version": "1"},
                      lambda *a, **k: io.BytesIO(b'{"vulns":[{}],"vulns":[]}'))

    def test_bounded_issues(self):
        with patch("opensiteguard.dependencies.MAX_INVENTORY", 2):
            (self.site / "requirements.txt").write_text("x\ny\nz")
            with self.assertRaises(ScanError):
                inventory(self.site)

    def test_no_ui_import(self):
        command = "import opensiteguard, sys; assert not {'tkinter','opensiteguard.cli','desktop'} & set(sys.modules)"
        subprocess.run([sys.executable, "-c", command], check=True, cwd=ROOT)


class Interface(Fixture):
    def test_explicit_config_and_reports(self):
        self.js.write_text('password="synthetic-fake-123"')
        path = self.folder / "report.json"
        html = path.with_suffix(".html")
        result = self.cli(self.site, "--config", ROOT / "examples/opensiteguard.json",
                          "--format", "structured", "--json", path, "--html", html)
        self.assertEqual(result.returncode, 1, result.stderr)
        self.assertEqual(json.loads(result.stdout), json.loads(path.read_text()))
        self.assertIn("FAIL", html.read_text(encoding="utf-8"))
        for value in ("private.js", "synthetic-fake"):
            self.assertNotIn(value, result.stdout + html.read_text(encoding="utf-8"))

    def test_bad_config_message(self):
        self.config.write_text('{"schema":1,"private-field-name":true}')
        result = self.cli(self.site, "--config", self.config)
        self.assertEqual(result.returncode, 2)
        self.assertNotIn("private-field-name", result.stderr)
        self.assertIn("config-invalid", result.stderr)

    def test_structured_error(self):
        result = self.cli(self.js, "--format", "structured")
        self.assertEqual(result.returncode, 2)
        self.assertEqual(json.loads(result.stdout)["outcome"], "INCOMPLETE")

    def test_ci_config(self):
        self.js.write_text("//# sourceMappingURL=demo")
        out = self.folder / "results"
        run = subprocess.run([sys.executable, str(ROOT / "ci_scan.py"), self.site,
                              "--output", out, "--config", ROOT / "examples/opensiteguard.json"])
        self.assertEqual(run.returncode, 1)
        self.assertNotIn("private.js", (out / "exposures.json").read_text())

    def test_no_overwrite(self):
        self.config.write_text("preserved")
        result = self.cli(self.site, "--json", self.config)
        self.assertEqual(result.returncode, 2)
        self.assertEqual(self.config.read_text(), "preserved")

    def test_untrusted_html(self):
        self.js.write_text("//# sourceMappingURL=x")
        data = analyze(self.site).to_dict()
        data["findings"][0]["evidence"]["location"] = "<img onerror=alert(1)>"
        data["checks"][0]["name"] = "</h2><script>bad()</script>"
        page = render(data)
        self.assertNotIn("<img onerror", page)
        self.assertNotIn("<script>bad", page)


class Benchmark(unittest.TestCase):
    def test_corpus(self):
        cases = json.loads((ROOT / "benchmark/cases.json").read_text())
        data = {c["id"]: observe(c["name"], c["text"]) for c in cases}
        self.assertEqual(score(cases, data)["exact"], len(cases))

    def test_incomplete(self):
        for data in ({}, {"a": None}, {"a": [], "b": []}):
            with self.assertRaises(ValueError):
                score([{"id": "a", "expected": []}], data)

    def test_false_positives_and_negatives(self):
        result = score([{"id": "a", "expected": ["x", "y"]}], {"a": ["x", "z"]})
        self.assertEqual((result["fp"], result["fn"], result["tp"]), (1, 1, 1))

    def test_case_filename(self):
        with self.assertRaises(ValueError):
            observe("../file", "test")
