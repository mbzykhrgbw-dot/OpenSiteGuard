"""Compare a trusted extracted source tree with this release using synthetic data."""
from pathlib import Path
import json
import subprocess
import sys
import tempfile

ROOT = Path(__file__).resolve().parents[1]


def collect():
    # The caller runs the child with its working directory set to the selected tree.
    sys.path.insert(0, str(Path.cwd()))
    import opensiteguard as osg
    from dependency_checks import audit
    from desktop import run_scan

    cases = json.loads((ROOT / "benchmark/cases.json").read_text(encoding="utf-8"))
    results = []
    with tempfile.TemporaryDirectory() as d:
        path = Path(d)
        for case in cases:
            for i, folder in enumerate((path, path / "sub", path / "sub" / "deeper")):
                folder.mkdir(parents=True, exist_ok=True)
                name = case["name"]
                if Path(name).name != name or name in (".", ".."):
                    raise ValueError("Invalid fixture")
                file = folder / name
                file.write_text("\n" * i + case["text"], encoding="utf-8")
                for redact in (True, False):
                    results.append(osg.scan(path, redact_paths=redact))
                    results.append(run_scan("Local files", d, redact_paths=redact))
                file.unlink()

            def fake(url):
                body = '<script src="/a.js"></script>' if url.endswith("/") else case["text"]
                return osg.FetchResult(body, {})

            for limit in (1, 5):
                results.append(osg.scan_url("https://example.test/", True, limit, fake))
        for content in ("x==1.0", "y>=1.2", "a==1\nb==2", ""):
            (path / "requirements.txt").write_text(content)
            for online in (False, True):
                results.append(audit(path, online=online, query=lambda p: ["TEST-1"]))
    return results


def probe(folder):
    if not (folder / "opensiteguard.py").is_file():
        raise SystemExit("Expected an extracted, trusted OpenSiteGuard release")
    command = [sys.executable, "-I", "-B", str(Path(__file__).resolve()), "--probe"]
    return json.loads(subprocess.check_output(command, cwd=folder))


if __name__ == "__main__":
    if sys.argv[1:] == ["--probe"]:
        print(json.dumps(collect()))
    elif len(sys.argv) == 2:
        old, new = probe(Path(sys.argv[1]).resolve()), probe(ROOT)
        if old != new:
            raise SystemExit("Compatibility difference detected")
        print(f"{len(new)} matching observations")
    else:
        raise SystemExit("Supply the directory of a trusted 1.1.0 source copy.")
