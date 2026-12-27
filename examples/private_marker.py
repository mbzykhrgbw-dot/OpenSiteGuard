"""A trusted detector for a synthetic canary. Run as python -m examples.private_marker."""
import json
from pathlib import Path
from tempfile import TemporaryDirectory
from typing import Iterable

from opensiteguard import Rule, Settings, analyze

RULE = Rule("demo.private-marker", "Confidentiality", "high", "Confirmed",
            "Remove the marked module from the public build.")


def marker(line: str) -> Iterable[Rule]:
    if "OSG_SYNTHETIC_INTERNAL_42" in line:
        yield RULE


if __name__ == "__main__":
    with TemporaryDirectory() as folder:
        (Path(folder) / "bundle.js").write_text("// OSG_SYNTHETIC_INTERNAL_42")
        result = analyze(folder, settings=Settings(redact_paths=True), extra_detectors=(marker,))
        print(json.dumps(result.to_dict(), indent=2))
        raise SystemExit(result.exit_code)
