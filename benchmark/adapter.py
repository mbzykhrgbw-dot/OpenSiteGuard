"""Reference adapter. Only the name and synthetic contents reach the scanner."""
import json
import re
from pathlib import Path
from tempfile import TemporaryDirectory

from opensiteguard import analyze


def observe(name: str, text: str) -> list:
    if not re.fullmatch(r"[a-zA-Z0-9._-]{1,80}", name) or name in (".", ".."):
        raise ValueError("Expected a single filename")
    with TemporaryDirectory() as directory:
        with (Path(directory) / name).open("x", encoding="utf-8") as file:
            file.write(text)
        result = analyze(directory)
        if result.outcome not in ("PASS", "FAIL"):
            raise ValueError("Missing or incomplete coverage")
        return sorted({f.rule for f in result.findings})


if __name__ == "__main__":
    cases = json.loads(Path(__file__).with_name("cases.json").read_text(encoding="utf-8"))
    print(json.dumps({c["id"]: observe(c["name"], c["text"]) for c in cases}, sort_keys=True))
