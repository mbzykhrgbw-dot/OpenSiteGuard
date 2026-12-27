"""One private, exclusive writer for CLI, desktop and CI."""
import json
import os
from pathlib import Path
from typing import Any

from .reporting import render


def write_report(report: Any, path: Path, kind: str) -> None:
    if kind not in ("HTML", "JSON"):
        raise ValueError("Unknown report format")
    content = render(report) if kind == "HTML" else json.dumps(report, indent=2)
    with open(path, "x", encoding="utf-8", errors="backslashreplace",
              opener=lambda p, flags: os.open(p, flags, 0o600)) as stream:
        stream.write(content)
