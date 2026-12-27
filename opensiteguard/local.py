"""Bounded local traversal. The scanned tree is never imported or executed."""
import io
import os
from pathlib import Path
import stat
from threading import Event
from time import monotonic
from typing import Optional, Tuple

from .config import (Settings, DEFAULTS, EXCLUDED, EXTENSIONS, MAX_ENTRIES,
                     MAX_SCAN_BYTES, MAX_SECONDS, MAX_FILE_BYTES, MAX_FINDINGS)
from .errors import Code, ScanError
from .models import Check, Evidence, Finding, Report
from .rules import DEFAULT_DETECTORS, Detector, exposure


def is_link(path: Path) -> bool:
    info = path.lstat()
    return (stat.S_ISLNK(info.st_mode) or
            bool(getattr(info, "st_file_attributes", 0) & stat.FILE_ATTRIBUTE_REPARSE_POINT))


def inspect_local(root: Path, settings: Settings = DEFAULTS, *,
                  cancel: Optional[Event] = None,
                  extra_detectors: Tuple[Detector, ...] = ()) -> Report:
    root = Path(root)
    deadline = monotonic() + settings.max_seconds
    findings: list[Finding] = []
    count = total = inspected = 0
    detectors = DEFAULT_DETECTORS + extra_detectors

    def budget() -> None:
        if cancel is not None and cancel.is_set():
            raise ScanError(Code.CANCEL)
        if (monotonic() >= deadline or count > settings.max_files or
                total > settings.max_bytes or len(findings) >= MAX_FINDINGS):
            raise ScanError(Code.LIMIT)

    def visit(path: Path, name: str, sensitive: bool) -> None:
        nonlocal inspected, total
        if sensitive:
            findings.append(exposure("sensitive-file-or-source-map").finding(Evidence("file", name)))
        if not sensitive and path.suffix.lower() not in EXTENSIONS:
            return
        with path.open("rb") as stream:
            raw = stream.read(min(MAX_FILE_BYTES, settings.max_bytes - total) + 1)
        total += len(raw)
        budget()
        if len(raw) > MAX_FILE_BYTES:
            raise ScanError(Code.LIMIT)
        for number, line in enumerate(io.StringIO(raw.decode("utf-8", "replace"), newline=None), 1):
            budget()
            for detector in detectors:
                for rule in detector(line):
                    findings.append(rule.finding(Evidence("file", name, number)))
                    budget()
        inspected += 1

    try:
        if not root.is_dir() or is_link(root):
            raise ScanError(Code.TARGET)
        stack = [root]
        discovered = 1
        while stack:
            directory = stack.pop()
            count += 1
            budget()
            folders, files = [], []
            with os.scandir(directory) as entries:
                for entry in entries:
                    discovered += 1
                    if discovered > settings.max_files:
                        raise ScanError(Code.LIMIT)
                    budget()
                    path = Path(entry.path)
                    if is_link(path):
                        continue
                    if entry.is_dir(follow_symlinks=False):
                        if entry.name not in EXCLUDED:
                            folders.append(entry.name)
                    elif entry.is_file(follow_symlinks=False):
                        files.append(entry.name)
            stack.extend(directory / d for d in sorted(folders, reverse=True))
            for filename in sorted(files):
                count += 1
                budget()
                path = directory / filename
                name = f"file-{count}" if settings.redact_paths else path.relative_to(root).as_posix()
                sensitive = (filename == ".env" or filename.startswith(".env.")
                             or path.suffix.lower() == ".map")
                visit(path, name, sensitive)
        budget()
    except OSError:
        raise ScanError(Code.IO) from None
    status = "FAIL" if findings else "PASS" if inspected else "NOT APPLICABLE"
    return Report((Check("local", status, inspected),), tuple(findings))


def scan(root: Path, *, max_files: int = MAX_ENTRIES, max_bytes: int = MAX_SCAN_BYTES,
         max_seconds: float = MAX_SECONDS, cancel: Optional[Event] = None,
         redact_paths: bool = False) -> list:
    settings = Settings(max_files, max_bytes, max_seconds, redact_paths=redact_paths)
    return [f.legacy() for f in inspect_local(root, settings, cancel=cancel).findings]
