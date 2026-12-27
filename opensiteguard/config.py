"""Explicit, data-only configuration. No target can enable network access."""
from dataclasses import dataclass, fields
import json
from math import isfinite
from pathlib import Path
from typing import Optional

from .errors import Code, ScanError

VERSION = "1.2.0"
USER_AGENT = f"OpenSiteGuard/{VERSION}"
MAX_FILE_BYTES = 5_000_000
MAX_SCAN_BYTES = 100_000_000
MAX_ENTRIES = 10_000
MAX_SECONDS = 120
MAX_FINDINGS = 20_000
MAX_REQUESTS = 30
MAX_PACKAGES = 500
MAX_INVENTORY = 10_000
MAX_WEB_CHARS = 30_000_000
MAX_CONFIG_BYTES = 65_536
SOCKET_TIMEOUT = 5
OSV_SECONDS = 30
OSV_PAGES = 10
EXCLUDED = frozenset({".git", "node_modules", "__pycache__"})
EXTENSIONS = frozenset(".js .mjs .html .css .json .txt .map .cjs .jsx .ts .tsx "
                       ".htm .yaml .yml .toml .ini .conf .xml .pem .key .py .php".split())


@dataclass(frozen=True)
class Settings:
    max_files: int = MAX_ENTRIES
    max_bytes: int = MAX_SCAN_BYTES
    max_seconds: float = MAX_SECONDS
    max_requests: int = 10
    max_packages: int = 100
    redact_paths: bool = False

    def __post_init__(self) -> None:
        for value, minimum, maximum in (
            (self.max_files, 1, None), (self.max_bytes, 0, None),
            (self.max_requests, 1, MAX_REQUESTS), (self.max_packages, 1, MAX_PACKAGES)
        ):
            if type(value) is not int or value < minimum or (maximum and value > maximum):
                raise ScanError(Code.CONFIG)
        if (type(self.redact_paths) is not bool or type(self.max_seconds) not in (int, float)
                or not 0 <= self.max_seconds <= 1e12 or not isfinite(self.max_seconds)):
            raise ScanError(Code.CONFIG)


DEFAULTS = Settings()


def unique_object(pairs: list) -> dict:
    obj = dict(pairs)
    if len(obj) != len(pairs):
        raise ScanError(Code.CONFIG)
    return obj


def load_settings(path: Optional[Path] = None) -> Settings:
    if path is None:
        return DEFAULTS
    path = Path(path)
    try:
        if path.is_symlink() or not path.is_file():
            raise ScanError(Code.CONFIG)
        with path.open("rb") as stream:
            raw = stream.read(MAX_CONFIG_BYTES + 1)
        if len(raw) > MAX_CONFIG_BYTES:
            raise ScanError(Code.CONFIG)
        data = json.loads(raw.decode("utf-8"), object_pairs_hook=unique_object)
        if not isinstance(data, dict) or set(data) - {f.name for f in fields(Settings)} - {"schema"}:
            raise ScanError(Code.CONFIG)
        if type(data.get("schema")) is not int or data.pop("schema") != 1:
            raise ScanError(Code.CONFIG)
        settings = Settings(**data)
        if (settings.max_files > MAX_ENTRIES or settings.max_bytes > MAX_SCAN_BYTES
                or settings.max_seconds > MAX_SECONDS):
            raise ScanError(Code.CONFIG)
        return settings
    except (OSError, ValueError, RecursionError, TypeError):
        raise ScanError(Code.CONFIG) from None
