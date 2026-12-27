"""OpenSiteGuard public API. Importing it performs no scans or network calls."""
from .config import (VERSION, USER_AGENT, Settings, load_settings, EXTENSIONS,
                     MAX_FILE_BYTES, MAX_SCAN_BYTES, MAX_ENTRIES, MAX_SECONDS, MAX_FINDINGS)
from .credentials import detect
from .dependencies import audit
from .engine import analyze
from .errors import Code, ScanError
from .headers import check_headers
from .local import scan, inspect_local
from .models import Check, Evidence, Finding, Report
from .rules import Rule, Detector, SOURCE_MAP, line_rules
from .web import Assets, NoRedirect, FetchResult, origin, fetch, scan_url

__version__ = VERSION


def main():
    from .cli import main as cli
    return cli()


def render(report):
    from .reporting import render as html
    return html(report)
