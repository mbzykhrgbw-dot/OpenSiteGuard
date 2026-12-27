"""Passive checks for authorized web projects."""
import argparse
from dataclasses import replace
import json
from pathlib import Path
from typing import Optional, Sequence

from .config import VERSION, Settings, load_settings
from .dependencies import audit
from .engine import analyze, dependency_report, web_report
from .errors import Code, ScanError
from .local import inspect_local
from .output import write_report
from .web import scan_url


def options(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("--config", type=Path, help="Explicit schema 1 settings file")
    parser.add_argument("--redact-paths", action="store_true", help="Hide local paths")
    parser.add_argument("--osv", action="store_true", help="Send package names and versions to OSV")


def settings_for(args: argparse.Namespace) -> Settings:
    settings = load_settings(args.config)
    overrides = {k: getattr(args, k) for k in ("max_requests", "max_packages")
                 if getattr(args, k, None) is not None}
    return replace(settings, redact_paths=args.redact_paths or settings.redact_paths, **overrides)


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument("--version", action="version", version=f"OpenSiteGuard {VERSION}")
    parser.add_argument("directory", type=Path, nargs="?")
    parser.add_argument("--url")
    parser.add_argument("--authorized", action="store_true")
    parser.add_argument("--max-requests", type=int)
    parser.add_argument("--dependencies", action="store_true", help="Inventory local dependencies")
    parser.add_argument("--max-packages", type=int)
    parser.add_argument("--html", type=Path, help="Create an offline HTML report")
    parser.add_argument("--json", type=Path, help="Create a JSON report")
    parser.add_argument("--format", choices=("legacy", "structured"), default="legacy")
    options(parser)
    args = parser.parse_args(argv)
    if args.osv and not args.dependencies:
        parser.error("--osv requires --dependencies")
    if args.url is not None and (args.directory is not None or args.dependencies):
        parser.error("Choose a local directory or a website")
    if args.url is None and args.directory is None:
        parser.error("Expected a directory or URL")
    try:
        settings = settings_for(args)
        if args.format == "structured":
            mode = "web" if args.url is not None else "dependencies" if args.dependencies else "local"
            target = args.url if args.url is not None else str(args.directory)
            result = analyze(target, mode=mode, settings=settings,
                             authorized=args.authorized, online=args.osv)
            report = result.to_dict()
        elif args.url is not None:
            report = scan_url(args.url, args.authorized, settings.max_requests,
                              max_seconds=settings.max_seconds)
            result = web_report(report)
        elif args.dependencies:
            report = audit(args.directory, args.osv, settings.max_packages,
                           max_seconds=settings.max_seconds)
            result = dependency_report(report)
        else:
            result = inspect_local(args.directory, settings)
            report = [finding.legacy() for finding in result.findings]
    except ScanError as error:
        parser.error(f"{error.code.value} — {error}")
    except (OSError, ValueError, RecursionError):
        parser.error(str(ScanError(Code.IO)))
    try:
        for path, kind in ((args.html, "HTML"), (args.json, "JSON")):
            if path:
                write_report(report, path, kind)
    except OSError:
        parser.error(str(ScanError(Code.OUTPUT)))
    print(json.dumps(report, indent=2))
    return result.exit_code
