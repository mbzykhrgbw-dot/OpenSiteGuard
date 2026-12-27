"""Run local security checks and export reports for CI."""
import argparse
from dataclasses import replace
from opensiteguard.config import DEFAULTS, Settings
from opensiteguard.cli import options, settings_for
from opensiteguard.local import inspect_local, is_link
from opensiteguard.output import write_report
from pathlib import Path
from dependency_checks import audit


def run(root: Path, destination: Path, osv: bool = False, *, redact_paths: bool = False,
        settings: Settings = DEFAULTS) -> int:
    if not root.is_dir() or is_link(root) or destination.is_symlink():
        raise ValueError("Expected real directories")
    root = root.resolve()
    destination = destination.resolve()
    if not root.is_dir() or destination == root or root in destination.parents:
        raise ValueError('Report directory must be outside the scanned directory')
    destination.mkdir(parents=True, exist_ok=False, mode=0o700)
    settings = replace(settings, redact_paths=redact_paths or settings.redact_paths)
    findings = [f.legacy() for f in inspect_local(root, settings).findings]
    dependencies = audit(root, online=osv, max_packages=settings.max_packages,
                         max_seconds=settings.max_seconds)
    for name, report in [('exposures', findings), ('dependencies', dependencies)]:
        for kind in ("JSON", "HTML"):
            write_report(report, destination / (name + "." + kind.lower()), kind)
    incomplete = bool(dependencies['issues']) or (osv and not dependencies['complete'])
    vulnerable = any(p['status'] == 'vulnerable' for p in dependencies['packages'])
    status = 2 if incomplete else int(bool(findings) or vulnerable)
    write_report({'exit_code': status, 'findings': len(findings), 'dependency_check_online': osv, 'dependency_check_complete': dependencies['complete']}, destination / 'summary.json', 'JSON')
    return status


def main():
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument('directory', type=Path)
    parser.add_argument('--output', type=Path, required=True)
    options(parser)
    args = parser.parse_args()
    try:
        return run(args.directory, args.output, args.osv, settings=settings_for(args))
    except (OSError, ValueError):
        parser.exit(2, 'Scan or report generation failed.\n')


if __name__ == '__main__':
    raise SystemExit(main())
