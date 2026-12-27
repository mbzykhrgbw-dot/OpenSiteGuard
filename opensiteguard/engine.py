"""Public typed API and adapters for the established web and inventory formats."""
from pathlib import Path
from threading import Event
from typing import Callable, Optional, Tuple, Union

from .config import DEFAULTS, Settings
from .dependencies import audit
from .errors import Code, ScanError
from .local import inspect_local
from .models import Check, Evidence, Finding, Report
from .rules import Detector, exposure
from .web import WEB_LIMITS, fetch, scan_url


def incomplete(name: str, code: Code) -> Report:
    return Report((Check(name, "INCOMPLETE", 0, (code,)),), ())


def web_report(raw: dict) -> Report:
    findings = [exposure(f["rule"]).finding(Evidence("resource", f["url"], f["line"]))
                for f in raw["findings"]]
    errors = []
    for failure in raw["errors"]:
        message = failure["error"]
        code = Code.LIMIT if message in WEB_LIMITS else Code.NETWORK
        if code not in errors:
            errors.append(code)
    if raw["truncated"] and Code.LIMIT not in errors:
        errors.append(Code.LIMIT)
    status = "INCOMPLETE" if errors else "FAIL" if findings else "PASS"
    body = Check("web", status, raw["requests"], tuple(errors))
    headers = raw["header_findings"]
    for f in headers:
        findings.append(Finding(f["rule"], "HTTP headers", f["severity"], "Medium",
                                Evidence("headers", "resource-1"), f["recommendation"]))
    checked = raw["headers_checked"]
    header = Check("headers", "FAIL" if headers else "PASS" if checked else "NOT APPLICABLE",
                   int(checked))
    return Report((body, header), tuple(findings))


def dependency_report(raw: dict) -> Report:
    packages = raw["packages"]
    issues = bool(raw["issues"])
    inventory = Check("inventory", "INCOMPLETE" if issues else "PASS" if packages
                      else "NOT APPLICABLE", len(packages), (Code.MANIFEST,) if issues else ())
    findings = []
    for i, package in enumerate(packages, 1):
        if package["status"] == "vulnerable":
            for identifier in package["advisory_ids"]:
                findings.append(Finding(identifier, "Dependencies", "unknown", "High",
                                        Evidence("package", f"package-{i}"),
                                        "Review the advisory and compatible fixes."))
    count = sum(p["status"] in ("vulnerable", "no_known_vulnerabilities") for p in packages)
    if not raw["online"]:
        osv = Check("osv", "NOT APPLICABLE", 0)
    elif not raw["complete"]:
        osv = Check("osv", "INCOMPLETE", count, (Code.OSV,))
    else:
        osv = Check("osv", "FAIL" if findings else "PASS", count)
    return Report((inventory, osv), tuple(findings))


def analyze(target: Union[Path, str], *, mode: str = "local", settings: Settings = DEFAULTS,
            authorized: bool = False, online: bool = False,
            cancel: Optional[Event] = None, fetcher: Callable = fetch,
            query: Optional[Callable] = None,
            extra_detectors: Tuple[Detector, ...] = ()) -> Report:
    """Return a structured result. Never infer network consent from input files."""
    if mode not in ("local", "web", "dependencies") or not target:
        return incomplete("input", Code.TARGET)
    if (online and mode != "dependencies") or (extra_detectors and mode != "local"):
        return incomplete("input", Code.CONFIG)
    try:
        if mode == "web":
            if not isinstance(target, str):
                return incomplete("web", Code.TARGET)
            raw = scan_url(target, authorized, settings.max_requests, fetcher,
                           max_seconds=settings.max_seconds, cancel=cancel)
            if cancel and cancel.is_set():
                return incomplete("web", Code.CANCEL)
            return web_report(raw)
        if mode == "dependencies":
            kwargs = {} if query is None else {"query": query}
            return dependency_report(audit(Path(target), online, settings.max_packages,
                                           cancel=cancel, max_seconds=settings.max_seconds, **kwargs))
        return inspect_local(Path(target), settings, cancel=cancel, extra_detectors=extra_detectors)
    except ScanError as error:
        return incomplete(mode, error.code)
    except (OSError, ValueError, RecursionError):
        return incomplete(mode, Code.IO)
