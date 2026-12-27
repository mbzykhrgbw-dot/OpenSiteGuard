"""Opt-in dependency inventory and OSV lookup (standard library only)."""
from .config import (USER_AGENT, MAX_FILE_BYTES, MAX_INVENTORY, OSV_SECONDS, OSV_PAGES,
                     MAX_SECONDS, SOCKET_TIMEOUT, Settings, DEFAULTS, unique_object)
from .errors import ScanError, Code
from .local import is_link
from http.client import HTTPException
from pathlib import Path
from threading import Event
from typing import Callable, Optional
import json
import io
import re
from time import monotonic
from urllib.request import Request, build_opener, HTTPRedirectHandler, ProxyHandler

NAME = re.compile(r'(?:@[a-zA-Z0-9_.-]+/)?[a-zA-Z0-9][a-zA-Z0-9_.-]*\Z')
VERSION = re.compile(r'[0-9][a-zA-Z0-9.!+_-]*\Z')

class NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        return None

def inventory(root: Path) -> tuple:
    if not root.is_dir() or is_link(root):
        raise ScanError(Code.TARGET)
    packages, issues = {}, []
    def issue(item):
        if len(issues) >= MAX_INVENTORY:
            raise ScanError(Code.LIMIT)
        issues.append(item)

    def add(ecosystem, name, version, source):
        if not isinstance(name, str) or not NAME.fullmatch(name) or not isinstance(version, str) or not VERSION.fullmatch(version):
            issue({'file': source, 'reason': 'Unsupported or unresolved dependency'})
            return
        if ecosystem == 'PyPI':
            name = re.sub(r'[-_.]+', '-', name).lower()
        key = (ecosystem, name, version)
        if key not in packages and len(packages) >= MAX_INVENTORY:
            raise ScanError(Code.LIMIT)
        packages.setdefault(key, set()).add(source)
    for filename in ('requirements.txt', 'package.json', 'package-lock.json'):
        path = root / filename
        if path.is_symlink() or (path.exists() and is_link(path)):
            issue({'file': filename, 'reason': 'Symlink skipped'})
            continue
        if not path.is_file():
            if path.exists():
                issue({"file": filename, "reason": "Expected a regular file"})
            continue
        try:
            if path.stat().st_size > MAX_FILE_BYTES:
                raise ValueError()
            with path.open('rb') as handle:
                raw = handle.read(MAX_FILE_BYTES + 1)
            if len(raw) > MAX_FILE_BYTES:
                raise ValueError()
            raw = raw.decode('utf-8')
            if filename == 'requirements.txt':
                for line in io.StringIO(raw):
                    line = line.strip()
                    if not line or line.startswith('#'):
                        continue
                    match = re.fullmatch(r'([A-Za-z0-9_.-]+)(?:\[[A-Za-z0-9_,.-]+\])?\s*==\s*([A-Za-z0-9.!+_-]+)(?:\s+#.*)?', line)
                    if match:
                        add('PyPI', *match.groups(), filename)
                    else:
                        issue({'file': filename, 'reason': 'Unsupported or unpinned requirement'})
            else:
                data = json.loads(raw, object_pairs_hook=unique_object)
                if filename == 'package-lock.json':
                    if data.get('lockfileVersion') not in (2, 3):
                        raise ValueError()
                    for key, entry in data['packages'].items():
                        if not key:
                            continue
                        if 'node_modules/' not in key or entry.get('link'):
                            issue({'file': filename, 'reason': 'Workspace or link skipped'})
                            continue
                        name = key.rsplit('node_modules/', 1)[-1]
                        add('npm', entry.get('name', name), entry.get('version'), filename)
                else:
                    # With a lockfile, use resolved versions rather than declarations.
                    if (root / 'package-lock.json').exists():
                        continue
                    for group in ('dependencies', 'devDependencies', 'optionalDependencies', 'peerDependencies'):
                        for name, version in data.get(group, {}).items():
                            add('npm', name, version, filename)
        except ScanError as exc:
            if exc.code == Code.LIMIT:
                raise
            issue({"file": filename, "reason": "Ambiguous manifest"})
        except (OSError, ValueError, TypeError, KeyError, AttributeError, RecursionError):
            issue({'file': filename, 'reason': 'Unreadable or unsupported manifest'})
    return [{'ecosystem': e, 'name': n, 'version': v, 'sources': sorted(s)} for (e,n,v),s in sorted(packages.items())], issues

def query_osv(package: dict, opener: Optional[Callable] = None) -> list:
    opener = opener or build_opener(ProxyHandler({}), NoRedirect()).open
    payload = {'package': {k: package[k] for k in ('ecosystem','name')}, 'version': package['version']}
    found = set()
    tokens = set()
    deadline = monotonic() + OSV_SECONDS
    for _ in range(OSV_PAGES):
        if monotonic() >= deadline:
            raise ValueError("OSV time budget exceeded")
        request = Request('https://api.osv.dev/v1/query', data=json.dumps(payload).encode(), headers={'Content-Type':'application/json','User-Agent':USER_AGENT})
        with opener(request, timeout=SOCKET_TIMEOUT) as response:
            raw = response.read(MAX_FILE_BYTES + 1)
        if len(raw) > MAX_FILE_BYTES:
            raise ValueError('Response too large')
        data = json.loads(raw, object_pairs_hook=unique_object)
        if not isinstance(data, dict) or set(data) - {'vulns', 'next_page_token'} or not isinstance(data.get('vulns', []), list):
            raise ValueError('Invalid response')
        for item in data.get('vulns', []):
            if not isinstance(item, dict) or "id" not in item:
                raise ValueError("Invalid advisory")
            identifier = item['id']
            if not isinstance(identifier, str) or not re.fullmatch(r'[A-Za-z0-9_.-]{1,150}', identifier):
                raise ValueError('Invalid advisory ID')
            found.add(identifier)
            if len(found) > MAX_INVENTORY:
                raise ScanError(Code.LIMIT)
        token = data.get('next_page_token')
        if token is not None and (not isinstance(token, str) or len(token) > 4096):
            raise ValueError('Invalid pagination token')
        if token and "vulns" not in data:
            raise ValueError("Invalid paginated response")
        if not token:
            return sorted(found)
        if token in tokens:
            raise ValueError('Repeated pagination token')
        tokens.add(token)
        payload['page_token'] = token
    raise ValueError('Pagination limit exceeded')

def audit(root: Path, online: bool = False, max_packages: int = DEFAULTS.max_packages,
          query: Callable = query_osv, *, cancel: Optional[Event] = None,
          max_seconds: float = MAX_SECONDS) -> dict:
    Settings(max_packages=max_packages, max_seconds=max_seconds)
    if type(online) is not bool:
        raise ScanError(Code.CONFIG)
    deadline = monotonic() + max_seconds
    if cancel and cancel.is_set():
        raise ScanError(Code.CANCEL)
    packages, issues = inventory(root)
    if monotonic() >= deadline:
        raise ScanError(Code.LIMIT)
    advisory_count = 0
    for i, package in enumerate(packages):
        if cancel and cancel.is_set():
            raise ScanError(Code.CANCEL)
        package['status'] = 'not_checked'
        if online and i < max_packages and monotonic() < deadline:
            try:
                ids = query(package)
                package.update(status='vulnerable' if ids else 'no_known_vulnerabilities', advisory_ids=ids)
            except (OSError, ValueError, TypeError, KeyError, AttributeError, RecursionError, HTTPException):
                package['status'] = 'error'
            advisory_count += len(package.get("advisory_ids", ()))
            if advisory_count > MAX_INVENTORY:
                raise ScanError(Code.LIMIT)
    if cancel and cancel.is_set():
        raise ScanError(Code.CANCEL)
    if monotonic() >= deadline:
        raise ScanError(Code.LIMIT)
    complete = online and bool(packages) and not issues and all(p['status'] in ('vulnerable','no_known_vulnerabilities') for p in packages)
    return {'packages': packages, 'issues': issues, 'online': online, 'complete': complete}
