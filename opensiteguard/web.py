"""Authorized, same-origin inspection of the first page and its declared assets."""
from collections import deque
from dataclasses import dataclass
from html.parser import HTMLParser
from http.client import HTTPException
import io
from threading import Event
from time import monotonic
from typing import Callable, Optional, Union
from urllib.parse import urljoin, urlsplit
from urllib.request import build_opener, HTTPRedirectHandler, Request, ProxyHandler

from .config import (Settings, USER_AGENT, DEFAULTS, MAX_FILE_BYTES, MAX_WEB_CHARS,
                     MAX_SECONDS, MAX_FINDINGS, SOCKET_TIMEOUT)
from .errors import ScanError, Code
from .headers import check_headers
from .rules import line_rules


LIMIT_MESSAGE = "Scan budget exceeded or cancelled"
DEADLINE_MESSAGE = "Scan deadline exceeded or cancelled"
TOTAL_MESSAGE = "Total response budget exceeded"
WEB_LIMITS = frozenset((LIMIT_MESSAGE, DEADLINE_MESSAGE, TOTAL_MESSAGE))


class Assets(HTMLParser):
    def __init__(self):
        super().__init__()
        self.links = []
    def handle_starttag(self, tag, attrs):
        a = dict(attrs)
        if tag == 'script' and a.get('src'):
            self.links.append(a['src'])
        if tag == 'link' and 'stylesheet' in (a.get('rel') or '').lower().split() and a.get('href'):
            self.links.append(a['href'])


def origin(url: str) -> tuple:
    if not isinstance(url, str) or any(ord(c) <= 32 or ord(c) == 127 for c in url) or '\\' in url:
        raise ValueError('Invalid URL characters')
    p = urlsplit(url)
    if p.port == 0 or p.scheme not in ('http', 'https') or not p.hostname or p.username is not None or p.password is not None:
        raise ValueError('Expected HTTP(S) URL without credentials')
    return p.scheme, p.hostname.lower(), p.port or (443 if p.scheme == 'https' else 80)


class NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        return None


@dataclass
class FetchResult:
    body: str
    headers: dict


def fetch(url: str) -> FetchResult:
    with build_opener(ProxyHandler({}), NoRedirect()).open(Request(url, headers={'User-Agent': USER_AGENT}), timeout=SOCKET_TIMEOUT) as response:
        data = response.read(MAX_FILE_BYTES + 1)
        if len(data) > MAX_FILE_BYTES:
            raise ValueError('Response too large')
        return FetchResult(data.decode('utf-8', errors='replace'), dict(response.headers.items()))


def scan_url(url: str, authorized: bool = False, max_requests: int = DEFAULTS.max_requests,
             fetcher: Callable[[str], Union[str, FetchResult]] = fetch, *,
             cancel: Optional[Event] = None, max_seconds: float = MAX_SECONDS) -> dict:
    if authorized is not True:
        raise ScanError(Code.AUTH)
    Settings(max_requests=max_requests, max_seconds=max_seconds)
    try:
        base = origin(url)
    except (ValueError, UnicodeError):
        raise ScanError(Code.TARGET) from None
    queue = deque([urlsplit(url)._replace(fragment='').geturl()])
    queued = set(queue)
    seen, findings, errors = set(), [], []
    header_findings = []
    headers_checked = False
    deadline = monotonic() + max_seconds
    total = 0
    while queue and len(seen) < max_requests:
        if (cancel and cancel.is_set()) or monotonic() >= deadline:
            break
        current = queue.popleft()
        if current in seen:
            continue
        seen.add(current)
        # Do not expose query strings in reports.
        label = f'resource-{len(seen)}'
        try:
            result = fetcher(current)
            body = result.body if isinstance(result, FetchResult) else result
            if len(seen) == 1 and isinstance(result, FetchResult):
                header_findings = check_headers(current, result.headers)
                headers_checked = True
        except (OSError, ValueError, HTTPException, AttributeError, TypeError):
            errors.append({'url': label, 'error': 'Fetch failed or response exceeded limit'})
            continue
        if not isinstance(body, str):
            errors.append({"url": label, "error": "Invalid response body"})
            continue
        total += len(body)
        if total > MAX_WEB_CHARS:
            errors.append({"url": label, "error": TOTAL_MESSAGE})
            break
        for number, line in enumerate(io.StringIO(body, newline=None), 1):
            if (cancel and cancel.is_set()) or monotonic() >= deadline or len(findings) >= MAX_FINDINGS:
                errors.append({"url": label, "error": LIMIT_MESSAGE})
                break
            for rule in line_rules(line):
                if len(findings) >= MAX_FINDINGS:
                    break
                findings.append({'url': label, 'line': number, 'rule': rule})
        if len(findings) >= MAX_FINDINGS:
            errors.append({"url": label, "error": LIMIT_MESSAGE})
            break
        if errors and errors[-1]["error"] == LIMIT_MESSAGE:
            break
        if len(seen) == 1:
            parser = Assets()
            try:
                parser.feed(body)
                parser.close()
            except (AssertionError, ValueError, RecursionError):
                errors.append({"url": label, "error": "Invalid HTML"})
                break
            for link in parser.links:
                try:
                    candidate = urlsplit(urljoin(current, link))._replace(fragment='').geturl()
                    if origin(candidate) == base and candidate not in queued and candidate not in seen:
                        queue.append(candidate)
                        queued.add(candidate)
                        if len(queued) > max_requests:
                            break
                except (ValueError, UnicodeError):
                    continue
    if (cancel and cancel.is_set()) or monotonic() >= deadline:
        errors.append({'url': 'scan', 'error': DEADLINE_MESSAGE})
    return {'findings': findings, 'errors': errors, 'requests': len(seen), 'truncated': bool(queue), 'header_findings': header_findings, 'headers_checked': headers_checked}


