"""Passive, heuristic credential detection. Never returns matched values."""
import re
from heapq import merge

PATTERNS = {
    'github-token': r'\b(?:gh[pousr]_[A-Za-z0-9]{36,255}|github_pat_[A-Za-z0-9_]{40,255})\b',
    'stripe-secret': r'\b(?:sk|rk)_(?:live|test)_[A-Za-z0-9]{16,255}\b',
    'aws-access-key-id': r'\b(?:AKIA|ASIA)[A-Z0-9]{16}\b',
    'google-api-key': r'\bAIza[A-Za-z0-9_-]{35}\b',
    'openai-possible-key': r'\bsk-(?:proj-|svcacct-)?[A-Za-z0-9_-]{20,255}\b',
    'slack-token': r'\bxox[baprs]-[A-Za-z0-9-]{15,255}\b',
    'jwt-token': r'\beyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\b',
    'database-credentials': r'''(?i)\b(?:postgres(?:ql)?|mysql|mongodb(?:\+srv)?|redis|amqp)://[^\s:/@"']+:[^\s/@"']+@''',
    'possible-private-key': r'-----BEGIN (?:[A-Z0-9]+ )*PRIVATE KEY-----',
}
COMPILED = {k: re.compile(v) for k,v in PATTERNS.items()}
GENERIC = re.compile(r'''(?i)\b(?:api[_-]?key|client[_-]?secret|password|access[_-]?token|secret[_-]?key|auth[_-]?token|aws_secret_access_key)\b["']?\s*[:=]\s*(?:["']([^"'\n]{12,})["']|([^\s,;"'<>]{12,}))''')
PLACEHOLDER = re.compile(r'(?i)^(?:your[-_ ]|replace[-_ ]|change[-_ ]?me|example[-_ ]|placeholder|\$\{|<|process\.env\.|os\.environ|undefined|null)')

def detect(line: str) -> list[str]:
    """Return unique rule identifiers per line, preferring specific matches."""
    found = []
    streams = []
    for rule, pattern in COMPILED.items():
        if pattern.search(line):
            found.append(rule)
            streams.append(pattern.finditer(line))
    # Generic matches are ordered. Merge the specific spans once, even on a
    # minified bundle with many repeated assignments on a single line.
    matches = merge(*streams, key=lambda match: match.start())
    current = next(matches, None)
    for match in GENERIC.finditer(line):
        group = 1 if match.group(1) is not None else 2
        value = match.group(group)
        a, b = match.span(group)
        if PLACEHOLDER.search(value) or len(set(value)) <= 2:
            continue
        while current is not None and current.end() <= a:
            current = next(matches, None)
        if current is not None and current.start() < b:
            continue
        found.append('possible-credential')
        break
    return found
