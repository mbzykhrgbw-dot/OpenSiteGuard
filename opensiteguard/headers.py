"""Conservative HTTP header checks; never return raw header values."""
from urllib.parse import urlsplit


def check_headers(url: str, headers: dict) -> list[dict]:
    h = {k.lower(): v.strip() for k, v in headers.items()}
    findings = []
    def add(rule, severity, recommendation):
        findings.append(dict(rule=rule, severity=severity, recommendation=recommendation))
    if urlsplit(url).scheme != 'https':
        add('http-without-tls', 'medium', 'Serve the site over HTTPS.')
    else:
        hsts = h.get('strict-transport-security', '')
        ages = [x.partition('=')[2].strip() for x in hsts.split(';') if x.partition('=')[0].strip().lower() == 'max-age']
        if len(ages) != 1 or not ages[0].isascii() or not ages[0].isdigit() or not ages[0].strip('0'):
            add('hsts-missing-or-invalid', 'medium', 'Configure HSTS with a positive max-age after verifying HTTPS readiness.')
    csp = h.get('content-security-policy', '')
    directives = {part.split()[0].lower(): part.split()[1:] for part in csp.split(';') if part.strip()}
    if not directives:
        add('csp-missing', 'medium', 'Deploy an enforced Content-Security-Policy tailored to the site.')
    elif not any(k in directives for k in ('default-src', 'script-src', 'script-src-elem')):
        add('csp-script-policy-missing', 'low', 'Review script source restrictions in the CSP.')
    sources = directives.get('script-src', directives.get('default-src', []))
    if directives and (not sources or any(x.lower() in ('*', 'http:', 'https:', "'unsafe-inline'", "'unsafe-eval'") for x in sources + directives.get('script-src-elem', []))):
        add('csp-permissive', 'medium', 'Review broad or unsafe script sources.')
    if (not directives.get('frame-ancestors') or '*' in directives.get('frame-ancestors', [])) and h.get('x-frame-options', '').upper() not in ('DENY', 'SAMEORIGIN'):
        add('framing-protection-missing', 'medium', 'Set CSP frame-ancestors or a valid X-Frame-Options header.')
    if h.get('x-content-type-options', '').lower() != 'nosniff':
        add('nosniff-missing', 'low', 'Set X-Content-Type-Options: nosniff.')
    if h.get('referrer-policy', '').split(',')[-1].strip().lower() not in ('no-referrer', 'same-origin', 'strict-origin', 'strict-origin-when-cross-origin'):
        add('referrer-policy-review', 'low', 'Consider strict-origin-when-cross-origin or no-referrer.')
    if not h.get('permissions-policy'):
        add('permissions-policy-missing', 'info', 'Review browser feature permissions and restrict unused features.')
    for key in ('server', 'x-powered-by'):
        if h.get(key):
            add(key + '-disclosure', 'info', 'Review whether this technology disclosure is necessary.')
    return findings
