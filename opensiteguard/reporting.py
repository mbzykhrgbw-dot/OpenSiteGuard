"""Standalone offline reports. All scan-derived strings are HTML-escaped."""
from .config import VERSION
from .rules import exposure
from .models import SCHEMA, Report
from html import escape
import hashlib
import base64
from collections import Counter

LEVELS = ('high', 'medium', 'low', 'info', 'unknown')

def rows(report):
    if isinstance(report, Report):
        report = report.to_dict()
    if isinstance(report, list):
        report = {'findings': report}
    result = []
    def add(category, severity, rule, location, advice):
        result.append((category, severity if severity in LEVELS else 'unknown', rule, location, advice))
    if report.get("schema") == SCHEMA:
        for check in report["checks"]:
            for error in check["errors"]:
                add("Coverage", "unknown", error["code"], check["name"], error["message"])
        for f in report["findings"]:
            evidence = f["evidence"]
            location = evidence["location"]
            if evidence["line"] is not None:
                location += ":" + str(evidence["line"])
            add(f["category"], f["severity"], f["rule"], location,
                f["recommendation"] + " Confidence: " + f["confidence"] + ".")
        return result
    for f in report.get('findings', []):
        rule = f['rule']
        location = f.get('file', f.get('url', '')) + (':' + str(f['line']) if 'line' in f else '')
        # Legacy report labels are untrusted display text, never detector IDs.
        metadata = exposure(rule if rule in ("source-map-reference", "sensitive-file-or-source-map")
                            else "possible-credential")
        add(metadata.category, metadata.severity, rule, location, metadata.recommendation)
    for f in report.get('header_findings', []):
        add('HTTP headers', f['severity'], f['rule'], 'Initial page', f['recommendation'])
    for p in report.get('packages', []):
        location = f"{p['ecosystem']} / {p['name']} {p['version']}"
        if p['status'] == 'vulnerable':
            for advisory in p.get('advisory_ids', []):
                add('Dependencies', 'unknown', advisory, location, 'Review the advisory in OSV and upgrade to a compatible fixed version if available.')
        else:
            add('Inventory', 'info', p['status'], location, 'Review supported inventory coverage; no finding does not guarantee safety.')
    for f in report.get('issues', []):
        add('Coverage', 'unknown', f['reason'], f['file'], 'Review the manifest manually.')
    for f in report.get('errors', []):
        add('Coverage', 'unknown', f['error'], f['url'], 'Review connectivity and scan scope.')
    if report.get('truncated'):
        add('Coverage', 'unknown', 'Request limit reached', '', 'Review unscanned resources within the authorized scope.')
    if report.get('headers_checked') is False:
        add('Coverage', 'unknown', 'Headers not checked', '', 'Review the initial HTTP response.')
    if 'packages' in report and not report.get('complete'):
        add('Coverage', 'unknown', 'Dependency audit incomplete or offline', '', 'Review inventory limitations and opt in to OSV only if authorized.')
    return result

STYLE = '''*{box-sizing:border-box}body{font:16px system-ui,sans-serif;background:#f1f5f9;color:#17233a;margin:0}header{background:#14263e;color:white;padding:2rem}main{max-width:1100px;margin:auto;padding:1rem}section{background:white;border:1px solid #dce4ee;border-radius:12px;padding:1rem;margin:1rem 0}.stats{display:grid;grid-template-columns:repeat(auto-fit,minmax(120px,1fr));gap:12px}.stat{padding:12px;background:#edf2f7;border-radius:8px}.stat strong{display:block;font-size:1.6rem}.bar{height:12px;background:#e2e8f0;border-radius:6px;overflow:hidden}.bar span{display:block;height:100%;background:#386b9e}.chartrow{display:grid;grid-template-columns:85px 1fr 40px;gap:12px;align-items:center;margin:10px 0}.filters{display:flex;flex-wrap:wrap;gap:12px}label{display:flex;flex-direction:column;gap:4px}input,select{font:inherit;padding:8px;max-width:100%;border:1px solid #8997aa;border-radius:6px}article{border-top:1px solid #dce4ee;padding:12px 0;overflow-wrap:anywhere}article h3{margin:0 0 6px}article p{margin:6px 0}.muted{color:#475569}[hidden]{display:none!important}'''
SCRIPT = '''const search=document.getElementById('search'), severity=document.getElementById('severity'), category=document.getElementById('category');function filter(){let count=0;for(const row of document.querySelectorAll('article')){const show=(!severity.value||row.dataset.severity===severity.value)&&(!category.value||row.dataset.category===category.value)&&row.textContent.toLowerCase().includes(search.value.toLowerCase());row.hidden=!show;if(show)count++;}document.getElementById('visible').textContent=String(count);}search.addEventListener('input',filter);severity.addEventListener('change',filter);category.addEventListener('change',filter);filter();'''

def render(report):
    script_hash = base64.b64encode(hashlib.sha256(SCRIPT.encode()).digest()).decode()
    entries = rows(report)
    counts = Counter(r[1] for r in entries)
    esc = lambda x: escape(str(x), quote=True)
    if isinstance(report, Report):
        report = report.to_dict()
    coverage = ""
    if isinstance(report, dict) and report.get("schema") == SCHEMA:
        checks = "".join(f'<li>{esc(c["name"])} · {esc(c["outcome"])} · {esc(c["inspected"])} inspected</li>'
                         for c in report["checks"])
        coverage = f'<section><h2>{esc(report["outcome"])}</h2><ul>{checks}</ul></section>'
    stats = ''.join(f'<div class="stat"><strong>{counts[l]}</strong>{l.title()}</div>' for l in LEVELS)
    bars = ''.join(f'<div class="chartrow"><span>{l.title()}</span><div class="bar"><span style="width:{100*counts[l]/max(1,len(entries)):.2f}%"></span></div><span>{counts[l]}</span></div>' for l in LEVELS)
    options = lambda values: ''.join(f'<option value="{esc(v)}">{esc(v.title())}</option>' for v in values)
    cards = ''.join(f'<article data-severity="{esc(s)}" data-category="{esc(c)}"><h3>{esc(rule)}</h3><p class="muted">{esc(c)} · {esc(s.title())}</p><p>{esc(loc)}</p><p>{esc(advice)}</p></article>' for c,s,rule,loc,advice in entries)
    return f'''<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1"><meta http-equiv="Content-Security-Policy" content="default-src 'none'; script-src 'sha256-{script_hash}'; style-src 'unsafe-inline'; base-uri 'none'; form-action 'none'"><title>OpenSiteGuard {VERSION} report</title><style>{STYLE}</style></head><body><header><h1>OpenSiteGuard</h1><p>Security report · v{VERSION}</p></header><main>{coverage}<section><h2>Overview · {len(entries)} entries</h2><p class="muted">Heuristic findings, inventory and coverage notices. Severity is provisional; unknown is not low risk. A clean report is not a security guarantee. Locations may contain sensitive information.</p><div class="stats">{stats}</div></section><section><h2>Severity distribution</h2>{bars}</section><section><h2>Report details</h2><div class="filters"><label>Search<input id="search" type="search"></label><label>Severity<select id="severity"><option value="">All</option>{options(LEVELS)}</select></label><label>Category<select id="category"><option value="">All</option>{options(sorted(set(r[0] for r in entries)))}</select></label></div><p aria-live="polite"><span id="visible">{len(entries)}</span> visible entries</p>{cards or '<p>No entries recorded.</p>'}<noscript>Filters require JavaScript; all entries remain visible.</noscript></section></main><script>{SCRIPT}</script></body></html>'''
