# Architecture and API

## Boundaries

| Module | Responsibility |
| --- | --- |
| `config`, `errors` | Immutable settings, bounded JSON reader, version and public error vocabulary |
| `models` | Immutable Finding, Evidence, Check and Report records, structured serialization and outcome precedence |
| `rules`, `credentials`, `headers` | Line detector protocol, rule metadata and passive checks |
| `local` | Iterative bounded traversal, path redaction and legacy list projection |
| `web`, `dependencies` | Opt-in I/O with injectable test transports, original dictionary results |
| `engine` | Typed analyze entry point and adapters for web and dependency results |
| `reporting`, `output` | HTML presentation, text escaping, exclusive JSON and HTML writes |
| `cli`, `__main__`, top-level desktop and CI controllers | Input handling, consent and user-facing output |

The core never imports Tkinter, the desktop controller or CLI when analyzing files. The top-level compatibility modules forward old imports. The wheel ships the package, typing marker, two JSON schemas and compatibility modules. Tests, examples, the benchmark and documentation live in the source archive.

## Python

```python
from pathlib import Path
from opensiteguard import analyze, Settings

report = analyze(Path("dist"), settings=Settings(redact_paths=True))
print(report.outcome, report.exit_code)
for finding in report.findings:
    print(finding.rule, finding.rule_version, finding.evidence)
payload = report.to_dict()
```

`mode="local"` is the default. `mode="web"` requires a URL and explicit `authorized=True`. A fetcher can return a string or a FetchResult. A plain string provides no headers. `mode="dependencies"` uses offline inventory unless `online=True`. A query function can provide synthetic advisory IDs for tests. A threading.Event can request cooperative cancellation.

The public compatibility functions `scan`, `scan_url`, `audit`, `inventory`, `detect`, `check_headers`, `rows` and `render` remain available through their original modules. The high-level `analyze` API reports expected scan failures as INCOMPLETE. Lower-level calls may raise ScanError, a ValueError subclass. Caller-supplied Python callbacks are trusted code. They can read inputs and raise exceptions. Never load them from the inspected project.

## Configuration

Use `--config examples/opensiteguard.json` explicitly with the CLI or CI. The program does not discover configuration in the target. Command-line request and package limits take priority, within global bounds. A redaction flag can enable redaction, never disable configured redaction. The desktop uses its existing controls and shared defaults.

| Field | Default | Scope |
| --- | --- | --- |
| schema | Required integer 1 | Configuration file only |
| redact_paths | false | Local finding paths |
| max_files | 10000 | Root and enumerated entries, including excluded directory names |
| max_bytes | 100000000 | Total eligible local content |
| max_seconds | 120 | Cooperative deadline per scan mode |
| max_requests | 10 | Website requests, 1 to 30 |
| max_packages | 100 | OSV lookups, 1 to 500 |

UTF-8 files are limited to 65,536 bytes. Duplicate and unknown keys, invalid types, non-finite numbers, symlinks and over-budget settings fail closed. JSON files can lower local budgets. Direct Python callers retain custom local budgets. No setting imports code or grants network consent. The settings schema describes the JSON shape. The loader also enforces exact integer tokens for counts, duplicate-key rejection and file constraints.

## Results and coverage

The [report schema](../opensiteguard/schemas/report-1.json) identifies `opensiteguard.report/1`. Each finding includes rule, rule version, category, severity, confidence, evidence and remediation. Confidence describes the observation. It does not confirm exploitability or the validity of a credential. Evidence contains a kind, a location and an optional 1-based line. The structured dependency adapter uses ordinal labels. File names remain visible by default.

Coverage counts eligible files, attempted HTTP requests, initial header sets, inventoried packages or completed advisory checks, depending on the check. INCOMPLETE takes precedence over FAIL, then PASS and NOT APPLICABLE. A failed local traversal discards partial findings and reports zero confirmed coverage. A web scan may keep partial findings. An unrequested OSV lookup is NOT APPLICABLE. An explicitly requested OSV lookup on an empty inventory is INCOMPLETE. Public messages use fixed codes and omit exception text.

## Extending the engine

A trusted detector accepts one decoded line and yields Rule objects with static metadata. Pass it through `extra_detectors=(my_detector,)` to `analyze` for one run. Built-ins still run. Keep identifiers stable, increase the rule version when semantics change, and never put a captured value into a rule ID, category or recommendation. There is no global plugin registry, dynamic import from configuration or evaluation of user expressions. The marker [example](../examples/private_marker.py) demonstrates the boundary.

| Planned stage | Integration point | Work still needed |
| --- | --- | --- |
| 1.3 confidentiality contracts | Settings schema and rules | Classification, allowed destinations, required evidence, ownership, enforcement, exceptions and expiration |
| 1.4 proprietary modules | Evidence, detector boundary and fixtures | Bundle provenance from supported build metadata and a larger corpus |
| 1.5 build artifacts | Local traversal and resource limits | Bounded source map analysis |
| 1.6 API contracts | Typed checks and adapters | Response schemas and destination policies |
| 1.7 regressions | Rule versions, explicit coverage and outcomes | Stable private identifiers, baselines, exceptions and history |
| 1.8 benchmark | Independent scorer and adapter format | Broader labeled corpus, validation by others and comparative measurements |

Ordinal labels and line numbers can change across builds. Never use them as permanent finding IDs. Missing evidence after an incomplete scan cannot establish resolution. The small comparison tool checks software compatibility with 1.1.0, separate from a project's future baseline.

## Operating assumptions

Use a stable trusted filesystem. The scanner skips symbolic links, Windows reparse points, special files, .git, node_modules and __pycache__ in local traversal. It does not isolate a hostile process that swaps files or ancestors during a scan. The OS may block on I/O longer than a cooperative deadline. Extension filters and UTF-8 replacement decoding can miss content. Local files are buffered individually.

Inventory covers three root manifests and caps distinct packages and issue entries at 10,000 each. OSV uses bounded responses, pagination and timeouts. An authorized website scan directly accesses its starting origin, which can include a private network if the caller selects it. No DNS pinning or service sandbox is provided. Reports are newly created with exclusive file access and mode 0600 where supported. Multiple reports are independent writes. An earlier file may remain if a later write fails.
