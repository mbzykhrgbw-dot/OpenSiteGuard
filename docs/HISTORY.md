# OpenSiteGuard

A small, dependency-free Python scanner for local web build directories. Run only on projects you own or are authorized to inspect.

## Usage

Python 3.9 or newer:

```sh
python opensiteguard.py ./dist
python -m unittest -v
```

The scanner reports possible hardcoded credentials, private-key markers, source-map references and sensitive filenames as JSON without printing matched secret values. Exit status 1 indicates findings; 0 indicates none.

## Limitations

Heuristic checks can miss secrets and produce false positives. This version does not scan dependency vulnerabilities or API authorization. Files larger than 5 MB are skipped. A clean report is not a security guarantee.

## License

MIT proposed; confirm copyright holder before publication.

## Version 0.2.0 — authorized online scanning

```sh
python opensiteguard.py --url https://your-site.example --authorized --max-requests 10
```

Only use with permission. Fetches the supplied page and directly linked same-origin scripts and stylesheets, without following redirects, guessing paths, executing JavaScript or submitting forms. Limits: 1–30 requests, 5 MB per response, 5-second socket timeout. Reports omit query strings and matched secret values. Online exit status 2 indicates errors or incomplete coverage due to request limits. No external dependencies. Tests use simulated HTTP responses; live network behavior has not been validated. URLs may still contain sensitive path segments. No claim of comprehensive security coverage.

## Version 0.3.0 — HTTP security headers

Online reports now include `headers_checked` and `header_findings` with rule, severity and remediation. Checks apply to the initial page only, not linked assets. Raw header values are not included. Missing headers are heuristic findings, not proof of exploitability. CSP checks are partial and do not validate the full policy; repeated headers may be collapsed. A missing Permissions-Policy or technology disclosure is informational. Existing online exit codes apply, including header findings. Tests use simulated responses, not live public websites.

## Version 0.4.0 — advanced credential detection

Shared passive detector for local and online content: GitHub tokens, Stripe secret/restricted keys, AWS access key IDs, Google API keys, possible OpenAI keys, Slack tokens, JWT-shaped strings, database URLs with credentials and private-key markers. Generic assignments now include quoted JSON keys and unquoted environment values. More text extensions and `.env` files are scanned. Generic placeholder filtering and overlapping-match suppression reduce some duplicate findings. Findings contain rule identifiers, locations and line numbers, not matched values. No credential validation or authentication requests are performed.

Detection is heuristic and line-based; formats may change, and encoded, split or short secrets can be missed. AWS IDs and JWT-shaped strings alone do not prove a usable secret. Placeholder filtering can miss real credentials. Only one finding per rule per line is emitted. Filenames and URL paths may themselves contain sensitive data; review reports before sharing. Scan only authorized content and use a local build directory for exposure analysis, not a private source tree unless intended.

Tests: `python -m unittest -v` (37 tests, including 17 new synthetic credential tests). Online tests remain simulated. MIT license remains proposed pending copyright confirmation.

## Version 0.5.0 — dependency inventory and OSV

```sh
python opensiteguard.py ./project --dependencies
python opensiteguard.py ./project --dependencies --osv --max-packages 100
```

This separate mode inventories root-level requirements.txt (simple exact pins), package.json (exact versions when no lockfile exists), and npm package-lock.json v2/v3 (including nested installed dependency entries). It does not install or execute packages. Unsupported declarations are reported without their raw values. Offline mode does not check vulnerabilities. With explicit --osv, package names, ecosystems and versions are sent to https://api.osv.dev/v1/query; do not enable for confidential package inventories without permission. The API returns advisory IDs; see https://osv.dev/ for details. Queries have a five-second socket timeout, 5 MB response cap and ten-page limit per package. Exit 2 indicates reported inventory issues or incomplete online checks, 1 indicates known vulnerabilities, 0 otherwise (offline 0 is not a security clearance).

Limitations: no version-range resolution, Python transitive dependency discovery, recursive manifest discovery, npm lockfile v1, workspace resolution, installed-version verification, latest-version checks or exploitability assessment. Completeness refers only to the supported inventory, not the entire project. OSV requests are tested with synthetic responses; live API connectivity has not been verified. No new external Python dependencies. MIT remains proposed. 48 automated tests.

## Version 0.6.0 — standalone HTML reports

Add `--html report.html` to any existing scan command to create a new offline HTML file while preserving JSON stdout and existing scan exit codes. Existing report files are not overwritten. The report includes severity counts, a distribution chart, searchable entries, severity/category filters and remediation suggestions. Dependency advisories have unknown severity because OSV IDs alone do not establish severity. Inventory and coverage notices are included in counts. Credential severity is heuristic. No external assets or network calls are made by the report. Scan-derived text is escaped; filenames and URL paths can still contain sensitive information. Keep reports private and preferably outside the scanned directory. Browser rendering and interactive controls have not been tested in a real browser. MIT remains proposed.

## Continuous integration (0.7.0)

The included `.github/workflows/tests.yml` runs the unit suite on pushes and pull requests. Copy `examples/security-scan.yml` into your authorized project's `.github/workflows/` and adjust the scanner and website paths. Scan built public files, not private server source. For dependency inventory, the selected directory must also contain the supported manifests; otherwise no packages may be found. The workflow is offline by default; add `--osv` only if you authorize sending package names and versions to OSV.

Run locally: `python ci_scan.py ./public --output ./osg-reports` (output must be a new directory outside the scanned tree). Reports include exposure and dependency JSON/HTML and summary JSON. Exit 0 means no findings in the checks performed, 1 means findings, 2 means incomplete checks or execution errors. Offline inventory is not a vulnerability clearance. Configure required status checks in GitHub branch protection if desired. Reports are uploaded even on failure when available; review artifact access before use on public repositories. Retention is seven days. Action versions use major tags; pin reviewed commit SHAs before production use. GitHub Actions usage may be subject to account limits or charges; no workflow has been activated by this release.

The original CLI also accepts `--json PATH` for a new JSON report file. GitHub-hosted execution has not been tested.

## Version 0.8.0 — desktop interface

Install Python 3.9+ with Tkinter. On Windows, double-click `OpenSiteGuard.pyw` (requires Python file association). On other desktop systems, open it with Python or run `python desktop.py`. Linux may require the system python3-tk package. No pip dependencies. The interface supports local files, authorized websites, dependency inventory and combined local scans, optional OSV, filtering, finding details and HTML/JSON exports. Double-click a finding for full details. Existing reports are never overwritten. The CLI and CI workflow remain available. Desktop scanning runs in a worker thread; closing is disabled while a scan runs. GUI layout and interaction require a graphical desktop for manual verification.

## Version 0.9.0 — review

Local traversal prunes excluded directories, rejects a symlink root and fails on oversized eligible files rather than silently reporting a clean scan. Manifest reads are bounded. Online URL validation rejects whitespace, controls and backslashes; asset deduplication uses a set and queue. Reports authorize only the fixed JavaScript by SHA-256 CSP hash. Desktop filters reuse normalized rows and show coverage warnings.

Remaining limitations: no comprehensive browser or live OSV/GitHub integration validation; URL paths and local filenames can contain sensitive data, so keep reports private. Local scans assume a trusted, stable filesystem (concurrent changes are not protected against). Online scans use the configured network environment; scan only authorized origins. HTTP timeouts are per operation, not a global deadline. The scanner is heuristic, not a security certification. MIT licensing and release ownership remain to be finalized.
