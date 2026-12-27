# 1.2.0

- Split the command line and scanner into a Python package with typed observations, explicit settings and stable error codes.
- Kept 1.1 command and import paths. Added structured JSON and HTML coverage with per-check outcomes.
- Bounded discovery, inventory notices and repeated credential matching. Centralized exclusive report writes.
- Added 40 tests, a trusted marker example, a comparison runner and a 12-case synthetic benchmark with a separate scorer.
- See [migration notes](docs/RELEASE_NOTES.md) for stricter input checks and build requirements.

# 1.1.0

- Public preview preparation; reject empty URL userinfo and invalid deadlines; report cancelled online scans as incomplete.
- CI path redaction and no automatic report upload; cross-platform test matrix.
- Release notes and issue templates.

# 1.0.3

- Added real loopback HTTP regression tests, repeated OSV pagination token detection, port-zero rejection, direct HTTP connections and desktop path redaction.
- Documented offline installation, GUI smoke test and benchmark.

# Changelog

- 1.0.0: Release documentation, MIT license text, version command and release tests.
- 0.9.0: Bounded reads, URL validation, report CSP and review tests.
- 0.8.0: Tkinter desktop interface.
- 0.7.0: CI scanner and GitHub Actions examples.
- 0.6.0: Offline interactive HTML reports.
- 0.5.0: Dependency inventory and optional OSV queries.
- 0.4.0: Expanded credential heuristics.
- 0.3.0: HTTP security header checks.
- 0.2.0: Authorized online scans.
- 0.1.0: Local scanner.

## 1.0.1

- Harden OSV response handling, scan budgets, URL redaction, header checks and cancellation. Pin workflow actions; upstream verification pending.

## 1.0.2
- Centralized release metadata and local scan defaults.
- Added installable package and CLI/GUI entry points.
- Added optional local path redaction, bounded reads and incremental line iteration.
- Hardened inventory validation, cancellation and OSV response handling.
- Added eight regression tests.
