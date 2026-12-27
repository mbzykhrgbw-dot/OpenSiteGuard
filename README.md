# OpenSiteGuard 1.2.0

OpenSiteGuard checks authorized web builds for accidental exposure of credentials, source maps and sensitive files. It also checks HTTP headers and inventories selected dependency manifests. Python 3.9+ is required. The core uses the standard library and runs offline by default.

[Guida rapida in italiano](docs/AVVIO.md) · [Architecture and API](docs/ARCHITECTURE.md) · [Migration](docs/RELEASE_NOTES.md) · [Validation](docs/VALIDATION.md)

## Start locally

Run these commands in the extracted source tree. The example scans a synthetic input folder and writes new files outside it. Pick unused output names.

```sh
python -m opensiteguard --version
python opensiteguard.py ./examples --redact-paths --html report.html --json report.json
python -m opensiteguard ./examples --config examples/opensiteguard.json --format structured
python -m unittest discover -v
```

For installation, download the source archive or clone the repository. Use a virtual environment with setuptools 77+ and wheel available. From the source root, build a wheel offline:

```sh
python -m pip wheel --no-index --no-deps --no-build-isolation -w ../artifacts .
```

Then install the resulting wheel (or a wheel from the GitHub release, if provided). Run installed commands outside the source tree, from the directory containing the wheel.

```sh
python -m pip install --no-index --no-deps opensiteguard-1.2.0-py3-none-any.whl
opensiteguard --version
opensiteguard ./dist --redact-paths
opensiteguard-ci ./dist --output ../osg-reports --redact-paths
```

Use `opensiteguard-desktop` or `python desktop.py` for the desktop interface. Windows also supports `OpenSiteGuard.pyw` when associated with Python. Tkinter and a display are required for the window. The desktop and CI exports retain the original layout. CI requires a new output directory outside the scanned tree. The example workflow does not upload reports. Review action pins, costs and access before enabling any hosted workflow.

## What runs

| Command arguments | Coverage | Network |
| --- | --- | --- |
| `./dist` | Eligible local files, credential patterns, sensitive filenames and source map references | None |
| `./project --dependencies` | Root requirements.txt pins, npm exact declarations or package-lock.json v2/v3 | None |
| `./project --dependencies --osv --max-packages 100` | Inventory plus OSV advisories | Sends package names, ecosystems and versions to OSV |
| `--url https://your-site.example --authorized --max-requests 10` | First page, selected headers and directly linked scripts and stylesheets on the same origin | Direct HTTP(S) requests without environment proxies or redirects |

Scan only projects you own or have permission to inspect. Use a reviewed, stable filesystem and a trusted entry URL. Never supply arbitrary third-party URLs through a public service. The scanner does not execute target JavaScript, validate credentials, follow forms, resolve all dependencies, or analyze application access controls.

## Read the result

The default JSON and exit codes preserve the 1.1 behavior. Use `--format structured` for versioned observations, severity, confidence, evidence and per-check coverage. The structured dependency view summarizes inventory and uses package ordinals. Use the default report for package details.

| Exit | Structured outcome | Meaning |
| --- | --- | --- |
| 0 | PASS | Completed applicable checks returned no findings |
| 0 | NOT APPLICABLE | No applicable input, such as an empty build folder |
| 1 | FAIL | One or more findings require review |
| 2 | INCOMPLETE | A requested check could not finish, even if findings exist |

Invalid arguments, configuration errors and output errors also exit with 2. A successful inventory does not imply a completed advisory check. For deployment gates, check the expected coverage and the outcome. A zero exit on an empty folder is retained for compatibility.

## Privacy and limits

Keep reports private. Local paths are visible unless you select `--redact-paths` or configure redaction. Source snippets, matched credential values and full website URLs are excluded from built-in findings. Names and versions in legacy dependency reports can identify private packages. Review confirmed exposures privately and rotate compromised credentials.

Local defaults are 10,000 entries including the root, 5 MB per eligible file, 100 MB total and a cooperative 120-second deadline. Local scans stop at 20,000 findings. Website checks allow 1–30 requests with a 5 MB response limit, 30 million decoded characters in total and five-second socket timeouts. Blocking operations can outlast cooperative deadlines. See [technical limits](docs/ARCHITECTURE.md) for exclusions.

## Development

The [12 synthetic benchmark cases](benchmark/README.md) exercise the evaluator and offer a small regression suite. The [marker example](examples/private_marker.py) demonstrates how to add a local confidentiality check. Full contracts, bundler provenance, historical baselines and an independently evaluated benchmark are future work.

See [CONTRIBUTING.md](CONTRIBUTING.md), [SECURITY.md](SECURITY.md), [CHANGELOG.md](CHANGELOG.md) and [RELEASING.md](RELEASING.md). The [MIT license](LICENSE) is preserved. Historical notes in [docs/HISTORY.md](docs/HISTORY.md) describe earlier versions.
