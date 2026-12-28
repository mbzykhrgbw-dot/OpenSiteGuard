# Validation of 1.2.0

The reference inputs were the supplied 1.1.0 public ZIP and Python wheel. All eight Python modules were byte-identical across those inputs. The original source suite passed 115 tests before changes. In the new tree only two expected version strings changed in the existing tests. The new suite adds 40 tests.

| Local check | Result |
| --- | --- |
| Linux, CPython 3.12.16 | 155 passed, zero failures or skips |
| Linux, CPython 3.13.5 | 155 passed, zero failures or skips |
| Side-by-side legacy API comparison | 176 matching observations |
| Synthetic evaluator | 12 exact cases, 9 matching rule labels, 0 extra, 0 missing |
| Local file workload | 1,000 JavaScript files, 100,000 lines, all inspected |
| HTTP integration | Real loopback server for initial page, asset and redirect refusal |
| OSV | Simulated responses including invalid data, repeated pagination and limits |
| Offline wheel | Fresh installation and upgrade from the supplied 1.1.0 wheel on Python 3.12 |
| Package checks | RECORD hashes and lengths, installed imports and entry points, schemas, pip check, CLI and CI smoke tests |

The 176 comparisons cover 144 local and desktop observations across three directory depths and both path settings, 24 simulated website responses at two request limits, and 8 inventory results using offline or simulated advisory data. These are repeated observations from a small controlled corpus. They do not prove equivalence for every possible input. The [comparison tool](../tools/compatibility.py) requires a trusted extracted copy of 1.1.0.

The synthetic workload used repeated plain JavaScript declarations in a temporary directory. It was a functional stress check. No speed claim follows from it. Both JSON Schemas were checked locally with a separate development validator. This validator is not needed to run the scanner.

The desktop controller, redaction, export and entry point were tested. A display server could not start in this environment, so visual behavior remains unverified. Python 3.9 syntax was parsed, but runtime tests used only 3.12 and 3.13. Windows, macOS, hosted workflows, live OSV and external websites were not tested. No external targets, customer repositories or real credentials were used.

## Public repository preparation (2026-12-27)

The supplied 1.2.0 source archive was rechecked on Linux with CPython 3.12.16: 155 unit tests and all 12 synthetic benchmark cases passed. The archive contained 68 UTF-8 files; no archive integrity errors were detected. Credential-pattern matches were reviewed as synthetic fixtures or detector definitions. This is a release-content review, not a proof of absence of all secrets or vulnerabilities. The packaging configuration explicitly includes the schema namespace; the README explains building a wheel offline from the source distribution. No scanner behavior was changed. GitHub-hosted CI results are tracked separately in the repository's Actions tab.

Hosted CI uses current Linux, Windows and macOS runners for Python 3.12 and 3.13, plus Ubuntu 24.04, Windows and macOS 26 Intel for the legacy Python 3.9 check. The [3.9.25 manifest](https://github.com/actions/python-versions/releases/tag/3.9.25-19039189640) provides an x64 macOS build. The two newer macOS jobs still use Apple silicon. All nine jobs run the full unittest suite. Python 3.9 is end-of-life; prefer a supported Python version. The first hosted run encountered an unavailable Python 3.9 runtime on Ubuntu 26.04 before the tests ran. The updated matrix avoids that unsupported runner/runtime combination.
