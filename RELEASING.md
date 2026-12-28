# Local release procedure

Use a clean source tree and an offline build environment with setuptools 77+ and wheel available. Run commands from the source root. The optional compatibility check imports the supplied old version, so only use a trusted source tree.

```sh
python -m unittest discover -v
python tools/compatibility.py ../trusted-1.1.0
python -m benchmark.adapter | python benchmark/score.py
python -m pip wheel --no-index --no-deps --no-build-isolation -w ../artifacts .
```

Install the new wheel in a fresh virtual environment outside the source tree. Repeat by upgrading a separate installation of 1.1.0. Check the three command entry points, package data, report schemas, CLI exit codes, CI files, imports and wheel RECORD. Archive only sources, schemas, tests, documentation, examples, workflow templates, benchmark and license. Exclude local settings, reports, bytecode, build folders, repository history and private inputs.

Before any public release, confirm the name, license authority and attribution, review contents, enable private vulnerability reporting and independently verify action pins, costs and the platform matrix. Perform GUI and authorized integration checks and get the owner's approval before publishing. No upload or deployment is part of these commands.

## Checking a published tag

Fetch the tag and download both GitHub source archives. Run
`python tools/verify_archives.py v1.2.0 source.zip source.tar.gz` from the checkout.
The script checks the embedded commit and compares every file to Git without
extracting or running archive contents. Compression and archive hashes can change.
For a public repository, include `[verify-release]` in a push commit message on
`main` to run this check once on Linux against the tag for the current version.
This additional check requires network access and does not upload anything.
