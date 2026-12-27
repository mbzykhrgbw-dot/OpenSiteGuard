# OpenSiteGuard 1.2.0 migration

Extract the ZIP into a new folder. Keep the entire opensiteguard package alongside the launcher, desktop, CI and compatibility files. Copying opensiteguard.py alone no longer provides a scanner. The existing wheel can be upgraded with pip from the new wheel. Building from source needs setuptools 77 or newer. Runtime dependencies are unchanged.

All three installed commands, the Windows launcher, standalone scripts and documented scan APIs remain available. Existing JSON shapes, desktop export formats, CI filenames and exit codes are the default. The HTML renderer retains filtering, charts, escaping and an embedded script hash. Text recommendations may differ. Use `--format structured` in the main CLI to opt into the new schema. New configuration is explicit and optional.

## Stricter behavior

- Use full option names. Abbreviations are disabled to prevent ambiguous consent.
- Python consent flags must be booleans. Counts must be integers. Invalid timeouts and malformed or duplicate JSON keys are rejected.
- Local traversal counts discovered entries before filtering, including ignored and linked entries. A tree near the limit can now return incomplete earlier. Link and special-file handling is stricter.
- Output files are created exclusively with private permissions where supported. The CI target must be a real directory and the output path cannot be a symbolic link.
- The HTML renderer treats older free-form rule labels as display text. Metadata validation applies to registered rule definitions.

The new configuration does not accept confidentiality contracts. Complete policy enforcement, provenance analysis and historical comparisons are planned separately. See [architecture](ARCHITECTURE.md).
