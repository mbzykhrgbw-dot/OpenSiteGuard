# Synthetic benchmark starter

From the source root, run `python -m benchmark.adapter | python benchmark/score.py`. The adapter only passes one filename and synthetic content to the scanner at a time. Temporary folders are removed after inspection. The scoring program runs separately using the standard library. It neither imports OpenSiteGuard nor executes a supplied tool.

To evaluate another engine, read cases.json, use the name and text fields as inputs, map the engine's rule identifiers to the fixture vocabulary and emit a single JSON object. Each case ID maps to an array of observed rule IDs. Empty arrays mean completed checks with zero observations. Missing, duplicate or extra cases and null results are rejected. Keep the expected labels out of the scan.

The scorer compares sets of rule IDs per case. It sums true positives, false positives and false negatives across cases. Precision is TP / (TP + FP), recall is TP / (TP + FN), and undefined ratios are null. Exact counts cases where the sets coincide. Duplicate matches within one case collapse to one label. Scores do not measure line accuracy, runtime or harm.

The 12 fixtures test the integration and include obvious positive and negative controls. Authors can see labels. There is no held-out sample, external audit or comparative ranking. The files are covered by the repository MIT license.
