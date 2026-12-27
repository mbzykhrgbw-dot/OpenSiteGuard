"""Offline case scorer. No imports from the scanner and no execution of adapters."""
import json
import sys
from pathlib import Path


def unique(pairs):
    if len(dict(pairs)) != len(pairs):
        raise ValueError("Duplicate key")
    return dict(pairs)


def score(cases: list, results: dict) -> dict:
    ids = {c["id"] for c in cases}
    if not cases or len(ids) != len(cases) or not isinstance(results, dict) or set(results) != ids:
        raise ValueError("Expected exactly one completed result per case")
    tp = fp = fn = exact = 0
    for case in cases:
        observed = results[case["id"]]
        if not isinstance(observed, list) or not all(isinstance(s, str) and s for s in observed):
            raise ValueError("Invalid or incomplete result")
        got, wanted = set(observed), set(case["expected"])
        tp += len(got & wanted)
        fp += len(got - wanted)
        fn += len(wanted - got)
        exact += got == wanted
    return {"cases": len(cases), "exact": exact, "tp": tp, "fp": fp, "fn": fn,
            "precision": tp / (tp + fp) if tp + fp else None,
            "recall": tp / (tp + fn) if tp + fn else None}


if __name__ == "__main__":
    try:
        cases = json.loads(Path(__file__).with_name("cases.json").read_text(encoding="utf-8"))
        result = score(cases, json.load(sys.stdin, object_pairs_hook=unique))
    except (ValueError, OSError, RecursionError):
        sys.exit("Invalid or incomplete benchmark data.")
    print(json.dumps(result, indent=2))
