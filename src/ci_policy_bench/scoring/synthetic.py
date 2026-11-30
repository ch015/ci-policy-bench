"""G2 synthetic ground truth: OWASP Benchmark scoring (DESIGN §6.2, §7.2a).

Matching follows the rule DESIGN §4.2 records from BenchmarkUtils
`BenchmarkScore.compare` (SHA a52d37ee): a test case is flagged when an
alert in its file carries the expected CWE. Exceptions: expected 564 also
accepts 89; for CodeQL-format tools expected 328 also accepts 327. No
BenchmarkUtils code is copied (GPL). Per-tool CWE remapping that individual
BenchmarkUtils readers may apply is NOT replicated (DESIGN §14.5).

Per category k: TPR_k, FPR_k, J_k = TPR_k - FPR_k, precision. Score is
100 * mean_k J_k (categories weighted equally).
"""

from __future__ import annotations

import csv
from pathlib import Path, PurePosixPath

from ..model import Alert


def load_expected(path: Path) -> dict[str, dict]:
    """`# test name, category, real vulnerability, cwe, ...` CSV -> test name -> row."""
    out: dict[str, dict] = {}
    with Path(path).open(encoding="utf-8", newline="") as fh:
        for row in csv.reader(fh):
            if not row or row[0].lstrip().startswith("#"):
                continue
            name, cat, real, cwe = (x.strip() for x in row[:4])
            out[name] = {"category": cat, "real": real.lower() == "true", "cwe": int(cwe)}
    return out


def accepted_cwes(expected: int, fmt: str) -> set[int]:
    acc = {expected}
    if expected == 564:
        acc.add(89)
    if expected == 328 and fmt == "codeql":
        acc.add(327)
    return acc


def test_name(path: str) -> str:
    return PurePosixPath(path).stem


def flagged(alerts: list[Alert], expected: dict[str, dict], fmt_of: dict[str, str]) -> dict[str, bool]:
    by_test: dict[str, list[Alert]] = {}
    for a in alerts:
        by_test.setdefault(test_name(a.path), []).append(a)
    out = {}
    for name, exp in expected.items():
        out[name] = any(set(a.cwes) & accepted_cwes(exp["cwe"], fmt_of.get(a.tool, "generic"))
                        for a in by_test.get(name, []))
    return out


def _rate(n: int, d: int):
    return None if d == 0 else n / d


def score(alerts: list[Alert], expected: dict[str, dict], fmt_of: dict[str, str]) -> dict:
    hit = flagged(alerts, expected, fmt_of)
    cats: dict[str, dict] = {}
    for name in sorted(expected):
        exp = expected[name]
        c = cats.setdefault(exp["category"], {"cwe": exp["cwe"], "TP": 0, "FN": 0, "FP": 0, "TN": 0})
        key = ("TP" if hit[name] else "FN") if exp["real"] else ("FP" if hit[name] else "TN")
        c[key] += 1
    js = []
    for c in cats.values():
        c["TPR"] = _rate(c["TP"], c["TP"] + c["FN"])
        c["FPR"] = _rate(c["FP"], c["FP"] + c["TN"])
        c["J"] = None if c["TPR"] is None or c["FPR"] is None else c["TPR"] - c["FPR"]
        c["precision"] = _rate(c["TP"], c["TP"] + c["FP"])
        if c["J"] is not None:
            js.append(c)
    k = len(js)
    return {
        "categories": dict(sorted(cats.items())),
        "n_tests": len(expected),
        "n_categories_scored": k,
        "avg_TPR": sum(c["TPR"] for c in js) / k if k else None,
        "avg_FPR": sum(c["FPR"] for c in js) / k if k else None,
        "score": 100 * sum(c["J"] for c in js) / k if k else None,
    }
