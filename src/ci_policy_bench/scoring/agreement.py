"""Inter-rater agreement for triage labels (DESIGN §6.3-5, §7.6).

Cohen's kappa, PABAK (prevalence- and bias-adjusted kappa) and Gwet's AC1
for two raters over the same items, with class prevalences.
"""

from __future__ import annotations

from collections import Counter


def agreement(a: list[str], b: list[str], classes: list[str]) -> dict:
    if len(a) != len(b):
        raise ValueError("raters must label the same items")
    n = len(a)
    if n == 0:
        return {"n": 0, "observed": None, "kappa": None, "pabak": None, "ac1": None, "prevalence": {}}
    q = len(classes)
    po = sum(1 for x, y in zip(a, b) if x == y) / n
    ca, cb = Counter(a), Counter(b)
    pe = sum((ca[c] / n) * (cb[c] / n) for c in classes)
    kappa = None if pe == 1 else (po - pe) / (1 - pe)
    pabak = (q * po - 1) / (q - 1) if q > 1 else None
    pi = {c: (ca[c] + cb[c]) / (2 * n) for c in classes}
    pe_g = sum(p * (1 - p) for p in pi.values()) / (q - 1) if q > 1 else 0.0
    ac1 = None if pe_g == 1 else (po - pe_g) / (1 - pe_g)
    return {"n": n, "observed": po, "kappa": kappa, "pabak": pabak, "ac1": ac1,
            "prevalence": dict(sorted(pi.items()))}
