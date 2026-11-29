"""Project-cluster bootstrap and exact McNemar test (DESIGN §7.6)."""

from __future__ import annotations

import math
import random
from typing import Callable, Sequence


class ClusterBootstrap:
    """Resample projects (clusters) with replacement.

    The same resample index lists are reused for every metric and policy, so
    differences between policies are paired by construction.
    """

    def __init__(self, clusters: Sequence[str], B: int, seed: int):
        self.clusters = sorted(set(clusters))
        self.B = B
        rng = random.Random(seed)
        n = len(self.clusters)
        self.samples = [[rng.randrange(n) for _ in range(n)] for _ in range(B)] if n else []

    def sums(self, rows: list[dict], keys: Sequence[str]) -> list[list[float]]:
        """Per-cluster sums of each key, in cluster order."""
        pos = {c: i for i, c in enumerate(self.clusters)}
        out = [[0.0] * len(keys) for _ in self.clusters]
        for r in rows:
            i = pos[r["project"]]
            for j, k in enumerate(keys):
                out[i][j] += float(r[k])
        return out

    def replicate(self, per_cluster: list[list[float]], stat: Callable[[list[float]], float | None]) -> list[float]:
        vals = []
        width = len(per_cluster[0]) if per_cluster else 0
        for idx in self.samples:
            tot = [0.0] * width
            for i in idx:
                row = per_cluster[i]
                for j in range(width):
                    tot[j] += row[j]
            v = stat(tot)
            if v is not None:
                vals.append(v)
        return vals


def percentile_ci(values: list[float], alpha: float) -> tuple[float | None, float | None]:
    if not values:
        return None, None
    v = sorted(values)
    n = len(v)
    lo = v[max(0, int(math.floor(alpha / 2 * n)))]
    hi = v[min(n - 1, int(math.ceil((1 - alpha / 2) * n)) - 1)]
    return lo, hi


def mcnemar_exact(x: Sequence[bool], y: Sequence[bool]) -> dict:
    """Exact two-sided McNemar test on paired binary outcomes."""
    b = sum(1 for a, c in zip(x, y) if a and not c)
    c = sum(1 for a, d in zip(x, y) if d and not a)
    n = b + c
    if n == 0:
        return {"b": b, "c": c, "p": 1.0}
    k = min(b, c)
    tail = sum(math.comb(n, i) for i in range(k + 1)) / (2 ** n)
    return {"b": b, "c": c, "p": min(1.0, 2 * tail)}


def _binom_cdf(k: int, n: int, p: float) -> float:
    """P(X <= k) for X ~ Binomial(n, p), summed in log space."""
    if p <= 0.0:
        return 1.0
    if p >= 1.0:
        return 1.0 if k >= n else 0.0
    lp, lq = math.log(p), math.log1p(-p)
    lc = math.lgamma(n + 1)
    return min(1.0, sum(math.exp(lc - math.lgamma(i + 1) - math.lgamma(n - i + 1) + i * lp + (n - i) * lq)
                        for i in range(0, k + 1)))


def clopper_pearson(k: int, n: int, alpha: float) -> tuple[float | None, float | None]:
    """Exact (Clopper-Pearson) two-sided 1-alpha interval for k successes in n.

    Ignores clustering, so it is reported next to the bootstrap interval as a
    check at 0/1 boundaries, not as the decision interval (review M-09).
    """
    if n <= 0:
        return None, None

    def solve(f, target):  # f increasing in p
        lo, hi = 0.0, 1.0
        for _ in range(100):
            mid = (lo + hi) / 2
            if f(mid) < target:
                lo = mid
            else:
                hi = mid
        return (lo + hi) / 2

    lower = 0.0 if k == 0 else solve(lambda p: 1 - _binom_cdf(k - 1, n, p), alpha / 2)
    upper = 1.0 if k == n else solve(lambda p: 1 - _binom_cdf(k, n, p), 1 - alpha / 2)
    return lower, upper


def ratio(num_idx: int, den_idx: int) -> Callable[[list[float]], float | None]:
    def f(t: list[float]) -> float | None:
        return None if t[den_idx] == 0 else t[num_idx] / t[den_idx]
    return f
