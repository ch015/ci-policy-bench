"""B1 permutation baseline (chance level, DESIGN §8.3).

Each V- alert of the policy is moved to a uniformly random line in the same
file (span length, rule and CWE kept), and Det_loc is recomputed. The file
variant moves the alert to a random target-language file of the snapshot,
chosen in proportion to its line count. The result is the expected chance
level E[Recall_loc^perm] that every recall table reports next to the real value.
"""

from __future__ import annotations

import random
from dataclasses import replace

from ..cwe import CweMatcher
from ..matching import FixLocation, loc
from ..model import Alert
from ..snapshot import FileInfo
from ..util import stable_int


def perm_det_prob(alerts: list[Alert], L: FixLocation, pre: dict[str, FileInfo], target_cwes,
                  cwe: CweMatcher, loc_level: str, cwe_level: str, reps: int, seed: int,
                  key: str, across_files: bool = False, k: int = 0) -> float:
    cands = [a for a in alerts if cwe.match(a.cwes, target_cwes, cwe_level) and a.path in pre]
    if not cands:
        return 0.0
    rng = random.Random(stable_int(seed, "perm", key, loc_level, across_files))
    files = sorted(pre)
    weights = [max(pre[f].n_lines, 1) for f in files]
    hits = 0
    for _ in range(reps):
        hit = False
        for a in cands:
            path = a.path
            if across_files:
                path = rng.choices(files, weights=weights, k=1)[0]
            n = max(pre[path].n_lines, 1)
            span = a.end - a.start
            start = rng.randint(1, n)
            moved = replace(a, path=path, start=start, end=min(n, start + span))
            if loc(moved, L, loc_level, k):
                hit = True
                break
        hits += hit
    return hits / reps
