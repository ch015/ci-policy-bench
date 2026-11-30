"""Friction metrics from a PR-replay run (DESIGN §7.3).

Deterministic part (friction.json): Alerts per PR (mean, median, p95), PR
Block Rate with a project-cluster bootstrap CI, failed-run exclusions and,
when triage labels exist, the stratified block precision P̂_blk, FBR and
FB/100. Unlabelled alerts are imputed from per-stratum TP-sec rates (M
draws, seeded). Without labels FBR and FB/100 are reported as unavailable.

Wall-clock CI overhead varies between runs, so it goes to a separate
timing summary and never into friction.json.
"""

from __future__ import annotations

import math
import random
import statistics

from ..functions import language_of
from ..model import Alert
from ..util import stable_int
from .stats import ClusterBootstrap, percentile_ci, ratio

LABELS = ("TP-sec", "FP", "NB")


def alert_key(pr: str, a: dict | Alert) -> str:
    d = a if isinstance(a, dict) else a.to_dict()
    return f"{pr}|{d['tool']}|{d['rule']}|{d['path']}|{d['start']}|{d['end']}"


def stratum(a: dict) -> str:
    return f"{a['tool']}|{a.get('severity') or 'none'}|{language_of(a['path']) or 'other'}"


def _pctl(xs: list[float], q: float):
    if not xs:
        return None
    v = sorted(xs)
    return v[min(len(v) - 1, max(0, math.ceil(q * len(v)) - 1))]


def _failed_prs(runs: list[dict], tools: tuple[str, ...]) -> set[str]:
    return {r["pr"] for r in runs if r["tool"] in tools and r["status"] not in ("ok", "na")}


def stratified_precision(alert_rows: list[dict], labels: dict[str, str], positive=("TP-sec",)) -> dict:
    """P̂ = Σ_h (N_h/N) p̂_h with the finite-population variance of §7.2(c)."""
    strata: dict[str, list[dict]] = {}
    for a in alert_rows:
        strata.setdefault(stratum(a), []).append(a)
    N = len(alert_rows)
    if N == 0:
        return {"est": None, "se": None, "unlabelled_strata": []}
    est, var, missing = 0.0, 0.0, []
    for h, items in sorted(strata.items()):
        lab = [labels[alert_key(a["pr"], a)] for a in items if alert_key(a["pr"], a) in labels]
        n_h, N_h = len(lab), len(items)
        if n_h == 0:
            missing.append(h)
            continue
        p = sum(1 for x in lab if x in positive) / n_h
        w = N_h / N
        est += w * p
        if n_h > 1:
            var += w * w * p * (1 - p) / (n_h - 1) * (1 - n_h / N_h)
    if missing:
        return {"est": None, "se": None, "unlabelled_strata": missing}
    return {"est": est, "se": math.sqrt(var), "unlabelled_strata": []}


def score_friction(prs: list[dict], new_rows: list[dict], runs: list[dict], policies: dict,
                   labels: dict[str, str] | None, B: int, seed: int, imputations: int = 50) -> dict:
    by_pr: dict[str, list[dict]] = {}
    for a in new_rows:
        by_pr.setdefault(a["pr"], []).append(a)
    projects = sorted({p["project"] for p in prs})
    boot = ClusterBootstrap(projects, B, seed)
    out = {}
    for pid, pol in policies.items():
        failed = _failed_prs(runs, tuple(pol.tools))
        valid = [p for p in prs if p["pr"] not in failed]
        rows, n_new, blocked_alerts = [], [], {}
        for p in valid:
            sel = [a for a in by_pr.get(p["pr"], []) if pol.admits(Alert.from_dict(a))]
            n_new.append(len(sel))
            rows.append({"project": p["project"], "blocked": 1 if sel else 0, "one": 1})
            if sel:
                blocked_alerts[p["pr"]] = sel
        n = len(valid)
        br = (sum(r["blocked"] for r in rows) / n) if n else None
        per = boot.sums(rows, ["blocked", "one"]) if rows else []
        ci = percentile_ci(boot.replicate(per, ratio(0, 1)), 0.05) if rows else (None, None)
        res = {"n_prs": n, "n_excluded_failed": len(prs) - n,
               "alerts_per_pr": {"mean": (sum(n_new) / n) if n else None,
                                 "median": statistics.median(n_new) if n_new else None,
                                 "p95": _pctl(n_new, 0.95)},
               "block_rate": {"est": br, "ci": list(ci)},
               "n_blocked": len(blocked_alerts),
               "n_blocking_alerts": sum(len(v) for v in blocked_alerts.values())}
        flat = [a for v in blocked_alerts.values() for a in v]
        if not labels:
            res.update({"block_precision": None, "fbr": None, "fb_per_100": None,
                        "labels": "none (human triage not done)"})
        else:
            prec = stratified_precision(flat, labels)
            res["block_precision"] = prec
            res.update(_fbr(blocked_alerts, labels, br, seed, pid, imputations))
        out[pid] = res
    return out


def _fbr(blocked: dict[str, list[dict]], labels: dict[str, str], br, seed: int, pid: str, M: int) -> dict:
    flat = [a for v in blocked.values() for a in v]
    rates: dict[str, float] = {}
    for h in sorted({stratum(a) for a in flat}):
        lab = [labels[alert_key(a["pr"], a)] for a in flat if stratum(a) == h and alert_key(a["pr"], a) in labels]
        if not lab:
            return {"fbr": None, "fb_per_100": None, "labels": f"stratum {h} has no labels; FBR not estimable"}
        rates[h] = sum(1 for x in lab if x == "TP-sec") / len(lab)
    if not blocked:
        return {"fbr": None, "fb_per_100": None, "labels": "no blocked PRs"}
    rng = random.Random(stable_int(seed, "fbr", pid))
    vals = []
    for _ in range(M):
        unjust = 0
        for pr in sorted(blocked):
            tp = False
            for a in blocked[pr]:
                k = alert_key(pr, a)
                lab = labels.get(k)
                if lab is None:
                    lab = "TP-sec" if rng.random() < rates[stratum(a)] else "FP"
                if lab == "TP-sec":
                    tp = True
                    break
            unjust += 0 if tp else 1
        vals.append(unjust / len(blocked))
    fbr = sum(vals) / M
    n_lab = sum(1 for a in flat if alert_key(a["pr"], a) in labels)
    return {"fbr": fbr, "fb_per_100": None if br is None else 100 * br * fbr,
            "labels": f"{n_lab}/{len(flat)} blocking alerts labelled; preliminary (1 rater) unless ≥20% double-labelled"}


def timing_summary(timing: list[dict], policies: dict) -> dict:
    """CI Overhead upper bound: wall time of the policy's tools on the head snapshot.

    Post-filtered policies share the widest run, so this is the full-config
    time, not the time of the narrower policy (DESIGN §8.1 E3t, not done).
    """
    per_pr: dict[str, dict[str, int]] = {}
    for t in timing:
        if t["role"] == "head":
            per_pr.setdefault(t["pr"], {})[t["tool"]] = t["wall_ms"]
    out = {}
    for pid, pol in policies.items():
        xs = [sum(v.get(tool, 0) for tool in pol.tools) / 1000 for v in per_pr.values()]
        out[pid] = {"median_s": statistics.median(xs) if xs else None, "p95_s": _pctl(xs, 0.95), "n": len(xs)}
    return out
