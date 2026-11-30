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
from .stats import ClusterBootstrap, clopper_pearson, percentile_ci, ratio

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
               "block_rate": {"est": br, "ci": list(ci),
                              "cp_ci": list(clopper_pearson(sum(r["blocked"] for r in rows), n, 0.05)) if n else [None, None],
                              "n_clusters": len({r["project"] for r in rows})},
               "n_blocked": len(blocked_alerts),
               "n_blocking_alerts": sum(len(v) for v in blocked_alerts.values())}
        flat = [a for v in blocked_alerts.values() for a in v]
        if not labels:
            res.update({"block_precision": None, "fbr": None, "fb_per_100": None,
                        "labels": "none (human triage not done)"})
        else:
            res["block_precision"] = stratified_precision(flat, labels)
            res["block_precision_nb"] = stratified_precision(flat, labels, positive=("TP-sec", "NB"))
            res.update(_fbr(blocked_alerts, labels, br, seed, pid, imputations,
                            {p["pr"]: p["project"] for p in valid}))
        out[pid] = res
    return out


def _rates(flat: list[dict], labels: dict[str, str], justified: tuple[str, ...]) -> dict[str, float] | str:
    rates: dict[str, float] = {}
    for h in sorted({stratum(a) for a in flat}):
        lab = [labels[alert_key(a["pr"], a)] for a in flat if stratum(a) == h and alert_key(a["pr"], a) in labels]
        if not lab:
            return f"stratum {h} has no labels; not estimable"
        rates[h] = sum(1 for x in lab if x in justified) / len(lab)
    return rates


def fbr_estimate(blocked: dict[str, list[dict]], labels: dict[str, str], projects: dict[str, str],
                 seed: int, key: str, M: int = 50, B: int = 200, justified: tuple[str, ...] = ("TP-sec",),
                 group_by_rule: bool = False) -> dict:
    """False Block Rate with multiple imputation and Rubin's rules (DESIGN §7.3).

    A blocked PR is unjust when none of its blocking alerts is justified
    (`justified` labels; NB counts as justified in the NB variant).
    Unlabelled alerts are imputed from per-stratum rates; with
    `group_by_rule` one draw is shared by all alerts of the same (PR, rule),
    the design's sensitivity variant. For each of M imputations the FBR and
    its project-cluster bootstrap variance are computed; Rubin's rules give
    T = W + (1 + 1/M) B and a normal 95% interval clipped to [0, 1]
    (review MJ-02).
    """
    if not blocked:
        return {"est": None, "ci": [None, None], "note": "no blocked PRs"}
    flat = [a for v in blocked.values() for a in v]
    rates = _rates(flat, labels, justified)
    if isinstance(rates, str):
        return {"est": None, "ci": [None, None], "note": rates}
    prs = sorted(blocked)
    boot = ClusterBootstrap([projects[p] for p in prs], B, stable_int(seed, "fbr-boot", key))
    rng = random.Random(stable_int(seed, "fbr", key, group_by_rule, justified))
    qs, us = [], []
    for _ in range(M):
        rows = []
        for pr in prs:
            drawn: dict[str, bool] = {}
            ok = False
            for a in blocked[pr]:
                lab = labels.get(alert_key(pr, a))
                if lab is not None:
                    j = lab in justified
                else:
                    g = a["rule"] if group_by_rule else alert_key(pr, a)
                    if g not in drawn:
                        drawn[g] = rng.random() < rates[stratum(a)]
                    j = drawn[g]
                if j:
                    ok = True
            rows.append({"project": projects[pr], "u": 0 if ok else 1, "one": 1})
        q = sum(r["u"] for r in rows) / len(rows)
        reps = boot.replicate(boot.sums(rows, ["u", "one"]), ratio(0, 1))
        mu = sum(reps) / len(reps) if reps else q
        u = sum((x - mu) ** 2 for x in reps) / (len(reps) - 1) if len(reps) > 1 else 0.0
        qs.append(q)
        us.append(u)
    qbar = sum(qs) / M
    W = sum(us) / M
    Bv = sum((q - qbar) ** 2 for q in qs) / (M - 1) if M > 1 else 0.0
    T = W + (1 + 1 / M) * Bv
    half = 1.96 * math.sqrt(T)
    return {"est": qbar, "ci": [max(0.0, qbar - half), min(1.0, qbar + half)],
            "within_var": W, "between_var": Bv, "imputations": M, "bootstrap_B": B,
            "n_clusters": len(set(projects[p] for p in prs))}


def _fbr(blocked: dict[str, list[dict]], labels: dict[str, str], br, seed: int, pid: str, M: int,
         projects: dict[str, str]) -> dict:
    main = fbr_estimate(blocked, labels, projects, seed, pid, M)
    nb = fbr_estimate(blocked, labels, projects, seed, pid + "|nb", M, justified=("TP-sec", "NB"))
    grp = fbr_estimate(blocked, labels, projects, seed, pid + "|rule", M, group_by_rule=True)
    flat = [a for v in blocked.values() for a in v]
    n_lab = sum(1 for a in flat if alert_key(a["pr"], a) in labels)

    def per100(f):
        if br is None or f["est"] is None:
            return None
        # BR is treated as fixed here; its own CI is reported separately.
        return {"est": 100 * br * f["est"], "ci": [None if c is None else 100 * br * c for c in f["ci"]]}

    return {"fbr": main, "fb_per_100": per100(main), "fbr_nb": nb, "fb_per_100_nb": per100(nb),
            "fbr_by_pr_rule": grp, "n_labelled_blocking": n_lab, "n_blocking": len(flat)}


def degeneracy(policies: dict) -> dict:
    """DESIGN §7.3: FBR is degenerate when, for a majority of the policies
    with an FBR interval, its lower bound exceeds 0.9; RQ4 then uses BR."""
    lows = [r["fbr"]["ci"][0] for r in policies.values()
            if isinstance(r.get("fbr"), dict) and r["fbr"].get("ci", [None])[0] is not None]
    if not lows:
        return {"evaluable": False, "degenerate": None, "n_policies": 0}
    k = sum(1 for x in lows if x > 0.9)
    return {"evaluable": True, "degenerate": k > len(lows) / 2, "n_policies": len(lows), "n_lower_gt_0.9": k}


def timing_summary(timing: list[dict], policies: dict) -> dict:
    """CI Overhead upper bound: wall time of the policy's tools on the head snapshot.

    Post-filtered policies share the widest run, so this is the full-config
    time, not the time of the narrower policy (DESIGN §8.1 E3t, not done).
    """
    per_pr: dict[str, dict[str, int]] = {}
    cached: dict[str, dict[str, bool]] = {}
    for t in timing:
        if t["role"] == "head":
            per_pr.setdefault(t["pr"], {})[t["tool"]] = t["wall_ms"]
            cached.setdefault(t["pr"], {})[t["tool"]] = bool(t.get("cached"))
    out = {}
    for pid, pol in policies.items():
        xs = [sum(v.get(tool, 0) for tool in pol.tools) / 1000 for v in per_pr.values()]
        nc = sum(1 for pr, v in cached.items() if any(v.get(tool) for tool in pol.tools))
        out[pid] = {"median_s": statistics.median(xs) if xs else None, "p95_s": _pctl(xs, 0.95), "n": len(xs),
                    "n_with_cached_runs": nc}
    return out
