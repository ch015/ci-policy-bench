"""RQ1/RQ2b metrics: Recall_loc, Recall_fix, RAR, Persistence, Recall_fix^pre.

Implements DESIGN §7.1 with the identity Recall_loc = Recall_fix + RAR, the
B1 chance level (§8.3), project-cluster bootstrap CIs (§7.6), and the
preregistered H2/H4 decision rules (§2.2).
"""

from __future__ import annotations

from ..cwe import CweMatcher
from ..diffmap import FileDiff
from ..matching import CWE_LEVELS, LOC_LEVELS, FixLocation, evaluate
from ..model import Alert
from ..policy import Policy, UnionPolicy, union
from ..snapshot import FileInfo
from ..util import CpbError
from .baseline import perm_det_prob
from .stats import ClusterBootstrap, clopper_pearson, mcnemar_exact, percentile_ci, ratio

KEYS = ("one", "det_loc", "det_fix", "res", "det_fix_pre", "det_fix_noleak", "det_fix_pre_hi")

# Decision guards for preregistered verdicts (DESIGN §2.2, review M-09). A
# percentile bootstrap at a 0/1 boundary or with few clusters gives a
# zero-width interval, which must not turn into "rejected".
DEFAULT_GUARDS = {"min_n": 30, "min_clusters": 10, "min_defined_frac": 0.95}


def _r(x):
    return None if x is None else round(float(x), 6)


class CveData:
    def __init__(self, rec: dict):
        self.rec = rec
        self.id = rec["cve_id"]
        self.project = rec["project"]
        self.cwes = rec["cwes"]
        self.published = rec["published"]
        self.L = FixLocation.from_dict(rec["L"])
        self.pre_index = {p: FileInfo.from_dict(v) for p, v in rec["pre_index"].items()}
        self.diffs = [FileDiff.from_dict(d) for d in rec["diffs"]]
        self.leak = rec.get("leak", {})


def build_policies(cfg_policies: list[dict], known_tools: set[str]) -> dict[str, Policy | UnionPolicy]:
    out: dict[str, Policy | UnionPolicy] = {}
    for d in cfg_policies:
        if "union" in d:
            continue
        p = Policy.from_dict(d, known_tools)
        if p.id in out:
            raise CpbError(f"duplicate policy id {p.id}")
        out[p.id] = p
    for d in cfg_policies:
        if "union" in d:
            parts = []
            for pid in d["union"]:
                if pid not in out or isinstance(out[pid], UnionPolicy):
                    raise CpbError(f"union {d.get('id')}: unknown single policy {pid!r}")
                parts.append(out[pid])
            u = union(parts, d.get("id"))
            out[u.id] = u
    return out


class Scorer:
    def __init__(self, cves: list[dict], alerts: list[dict], runs: list[dict], born: dict,
                 cfg: dict, cwe: CweMatcher):
        self.cfg = cfg
        self.cwe = cwe
        self.raw_cves, self.raw_runs = cves, runs
        self.cves = [CveData(c) for c in cves]
        self.alerts: dict[tuple[str, str], list[Alert]] = {}
        for a in alerts:
            self.alerts.setdefault((a["cve_id"], a["role"]), []).append(Alert.from_dict(a))
        self.status = {(r["cve_id"], r["role"], r["tool"]): r["status"] for r in runs}
        self.born = born
        m = cfg.get("matching", {})
        self.loc_level = m.get("loc", "func")
        self.cwe_level = m.get("cwe", "family")
        self.k = int(m.get("k", 0))
        if self.loc_level not in LOC_LEVELS or self.cwe_level not in CWE_LEVELS:
            raise CpbError(f"bad matching levels {self.loc_level}/{self.cwe_level}")
        b = cfg.get("bootstrap", {})
        self.seed = int(cfg.get("seed", 0))
        self.B = int(b.get("B", 2000))
        self.reps = int(cfg.get("permutation", {}).get("reps", 200))

    # -- per-CVE -----------------------------------------------------------
    def failed_tools(self, c: CveData, tools) -> set[str]:
        # "na" = tool does not support the CVE's languages: no alerts, not a failure
        return {t for t in tools for role in ("pre", "post")
                if self.status.get((c.id, role, t)) not in ("ok", "na")}

    def failed(self, c: CveData, policy) -> bool:
        """A single policy fails if any of its tools failed. A union fails only
        if every part failed; otherwise it uses the parts that ran (review m-06)."""
        if isinstance(policy, UnionPolicy):
            return all(self.failed_tools(c, p.tools) for p in policy.parts)
        return bool(self.failed_tools(c, policy.tools))

    def partial(self, c: CveData, policy) -> bool:
        return isinstance(policy, UnionPolicy) and not self.failed(c, policy) and \
            bool(self.failed_tools(c, policy.tools))

    def outcome(self, c: CveData, policy, loc_level=None, cwe_level=None) -> dict:
        loc_level = loc_level or self.loc_level
        cwe_level = cwe_level or self.cwe_level
        # alerts of a tool that failed on either snapshot are unusable: a V-
        # alert without its V+ run would look fixed
        bad = self.failed_tools(c, policy.tools)
        pre = [a for a in policy.filter(self.alerts.get((c.id, "pre"), [])) if a.tool not in bad]
        post = [a for a in policy.filter(self.alerts.get((c.id, "post"), [])) if a.tool not in bad]
        out = evaluate(pre, post, c.L, c.cwes, self.cwe, loc_level, cwe_level, self.k, c.diffs)
        persistent = {(a.tool, a.rule) for a in out.persistent}
        nonpersist = [a for a in out.matched if (a.tool, a.rule) not in persistent]
        # Recall_fix^pre needs born(rule) < pub(c). An unknown rule date or an
        # unknown publication date makes the CVE "unknown", not a miss (M-07).
        born_unknown = 0
        det_pre = False
        unknown = False
        for a in nonpersist:
            d = self.born.get(a.tool, {}).get(a.rule)
            if d is None or not c.published:
                born_unknown += 1
                unknown = True
            elif d < c.published:
                det_pre = True
        leaks = [a for a in out.matched if c.leak.get(a.tool, {}).get(a.rule)]
        noleak = any((a.tool, a.rule) not in persistent and not c.leak.get(a.tool, {}).get(a.rule)
                     for a in out.matched)
        return {"project": c.project, "language": c.rec.get("language"), "one": 1, "det_loc": int(out.det_loc), "det_fix": int(out.det_fix),
                "res": int(out.res), "det_fix_pre": int(det_pre), "det_fix_noleak": int(noleak),
                "det_fix_pre_hi": int(det_pre or unknown), "pre_unknown": int(unknown and not det_pre),
                "born_unknown": born_unknown, "leak_flagged": len(leaks), "new_in_fix": out.new_in_fix,
                "func_fallback": int(c.L.func_fallback)}

    def rows(self, cves: list[CveData], policy, **kw) -> tuple[list[dict], int]:
        rows, failed = [], 0
        for c in cves:
            r = self.outcome(c, policy, **kw)
            r["partial"] = int(self.partial(c, policy))
            if self.failed(c, policy):
                failed += 1
                r.update({k: 0 for k in KEYS if k != "one"})
                r["pre_unknown"] = 0
                r["failed"] = 1
            else:
                r["failed"] = 0
            rows.append(r)
        return rows, failed

    def point(self, policy) -> dict:
        """Point estimates only (no intervals), on the reported split."""
        split = self.cfg.get("report_split", "test")
        cves = [c for c in self.cves if split == "all" or c.rec.get("split") == split]
        rows, _ = self.rows(cves, policy)
        n = len(rows)
        return {m: (_r(sum(r[k] for r in rows) / n) if n else None)
                for m, k in (("recall_loc", "det_loc"), ("recall_fix", "det_fix"), ("rar", "res"))}

    # -- aggregates ----------------------------------------------------------
    def score_policy(self, cves: list[CveData], policy, boot: ClusterBootstrap, alpha: float) -> dict:
        rows, failed = self.rows(cves, policy)
        n = len(rows)
        tot = {k: sum(r[k] for r in rows) for k in KEYS}
        per = boot.sums(rows, KEYS)
        res = {"n": n, "n_failed": failed, "n_partial": sum(r["partial"] for r in rows)}
        for name, num in (("recall_loc", 1), ("recall_fix", 2), ("rar", 3), ("recall_fix_pre", 4),
                          ("recall_fix_noleak", 5)):
            est = tot[KEYS[num]] / n if n else None
            lo, hi = percentile_ci(boot.replicate(per, ratio(num, 0)), alpha)
            res[name] = {"est": _r(est), "ci": [_r(lo), _r(hi)]}
        n_unknown = sum(r["pre_unknown"] for r in rows)
        pre = res["recall_fix_pre"]
        pre.update({"lower": _r(tot["det_fix_pre"] / n) if n else None,
                    "upper": _r(tot["det_fix_pre_hi"] / n) if n else None, "n_unknown_cves": n_unknown})
        if n_unknown:
            pre["est"], pre["ci"] = None, [None, None]  # not measurable; see lower/upper
        pers_vals = boot.replicate(per, ratio(3, 1))
        lo, hi = percentile_ci(pers_vals, alpha)
        res["pers"] = {"est": _r(tot["res"] / tot["det_loc"]) if tot["det_loc"] else None,
                       "ci": [_r(lo), _r(hi)], "n_boot_defined": len(pers_vals)}
        ok = [r for r in rows if not r["failed"]]
        res["recall_fix_excl_failed"] = _r(sum(r["det_fix"] for r in ok) / len(ok)) if ok else None
        projs: dict[str, list[dict]] = {}
        for r in rows:
            projs.setdefault(r["project"], []).append(r)
        res["project_weighted"] = {
            m: _r(sum(sum(x[k] for x in v) / len(v) for v in projs.values()) / len(projs)) if projs else None
            for m, k in (("recall_loc", "det_loc"), ("recall_fix", "det_fix"))}
        langs: dict[str, list[dict]] = {}
        for r in rows:
            langs.setdefault(r["language"] or "unknown", []).append(r)
        res["by_language"] = {
            lg: {"n": len(v), "recall_loc": _r(sum(x["det_loc"] for x in v) / len(v)),
                 "recall_fix": _r(sum(x["det_fix"] for x in v) / len(v))}
            for lg, v in sorted(langs.items())}
        res["counts"] = {k: sum(r[k] for r in rows) for k in
                         ("det_loc", "det_fix", "res", "det_fix_pre", "born_unknown", "leak_flagged",
                          "new_in_fix", "func_fallback")}
        # B1 chance level
        chance = {}
        for lvl, across in (("line", False), ("func", False), ("file", True)):
            if not cves:
                chance[lvl] = None
                continue
            ps = []
            for c in cves:
                if self.failed(c, policy):
                    ps.append(0.0)
                    continue
                bad = self.failed_tools(c, policy.tools)
                pre = [a for a in policy.filter(self.alerts.get((c.id, "pre"), [])) if a.tool not in bad]
                # same +-k tolerance as the real recall (review m-05)
                ps.append(perm_det_prob(pre, c.L, c.pre_index, c.cwes, self.cwe, lvl, self.cwe_level,
                                        self.reps, self.seed, f"{policy.id}|{c.id}", across, k=self.k))
            chance[lvl] = _r(sum(ps) / len(ps))
        res["chance_recall_loc"] = chance
        est = res["recall_loc"]["est"]
        res["excess_loc"] = _r(est - chance[self.loc_level]) if est is not None and chance.get(self.loc_level) is not None else None
        # sensitivity grid (point estimates)
        grid = {}
        for ll in LOC_LEVELS:
            for cl in CWE_LEVELS:
                rr, _ = self.rows(cves, policy, loc_level=ll, cwe_level=cl)
                grid[f"{ll}/{cl}"] = _r(sum(r["det_fix"] for r in rr) / len(rr)) if rr else None
        res["sensitivity_recall_fix"] = grid
        return res

    def run(self, policies: dict, subset_ids: set[str] | None = None) -> dict:
        split = self.cfg.get("report_split", "test")
        cves = [c for c in self.cves if split == "all" or c.rec.get("split") == split]
        if subset_ids is not None:
            cves = [c for c in cves if c.id in subset_ids]
        boot = ClusterBootstrap([c.project for c in cves], self.B, self.seed)
        hyp = self.cfg.get("hypotheses", {})
        out = {"split": split, "n_cves": len(cves), "n_projects": len(boot.clusters),
               "matching": {"loc": self.loc_level, "cwe": self.cwe_level, "k": self.k},
               "bootstrap_B": self.B, "permutation_reps": self.reps, "policies": {}}
        for pid in sorted(policies):
            out["policies"][pid] = self.score_policy(cves, policies[pid], boot, 0.05)
        out["hypotheses"] = self.hypotheses(cves, policies, boot, hyp)
        return out

    # -- hypotheses -----------------------------------------------------------
    def hypotheses(self, cves, policies, boot, hyp: dict) -> dict:
        result: dict = {}
        named = list((hyp.get("H2") or {}).get("policies", []))
        named += [p for pair in (hyp.get("H4") or {}).get("pairs", []) for p in pair]
        unknown = sorted(set(named) - set(policies))
        if unknown:
            raise CpbError(f"hypotheses refer to unknown policies: {unknown}")
        g = dict(DEFAULT_GUARDS)
        g.update(hyp.get("guards") or {})
        h2 = hyp.get("H2")
        if h2:
            fam = h2["policies"]
            m = len(fam)
            alpha = 0.05 / m
            thr = float(h2.get("threshold", 0.10))
            alts = [float(x) for x in h2.get("alt_thresholds", [0.05, 0.20])]
            items = []
            for pid in fam:
                rows, _ = self.rows(cves, policies[pid])
                per = boot.sums(rows, KEYS)
                vals = boot.replicate(per, ratio(3, 1))
                lo, hi = percentile_ci(vals, alpha)
                det = [r for r in rows if r["det_loc"]]
                n_eff = len(det)  # Pers = RAR / Recall_loc: its denominator is det_loc CVEs
                n_cl = len({r["project"] for r in det})
                frac = len(vals) / self.B if self.B else 0.0
                cp = clopper_pearson(sum(r["res"] for r in det), n_eff, alpha)
                kw = dict(n=n_eff, n_clusters=n_cl, defined_frac=frac, **g)
                items.append({"policy": pid, "ci": [_r(lo), _r(hi)], "alpha": _r(alpha),
                              "n": n_eff, "n_clusters": n_cl, "boot_defined_frac": _r(frac),
                              "cp_ci": [_r(cp[0]), _r(cp[1])],
                              "verdict": decide(lo, hi, thr, **kw),
                              "alt_verdicts": {str(t): decide(lo, hi, t, **kw) for t in alts}})
            result["H2"] = {"rule": f"Pers CI lower > {thr} supported; upper < {thr} rejected",
                            "guards": g, "family_m": m, "items": items}
        h4 = hyp.get("H4")
        if h4:
            pairs = h4["pairs"]
            m = len(pairs)
            alpha = 0.05 / m
            thr = float(h4.get("threshold", 0.05))
            items, aux = [], []
            for p1, p2 in pairs:
                a1, a2 = policies[p1], policies[p2]
                # compare on CVEs where both policies ran completely (review m-06)
                sub = [c for c in cves if not self.failed_tools(c, set(a1.tools) | set(a2.tools))]
                u = union([a1, a2])
                r1, _ = self.rows(sub, a1)
                r2, _ = self.rows(sub, a2)
                ru, _ = self.rows(sub, u)
                per1 = boot.sums(r1, ("one", "det_fix"))
                per2 = boot.sums(r2, ("one", "det_fix"))
                peru = boot.sums(ru, ("one", "det_fix"))
                per = [x + y + z for x, y, z in zip(per1, per2, peru)]

                def delta(t):
                    if t[0] == 0:
                        return None
                    return t[5] / t[4] - max(t[1] / t[0], t[3] / t[2])

                vals = boot.replicate(per, delta)
                lo, hi = percentile_ci(vals, alpha)
                n = len(ru)
                est = (sum(r["det_fix"] for r in ru) / n - max(sum(r["det_fix"] for r in r1) / n,
                                                                sum(r["det_fix"] for r in r2) / n)) if n else None
                n_cl = len({r["project"] for r in ru})
                frac = len(vals) / self.B if self.B else 0.0
                items.append({"pair": [p1, p2], "n": n, "n_excluded_failed": len(cves) - n, "n_clusters": n_cl,
                              "boot_defined_frac": _r(frac), "delta_recall_union": _r(est),
                              "ci": [_r(lo), _r(hi)], "alpha": _r(alpha),
                              "verdict": decide(lo, hi, thr, n=n, n_clusters=n_cl, defined_frac=frac, **g)})
                mc = mcnemar_exact([bool(r["det_fix"]) for r in r1], [bool(r["det_fix"]) for r in r2])
                aux.append({"pair": [p1, p2], "mcnemar_b": mc["b"], "mcnemar_c": mc["c"], "p": _r(mc["p"])})
            result["H4"] = {"rule": f"dRecall_union CI lower > {thr} supported; upper < {thr} rejected",
                            "guards": g, "family_m": m, "items": items, "auxiliary_mcnemar": aux}
        return result


def decide(lo, hi, thr, *, n: int, n_clusters: int, defined_frac: float, min_n: int = 30,
           min_clusters: int = 10, min_defined_frac: float = 0.95) -> str:
    """Preregistered three-valued verdict with guards (DESIGN §2.2, review M-09).

    Inconclusive when the sample is too small, has too few project clusters,
    too many bootstrap replicates were undefined, or the interval has zero
    width (a degenerate percentile interval at a 0/1 boundary).
    """
    if lo is None or hi is None:
        return "inconclusive"
    if n < min_n or n_clusters < min_clusters or defined_frac < min_defined_frac or hi - lo <= 0:
        return "inconclusive"
    if lo > thr:
        return "supported"
    if hi < thr:
        return "rejected"
    return "inconclusive"
