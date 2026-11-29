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
from .stats import ClusterBootstrap, mcnemar_exact, percentile_ci, ratio

KEYS = ("one", "det_loc", "det_fix", "res", "det_fix_pre", "det_fix_noleak")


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
    def failed(self, c: CveData, policy) -> bool:
        # "na" = tool does not support the CVE's language: no alerts, not a failure
        return any(self.status.get((c.id, role, t)) not in ("ok", "na")
                   for t in policy.tools for role in ("pre", "post"))

    def outcome(self, c: CveData, policy, loc_level=None, cwe_level=None) -> dict:
        loc_level = loc_level or self.loc_level
        cwe_level = cwe_level or self.cwe_level
        pre = policy.filter(self.alerts.get((c.id, "pre"), []))
        post = policy.filter(self.alerts.get((c.id, "post"), []))
        out = evaluate(pre, post, c.L, c.cwes, self.cwe, loc_level, cwe_level, self.k, c.diffs)
        persistent = {(a.tool, a.rule) for a in out.persistent}
        nonpersist = [a for a in out.matched if (a.tool, a.rule) not in persistent]
        born_unknown = 0
        det_pre = False
        for a in nonpersist:
            d = self.born.get(a.tool, {}).get(a.rule)
            if d is None:
                born_unknown += 1
            elif d < c.published:
                det_pre = True
        leaks = [a for a in out.matched if c.leak.get(a.tool, {}).get(a.rule)]
        noleak = any((a.tool, a.rule) not in persistent and not c.leak.get(a.tool, {}).get(a.rule)
                     for a in out.matched)
        return {"project": c.project, "language": c.rec.get("language"), "one": 1, "det_loc": int(out.det_loc), "det_fix": int(out.det_fix),
                "res": int(out.res), "det_fix_pre": int(det_pre), "det_fix_noleak": int(noleak),
                "born_unknown": born_unknown, "leak_flagged": len(leaks), "new_in_fix": out.new_in_fix,
                "func_fallback": int(c.L.func_fallback)}

    def rows(self, cves: list[CveData], policy, **kw) -> tuple[list[dict], int]:
        rows, failed = [], 0
        for c in cves:
            r = self.outcome(c, policy, **kw)
            if self.failed(c, policy):
                failed += 1
                r.update({k: 0 for k in KEYS if k != "one"})
                r["failed"] = 1
            else:
                r["failed"] = 0
            rows.append(r)
        return rows, failed

    # -- aggregates ----------------------------------------------------------
    def score_policy(self, cves: list[CveData], policy, boot: ClusterBootstrap, alpha: float) -> dict:
        rows, failed = self.rows(cves, policy)
        n = len(rows)
        tot = {k: sum(r[k] for r in rows) for k in KEYS}
        per = boot.sums(rows, KEYS)
        res = {"n": n, "n_failed": failed}
        for name, num in (("recall_loc", 1), ("recall_fix", 2), ("rar", 3), ("recall_fix_pre", 4),
                          ("recall_fix_noleak", 5)):
            est = tot[KEYS[num]] / n if n else None
            lo, hi = percentile_ci(boot.replicate(per, ratio(num, 0)), alpha)
            res[name] = {"est": _r(est), "ci": [_r(lo), _r(hi)]}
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
                pre = policy.filter(self.alerts.get((c.id, "pre"), []))
                ps.append(perm_det_prob(pre, c.L, c.pre_index, c.cwes, self.cwe, lvl, self.cwe_level,
                                        self.reps, self.seed, f"{policy.id}|{c.id}", across))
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
                lo, hi = percentile_ci(boot.replicate(per, ratio(3, 1)), alpha)
                items.append({"policy": pid, "ci": [_r(lo), _r(hi)], "alpha": _r(alpha),
                              "verdict": verdict(lo, hi, thr),
                              "alt_verdicts": {str(t): verdict(lo, hi, t) for t in alts}})
            result["H2"] = {"rule": f"Pers CI lower > {thr} supported; upper < {thr} rejected",
                            "family_m": m, "items": items}
        h4 = hyp.get("H4")
        if h4:
            pairs = h4["pairs"]
            m = len(pairs)
            alpha = 0.05 / m
            thr = float(h4.get("threshold", 0.05))
            items, aux = [], []
            for p1, p2 in pairs:
                u = union([policies[p1], policies[p2]])
                r1, _ = self.rows(cves, policies[p1])
                r2, _ = self.rows(cves, policies[p2])
                ru, _ = self.rows(cves, u)
                for rr in (r1, r2, ru):
                    rr.sort(key=lambda r: r["project"])
                per1 = boot.sums(r1, ("one", "det_fix"))
                per2 = boot.sums(r2, ("one", "det_fix"))
                peru = boot.sums(ru, ("one", "det_fix"))
                per = [a + b + c for a, b, c in zip(per1, per2, peru)]

                def delta(t):
                    if t[0] == 0:
                        return None
                    return t[5] / t[4] - max(t[1] / t[0], t[3] / t[2])

                vals = boot.replicate(per, delta)
                lo, hi = percentile_ci(vals, alpha)
                n = len(ru)
                est = (sum(r["det_fix"] for r in ru) / n - max(sum(r["det_fix"] for r in r1) / n,
                                                                sum(r["det_fix"] for r in r2) / n)) if n else None
                items.append({"pair": [p1, p2], "delta_recall_union": _r(est), "ci": [_r(lo), _r(hi)],
                              "alpha": _r(alpha), "verdict": verdict(lo, hi, thr)})
                d1 = [bool(r["det_fix"]) for r in self.rows(cves, policies[p1])[0]]
                d2 = [bool(r["det_fix"]) for r in self.rows(cves, policies[p2])[0]]
                mc = mcnemar_exact(d1, d2)
                aux.append({"pair": [p1, p2], "mcnemar_b": mc["b"], "mcnemar_c": mc["c"], "p": _r(mc["p"])})
            result["H4"] = {"rule": f"dRecall_union CI lower > {thr} supported; upper < {thr} rejected",
                            "family_m": m, "items": items, "auxiliary_mcnemar": aux}
        return result


def verdict(lo, hi, thr) -> str:
    if lo is None or hi is None:
        return "inconclusive"
    if lo > thr:
        return "supported"
    if hi < thr:
        return "rejected"
    return "inconclusive"
